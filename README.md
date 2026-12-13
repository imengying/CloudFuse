# CloudFuse

运行在 Cloudflare Workers 上的**多云流量监控与熔断**面板。

首批支持两家云：

| 厂商 | 配额粒度 | 流量监控 | 余额 | 开机/停机 | 定时开关机 | 阈值自动停机 | DNS 熔断 | 换 IP | 告警 |
| --- | --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 阿里云 CDT | 账号级共享 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| AWS 光帆 | 实例级套餐 | ✅ | ❌ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ |

「❌」不是没做完 —— 是这些厂商**本来就没有**对应能力（光帆不提供账户余额，
也没有定时开关机的语义）。能力矩阵是唯一事实来源：后端按它校验，
前端按它渲染，不支持的功能**不会被创建成 DOM**，也不会被发出请求。

> **光帆为什么要能停机**：套餐额度用完后 AWS 不会停掉实例，而是按 GB
> 继续计费 —— 停机是唯一能真正止损的动作。

---

## 设计要点

- **后端**：Rust `stable` + `edition 2024`，编译为 Wasm（`worker-build`）。
- **前端**：Bun + TypeScript 严格模式 + 原生 DOM + 按需加载的 ECharts。
  没有 React / Vue / Tailwind，首屏 JS **≤ 24 KiB gzip**。
- **数据**：Cloudflare D1（16 张表，单一 `0001_init.sql`）+ Queues + Cron。
  历史与日志保留 32 天、任务记录 7 天、告警去重键独立存储，由每轮 Cron 的维护任务清理。
- **零云厂商 SDK**：阿里云 RPC V1 签名与 AWS SigV4 都是手写实现，
  包体积与冷启动都可控（Wasm 约 **1.3 MB**）。
- **凭据**：AES-256-GCM，AAD 绑定 `cloudfuse/v1/<provider>/<purpose>`，
  密文无法跨厂商或跨用途复用。

### 两种配额粒度，一套表结构

所有用量、规则、DNS 状态都以 `(account_id, scope, subject)` 为主键：

- `scope='account'`：账号级共享配额。阿里云 CDT 产出 `domestic` / `overseas` 两个流量池。
- `scope='instance'`：实例级套餐配额。AWS 光帆每个实例一个主体。

于是图表、熔断、告警只需要一套 SQL，厂商差异被压缩进 `src/provider/`。

**配置与测量严格分表**：`quota_rules` 只由用户写，`usage_current` 只由采集写。
巡检永远不会覆盖你刚保存的阈值。

### AWS 用量的幂等算法

光帆的额度按 **UTC 自然月**重置，`NetworkIn + NetworkOut` 都计入。

每轮巡检拉取**过去 7 个整日**的指标，按 UTC 日归集后**覆盖写** `usage_ledger`，
再按 `day LIKE '<period>-%'` 求和得出当月用量。由此得到：

- 重复轮询、队列重投、CloudWatch 迟到回填都不会重复计量；
- 跨月不需要任何特判或重置任务；
- 采集失败时保留上次数值并标记 `stale`，**绝不写成 0**（那会让熔断永不触发）；
- **漏采可以补**：Worker 停了一段时间再恢复，那几天的账本会在下一轮被补齐，
  当月总量不会偏小、熔断不会因此被推迟；
- 只有「确实取到了指标点」的日期才写入 —— 指标查询没返回某天时跳过该天，
  而不是把它覆盖成 0（那比漏采更糟：账期总量突然变小）。

---

## 部署

1. 把仓库推到 GitHub，在 Cloudflare「Workers 和 Pages」里连接该仓库：
   - Build command：`bun run build`
   - Deploy command：`bun run deploy`
2. 首次部署会自动建 D1、任务队列与死信队列，并应用迁移。
   自备构建 API Token 时，需授予 **D1**、**Workers Scripts** 与 **Queues** 的编辑权限。
3. 在 Worker 的 **Settings → Variables and Secrets** 添加三个 Secret：

| 变量 | 说明 |
| --- | --- |
| `MASTER_KEY` | `openssl rand -hex 32`。加密所有凭据并签名会话，**务必备份** |
| `ADMIN_USERNAME` | 面板管理员用户名 |
| `ADMIN_PASSWORD` | 面板管理员密码 |

请备份 `MASTER_KEY` 并在后续部署中沿用：面板用它解密已保存的云账号、DDNS、通知及
人机校验凭据，也用它校验登录会话。**轮换会导致所有已存密文无法解密。**

其余配置（云账号、Turnstile、通知、日报、时区、Cloudflare DNS）全在网页「设置」里改，
存 D1、即时生效，不需要重新部署。

---

## 添加云账号

### 阿里云 CDT

1. 在 RAM 创建专用用户，授予自定义策略：

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cdt:ListCdtInternetTraffic",
        "bssapi:QueryAccountBalance",
        "ecs:DescribeInstances",
        "ecs:DescribeNetworkInterfaces"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": ["ecs:StartInstance", "ecs:StopInstance"],
      "Resource": "acs:ecs:<region>:<主账号 UID>:instance/<实例 ID>"
    }
  ]
}
```

2. 在面板里填 AccessKey、站点（中国站/国际站）、地域与实例 ID。

> 额度口径：中国内地 20 GB/月，非中国内地（含香港）200 GB/月，按**北京时间**账期切换。
> 流量单位是字节；面板按十进制 GB 展示（与账单一致）。

### DDNS（Cloudflare，支持 IPv4 `A` + IPv6 `AAAA` 双栈）

设置里新建 **DDNS 分组**（一个 Zone + 一个域名后缀 + API Token），
然后在配额规则的「阈值」里开启 DDNS、选择分组即可。

- **默认自动双栈**：有公网 IPv4 自动发布 `A` 记录，有公网 IPv6 自动发布 `AAAA` 记录（完整支持光帆纯 IPv6 套餐与双栈阿里云 ECS）；也可按规则手动锁定「仅 IPv4（A）」或「仅 IPv6（AAAA）」；
- **超限熔断同时摘除**：触发「摘除 DNS」或实例停机时，会把 `A` 与 `AAAA` 记录一并摘除，避免 IPv6 流量绕过熔断；
- 记录名留空就用实例名：`web-1` + 分组后缀 `lightsail.example.com`
  → `web-1.lightsail.example.com`；
- 不同业务线可以建多个分组（不同 Zone 也行），实例各自选；
- 改分组、改记录名或切换记录类型时，旧记录会先在**旧 Zone** 里删掉再发布 —— 不留孤儿记录；
- 分组被删除时，正在用它的规则会自动解绑并关闭联动（删除前会告诉你影响几项）。

> 只需 Zone 的 DNS 编辑权限；记录固定「仅 DNS」与 TTL 300。

### AWS 光帆（IAM 权限与 Access Key 创建指南）

> **安全建议**：**不要使用 AWS 根账号（Root Account）的 Access Key**。请单独创建一个最小权限的 IAM 用户，仅授予 Lightsail 所需接口权限。

#### 第 1 步：创建自定义 IAM 策略（Policy）

1. 登录 [AWS 控制台](https://console.aws.amazon.com/iam/) → 进入 **IAM** 服务（全局服务，无需切换区域）。
2. 左侧菜单点击 **Policies（策略）** → 右上角点击 **Create policy（创建策略）**。
3. 切换到 **JSON** 选项卡，粘贴下方对应档位的策略：

**完整功能策略（监控 + 启停/超限停机 + 一键换 IP）**：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudFuseLightsail",
      "Effect": "Allow",
      "Action": [
        "lightsail:GetInstances",
        "lightsail:GetInstance",
        "lightsail:GetInstanceMetricData",
        "lightsail:StartInstance",
        "lightsail:StopInstance",
        "lightsail:GetStaticIps",
        "lightsail:AllocateStaticIp",
        "lightsail:DetachStaticIp",
        "lightsail:AttachStaticIp",
        "lightsail:ReleaseStaticIp"
      ],
      "Resource": "*"
    }
  ]
}
```

> **关于 `"Version": "2012-10-17"`**：这是 AWS IAM 策略语言**目前最新且唯一的正式版本号**（并非过时写法；修改为其他年份会被 AWS IAM 拒收）。

按需裁剪（如果你不需要某项操作，可直接从 `Action` 数组中删掉对应条目）：

| 功能档位 | 必需的 `Action` |
| --- | --- |
| 仅流量监控 + 告警 + DDNS 摘除（只读） | `lightsail:GetInstances`、`lightsail:GetInstanceMetricData` |
| + 手动启停 / 超限自动停机 | 再加 `lightsail:StartInstance`、`lightsail:StopInstance` |
| + 一键换 IP（静态 IP 轮换） | 再加 `lightsail:GetInstance`、`lightsail:GetStaticIps`、`lightsail:AllocateStaticIp`、`lightsail:DetachStaticIp`、`lightsail:AttachStaticIp`、`lightsail:ReleaseStaticIp` |

> 无需在策略里写 STS 权限：`sts:GetCallerIdentity` 是 AWS 明确**不需要任何 IAM 授权**即可调用的接口，CloudFuse 用它获取 12 位 AWS 账号 ID 以防止同一账号重复接入。

4. 点击 **Next**，策略名称填 `CloudFuseLightsailPolicy`，点击 **Create policy** 完成。

#### 第 2 步：创建 IAM 用户并绑定策略

1. 在 IAM 左侧点击 **Users（用户）** → 右上角 **Create user（创建用户）**。
2. 用户名填 `cloudfuse`（**无需勾选** `Provide user access to the AWS Management Console`），点击 **Next**。
3. 权限设置选择 **Attach policies directly（直接附加策略）**，搜索并勾选刚才创建的 `CloudFuseLightsailPolicy`，点击 **Next** → **Create user**。

#### 第 3 步：生成 Access Key

1. 在用户列表里点进刚刚创建的 `cloudfuse`。
2. 切换到 **Security credentials（安全凭证）** 选项卡，向下滚动找到 **Access keys（访问密钥）**，点击 **Create access key**。
3. 使用场景选 **Other（其他）**（或 **Third-party service**）→ 勾选确认 → 点击 **Next** → **Create access key**。
4. 复制并妥善保存：
   - **Access key**（形如 `AKIA...`）→ 填入面板的 **Access Key ID**
   - **Secret access key**（**仅显示一次**，关掉页面后无法再查看）→ 填入面板的 **Secret Access Key**
   - **Session Token**：使用永久 IAM 密钥时**留空**；仅在使用 AWS STS 临时凭据（`ASIA...`）时填写。

#### 第 4 步：在 CloudFuse 面板接入

1. 点击右下角「+」→ 云厂商选 **AWS 光帆**。
2. 填入 **Access Key ID**、**Secret Access Key**，并点选你实际建有实例的区域（最多 8 个）。
3. 点击 **添加**：面板会自动调用 STS 校验密钥并执行首次实例与流量采集。
   - 若提示 `InvalidClientTokenId` / `SignatureDoesNotMatch`：检查 Access Key ID / Secret 是否复制完整或首尾带空格。
   - 若卡片提示 `AccessDeniedException`：说明密钥本身有效，但 IAM 用户未正确附加 `CloudFuseLightsailPolicy` 策略。

> **注意事项**：
> - **子请求估算**：每轮巡检消耗约 `区域数 × 1 + 实例数 × 2` 次子请求，请只勾选实际有实例的区域。
> - **14 天指标保留期**：AWS Lightsail 原生指标最长保留 **14 天**；面板会将每日用量幂等写入本地 D1 账本（`usage_ledger`），只要持续巡检即可完整累计整月流量。
> - **停机后公网 IPv4 会变**：光帆未绑定静态 IP 的实例停机释放 IPv4、开机重新分配，IPv6 固定不变。面板会在停机状态按是否为静态 IP 分别提示。
> - **半额度区域**：孟买 / 悉尼 / 雅加达 / 马来西亚 / 香港与圣保罗的套餐额度为其他区域的一半，额度表已按区域自动区分；未知套餐可手动覆盖，**绝不猜测**。

---

## 本地开发

需要 Node、Bun 与 Rust（rustup，`rust-toolchain.toml` 会自动装 wasm target）。

```bash
bun install
bun run install:web
cp .dev.vars.example .dev.vars   # 填入三项密钥

bun run db:migrate:local
bun run dev                      # http://localhost:8787
```

前端热更新：另开终端 `bun run dev:web`，访问 `http://localhost:5173`（`/api` 会代理到 8787）。

### 测试

```bash
bun run test          # 完整链路（下文全部）
```

| 命令 | 覆盖 |
| --- | --- |
| `cargo test` | 189 个单测：AES-GCM 与 AAD、阿里云 RPC V1 签名与 BSS 解析、**AWS SigV4 官方测试向量**、能力矩阵、套餐额度与区域半额度、日账本归集、Cron、日报、A/AAAA 双栈 DDNS 与路径解码 |
| `bun run test:worker` | Miniflare 集成：真实 D1 + 全量拦截出站。含阿里云/AWS 全链路、熔断停机与锁定、账本幂等、部分区域失败保护、DDNS 发布/摘除/换 IP 联动、去重表隔离、会话管理 |
| `bun run test:web` | 前端能力矩阵与组件回归：能力驱动 DOM 渲染、熔断/保活按钮保护、时间轴槽位增量计算、禁止组件出现厂商字符串分支 |
| `bun run check:bundle` | 体积闸门：Wasm ≤ 1540 KiB（gzip ≤ 540 KiB）、首屏 JS ≤ 24 KiB gzip、Worker 包 ≤ 64 MiB |
| `bun run check:config` | 配置自检：禁止云厂商 SDK、禁止前端框架、绑定与 Cron 一致性 |

---

## 目录

```
src/
├─ lib.rs            路由、鉴权、Job 提交（能力闸门第一道）
├─ provider/         ★ 厂商差异只允许出现在这里
│  ├─ mod.rs         ProviderId / Capabilities / ProviderClient
│  ├─ aliyun.rs      RPC V1 签名 + CDT / ECS / BSS
│  ├─ lightsail.rs   SigV4 + 实例/指标/启停/换 IP 与 STS 校验
│  └─ quota.rs       套餐额度推导（含区域半额度）
├─ collector.rs      统一采集：发现 → 读取 → 幂等落库
├─ view.rs           ★ 展示计算（色阶 / 条宽 / 遮罩 / 阈值刻度）
├─ scheduler/        阈值熔断、定时开关机、DNS 收敛、日报
├─ db.rs             D1 访问层（参数化查询）
├─ crypto.rs         AES-256-GCM + HMAC 会话
├─ dns.rs            Cloudflare DNS 收敛状态机
├─ notifier.rs       Telegram / Bark
├─ models.rs         DTO 与行模型
├─ http.rs device.rs 请求解析、同源校验与登录设备
├─ logging.rs runtime.rs  结构化日志、并发与超时
└─ jobs.rs tasks.rs  Job 状态机与队列消息

web/src/
├─ App.ts            外壳与轮询
├─ api/client.ts     DTO 与 202 Job 轮询
├─ lib/capabilities.ts  ★ 前端唯一允许知道「谁支持什么」的地方
└─ components/       卡片、表单、配额/定时编辑器、图表、日志
```

---

## 安全

- 云凭据、通知 Token、Turnstile 私钥均 AES-256-GCM 加密存储，AAD 绑定用途。
- 会话是 `HttpOnly; SameSite=Strict` Cookie，服务端 `sessions` 表支持踢下线。
- 写接口额外校验 `Origin` / `Sec-Fetch-Site`（`SameSite` 之外的纵深防御）。
- 登录失败固定延迟 + 常量时间比较 + IP 桶限流；Turnstile 可选。
- 上游错误统一脱敏：含 URL / signature / accesskey / 凭据子串的内容一律打码。
- `global_fetch_strictly_public`：出站请求强制走公网。

## 许可

[MIT](LICENSE)
