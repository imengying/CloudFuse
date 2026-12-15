# CloudFuse

基于 Cloudflare Workers（Rust/Wasm + D1 + Queues + Cron）的多云流量监控与熔断面板，无云厂商 SDK、无前端框架。

## 能力矩阵

| 厂商 | 配额粒度 | 流量监控 | 余额 | 启停 | 定时 | 超限停机 | DDNS / DNS 熔断 | 换 IP | 告警 |
| --- | --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 阿里云 CDT | 账号级共享 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅（A / AAAA） | ❌ | ✅ |
| AWS 光帆 | 实例级套餐 | ✅ | ❌ | ✅ | ❌ | ✅ | ✅（A / AAAA） | ✅ | ✅ |

- 能力矩阵由后端 `ProviderId::capabilities()` 唯一驱动：不支持的能力后端返回 `403` / `Unsupported`，前端不渲染对应控件。
- 架构：Rust `edition 2024`（手写阿里云 RPC V1 & AWS SigV4）+ 原生 TypeScript DOM + 按需加载 ECharts；D1 初始迁移为 `migrations/init_001.sql`；所有云/通知/DNS 凭据均以 AES-256-GCM + AAD 加密存储。
- AWS 光帆用量按 UTC 自然月统计 `NetworkIn + NetworkOut`，每轮回溯 7 天覆盖写 `usage_ledger`（首次/断档整月回扫），幂等且跨月免重置；采集失败标记 `stale` 不写 0。

---

## 部署

当前版本从空 D1 数据库初始化，完整表结构在 `migrations/init_001.sql`。已执行过同名旧迁移的数据库不会自动获得新字段。请为新项目使用空库。

1. 在 Cloudflare 创建名为 `cloudfuse` 的 Worker，首次发布前在 **Settings → Variables and Secrets** 中添加下列三个 Secret。部署脚本在创建 D1 和队列之前检查配置名称，Wrangler 发布时再次校验。

| 变量 | 说明 |
| --- | --- |
| `MASTER_KEY` | `openssl rand -hex 32`；加密全部密文并签名会话，**务必备份且勿随意轮换** |
| `ADMIN_USERNAME` | 登录用户名 |
| `ADMIN_PASSWORD` | 登录密码 |

2. 在 **Settings → Build** 连接仓库。Build command 填 `bun run build`，Deploy command 填 `bun run deploy`。开启 [Build caching](https://developers.cloudflare.com/workers/ci-cd/builds/build-caching/)，设置构建变量 `SKIP_DEPENDENCY_INSTALL=1`，由脚本按锁文件安装根目录和前端依赖。构建镜像从 `.node-version` 和 `packageManager` 读取所需工具版本。
3. 构建 API Token 需要 D1、Workers Scripts 和 Queues 编辑权限。首次部署自动建库、建队列并执行迁移。运行时密钥只配置在 Worker 上。

云账号、DDNS 分组、Telegram / Bark、Turnstile、日报与时区均在网页「设置」中维护，即时生效。

---

## 巡检与任务

在「设置 → 系统」中，普通巡检间隔可选 5、10、15、30 或 60 分钟，默认 5 分钟。启用超限停机、定时开关机、保活或 DDNS 的账号固定每 5 分钟巡检。连续三个巡检周期没有新采样会触发停滞告警。

用量预估按每条正常巡检消息三次操作计算，不包括手动任务、维护、重试、死信和同账号下其他项目的开销。免费版每天 10,000 次操作，详见 [Queues 计费](https://developers.cloudflare.com/queues/platform/pricing/)。12 个普通账号每 5 分钟巡检约需 10,368 次操作，调至 15 分钟后约需 3,456 次。

任务结果确认时限默认 10 分钟。超过时限的运行中任务由后续 Cron 标记为待确认，原消费者仍可写回结果。云端操作可能已生效，重复操作前请先刷新实例。后台只补发排队中的刷新、校验与 DNS 同步任务。积压超过 5 分钟的巡检消息会被忽略。

## 云账号权限配置

### 阿里云 CDT

创建 RAM 用户并授予以下自定义策略：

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

- 免费额度：中国内地 20 GB/月，非中国内地（含香港）200 GB/月，按北京时间账期切换；单位按十进制 GB 显示。

### AWS 光帆（IAM 策略与 Access Key）

请使用最小权限 IAM 用户，不要使用 Root Account Key。

1. **创建策略**：IAM → **Policies → Create policy → JSON**，命名为 `CloudFuseLightsailPolicy`：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudFuseLightsail",
      "Effect": "Allow",
      "Action": [
        "lightsail:GetInstance",
        "lightsail:GetInstanceMetricData",
        "lightsail:StartInstance",
        "lightsail:StopInstance"
      ],
      "Resource": "*"
    }
  ]
}
```

> `"Version": "2012-10-17"` 是 AWS IAM 策略语言当前最新且唯一的正式版本号。`sts:GetCallerIdentity` 无需额外授权。

按需裁剪 `Action`：
- **仅监控 + 告警 / DDNS**：`GetInstance`、`GetInstanceMetricData`
- **+ 启停 / 超限停机 / 一键换 IP（停机重启换动态 IPv4）**：再加 `StartInstance`、`StopInstance`

2. **创建用户与密钥**：IAM → **Users → Create user**（不勾选控制台访问）→ **Attach policies directly** 绑定 `CloudFuseLightsailPolicy` → **Security credentials → Create access key**（选 `Other`）。
3. **接入面板**：每个配置对应单个实例，填入 `Access Key ID` / `Secret Access Key`，选择区域并填写实例名称（同一 AWS 账号可添加多条配置监控不同实例）。
4. **监控范围**。每轮通常调用一次 `GetInstance` 和两次 `GetInstanceMetricData`。区域列表含西班牙 `eu-south-2`，详见 [Lightsail 区域文档](https://docs.aws.amazon.com/lightsail/latest/userguide/understanding-regions-and-availability-zones-in-amazon-lightsail.html)。套餐额度优先使用接口返回的 `gbPerMonthAllocated`，缺失时按套餐和区域估算。
5. **流量与阈值**。同一 AWS 账号、区域和套餐的已接入实例会展示合计，同规格 IPv6 与双栈套餐合并。合计仅覆盖已启用且有采样的实例。已删除实例、未接入实例及历史费用请查 AWS 账单和 [Lightsail 流量规则](https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-faq-data-transfer-allowance.html)。告警、自动停机和自定义额度均按单台实例执行。
6. **采集与停机**。进出流量按 UTC 小时配对，缺少一侧或丢失已采集的小时会保留上次用量，标记过期。停机失败后，如下次巡检仍超限且实例运行中，会再次请求停机。只有运行中且有动态公网 IPv4 的实例才显示换 IP，重启后需确认地址已变化。

### Cloudflare DDNS（自动 A / AAAA 双栈）

在「设置 → DDNS」新建分组，填入 Zone ID、域名后缀与具备该 Zone **DNS Edit** 权限的 API Token，并直接下拉选择关联实例：

- 默认自动双栈：有公网 IPv4 发布 `A`，有公网 IPv6 发布 `AAAA`，无对应公网地址则不解析（兼容纯 IPv6 套餐）。
- 实例停机（超限停机 / 手动关机 / 定时关机）时自动同步摘除 `A` 与 `AAAA`；移出分组或修改记录名/Zone 时自动清理旧记录。
- 删除分组或更换 Zone 时，先用原凭据清理该分组已发布的记录。如果清理失败，保留原分组供重试。
- 清理时按 Zone 分批，每批最多 200 条。每批成功后更新 D1，已成功的批次不会因后续失败回滚。详见 [Cloudflare DNS 批量接口](https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/)。
- 记录固定 `TTL = 300`、`proxied = false`。

---

## 本地开发与测试

需要 Bun、Node 与 Rust（`rust-toolchain.toml` 自动配置 `wasm32-unknown-unknown`）：

```bash
bun install && bun run install:web
cp .dev.vars.example .dev.vars
bun run db:migrate:local
bun run dev          # http://localhost:8787（前端热更：bun run dev:web）
```

验证命令：

```bash
bun run build        # 完整构建，含下述测试、前端打包及 Worker 部署预检
bun run test         # Rust 单测 + 前端回归 + 配置自检 + wasm32 clippy + Miniflare 集成测试
bun run check:bundle # 体积闸门（Wasm ≤ 1540 KiB / gzip ≤ 540 KiB；首屏脚本含主题和预加载依赖 ≤ 24 KiB gzip）
```

## 安全特性

- 凭据与 Token 全部 AES-256-GCM 加密，AAD 绑定 `cloudfuse/v1/<provider>/<purpose>`。
- 会话使用 `HttpOnly; SameSite=Strict` Cookie + D1 `sessions` 表（支持单/批量踢下线）；写接口叠加 `Origin` / `Sec-Fetch-Site` 校验。
- 登录具备常量时间比对、固定失败延迟、IP 限流与可选 Turnstile；上游报错统一脱敏；启用 `global_fetch_strictly_public`。

## License

[MIT](LICENSE)
