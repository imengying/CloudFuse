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

1. 连接仓库到 Cloudflare Workers：
   - Build command：`bun run build`
   - Deploy command：`bun run deploy`
   - 自备构建 API Token 需授予 **D1 / Workers Scripts / Queues** 编辑权限（首次部署自动建库、建队列并执行 `migrations/init_001.sql`）。
2. 在 **Settings → Variables and Secrets** 配置三个 Secret：

| 变量 | 说明 |
| --- | --- |
| `MASTER_KEY` | `openssl rand -hex 32`；加密全部密文并签名会话，**务必备份且勿随意轮换** |
| `ADMIN_USERNAME` | 管理员用户名 |
| `ADMIN_PASSWORD` | 管理员密码 |

云账号、DDNS 分组、Telegram / Bark、Turnstile、日报与时区均在网页「设置」中维护，即时生效。

---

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

> `"Version": "2012-10-17"` 是 AWS IAM 策略语言当前最新且唯一的正式版本号。`sts:GetCallerIdentity` 无需额外授权。

按需裁剪 `Action`：
- **仅监控 + 告警 / DNS 熔断**：`GetInstances`、`GetInstanceMetricData`
- **+ 手动启停 / 超限停机**：再加 `StartInstance`、`StopInstance`
- **+ 一键换 IP**：再加 `GetInstance`、`GetStaticIps`、`AllocateStaticIp`、`DetachStaticIp`、`AttachStaticIp`、`ReleaseStaticIp`

2. **创建用户与密钥**：IAM → **Users → Create user**（不勾选控制台访问）→ **Attach policies directly** 绑定 `CloudFuseLightsailPolicy` → **Security credentials → Create access key**（选 `Other`）。
3. **接入面板**：填入 `Access Key ID` / `Secret Access Key`（永久密钥 `Session Token` 留空；STS 临时凭据才填），勾选实际建有实例的区域（最多 8 个）。
4. **要点**：每轮约消耗 `区域数 × 1 + 实例数 × 2` 子请求；半额度区域（孟买/悉尼/雅加达/马来西亚/香港/圣保罗）已自动折半；未绑定静态 IP 时停机会释放 IPv4（IPv6 固定）。

### Cloudflare DDNS（支持 A / AAAA 双栈）

在「设置 → DDNS 分组」添加 Zone ID、域名后缀与具备该 Zone **DNS Edit** 权限的 API Token，随后在配额规则中启用：

- 默认 `auto` 双栈：有 IPv4 发 `A`，有 IPv6 发 `AAAA`（兼容纯 IPv6 套餐），也可锁定仅 `A` 或仅 `AAAA`。
- 触发 DNS 熔断或实例停机时同步摘除 `A` 与 `AAAA`；切换分组、记录名或类型时自动清理旧 Zone 旧记录。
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
bun run test         # Rust 单测 + 前端回归 + 配置自检 + wasm32 clippy + Miniflare 集成测试
bun run check:bundle # 体积闸门（Wasm ≤ 1540 KiB / gzip ≤ 540 KiB；首屏 JS ≤ 24 KiB gzip）
```

## 安全特性

- 凭据与 Token 全部 AES-256-GCM 加密，AAD 绑定 `cloudfuse/v1/<provider>/<purpose>`。
- 会话使用 `HttpOnly; SameSite=Strict` Cookie + D1 `sessions` 表（支持单/批量踢下线）；写接口叠加 `Origin` / `Sec-Fetch-Site` 校验。
- 登录具备常量时间比对、固定失败延迟、IP 限流与可选 Turnstile；上游报错统一脱敏；启用 `global_fetch_strictly_public`。

## License

[MIT](LICENSE)
