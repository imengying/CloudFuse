# CloudFuse

基于 Cloudflare Workers（Rust/Wasm + D1 + Queues + Cron）的多云流量监控与熔断面板。

## 支持能力

| 厂商 | 流量监控 | 余额 | 启停 | 定时 | 超限停机 | DDNS（A / AAAA） | 换 IP | 告警 |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 阿里云 CDT | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| AWS 光帆 | ✅ | ❌ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ |

## 部署

1. 在 Cloudflare **Workers & Pages → Create → Workers → Connect to Git** 连接仓库：
   - Build command：`bun run build`
   - Deploy command：`bun run deploy`
   - 构建变量：`SKIP_DEPENDENCY_INSTALL=1`（同时开启 Build caching）
   - API Token 需具备 **D1**、**Workers Scripts**、**Queues** 编辑权限（首次部署自动建库、建队列并执行迁移）。
2. 部署完成后，在 Worker 的 **Settings → Variables and Secrets** 添加以下三个 **Secret**：

| 名称 | 说明 |
| --- | --- |
| `MASTER_KEY` | `openssl rand -hex 32`（加密凭据并签名会话，请妥善备份） |
| `ADMIN_USERNAME` | 登录用户名 |
| `ADMIN_PASSWORD` | 登录密码 |

3. 在 Worker 的 **Settings → Domains & Routes** 添加自定义域名（默认已关闭 `*.workers.dev` 与 Preview URLs），打开自定义域名登录，在网页「设置」中添加云账号、DDNS、Telegram / Bark、日报与 Turnstile。

## 权限配置

### 阿里云 CDT

创建 RAM 用户并授予以下自定义策略（仅按实例所在地域统计对应免费池：中国内地 20 GB/月，中国香港及海外 200 GB/月）：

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

### AWS 光帆

创建 IAM 用户，绑定以下策略并生成 Access Key（不需要启停 / 超限停机 / 换 IP 时可去掉 `StartInstance` 与 `StopInstance`）：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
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

### Cloudflare DDNS

在「设置 → DDNS」中新建分组，填入域名后缀、Zone ID 与具备该 Zone **DNS Edit** 权限的 API Token 并关联实例。面板会自动维护 `A` / `AAAA` 记录（TTL 300、仅 DNS），实例停机或超限停机时自动摘除。

## 本地开发

```bash
bun install && bun run install:web
cp .dev.vars.example .dev.vars
bun run db:migrate:local
bun run dev          # http://localhost:8787（前端热更：bun run dev:web）
```

测试与构建：

```bash
bun run test
bun run build
```

## License

[MIT](LICENSE)
