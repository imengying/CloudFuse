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
   - API Token 需具备 **D1**、**Workers Scripts**、**Queues** 编辑权限（首次部署自动建库、建队列并执行迁移）。
2. 部署完成后，在 Worker 的 **Settings → Variables and Secrets** 添加以下三个 **Secret**：

| 名称 | 说明 |
| --- | --- |
| `MASTER_KEY` | `openssl rand -hex 32`（加密凭据并签名会话，请妥善备份） |
| `ADMIN_USERNAME` | 登录用户名 |
| `ADMIN_PASSWORD` | 登录密码 |

3. 在 Worker 的 **Settings → Domains & Routes** 添加自定义域名（默认已关闭 `*.workers.dev` 与 Preview URLs），打开自定义域名登录，在网页「设置」中添加云账号、DDNS、Telegram / Bark、日报与 Turnstile。

## 密钥与权限配置

### 阿里云 CDT

1. 在阿里云 RAM 中创建专用用户，启用永久 AccessKey 访问（无需勾选控制台登录），创建后立即保存生成的 **AccessKey ID** 与 **AccessKey Secret**（Secret 仅展示一次）。[国内站用户管理](https://ram.console.aliyun.com/users) · [国际站用户管理](https://ram.console.alibabacloud.com/users)
2. 创建自定义权限策略，选择 **脚本编辑** 并粘贴下方 JSON。将最后一项中的 `<region>`、`<主账号 UID>`（可在控制台右上角头像处查看）和 `<实例 ID>` 替换为实际值；管理多台 ECS 时，`Resource` 可写成数组；仅监控不启停时可删去第二条 `Statement`。[国内站权限策略](https://ram.console.aliyun.com/policies) · [国际站权限策略](https://ram.console.alibabacloud.com/policies)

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

3. 回到 RAM 用户列表，点击该用户的 **添加权限**（或进入详情后点击 **新增授权**），选择 **自定义策略** 并绑定刚创建的策略。
4. 在面板「设置 → 实例 → 添加实例」选择 **阿里云 CDT**，选定站点与地域，填写 **AccessKey ID**、**AccessKey Secret** 与 ECS **实例 ID**。仅按实例所属地域统计对应免费池（中国内地 20 GB/月，中国香港及海外 200 GB/月）；`ecs:DescribeNetworkInterfaces` 用于实例详情缺少 IPv6 时查询挂载网卡。

### AWS 光帆

1. 打开 [AWS IAM 权限策略](https://us-east-1.console.aws.amazon.com/iam/home#/policies)，点击 **Create policy（创建策略）** → 切换到 **JSON** 编辑器，粘贴下方策略后点击 **Next**，填写策略名称并创建（仅监控无需启停 / 超限停机 / 换 IP 时可去掉 `StartInstance` 与 `StopInstance`；也可将启停单独拆出，把 `Resource` 缩窄到具体实例 ARN `arn:aws:lightsail:<region>:<12 位账号 ID>:Instance/<实例 UUID>`）。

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

2. 打开 [AWS IAM 用户](https://us-east-1.console.aws.amazon.com/iam/home#/users)，点击 **Create user（创建用户）**，填写用户名（无需勾选控制台登录权限）；权限选项选择 **Attach policies directly（直接附加策略）**，搜索并勾选刚创建的策略完成创建。
3. 点进该用户 → 切换到 **Security credentials（安全凭证）** 标签页 → 在 **Access keys（访问密钥）** 区域点击 **Create access key（创建访问密钥）**，用途选择 **Application running outside AWS（在 AWS 外部运行的应用程序）** 或 **Third-party service（第三方服务）**，勾选确认后生成并立即保存 **Access key ID** 与 **Secret access key**（Secret 仅展示一次）。
4. 在面板「设置 → 实例 → 添加实例」选择 **AWS 光帆**，选择实例所在区域并填入光帆实例名称、**Access Key ID** 与 **Secret Access Key**。凭据校验调用的 `sts:GetCallerIdentity` 无需额外授权。

### Cloudflare DDNS

在「设置 → DDNS」中新建分组，填入根域名、Zone ID 与具备该 Zone **DNS Edit** 权限的 API Token 并关联实例。面板会自动维护 `A` / `AAAA` 记录（TTL 300、仅 DNS），实例停机或超限停机时自动摘除。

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
