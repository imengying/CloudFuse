/** 集成测试共享类型。 */

export interface FixtureState {
  /** 每个出站请求的计数（用于断言「零调用」）。 */
  requests: number
  /** AWS GetInstanceMetricData 被调用的次数。 */
  metricCalls: number
  /** AWS GetInstances 被调用的次数。 */
  instancesCalls: number
  /** 阿里云 ECS 启停接口被调用的次数（AWS 账号必须为 0）。 */
  powerCalls: number
  /** 通知被发送的次数。 */
  notifications: number
  notifyFailed: boolean
  /** Telegram / Bark 最近一次请求体（断言去重）。 */
  lastTelegram: { path: string; body: string } | null
  lastBark: { path: string; body: string } | null
  /** Cloudflare DNS 调用。 */
  dnsCalls: number
  dnsDeletes: number
  dnsRecords: { id: string; zoneId: string; name: string; content: string }[]
  /** 阿里云 CDT 采样值（GB）。 */
  cdtDomesticGb: number
  cdtOverseasGb: number
  cdtFailed: boolean
  balance: number
  /** AWS 指标夹具。 */
  lightsailInstances: LightsailInstance[]
  /** 每日流量（UTC 日 → 字节），用于构造 NetworkIn / NetworkOut 序列。 */
  lightsailTraffic: Record<string, { inBytes: number; outBytes: number }>
  lightsailFailed: boolean
  /** Turnstile 校验服务状态码。 */
  turnstileStatus: number
  /** 停机时收到的 StoppedMode（断言用户选择被透传）。 */
  lastStopMode: string | null
  /** 余额接口调用次数（断言 30 分钟复用）。 */
  balanceCalls: number
  /** 阿里云 ECS 实例的当前状态（保活测试需要可变）。 */
  ecsStatus: string
  /** 实例是否为抢占式（保活测试）。 */
  ecsSpot: boolean
  /** 权限不足的区域（模拟区域级失败）。 */
  deniedRegions: string[]
  /** 光帆调用日志（region:Action），用于断言区域轮询行为。 */
  lightsailCallLog: string[]
  /** STS GetCallerIdentity 调用次数。 */
  stsCalls: number
  /**
   * 强制 STS 返回的账号 ID。
   * `null`（默认）= 按 AccessKey 派生；显式赋值 = 固定值（用于重复接入测试）。
   */
  stsAccount: string | null
  /** 让 STS 拒绝凭据（模拟 InvalidClientTokenId）。 */
  stsReject: boolean
  /** 让 Cloudflare 拒绝 Zone 读取（模拟 Token 权限不足）。 */
  dnsZoneDenied: boolean
  /** 最近一次电源指令打到的区域。 */
  lastPowerRegion: string | null
  /** 开机后依次分配的 IPv4 主机号。 */
  ipAllocCounter: number
  /** 已分配的静态 IP（名称 → 绑定的实例名；未绑定为 null）。 */
  staticIps: { name: string; attachedTo: string | null; ipAddress: string }[]
  /** 让 AllocateStaticIp 失败（模拟配额用尽 / 权限不足）。 */
  allocateStaticIpFails: boolean
  /** 让 AttachStaticIp 失败 —— 用来验证回滚。 */
  attachStaticIpFails: boolean
  /** 让 ReleaseStaticIp 失败 —— 验证「释放旧 IP 失败不影响成败」。 */
  releaseStaticIpFails: boolean
  /** 静态 IP 相关调用的顺序日志（验证分配→解绑→绑定→释放）。 */
  staticIpCallLog: string[]
  /** Service Quotas 配额值（null = 模拟「查不到可调整配额」）。 */
  quotaVcpu: number | null
  quotaStaticIps: number | null
  /** 让 Service Quotas 返回权限错误。 */
  quotaDenied: boolean
  /** 实例删除日志（验证 DeleteInstance / ReleaseStaticIp 的顺序）。 */
  deleteCallLog: string[]
}

export interface LightsailInstance {
  /** 是否已绑定静态 IP（影响开机后 IP 是否变化）。 */
  isStaticIp?: boolean
  name: string
  bundleId: string
  state: string
  region: string
  ipv4: string | null
  /** 公网 IPv6：光帆停机不释放，重启后仍是同一个。 */
  ipv6?: string
  /** `networking.monthlyTransfer.gbPerMonthAllocated`，缺省 1000 GB。 */
  quotaGb?: number
}

export interface StoredQuote {
  account_id: number
  scope: string
  subject: string
  period: string
  used_bytes: number
  in_bytes: number
  out_bytes: number
  quota_bytes: number | null
  sample_status: string
  threshold_fired_period: string | null
}
