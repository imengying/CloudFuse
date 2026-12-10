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
  /** Turnstile。 */
  turnstileStatus: number
}

export interface LightsailInstance {
  name: string
  bundleId: string
  state: string
  region: string
  ipv4: string | null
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
