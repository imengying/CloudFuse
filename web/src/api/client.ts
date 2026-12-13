/**
 * API 客户端
 * ============================================================================
 * 统一处理三件事：
 *
 * 1. **Cookie 凭证**：会话是 `HttpOnly; SameSite=Strict` Cookie，
 *    JS 读不到也不需要读；每个请求带 `credentials: 'same-origin'`。
 * 2. **202 Job 轮询**：写接口返回 `{ job_id, status, job_type }`，
 *    这里包装成「提交 → 轮询 → 终态」的一次 Promise。
 * 3. **错误归一化**：后端错误体是 `{ error, code? }`，401 时带
 *    `X-Auth-Required: 1`。统一抛 `ApiError`，并把 401 广播给上层。
 */

import type { Capabilities, QuotaScope } from '@/lib/capabilities'

// ---------------------------------------------------------------------------
// 错误
// ---------------------------------------------------------------------------

export type ApiErrorCode =
  | 'unauthenticated'
  | 'invalid_credentials'
  | 'turnstile_failed'
  | 'turnstile_unavailable'
  | 'turnstile_broken'
  | 'cross_origin'
  | 'capability_unsupported'
  | 'quota_scope_mismatch'
  | 'cannot_kick_self'
  | 'credentials_not_configured'
  | 'internal_error'
  | 'login_rate_limited'
  | (string & {})

export class ApiError extends Error {
  readonly status: number
  readonly code?: ApiErrorCode

  constructor(message: string, status: number, code?: ApiErrorCode) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }

  get isUnauthorized(): boolean {
    return this.status === 401 && this.code !== 'invalid_credentials'
  }

  get isTurnstileIssue(): boolean {
    return (
      this.code === 'turnstile_failed' ||
      this.code === 'turnstile_unavailable' ||
      this.code === 'turnstile_broken'
    )
  }

  /** 能力不支持：界面应直接隐藏入口，这里是兜底提示。 */
  get isCapabilityError(): boolean {
    return this.code === 'capability_unsupported'
  }
}

// ---------------------------------------------------------------------------
// DTO（与 src/lib.rs 对齐）
// ---------------------------------------------------------------------------

export interface CredentialField {
  key: string
  label: string
  secret: boolean
  required: boolean
}

export interface SelectOption {
  value: string
  label: string
}

export interface ConfigField {
  key: string
  label: string
  kind: 'text' | 'select' | 'multi_select' | 'number' | 'list'
  max?: number
  hint?: string
  /** `kind = 'select'` 时的候选项，由后端下发。 */
  options?: SelectOption[]
}

export interface ProviderMeta {
  id: string
  name: string
  capabilities: Capabilities
  /** 允许的超限动作，含服务端给出的展示文案。 */
  allowed_over_limit_actions: { value: string; label: string }[]
  quota_scope: QuotaScope
  period_label: string
  credential_fields: CredentialField[]
  config_fields: ConfigField[]
}

export interface InstanceSchedule {
  mode: string
  /** simple 模式：每日 HH:MM */
  start_time: string | null
  stop_time: string | null
  /** advanced 模式：五字段 Cron */
  start_cron: string | null
  stop_cron: string | null
  last_run_at: number | null
}

export interface InstanceInfo {
  key: string
  name: string
  region: string
  zone: string
  bundle_id: string | null
  status: string
  status_label: string
  public_ip: string | null
  public_ipv6: string | null
  /** 遮罩后的地址（默认展示）；完整值在同名字段里。 */
  public_ip_masked: string | null
  public_ipv6_masked: string | null
  private_ip: string | null
  /** 公网 IPv4 是否为静态 IP：只有静态 IP 停机再开机后不变。 */
  static_ip: boolean
  /** 以下字段只在能力允许时出现 */
  spot?: boolean
  keep_alive?: boolean
  stop_mode?: string | null
  schedule?: InstanceSchedule
}

export interface DnsInfo {
  /** 所属分组名，便于在卡片上看出发布到哪个域名。 */
  group_name: string
  name: string
  published_ip: string | null
  published_ipv6: string | null
  desired_state: string
  last_error: string | null
}

export interface QuotaInfo {
  scope: QuotaScope
  subject: string
  label: string
  period: string
  used_bytes: number
  in_bytes: number
  out_bytes: number
  quota_bytes: number | null
  percent: number | null
  used_human: string
  quota_human: string | null
  /** 入 / 出向展示文本，后端已格式化。 */
  in_human: string
  out_human: string
  /** 阈值展示文本；null 表示未设置（而不是 0 GB）。 */
  threshold_human: string | null
  /** 进度条填充宽度 0..100，直接用作 CSS 宽度。 */
  bar_width: number
  /** 阈值在进度条上的刻度位置（%）；null = 不画刻度。 */
  threshold_tick: number | null
  /** 语义色阶，直接拼成 CSS 类名 `tone-*`。 */
  tone: 'unknown' | 'ok' | 'warn' | 'danger'
  /** 百分比文本（一位小数）；额度未知时为 null。 */
  percent_text: string | null
  /** 额度在表单里的 GB 数值（自动推导或覆盖后的生效值）。 */
  quota_gb: number | null
  /** 用户手动覆盖的额度（GB）；null 表示跟随套餐自动识别。 */
  quota_override_gb: number | null
  sample_status: 'ok' | 'stale' | 'error'
  sample_error: string | null
  sampled_at: number | null
  threshold_bytes: number
  /** 阈值在表单里的 GB 数值（后端算好，前端直接回填）。 */
  threshold_gb: number
  over_limit_action: string
  over_limit_label: string
  dns_enabled: boolean
  /** 绑定的 DDNS 分组；null = 未选（此时不会发布任何记录）。 */
  dns_group_id: number | null
  /** 记录名（不含分组后缀）；空串 = 按实例名派生。 */
  dns_label: string
  /** 实际会发布的完整域名；未选分组时为 null。 */
  dns_record_name: string | null
  threshold_fired: boolean
  /** 本账期是否已被超限停机熔断锁定（禁止开机）。 */
  threshold_blocked: boolean
  dns: DnsInfo | null
}

export interface BalanceInfo {
  amount: number
  currency: string | null
  cash: number | null
  credit: number | null
  /** 可用余额展示文本（含币种符号）。 */
  display: string
  /** 现金 / 信用分展示文本，后端已按同一规则格式化。 */
  cash_display: string | null
  credit_display: string | null
}

/**
 * DDNS 分组：一个 Cloudflare Zone + 一个记录名后缀。
 *
 * 实例侧「开启 DDNS」的下拉框直接用它，所以分组是配置的唯一来源，
 * 不再有全局的 Zone / 后缀设置。
 */
export interface DnsGroupMember {
  account_id: number
  account_name: string
  scope: QuotaScope
  subject: string
  dns_label: string
  record_name: string
}

export interface DnsGroupMemberInput {
  account_id: number
  dns_label?: string
}

export interface DnsGroup {
  id: number
  name: string
  zone_id: string
  suffix: string
  token_configured: boolean
  configured: boolean
  /** 有多少个实例在使用（删除前提示）。 */
  usage?: number
  members?: DnsGroupMember[]
}

/** 提交给后端的分组配置。 */
export interface DnsGroupInput {
  /** 修改时带上，用于「留空 Token 则沿用已存值」。 */
  id?: number
  name: string
  zone_id: string
  suffix: string
  api_token?: string
  members?: DnsGroupMemberInput[]
}

export interface QuotaRuleSummary {
  scope: QuotaScope
  subject: string
  quota_override_gb: number | null
  threshold_gb: number
  over_limit_action: string
  dns_enabled: boolean
  dns_group_id: number | null
  dns_label: string
}

export interface AccountOverview {
  id: number
  name: string
  provider: string
  provider_name: string
  capabilities: Capabilities
  enabled: boolean
  verified_at: number | null
  last_error: string | null
  config_version: number
  config: Record<string, unknown>
  balance: BalanceInfo | null
  instances: InstanceInfo[]
  quotas: QuotaInfo[]
  rules?: QuotaRuleSummary[]
  /** 策略标签：开了哪些自动化，后端汇总好的一行。 */
  tags: StrategyTag[]
}

export interface StrategyTag {
  text: string
  tone: 'danger' | 'warn' | 'info' | 'neutral'
  /** 悬浮说明；空串表示不需要。 */
  tip: string
}

/** 顶栏四格汇总，全部由后端算好。 */
export interface OverviewSummary {
  accounts_enabled: number
  accounts_total: number
  instances_running: number
  instances_total: number
  used_bytes: number
  used_human: string
  worst_subject: string | null
  worst_percent: number | null
  worst_percent_text: string | null
  threshold_fired: number
}

export interface OverviewResponse {
  accounts: AccountOverview[]
  summary: OverviewSummary
  timezone: string
  dns_groups: DnsGroup[]
}

export interface SessionResponse {
  authenticated: boolean
  turnstile_site_key: string
  expires_at?: number
  overview?: OverviewResponse
}

export type JobStatus = 'pending' | 'running' | 'success' | 'failed' | 'unknown'
export type JobType =
  | 'refresh_all'
  | 'refresh_account'
  | 'verify_account'
  | 'start_instance'
  | 'stop_instance'
  | 'rotate_ip'
  | 'dns_sync'
  | 'notify_test'
  | 'daily_report'
  | 'unknown'

export interface JobDto {
  id: string
  account_id: number | null
  job_type: JobType
  status: JobStatus
  result_msg: string | null
  error_msg: string | null
  created_at: number
  started_at: number | null
  finished_at: number | null
}

export interface AcceptedJob {
  job_id: string
  status: JobStatus
  job_type: JobType
}

export interface UsageSample {
  recorded_at: number
  used_bytes: number
  quota_bytes: number | null
  period: string
}

export interface UsageHistoryResponse {
  scope: QuotaScope
  subject: string
  label: string
  period: string
  quota_bytes: number | null
  threshold_bytes: number
  hourly: UsageSample[]
  daily: UsageSample[]
  period_label: string
  day_offset_minutes: number
}

export interface EventLog {
  id: number
  account_id: number | null
  account_name: string | null
  scope: string
  subject: string
  kind: string
  period: string
  detail: string
  created_at: number
}

export interface SessionDevice {
  sid: string
  device: string
  ip: string
  created_at: number
  last_seen_at: number
  expires_at: number
  current: boolean
}

export interface SettingsResponse {
  timezone: string
  timezone_options: [string, string][]
  advanced: {
    log_level: string
    job_lock_ttl_ms: number
    session_ttl_ms: number
  }
  telegram: { enabled: boolean; chat_id: string | null; configured: boolean }
  bark: {
    enabled: boolean
    server_url: string
    configured: boolean
    normal_level: string
    alert_level: string
  }
  turnstile: { enabled: boolean; site_key: string | null; configured: boolean }
  daily_report: {
    enabled: boolean
    time: string
    timezone: string
    last_sent_date: string | null
  }
  dns_groups: DnsGroup[]
  providers: ProviderMeta[]
}

// ---------------------------------------------------------------------------
// 底层请求
// ---------------------------------------------------------------------------

let unauthorizedHandler: (() => void) | null = null

/** 注册 401 广播（由 App 层接上，用于立刻切回登录页）。 */
export function onUnauthorized(handler: () => void): void {
  unauthorizedHandler = handler
}

async function request<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const response = await fetch(`/api/v1${path}`, {
    credentials: 'same-origin',
    ...init,
    headers: {
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers ?? {}),
    },
  })

  if (!response.ok) {
    let message = `请求失败（HTTP ${response.status}）`
    let code: string | undefined
    try {
      const body = (await response.json()) as { error?: string; code?: string }
      if (body.error) message = body.error
      code = body.code
    } catch {
      // 非 JSON 错误体：保留状态码提示
    }
    const error = new ApiError(message, response.status, code)
    if (error.isUnauthorized) unauthorizedHandler?.()
    throw error
  }

  if (response.status === 204) return undefined as T
  const text = await response.text()
  return (text ? JSON.parse(text) : undefined) as T
}

const json = (body: unknown): RequestInit => ({
  method: 'POST',
  body: JSON.stringify(body),
})

// ---------------------------------------------------------------------------
// Job 轮询
// ---------------------------------------------------------------------------

export interface PollOptions {
  intervalMs?: number
  timeoutMs?: number
}

/** 轮询任务直到终态。超时抛错（任务可能仍在后台执行）。 */
export async function waitForJob(
  jobId: string,
  options: PollOptions = {},
): Promise<JobDto> {
  const interval = options.intervalMs ?? 1200
  const timeout = options.timeoutMs ?? 90_000
  const deadline = Date.now() + timeout

  while (Date.now() < deadline) {
    const job = await request<JobDto>(`/jobs/${jobId}`)
    if (job.status === 'success' || job.status === 'failed') return job
    await new Promise((resolve) => setTimeout(resolve, interval))
  }
  throw new ApiError('任务仍在执行，请稍后在日志中查看结果', 408, 'job_timeout')
}

// ---------------------------------------------------------------------------
// 接口集合
// ---------------------------------------------------------------------------

export const api = {
  // 会话
  session: (overview = false) =>
    request<SessionResponse>(`/auth/session${overview ? '?overview=1' : ''}`),
  login: (username: string, password: string, turnstileToken: string) =>
    request<{ authenticated: boolean }>('/auth/login', json({ username, password, turnstile_token: turnstileToken })),
  logout: () => request<{ authenticated: boolean }>('/auth/logout', { method: 'POST' }),

  // 只读
  overview: () => request<OverviewResponse>('/overview'),
  providers: () => request<ProviderMeta[]>('/providers'),
  settings: () => request<SettingsResponse>('/settings'),
  history: (accountId: number, scope: QuotaScope, subject: string) =>
    request<UsageHistoryResponse>(
      `/history?account_id=${accountId}&scope=${scope}&subject=${encodeURIComponent(subject)}`,
    ),
  events: (query = '') => request<{ events: EventLog[] }>(`/events${query}`),
  sessions: () => request<{ sessions: SessionDevice[] }>('/sessions'),
  cronPreview: (expression: string, timezone: string) =>
    request<{ next: number[] }>(
      `/cron/preview?expression=${encodeURIComponent(expression)}&timezone=${encodeURIComponent(timezone)}`,
    ),

  // 账号（支持内联同时提交配额规则与定时策略）
  createAccount: (body: {
    provider: string
    name: string
    credentials: Record<string, string>
    config: Record<string, unknown>
    enabled: boolean
    quota_rule?: {
      quota_override_gb?: number | null
      threshold_gb: number
      over_limit_action: string
    }
    schedule?: {
      keep_alive: boolean
      stop_mode: string | null
      mode: string
      start_time: string | null
      stop_time: string | null
      start_cron: string | null
      stop_cron: string | null
    }
  }) => request<{ account_id: number; job_id: string }>('/accounts', json(body)),
  updateAccount: (
    id: number,
    body: {
      provider: string
      name: string
      credentials: Record<string, string>
      config: Record<string, unknown>
      enabled: boolean
      quota_rule?: {
        quota_override_gb?: number | null
        threshold_gb: number
        over_limit_action: string
      }
      schedule?: {
        keep_alive: boolean
        stop_mode: string | null
        mode: string
        start_time: string | null
        stop_time: string | null
        start_cron: string | null
        stop_cron: string | null
      }
    },
  ) => request<{ updated: boolean; job_id?: string | null }>(`/accounts/${id}`, { ...json(body), method: 'PUT' }),
  deleteAccount: (id: number) =>
    request<{ deleted: boolean }>(`/accounts/${id}`, { method: 'DELETE' }),
  refreshAccount: (id: number) =>
    request<AcceptedJob>(`/accounts/${id}/refresh`, { method: 'POST' }),
  refreshAll: () => request<AcceptedJob>('/refresh', { method: 'POST' }),
  // DDNS 分组
  listDnsGroups: () =>
    request<{ groups: DnsGroup[] }>('/dns-groups'),
  createDnsGroup: (input: DnsGroupInput) =>
    request<{ id: number }>('/dns-groups', { method: 'POST', body: JSON.stringify(input) }),
  updateDnsGroup: (id: number, input: DnsGroupInput) =>
    request<{ updated: boolean }>(`/dns-groups/${id}`, {
      method: 'PUT',
      body: JSON.stringify(input),
    }),
  deleteDnsGroup: (id: number) =>
    request<{ deleted: boolean; unbound: number }>(`/dns-groups/${id}`, { method: 'DELETE' }),
  testDnsGroup: (input: DnsGroupInput) =>
    request<{ ok: boolean; zone_name: string; suffix: string }>('/dns-groups/test', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  dnsSync: (id: number) =>
    request<AcceptedJob>(`/accounts/${id}/dns-sync`, { method: 'POST' }),

  // 配额规则
  saveQuotaRule: (
    accountId: number,
    body: {
      scope: string
      subject: string
      label: string
      over_limit_action: string
      dns_enabled: boolean
      dns_group_id?: number | null
      dns_label?: string
      /** 只接受 GB，换算与校验在服务端完成。 */
      threshold_gb: number
      quota_override_gb?: number | null
    },
  ) =>
    request<{ updated: boolean }>(`/accounts/${accountId}/quota-rules`, {
      ...json(body),
      method: 'PUT',
    }),

  // 实例（能力受限）
  power: (accountId: number, instanceKey: string, action: 'start' | 'stop') =>
    request<AcceptedJob>(
      `/accounts/${accountId}/instances/${encodeURIComponent(instanceKey)}/power`,
      json({ action }),
    ),
  /** 更换实例公网 IP（异步任务，返回 AcceptedJob）。 */
  rotateIp: (accountId: number, instanceKey: string) =>
    request<AcceptedJob>(
      `/accounts/${accountId}/instances/${encodeURIComponent(instanceKey)}/rotate-ip`,
      json({}),
    ),
  schedule: (
    accountId: number,
    instanceKey: string,
    body: {
      keep_alive: boolean
      stop_mode: string | null
      mode: string
      start_time: string | null
      stop_time: string | null
      start_cron: string | null
      stop_cron: string | null
    },
  ) =>
    request<{ updated: boolean }>(
      `/accounts/${accountId}/instances/${encodeURIComponent(instanceKey)}/schedule`,
      { ...json(body), method: 'PUT' },
    ),

  // 设置
  updateSettings: (body: unknown) =>
    request<{ updated: boolean }>('/settings', { ...json(body), method: 'PUT' }),
  testNotify: (channel?: string) =>
    request<AcceptedJob>('/notify/test', json({ channel: channel ?? null })),
  sendReport: () => request<AcceptedJob>('/notify/report', { method: 'POST' }),

  // 设备
  revokeSession: (sid: string) =>
    request<{ removed: boolean }>(`/sessions/${encodeURIComponent(sid)}`, { method: 'DELETE' }),
  revokeOtherSessions: () =>
    request<{ removed: number }>('/sessions', { method: 'DELETE' }),

  clearEvents: (query = '') =>
    request<{ removed: number }>(`/events${query}`, { method: 'DELETE' }),
}

// ---------------------------------------------------------------------------
// 格式化
// ---------------------------------------------------------------------------

export function formatTime(ms: number | null, withDate = true): string {
  if (!ms) return '—'
  const date = new Date(ms)
  const time = date.toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })
  if (!withDate) return time
  return `${date.toLocaleDateString('zh-CN', { month: '2-digit', day: '2-digit' })} ${time}`
}

export function relativeTime(ms: number | null): string {
  if (!ms) return '从未'
  const diff = Date.now() - ms
  if (diff < 60_000) return '刚刚'
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`
  return `${Math.floor(diff / 86_400_000)} 天前`
}

/** 字节 → 人类可读（十进制，与后端一致）。 */
export function humanBytes(bytes: number): string {
  const value = Math.max(0, bytes)
  if (value < 1000) return `${value.toFixed(0)} B`
  const units = ['KB', 'MB', 'GB', 'TB', 'PB']
  let scaled = value / 1000
  let index = 0
  while (scaled >= 1000 && index + 1 < units.length) {
    scaled /= 1000
    index += 1
  }
  return `${scaled.toFixed(2)} ${units[index]}`
}
