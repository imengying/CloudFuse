/**
 * 能力矩阵（与 Rust 侧 `provider::Capabilities` 一一对应）
 * ============================================================================
 * **这是前端唯一允许知道「哪家云支持什么」的地方。**
 *
 * 组件里禁止写 `provider === 'aws_lightsail'` 之类的判断 —— 全部改成
 * `can(caps, 'instance_power')`。这样新增厂商时只需要后端填一张能力表，
 * 前端零改动，也不可能把不支持的功能暴露给用户。
 *
 * `REQUIRED_CAPABILITY_KEYS` 与后端 `/api/v1/providers` 的字段集合做断言，
 * 防止两边悄悄漂移。
 */

export type QuotaScope = 'account' | 'instance'

export interface Capabilities {
  traffic_monitor: boolean
  quota_scope: QuotaScope
  multi_instance: boolean
  balance_query: boolean
  instance_power: boolean
  scheduled_power: boolean
  spot_keep_alive: boolean
  threshold_stop: boolean
  threshold_dns_withdraw: boolean
  dns_linkage: boolean
  usage_split_in_out: boolean
  region_selector: boolean
  /** 是否支持「一键换公网 IP」。 */
  ip_rotate: boolean
  /** 是否支持删除实例并释放关联的公网 IP。 */
  instance_delete: boolean
  /** 是否能查询区域配额（vCPU / 静态 IP 上限）。 */
  quota_query: boolean
  period_label: string
}

/** 全部布尔能力字段（用于一致性断言与遍历）。 */
export const CAPABILITY_BOOLEAN_KEYS = [
  'traffic_monitor',
  'multi_instance',
  'balance_query',
  'instance_power',
  'scheduled_power',
  'spot_keep_alive',
  'threshold_stop',
  'threshold_dns_withdraw',
  'dns_linkage',
  'usage_split_in_out',
  'ip_rotate',
  'instance_delete',
  'quota_query',
  'region_selector',
] as const satisfies readonly (keyof Capabilities)[]

/** 后端必须下发的全部键（含非布尔字段）。 */
export const REQUIRED_CAPABILITY_KEYS = [
  ...CAPABILITY_BOOLEAN_KEYS,
  'quota_scope',
  'period_label',
] as const satisfies readonly (keyof Capabilities)[]

/** 读取一个布尔能力。组件里只允许用这个函数判断能力。 */
export function can<K extends (typeof CAPABILITY_BOOLEAN_KEYS)[number]>(
  caps: Capabilities,
  key: K,
): boolean {
  return caps[key] === true
}

/**
 * 断言能力对象完整。集成测试用它对比后端返回值，
 * 运行期不做任何事（返回同一个对象）。
 */
export function assertCapabilitiesShape(caps: unknown): Capabilities {
  if (!caps || typeof caps !== 'object') throw new Error('capabilities 缺失')
  const record = caps as Record<string, unknown>
  const missing = REQUIRED_CAPABILITY_KEYS.filter((key) => !(key in record))
  if (missing.length > 0) {
    throw new Error(`capabilities 缺少字段：${missing.join(', ')}`)
  }
  return caps as Capabilities
}
