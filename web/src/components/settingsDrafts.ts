import type { AccountOverview, DnsGroup, ProviderMeta } from '@/api/client'

export interface AccountDraft {
  id: number | null
  provider: string
  name: string
  enabled: boolean
  credentials: Record<string, string>
  config: Record<string, string>
  thresholdGb: string
  quotaOverrideGb: string
  overLimitAction: string
  stopMode: string
  scheduleMode: 'simple' | 'advanced'
  startTime: string
  stopTime: string
  startCron: string
  stopCron: string
  keepAlive: boolean
}

interface DnsGroupMemberDraft {
  accountId: number
  accountName: string
  dnsLabel: string
}

export interface DnsGroupDraft {
  id: number | null
  name: string
  zoneId: string
  suffix: string
  apiToken: string
  tokenConfigured: boolean
  members: DnsGroupMemberDraft[]
  testResult: { text: string; tone: '' | 'ok' | 'danger' }
}

export function blankAccountDraft(provider: ProviderMeta): AccountDraft {
  const config: Record<string, string> = {}
  for (const item of provider.config_fields) {
    config[item.key] = item.options?.[0]?.value ?? ''
  }
  return {
    id: null,
    provider: provider.id,
    name: '',
    enabled: true,
    credentials: {},
    config,
    thresholdGb: '0',
    quotaOverrideGb: '',
    overLimitAction: provider.allowed_over_limit_actions[0]?.value ?? 'stop_and_notify',
    stopMode: 'StopCharging',
    scheduleMode: 'simple',
    startTime: '',
    stopTime: '',
    startCron: '',
    stopCron: '',
    keepAlive: false,
  }
}

function formatUnitInput(gb: number, unit: 'GB' | 'TB'): string {
  const val = unit === 'TB' ? gb / 1024 : gb
  return String(Number(val.toFixed(4)))
}

export function parseUnitInputToGb(raw: string, unit: 'GB' | 'TB'): number {
  const n = Number(raw || 0)
  return unit === 'TB' ? n * 1024 : n
}

export function draftFromAccount(account: AccountOverview, provider: ProviderMeta): AccountDraft {
  const config: Record<string, string> = {}
  for (const item of provider.config_fields) {
    const raw = account.config?.[item.key]
    config[item.key] =
      raw !== undefined && raw !== null ? String(raw) : (item.options?.[0]?.value ?? '')
  }
  const inst = account.instances[0]
  const quota = account.quotas[0]
  const rule = account.rules?.[0]
  const sched = inst?.schedule
  const unit = provider.capabilities.quota_unit
  const thresholdGb = rule?.threshold_gb ?? quota?.threshold_gb ?? 0
  const overrideGb = rule?.quota_override_gb ?? quota?.quota_override_gb

  return {
    id: account.id,
    provider: account.provider,
    name: account.name,
    enabled: account.enabled,
    credentials: {},
    config,
    thresholdGb: formatUnitInput(thresholdGb, unit),
    quotaOverrideGb:
      overrideGb !== null && overrideGb !== undefined ? formatUnitInput(overrideGb, unit) : '',
    overLimitAction:
      rule?.over_limit_action ??
      quota?.over_limit_action ??
      provider.allowed_over_limit_actions[0]?.value ??
      'stop_and_notify',
    stopMode: inst?.stop_mode ?? 'StopCharging',
    scheduleMode: sched?.mode === 'advanced' ? 'advanced' : 'simple',
    startTime: sched?.start_time ?? '',
    stopTime: sched?.stop_time ?? '',
    startCron: sched?.start_cron ?? '',
    stopCron: sched?.stop_cron ?? '',
    keepAlive: inst?.keep_alive ?? false,
  }
}

export function blankDnsGroupDraft(): DnsGroupDraft {
  return {
    id: null,
    name: '',
    zoneId: '',
    suffix: '',
    apiToken: '',
    tokenConfigured: false,
    members: [],
    testResult: { text: '', tone: '' },
  }
}

export function draftFromDnsGroup(group: DnsGroup): DnsGroupDraft {
  return {
    id: group.id,
    name: group.name,
    zoneId: group.zone_id,
    suffix: group.suffix,
    apiToken: '',
    tokenConfigured: group.token_configured,
    members: group.members.map((m) => ({
      accountId: m.account_id,
      accountName: m.account_name,
      dnsLabel: m.dns_label,
    })),
    testResult: { text: '', tone: '' },
  }
}
