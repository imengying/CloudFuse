/**
 * 控制台设置（7 标签统一收口：实例 / DDNS / 通知 / 每日推送 / 人机校验 / 日志 / 系统）
 */

import {
  api,
  type AccountOverview,
  type DnsGroup,
  type ProviderMeta,
  type SettingsResponse,
} from '@/api/client'
import { can } from '@/lib/capabilities'
import { el, iconButton, iconSvg, passwordToggleButton, segmented } from '@/lib/dom'
import { icons, type IconNode } from '@/lib/icons'
import { loadOverview, loadSettings, reportError, runJob } from '@/lib/actions'
import { currentMode, setThemeMode, type ThemeMode } from '@/lib/theme'
import { store, toast } from '@/lib/store'
import {
  field,
  ghostButton,
  inputShell,
  openModal,
  primaryButton,
  selectInput,
  textInput,
  toggle,
} from '@/components/Modal'
import { createLogPanel } from '@/components/LogPanel'
import { createDevicesPanel } from '@/components/SessionDevices'

export type SettingsTab =
  | 'accounts'
  | 'ddns'
  | 'notify'
  | 'report'
  | 'turnstile'
  | 'logs'
  | 'system'

export interface OpenSettingsOptions {
  initialTab?: SettingsTab
  startWithAdd?: boolean
  editAccountId?: number
}

const BARK_LEVELS = [
  { value: 'active', label: '默认（active）' },
  { value: 'timeSensitive', label: '时效性（timeSensitive）' },
  { value: 'critical', label: '重要警告（critical）' },
]

const CRON_PRESETS: { label: string; start: string; stop: string }[] = [
  { label: '早 8 晚 23', start: '0 8 * * *', stop: '0 23 * * *' },
  { label: '早 9 晚 22', start: '0 9 * * *', stop: '0 22 * * *' },
  { label: '工作日 9-21', start: '0 9 * * 1-5', stop: '0 21 * * 1-5' },
  { label: '清空', start: '', stop: '' },
]

/** 从 subject 派生默认 DNS 标签：去掉 `region:` 前缀。 */
export function defaultDnsLabel(subject: string): string {
  const sep = subject.indexOf(':')
  return sep === -1 ? subject : subject.slice(sep + 1)
}

function parseUtcOffsetMinutes(tz: string): number | null {
  const m = /^UTC([+-])(\d{1,2})(?::(\d{2}))?$/i.exec(tz.trim())
  if (!m) return null
  const sign = m[1] === '-' ? -1 : 1
  return sign * (Number(m[2]) * 60 + Number(m[3] ?? '0'))
}

export function formatInTimezone(ms: number, timezone: string): string {
  const offsetMin = parseUtcOffsetMinutes(timezone)
  if (offsetMin !== null) {
    const shifted = new Date(ms + offsetMin * 60_000)
    const pad = (n: number): string => String(n).padStart(2, '0')
    return `${pad(shifted.getUTCMonth() + 1)}/${pad(shifted.getUTCDate())} ${pad(shifted.getUTCHours())}:${pad(shifted.getUTCMinutes())}`
  }
  return new Date(ms).toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
}

interface AccountDraft {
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

interface DnsGroupDraft {
  id: number | null
  name: string
  zoneId: string
  suffix: string
  apiToken: string
  tokenConfigured: boolean
  members: DnsGroupMemberDraft[]
  testResult: { text: string; tone: '' | 'ok' | 'danger' }
}

function blankAccountDraft(provider: ProviderMeta): AccountDraft {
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

function draftFromAccount(account: AccountOverview, provider: ProviderMeta): AccountDraft {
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

  return {
    id: account.id,
    provider: account.provider,
    name: account.name,
    enabled: account.enabled,
    credentials: {},
    config,
    thresholdGb: String(rule?.threshold_gb ?? quota?.threshold_gb ?? 0),
    quotaOverrideGb:
      (rule?.quota_override_gb ?? quota?.quota_override_gb) !== null &&
      (rule?.quota_override_gb ?? quota?.quota_override_gb) !== undefined
        ? String(rule?.quota_override_gb ?? quota?.quota_override_gb)
        : '',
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

function blankDnsGroupDraft(): DnsGroupDraft {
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

function draftFromDnsGroup(group: DnsGroup): DnsGroupDraft {
  return {
    id: group.id,
    name: group.name,
    zoneId: group.zone_id,
    suffix: group.suffix,
    apiToken: '',
    tokenConfigured: group.token_configured,
    members: (group.members ?? []).map((m) => ({
      accountId: m.account_id,
      accountName: m.account_name,
      dnsLabel: m.dns_label,
    })),
    testResult: { text: '', tone: '' },
  }
}

export function openSettings(
  settings: SettingsResponse,
  onSaved: () => void,
  options: OpenSettingsOptions = {},
): void {
  const providers = settings.providers
  let dnsGroups: DnsGroup[] = [...settings.dns_groups]
  let activeTab: SettingsTab = options.initialTab ?? 'accounts'

  let accountFormOpen = false
  let confirmDeleteAccountId: number | null = null
  let accountDraft: AccountDraft = blankAccountDraft(providers[0]!)

  let ddnsFormOpen = false
  let confirmDeleteGroupId: number | null = null
  let ddnsDraft: DnsGroupDraft = blankDnsGroupDraft()

  let saving = false
  let closed = false
  let previewTimer: number | null = null
  let previewSeq = 0

  if (options.editAccountId !== undefined) {
    const target = store.get().overview?.accounts.find((a) => a.id === options.editAccountId)
    const meta = providers.find((p) => p.id === target?.provider)
    if (target && meta) {
      activeTab = 'accounts'
      accountDraft = draftFromAccount(target, meta)
      accountFormOpen = true
    }
  } else if (options.startWithAdd && providers[0]) {
    activeTab = 'accounts'
    accountDraft = blankAccountDraft(providers[0])
    accountFormOpen = true
  }

  // ---- 设置页表单状态 ----
  const themeSelect = selectInput(
    [
      { value: 'system', label: '跟随系统' },
      { value: 'light', label: '浅色' },
      { value: 'dark', label: '深色' },
    ],
    currentMode(),
  )
  themeSelect.addEventListener('change', () => setThemeMode(themeSelect.value as ThemeMode))

  const timezoneSelect = selectInput(
    settings.timezone_options.map(([value, label]) => ({ value, label })),
    settings.timezone,
  )

  const turnstileEnabled = toggle('启用人机校验', settings.turnstile.enabled)
  const turnstileSiteKey = textInput(settings.turnstile.site_key ?? '', { placeholder: '0x4AAAAAAA…' })
  const turnstileSecretKey = textInput('', {
    type: 'password',
    placeholder: settings.turnstile.configured ? '留空不变' : 'Secret Key',
  })

  const telegramEnabled = toggle('启用 Telegram', settings.telegram.enabled)
  const telegramChatId = textInput(settings.telegram.chat_id ?? '', { placeholder: '-1001234567890' })
  const telegramToken = textInput('', {
    type: 'password',
    placeholder: settings.telegram.configured ? '留空不变' : 'Bot Token',
  })

  const barkEnabled = toggle('启用 Bark', settings.bark.enabled)
  const barkUrl = textInput(settings.bark.server_url, { placeholder: 'https://api.day.app' })
  const barkKey = textInput('', {
    type: 'password',
    placeholder: settings.bark.configured ? '留空不变' : 'Device Key',
  })
  const barkNormalLevel = selectInput(BARK_LEVELS, settings.bark.normal_level || 'active')
  const barkAlertLevel = selectInput(BARK_LEVELS, settings.bark.alert_level || 'timeSensitive')

  const reportEnabled = toggle('启用每日推送', settings.daily_report.enabled)
  const reportTime = textInput(settings.daily_report.time, { type: 'time', placeholder: '09:00' })
  const reportTz = selectInput(
    settings.timezone_options.map(([value, label]) => ({ value, label })),
    settings.daily_report.timezone || settings.timezone,
  )

  const logLevel = selectInput(
    [
      { value: 'error', label: '只记录错误' },
      { value: 'warn', label: '错误 + 警告' },
      { value: 'info', label: '全部流程' },
      { value: 'debug', label: '调试' },
    ],
    settings.advanced.log_level,
  )
  const lockMinutes = textInput(
    String(Math.max(1, Math.round(settings.advanced.job_lock_ttl_ms / 60_000))),
    { type: 'number', min: '1', max: '30', step: '1' },
  )

  const logPanel = createLogPanel()
  const devicesPanel = createDevicesPanel()

  // =========================================================================
  // 1. 实例标签页
  // =========================================================================
  const accountsHost = el('div', { class: 'settings-section account-settings' })

  function renderAccountsTab(): void {
    const accounts = store.get().overview?.accounts ?? []

    if (!accountFormOpen) {
      const topBar = el(
        'div',
        { class: 'settings-toolbar-end' },
        ghostButton('添加实例', () => {
          accountDraft = blankAccountDraft(providers[0]!)
          accountFormOpen = true
          renderAccountsTab()
          paintFooter()
        }),
      )
      if (accounts.length === 0) {
        accountsHost.replaceChildren(
          topBar,
          el('p', { class: 'empty-hint', text: '尚未配置实例' }),
        )
        return
      }
      const list = el('div', { class: 'account-settings-list' })
      for (const account of accounts) {
        const provider = providers.find((p) => p.id === account.provider)
        const subtitle = [account.provider_name, account.enabled ? '' : '已停用']
          .filter(Boolean)
          .join(' · ')
        const row = el(
          'div',
          { class: 'account-editor account-editor--row' },
          el(
            'div',
            { class: 'account-editor__head' },
            el('div', {}, el('b', { text: account.name }), el('small', { text: subtitle })),
            el(
              'div',
              { class: 'account-editor__actions' },
              iconButton({
                label: '编辑',
                icon: icons.pencil,
                size: 16,
                onClick: () => {
                  if (!provider) return
                  accountDraft = draftFromAccount(account, provider)
                  accountFormOpen = true
                  confirmDeleteAccountId = null
                  renderAccountsTab()
                  paintFooter()
                },
              }),
              iconButton({
                label: '删除',
                icon: icons.trash,
                tone: 'danger',
                size: 16,
                onClick: () => {
                  confirmDeleteAccountId = confirmDeleteAccountId === account.id ? null : account.id
                  renderAccountsTab()
                },
              }),
            ),
          ),
        )
        if (confirmDeleteAccountId === account.id) {
          row.append(
            el(
              'div',
              { class: 'confirm-strip' },
              el('span', { text: '历史记录、规则与已发布 DNS 将一并清理。' }),
              el(
                'div',
                { class: 'control-group' },
                el('button', {
                  class: 'button button--secondary button--small',
                  type: 'button',
                  text: '取消',
                  on: {
                    click: () => {
                      confirmDeleteAccountId = null
                      renderAccountsTab()
                    },
                  },
                }),
                el('button', {
                  class: 'button button--danger button--small',
                  type: 'button',
                  text: '确认删除',
                  on: { click: () => void deleteAccount(account.id) },
                }),
              ),
            ),
          )
        }
        list.append(row)
      }
      accountsHost.replaceChildren(topBar, list)
      return
    }

    const backBar = el(
      'div',
      { class: 'button-row' },
      ghostButton('返回列表', () => {
        accountFormOpen = false
        renderAccountsTab()
        paintFooter()
      }),
    )
    accountsHost.replaceChildren(backBar, buildUnifiedAccountForm())
  }

  function buildUnifiedAccountForm(): HTMLElement {
    const provider = providers.find((p) => p.id === accountDraft.provider) ?? providers[0]!
    const caps = provider.capabilities
    const isEdit = accountDraft.id !== null

    const providerSelect = selectInput(
      providers.map((item) => ({ value: item.id, label: item.name })),
      provider.id,
    )
    providerSelect.disabled = isEdit
    providerSelect.addEventListener('change', () => {
      const next = providers.find((p) => p.id === providerSelect.value)
      if (!next) return
      accountDraft = blankAccountDraft(next)
      renderAccountsTab()
    })

    const nameInput = textInput(accountDraft.name, { placeholder: '香港主节点' })
    nameInput.addEventListener('input', () => {
      accountDraft.name = nameInput.value
    })

    const credFields = provider.credential_fields.map((item) => {
      const input = el('input', {
        type: item.secret ? 'password' : 'text',
        value: accountDraft.credentials[item.key] ?? '',
        placeholder: isEdit ? '留空不变' : item.label,
        autocomplete: 'new-password',
      }) as HTMLInputElement
      input.addEventListener('input', () => {
        accountDraft.credentials[item.key] = input.value
      })
      const shell = inputShell({
        input,
        trailing: item.secret ? passwordToggleButton(input) : null,
      })
      const label = el(
        'span',
        { class: 'field-label' },
        item.label,
        isEdit ? el('span', { class: 'badge badge-ok', text: '已配置' }) : null,
      )
      return el('div', { class: 'field' }, label, shell)
    })

    const cfgFields = provider.config_fields.map((item) => {
      if (item.kind === 'select') {
        const select = selectInput(
          item.options ?? [],
          accountDraft.config[item.key] ?? item.options?.[0]?.value ?? '',
        )
        accountDraft.config[item.key] = select.value
        select.addEventListener('change', () => {
          accountDraft.config[item.key] = select.value
        })
        return field(item.label, select)
      }
      const input = textInput(accountDraft.config[item.key] ?? '', { placeholder: item.label })
      input.addEventListener('input', () => {
        accountDraft.config[item.key] = input.value
      })
      return field(item.label, input)
    })

    if (cfgFields.length % 2 === 1) {
      cfgFields[cfgFields.length - 1]?.classList.add('account-fields__full')
    }

    // 流量与熔断（无多余通知开关，无 DDNS；默认停机并通知）
    const thresholdInput = textInput(accountDraft.thresholdGb, {
      type: 'number',
      min: '0',
      step: 'any',
    })
    thresholdInput.addEventListener('input', () => {
      accountDraft.thresholdGb = thresholdInput.value
    })
    const actionSelect = selectInput(
      provider.allowed_over_limit_actions.map((a) => ({ value: a.value, label: a.label })),
      accountDraft.overLimitAction,
    )
    actionSelect.addEventListener('change', () => {
      accountDraft.overLimitAction = actionSelect.value
    })
    const quotaOverrideInput = textInput(accountDraft.quotaOverrideGb, {
      type: 'number',
      min: '0',
      step: 'any',
      placeholder: '留空自动识别',
    })
    quotaOverrideInput.addEventListener('input', () => {
      accountDraft.quotaOverrideGb = quotaOverrideInput.value
    })

    const grid = el(
      'div',
      { class: 'form-grid account-fields' },
      field('云厂商', providerSelect),
      field('名称', nameInput),
      ...credFields,
      ...cfgFields,
      field('告警阈值（GB）', thresholdInput),
      field('超限动作', actionSelect),
    )

    if (caps.quota_scope === 'instance') {
      const overrideField = field('月度额度覆盖（GB）', quotaOverrideInput)
      overrideField.classList.add('account-fields__full')
      grid.append(overrideField)
    }

    // 定时开关机 & 停机模式（严格由能力矩阵驱动）
    if (can(caps, 'scheduled_power')) {
      const stopModeSelect = selectInput(
        [
          { value: 'StopCharging', label: '节省停机' },
          { value: 'KeepCharging', label: '普通停机' },
        ],
        accountDraft.stopMode,
      )
      stopModeSelect.addEventListener('change', () => {
        accountDraft.stopMode = stopModeSelect.value
      })

      const startTimeInput = textInput(accountDraft.startTime, { type: 'time' })
      const stopTimeInput = textInput(accountDraft.stopTime, { type: 'time' })
      startTimeInput.addEventListener('input', () => {
        accountDraft.startTime = startTimeInput.value
      })
      stopTimeInput.addEventListener('input', () => {
        accountDraft.stopTime = stopTimeInput.value
      })

      const startCronInput = textInput(accountDraft.startCron, { placeholder: '0 8 * * *' })
      const stopCronInput = textInput(accountDraft.stopCron, { placeholder: '0 23 * * *' })
      const startPreview = el('span', { class: 'field-hint' })
      const stopPreview = el('span', { class: 'field-hint' })

      const previewOne = async (expr: string, target: HTMLElement, seq: number): Promise<void> => {
        if (!expr) {
          target.textContent = ''
          return
        }
        try {
          const { next } = await api.cronPreview(expr, settings.timezone)
          if (closed || seq !== previewSeq) return
          target.textContent = next
            .slice(0, 3)
            .map((ms) => formatInTimezone(ms, settings.timezone))
            .join(' · ')
        } catch (err) {
          if (closed || seq !== previewSeq) return
          target.textContent = err instanceof Error ? err.message : '表达式无效'
        }
      }

      const schedulePreview = (): void => {
        if (previewTimer !== null) window.clearTimeout(previewTimer)
        if (accountDraft.scheduleMode !== 'advanced') return
        const seq = ++previewSeq
        previewTimer = window.setTimeout(() => {
          previewTimer = null
          void Promise.all([
            previewOne(accountDraft.startCron.trim(), startPreview, seq),
            previewOne(accountDraft.stopCron.trim(), stopPreview, seq),
          ])
        }, 300)
      }

      startCronInput.addEventListener('input', () => {
        accountDraft.startCron = startCronInput.value
        schedulePreview()
      })
      stopCronInput.addEventListener('input', () => {
        accountDraft.stopCron = stopCronInput.value
        schedulePreview()
      })

      grid.append(
        field('停机模式', stopModeSelect),
        el(
          'div',
          { class: 'field' },
          el('span', { class: 'field-label', text: '定时方式' }),
          segmented<'simple' | 'advanced'>({
            value: accountDraft.scheduleMode,
            items: [
              ['simple', '每日时间'],
              ['advanced', 'Cron'],
            ],
            onChange: (next) => {
              accountDraft.scheduleMode = next
              renderAccountsTab()
            },
          }),
        ),
      )

      if (accountDraft.scheduleMode === 'simple') {
        grid.append(field('每日开机', startTimeInput), field('每日关机', stopTimeInput))
      } else {
        const presetRow = el(
          'div',
          { class: 'button-row account-fields__full' },
          ...CRON_PRESETS.map((p) =>
            el('button', {
              class: 'button button--secondary button--small',
              type: 'button',
              text: p.label,
              on: {
                click: () => {
                  accountDraft.startCron = p.start
                  accountDraft.stopCron = p.stop
                  startCronInput.value = p.start
                  stopCronInput.value = p.stop
                  schedulePreview()
                },
              },
            }),
          ),
        )
        grid.append(
          presetRow,
          el(
            'div',
            { class: 'field' },
            el('span', { class: 'field-label', text: '开机 Cron' }),
            startCronInput,
            startPreview,
          ),
          el(
            'div',
            { class: 'field' },
            el('span', { class: 'field-label', text: '关机 Cron' }),
            stopCronInput,
            stopPreview,
          ),
        )
        schedulePreview()
      }
    }

    // 底部开关并排一行（对齐 CDT-Monitor .toggle-list；单开关占左列，避开右下角悬浮按钮）
    const enabledToggle = toggle('启用该实例', accountDraft.enabled, (v) => {
      accountDraft.enabled = v
    })
    const toggleList = el('div', { class: 'account-fields__full toggle-list' })
    if (can(caps, 'spot_keep_alive')) {
      toggleList.append(
        toggle('抢占式保活', accountDraft.keepAlive, (v) => {
          accountDraft.keepAlive = v
        }),
      )
    }
    toggleList.append(enabledToggle)
    grid.append(toggleList)

    return el(
      'div',
      { class: 'account-editor' },
      el(
        'div',
        { class: 'account-editor__head' },
        el('b', { text: isEdit ? `编辑「${accountDraft.name}」` : '新增实例' }),
      ),
      grid,
    )
  }

  async function saveAccountForm(): Promise<void> {
    if (saving) return
    const provider = providers.find((p) => p.id === accountDraft.provider) ?? providers[0]!
    const caps = provider.capabilities
    const isEdit = accountDraft.id !== null

    if (!accountDraft.name.trim()) {
      toast('请填写名称', 'warn')
      return
    }
    if (!isEdit) {
      for (const item of provider.credential_fields) {
        if (item.required && !(accountDraft.credentials[item.key] ?? '').trim()) {
          toast(`请填写${item.label}`, 'warn')
          return
        }
      }
    }
    const thresholdNum = Number(accountDraft.thresholdGb || 0)
    if (!Number.isFinite(thresholdNum) || thresholdNum < 0) {
      toast('阈值不合法', 'warn')
      return
    }
    const overrideRaw = accountDraft.quotaOverrideGb.trim()
    const overrideNum =
      caps.quota_scope === 'instance' && overrideRaw !== '' ? Number(overrideRaw) : null
    if (overrideNum !== null && (!Number.isFinite(overrideNum) || overrideNum < 0)) {
      toast('月度额度覆盖不合法', 'warn')
      return
    }

    const body = {
      provider: provider.id,
      name: accountDraft.name.trim(),
      credentials: { ...accountDraft.credentials },
      config: { ...accountDraft.config },
      enabled: accountDraft.enabled,
      quota_rule: {
        quota_override_gb: overrideNum,
        threshold_gb: thresholdNum,
        over_limit_action: accountDraft.overLimitAction,
      },
      ...(can(caps, 'scheduled_power')
        ? {
            schedule: {
              keep_alive: accountDraft.keepAlive,
              stop_mode: accountDraft.stopMode,
              mode: accountDraft.scheduleMode,
              start_time: accountDraft.startTime.trim() || null,
              stop_time: accountDraft.stopTime.trim() || null,
              start_cron: accountDraft.startCron.trim() || null,
              stop_cron: accountDraft.stopCron.trim() || null,
            },
          }
        : {}),
    }

    saving = true
    paintFooter()
    try {
      if (isEdit && accountDraft.id !== null) {
        const res = await api.updateAccount(accountDraft.id, body)
        if (res.job_id) {
          toast('已保存，正在校验凭据', 'ok')
          await runJob(
            { job_id: res.job_id, status: 'pending', job_type: 'verify_account' },
            '校验完成',
          )
        } else {
          toast('已保存', 'ok')
          await loadOverview()
        }
      } else {
        const created = await api.createAccount(body)
        toast('实例已添加，正在校验凭据', 'ok')
        await runJob(
          { job_id: created.job_id, status: 'pending', job_type: 'verify_account' },
          '校验完成',
        )
      }
      accountFormOpen = false
      renderAccountsTab()
      onSaved()
    } catch (error) {
      reportError(error, '保存失败')
    } finally {
      saving = false
      paintFooter()
    }
  }

  async function deleteAccount(id: number): Promise<void> {
    if (saving) return
    saving = true
    paintFooter()
    try {
      await api.deleteAccount(id)
      confirmDeleteAccountId = null
      toast('已删除', 'ok')
      await loadOverview()
      await reloadGroups()
      renderAccountsTab()
      onSaved()
    } catch (error) {
      reportError(error, '删除失败')
    } finally {
      saving = false
      paintFooter()
    }
  }

  // =========================================================================
  // 2. DDNS 分组标签页（含下拉选择关联实例，自动双栈）
  // =========================================================================
  const ddnsHost = el('div', { class: 'settings-section account-settings', 'data-cap': 'dns_group' })

  function renderDdnsTab(): void {
    if (!ddnsFormOpen) {
      const topBar = el(
        'div',
        { class: 'settings-toolbar-end' },
        ghostButton('新建', () => {
          ddnsDraft = blankDnsGroupDraft()
          ddnsFormOpen = true
          confirmDeleteGroupId = null
          renderDdnsTab()
          paintFooter()
        }),
      )
      if (dnsGroups.length === 0) {
        ddnsHost.replaceChildren(topBar, el('p', { class: 'empty-hint', text: '暂无 DDNS 分组' }))
        return
      }
      const list = el('div', { class: 'account-settings-list' })
      for (const group of dnsGroups) {
        const members = group.members ?? []
        const memberSummary =
          members.length > 0
            ? members.map((m) => m.account_name).join('、')
            : group.usage
              ? `${group.usage} 台实例`
              : '未绑定实例'
        const row = el(
          'div',
          { class: 'account-editor account-editor--row' },
          el(
            'div',
            { class: 'account-editor__head' },
            el(
              'div',
              {},
              el('b', { text: group.name }),
              el('small', {
                text: `*.${group.suffix} · ${memberSummary}${!group.configured ? ' · 配置不完整' : ''}`,
              }),
            ),
            el(
              'div',
              { class: 'account-editor__actions' },
              iconButton({
                label: '编辑',
                icon: icons.pencil,
                size: 16,
                onClick: () => {
                  ddnsDraft = draftFromDnsGroup(group)
                  ddnsFormOpen = true
                  confirmDeleteGroupId = null
                  renderDdnsTab()
                  paintFooter()
                },
              }),
              iconButton({
                label: '删除',
                icon: icons.trash,
                tone: 'danger',
                size: 16,
                onClick: () => {
                  confirmDeleteGroupId = confirmDeleteGroupId === group.id ? null : group.id
                  renderDdnsTab()
                },
              }),
            ),
          ),
        )
        if (confirmDeleteGroupId === group.id) {
          row.append(
            el(
              'div',
              { class: 'confirm-strip' },
              el('span', {
                text:
                  members.length > 0
                    ? `删除后将解绑 ${members.length} 台实例的 DDNS。`
                    : '确认删除该 DDNS 分组？',
              }),
              el(
                'div',
                { class: 'control-group' },
                el('button', {
                  class: 'button button--secondary button--small',
                  type: 'button',
                  text: '取消',
                  on: {
                    click: () => {
                      confirmDeleteGroupId = null
                      renderDdnsTab()
                    },
                  },
                }),
                el('button', {
                  class: 'button button--danger button--small',
                  type: 'button',
                  text: '确认删除',
                  on: { click: () => void deleteDnsGroup(group.id) },
                }),
              ),
            ),
          )
        }
        list.append(row)
      }
      ddnsHost.replaceChildren(topBar, list)
      return
    }

    ddnsHost.replaceChildren(buildDdnsGroupForm())
  }

  function buildDdnsGroupForm(): HTMLElement {
    const isEdit = ddnsDraft.id !== null
    const allAccounts = (store.get().overview?.accounts ?? []).filter((a) =>
      can(a.capabilities, 'dns_linkage'),
    )
    const selectedIds = new Set(ddnsDraft.members.map((m) => m.accountId))

    const nameInput = textInput(ddnsDraft.name, { placeholder: '主站' })
    nameInput.addEventListener('input', () => {
      ddnsDraft.name = nameInput.value
    })

    const suffixInput = textInput(ddnsDraft.suffix, { placeholder: 'nodes.example.com' })
    suffixInput.addEventListener('input', () => {
      ddnsDraft.suffix = suffixInput.value
    })

    const zoneInput = textInput(ddnsDraft.zoneId, { placeholder: '32 位 Zone ID' })
    zoneInput.addEventListener('input', () => {
      ddnsDraft.zoneId = zoneInput.value
    })

    const tokenRaw = el('input', {
      type: 'password',
      value: ddnsDraft.apiToken,
      placeholder: ddnsDraft.tokenConfigured ? '留空不变' : 'Cloudflare API Token',
      autocomplete: 'new-password',
    }) as HTMLInputElement
    tokenRaw.addEventListener('input', () => {
      ddnsDraft.apiToken = tokenRaw.value
    })
    const tokenField = el(
      'div',
      { class: 'field' },
      el(
        'span',
        { class: 'field-label' },
        'API Token',
        ddnsDraft.tokenConfigured ? el('span', { class: 'badge badge-ok', text: '已配置' }) : null,
      ),
      inputShell({ input: tokenRaw, trailing: passwordToggleButton(tokenRaw) }),
    )

    // 下拉选择关联实例
    const otherGroupByAccount = new Map<number, string>()
    for (const g of dnsGroups) {
      if (g.id === ddnsDraft.id) continue
      for (const m of g.members ?? []) {
        otherGroupByAccount.set(m.account_id, g.name)
      }
    }
    const availableAccounts = allAccounts.filter((a) => !selectedIds.has(a.id))
    const pickerSelect = selectInput(
      [
        {
          value: '',
          label: availableAccounts.length
            ? '选择要加入该分组的实例…'
            : allAccounts.length
              ? '所有实例均已加入'
              : '暂无可选实例',
        },
        ...availableAccounts.map((a) => {
          const other = otherGroupByAccount.get(a.id)
          return {
            value: String(a.id),
            label: other ? `${a.name}（原：${other}）` : a.name,
          }
        }),
      ],
      '',
    )
    pickerSelect.disabled = availableAccounts.length === 0
    pickerSelect.addEventListener('change', () => {
      const id = Number(pickerSelect.value)
      const picked = allAccounts.find((a) => a.id === id)
      if (!picked) return
      ddnsDraft.members.push({
        accountId: picked.id,
        accountName: picked.name,
        dnsLabel: '',
      })
      renderDdnsTab()
    })

    const membersList = el('div', { class: 'dns-members account-fields__full' })
    for (const member of ddnsDraft.members) {
      const labelInput = textInput(member.dnsLabel, { placeholder: '记录名（留空默认实例名）' })
      labelInput.addEventListener('input', () => {
        member.dnsLabel = labelInput.value
      })
      membersList.append(
        el(
          'div',
          { class: 'dns-member-row' },
          el('span', { class: 'dns-member-row__name', text: member.accountName }),
          labelInput,
          iconButton({
            label: '移除',
            icon: icons.close,
            size: 15,
            onClick: () => {
              ddnsDraft.members = ddnsDraft.members.filter((m) => m.accountId !== member.accountId)
              renderDdnsTab()
            },
          }),
        ),
      )
    }

    const testResult = ddnsDraft.testResult.text
      ? el('p', {
          class: `field-hint account-fields__full${
            ddnsDraft.testResult.tone === 'ok'
              ? ' text-ok'
              : ddnsDraft.testResult.tone === 'danger'
                ? ' text-danger'
                : ''
          }`,
          text: ddnsDraft.testResult.text,
        })
      : null

    const testBtn = ghostButton('测试连接', () => void testDnsGroup(testBtn))

    const topBar = el(
      'div',
      { class: 'button-row' },
      ghostButton('返回列表', () => {
        ddnsFormOpen = false
        renderDdnsTab()
        paintFooter()
      }),
      testBtn,
    )

    const pickerField = field('关联实例', pickerSelect)
    pickerField.classList.add('account-fields__full')

    const editor = el(
      'div',
      { class: 'account-editor' },
      el(
        'div',
        { class: 'account-editor__head' },
        el('b', { text: isEdit ? `编辑「${ddnsDraft.name}」` : '新建分组' }),
      ),
      el(
        'div',
        { class: 'form-grid account-fields' },
        field('分组名称', nameInput),
        field('域名后缀', suffixInput),
        field('Zone ID', zoneInput),
        tokenField,
        pickerField,
        ddnsDraft.members.length > 0 ? membersList : null,
        testResult,
      ),
    )

    return el('div', { class: 'account-settings' }, topBar, editor)
  }

  async function testDnsGroup(btn: HTMLButtonElement): Promise<void> {
    if (btn.disabled) return
    btn.disabled = true
    try {
      const res = await api.testDnsGroup({
        id: ddnsDraft.id ?? undefined,
        name: ddnsDraft.name.trim() || 'test',
        zone_id: ddnsDraft.zoneId.trim(),
        suffix: ddnsDraft.suffix.trim() || 'example.com',
        api_token: ddnsDraft.apiToken,
      })
      ddnsDraft.testResult = { text: `连接成功：${res.zone_name}`, tone: 'ok' }
    } catch (error) {
      ddnsDraft.testResult = {
        text: error instanceof Error ? error.message : '校验失败',
        tone: 'danger',
      }
    } finally {
      btn.disabled = false
      renderDdnsTab()
    }
  }

  async function saveDnsGroupForm(): Promise<void> {
    if (saving) return
    const input = {
      id: ddnsDraft.id ?? undefined,
      name: ddnsDraft.name.trim(),
      zone_id: ddnsDraft.zoneId.trim(),
      suffix: ddnsDraft.suffix.trim(),
      api_token: ddnsDraft.apiToken,
      members: ddnsDraft.members.map((m) => ({
        account_id: m.accountId,
        dns_label: m.dnsLabel.trim(),
      })),
    }
    saving = true
    paintFooter()
    try {
      if (ddnsDraft.id !== null) {
        await api.updateDnsGroup(ddnsDraft.id, input)
      } else {
        await api.createDnsGroup(input)
      }
      await reloadGroups()
      await loadOverview()
      ddnsFormOpen = false
      renderDdnsTab()
      toast(ddnsDraft.id !== null ? '已保存' : '已创建', 'ok')
      onSaved()
    } catch (error) {
      reportError(error, '保存失败')
    } finally {
      saving = false
      paintFooter()
    }
  }

  async function deleteDnsGroup(id: number): Promise<void> {
    if (saving) return
    saving = true
    paintFooter()
    try {
      await api.deleteDnsGroup(id)
      confirmDeleteGroupId = null
      await reloadGroups()
      await loadOverview()
      renderDdnsTab()
      toast('已删除', 'ok')
      onSaved()
    } catch (error) {
      reportError(error, '删除失败')
    } finally {
      saving = false
      paintFooter()
    }
  }

  async function reloadGroups(): Promise<void> {
    const data = await api.listDnsGroups()
    dnsGroups = data.groups
    await loadSettings()
  }

  // =========================================================================
  // 3. 其余标签页（通知合并 Telegram + Bark；系统合并系统设置 + 登录设备）
  // =========================================================================
  const panels: Record<SettingsTab, HTMLElement> = {
    accounts: accountsHost,
    ddns: ddnsHost,
    notify: el(
      'div',
      { class: 'settings-section form-stack' },
      el(
        'div',
        { class: 'form-stack' },
        el(
          'div',
          { class: 'settings-group-title' },
          el('span', { text: 'Telegram' }),
          ghostButton('测试', () => void testNotify('telegram')),
        ),
        el(
          'div',
          { class: 'form-grid' },
          field('Chat ID', telegramChatId),
          field('Bot Token', telegramToken),
        ),
        telegramEnabled,
      ),
      el(
        'div',
        { class: 'settings-group-block' },
        el(
          'div',
          { class: 'settings-group-title' },
          el('span', { text: 'Bark' }),
          ghostButton('测试', () => void testNotify('bark')),
        ),
        el('div', { class: 'form-grid' }, field('服务器地址', barkUrl), field('Device Key', barkKey)),
        el(
          'div',
          { class: 'form-grid' },
          field('普通级别', barkNormalLevel),
          field('告警级别', barkAlertLevel),
        ),
        barkEnabled,
      ),
    ),
    report: el(
      'div',
      { class: 'settings-section form-stack' },
      el('div', { class: 'form-grid' }, field('推送时间', reportTime), field('时区', reportTz)),
      reportEnabled,
      el('div', { class: 'button-row' }, ghostButton('立即推送', () => void sendReportNow())),
    ),
    turnstile: el(
      'div',
      { class: 'settings-section form-stack' },
      el(
        'div',
        { class: 'form-grid' },
        field('Site Key', turnstileSiteKey),
        field('Secret Key', turnstileSecretKey),
      ),
      turnstileEnabled,
    ),
    logs: logPanel.element,
    system: el(
      'div',
      { class: 'settings-section form-stack' },
      el('div', { class: 'form-grid' }, field('外观', themeSelect), field('时区', timezoneSelect)),
      el(
        'div',
        { class: 'form-grid' },
        field('日志级别', logLevel),
        field('任务锁超时（分钟）', lockMinutes),
      ),
      devicesPanel.element,
    ),
  }

  const tabs: [SettingsTab, string, IconNode][] = [
    ['accounts', '实例', icons.server],
    ['ddns', 'DDNS', icons.globe],
    ['notify', '通知', icons.bell],
    ['report', '每日推送', icons.clock],
    ['turnstile', '人机校验', icons.shield],
    ['logs', '日志', icons.activity],
    ['system', '系统', icons.sliders],
  ]

  const tabButtons = new Map<SettingsTab, HTMLButtonElement>()
  const tabBar = el(
    'nav',
    { class: 'settings-tabs', role: 'tablist' },
    ...tabs.map(([key, label, icon]) => {
      const btn = el(
        'button',
        {
          type: 'button',
          role: 'tab',
          on: { click: () => switchTab(key) },
        },
        iconSvg(icon, 16),
        el('span', { text: label }),
      ) as HTMLButtonElement
      tabButtons.set(key, btn)
      return btn
    }),
  )

  const contentHost = el('div', { class: 'settings-panels' }, ...Object.values(panels))
  const saveButton = primaryButton('保存', () => void saveActiveTab())

  function paintFooter(): void {
    const hideFooter =
      activeTab === 'logs' ||
      (activeTab === 'accounts' && !accountFormOpen) ||
      (activeTab === 'ddns' && !ddnsFormOpen)
    if (saveButton.parentElement) {
      saveButton.parentElement.hidden = hideFooter
    }
    saveButton.disabled = saving
    if (activeTab === 'accounts' && accountFormOpen) {
      saveButton.textContent = saving ? '处理中…' : accountDraft.id === null ? '创建' : '保存'
    } else if (activeTab === 'ddns' && ddnsFormOpen) {
      saveButton.textContent = saving ? '处理中…' : ddnsDraft.id === null ? '创建' : '保存'
    } else {
      saveButton.textContent = saving ? '保存中…' : '保存'
    }
  }

  function switchTab(next: SettingsTab): void {
    activeTab = next
    for (const [key] of tabs) {
      const active = key === activeTab
      tabButtons.get(key)?.classList.toggle('active', active)
      tabButtons.get(key)?.setAttribute('aria-selected', String(active))
      panels[key].hidden = !active
    }
    if (activeTab === 'accounts') renderAccountsTab()
    if (activeTab === 'ddns') renderDdnsTab()
    if (activeTab === 'logs') logPanel.refresh()
    if (activeTab === 'system') devicesPanel.refresh()
    paintFooter()
  }

  const body = el('div', { class: 'settings-shell' }, tabBar, contentHost)
  const modal = openModal('控制台设置', body, saveButton, {
    className: 'modal--settings',
    eyebrow: 'SYSTEM PREFERENCES',
    onClose: () => {
      closed = true
      if (previewTimer !== null) window.clearTimeout(previewTimer)
      logPanel.dispose()
    },
  })
  switchTab(activeTab)

  async function testNotify(channel: string): Promise<void> {
    try {
      const submitted = await api.testNotify(channel)
      await runJob(submitted, '测试通知已发送')
    } catch (error) {
      reportError(error, '发送失败')
    }
  }

  async function sendReportNow(): Promise<void> {
    try {
      const submitted = await api.sendReport()
      await runJob(submitted, '日报已推送')
    } catch (error) {
      reportError(error, '推送失败')
    }
  }

  async function saveActiveTab(): Promise<void> {
    if (activeTab === 'accounts' && accountFormOpen) {
      await saveAccountForm()
      return
    }
    if (activeTab === 'ddns' && ddnsFormOpen) {
      await saveDnsGroupForm()
      return
    }
    if (saving) return
    const lockMin = Number(lockMinutes.value || 10)
    if (!Number.isFinite(lockMin) || lockMin < 1 || lockMin > 30) {
      toast('任务锁超时需在 1–30 分钟之间', 'warn')
      return
    }
    saving = true
    paintFooter()
    try {
      await api.updateSettings({
        timezone: timezoneSelect.value,
        turnstile: {
          enabled: turnstileEnabled.querySelector('input')?.checked ?? false,
          site_key: turnstileSiteKey.value.trim(),
          secret: turnstileSecretKey.value,
        },
        telegram: {
          enabled: telegramEnabled.querySelector('input')?.checked ?? false,
          chat_id: telegramChatId.value.trim(),
          token: telegramToken.value,
        },
        bark: {
          enabled: barkEnabled.querySelector('input')?.checked ?? false,
          server_url: barkUrl.value.trim(),
          device_key: barkKey.value,
          normal_level: barkNormalLevel.value,
          alert_level: barkAlertLevel.value,
        },
        daily_report: {
          enabled: reportEnabled.querySelector('input')?.checked ?? false,
          time: reportTime.value.trim(),
          timezone: reportTz.value,
          last_sent_date: settings.daily_report.last_sent_date,
        },
        advanced: {
          ...settings.advanced,
          log_level: logLevel.value,
          job_lock_ttl_ms: Math.round(lockMin * 60_000),
        },
      })
      toast('已保存', 'ok')
      await loadSettings()
      onSaved()
      modal.close()
    } catch (error) {
      reportError(error, '保存失败')
    } finally {
      saving = false
      paintFooter()
    }
  }
}
