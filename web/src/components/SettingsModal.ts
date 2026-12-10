/**
 * 设置
 * ============================================================================
 * 五个分区：外观/时区、通知、Cloudflare DNS、日报、高级。
 *
 * 渲染完全基于 `/api/v1/settings` 的返回；
 * 「厂商能力」一栏直接展示 `providers[].capabilities`，
 * 用户能一眼看出哪家云不支持哪些功能。
 */

import { api, type SettingsResponse } from '@/api/client'
import { OVER_LIMIT_ACTION_LABELS, can } from '@/lib/capabilities'
import { el } from '@/lib/dom'
import { loadSettings, reportError, runJob } from '@/lib/actions'
import { currentTheme, setThemeMode, type ThemeMode } from '@/lib/theme'
import { toast } from '@/lib/store'
import { field, ghostButton, openModal, primaryButton, selectInput, textInput, toggle } from '@/components/Modal'

export function openSettings(
  settings: SettingsResponse,
  onSaved: () => void,
  onOpenDevices: () => void,
  onOpenLogs: () => void,
): void {
  const body = el('div', { class: 'settings' })
  const footer = el(
    'div',
    { class: 'modal-actions' },
    ghostButton('登录设备', onOpenDevices),
    ghostButton('操作日志', onOpenLogs),
    el('span', { class: 'spacer' }),
    ghostButton('取消', () => modal.close()),
    primaryButton('保存', () => void save()),
  )
  const modal = openModal('设置', body, footer)

  // ---- 通用 / 外观 ----
  const themeSelect = selectInput(
    [
      { value: 'system', label: '跟随系统' },
      { value: 'light', label: '浅色' },
      { value: 'dark', label: '深色' },
    ],
    currentTheme() === 'dark' ? 'dark' : currentTheme() === 'light' ? 'light' : 'system',
  )
  themeSelect.addEventListener('change', () => {
    setThemeMode(themeSelect.value as ThemeMode)
  })

  const timezoneSelect = selectInput(
    settings.timezone_options.map(([value, label]) => ({ value, label })),
    settings.timezone,
  )

  // ---- 通知 ----
  const telegramEnabled = toggle('启用 Telegram', settings.telegram.enabled)
  const telegramChatId = textInput(settings.telegram.chat_id ?? '', { placeholder: '-1001234567890' })
  const telegramToken = textInput('', {
    type: 'password',
    placeholder: settings.telegram.configured ? '留空表示不修改' : 'Bot Token',
  })

  const barkEnabled = toggle('启用 Bark', settings.bark.enabled)
  const barkUrl = textInput(settings.bark.server_url, { placeholder: 'https://api.day.app' })
  const barkKey = textInput('', {
    type: 'password',
    placeholder: settings.bark.configured ? '留空表示不修改' : 'Device Key',
  })

  // ---- Cloudflare DNS ----
  const dnsZone = textInput(settings.cloudflare_dns.zone_id, {
    placeholder: '32 位十六进制 Zone ID',
  })
  const dnsSuffix = textInput(settings.cloudflare_dns.name_suffix, {
    placeholder: 'light.example.com',
  })
  const dnsToken = textInput('', {
    type: 'password',
    placeholder: settings.cloudflare_dns.token_configured ? '留空表示不修改' : 'API Token',
  })

  // ---- 日报 ----
  const reportEnabled = toggle('启用每日推送', settings.daily_report.enabled)
  const reportTime = textInput(settings.daily_report.time, { placeholder: '09:00' })
  const reportTz = selectInput(
    settings.timezone_options.map(([value, label]) => ({ value, label })),
    settings.daily_report.timezone || settings.timezone,
  )

  // ---- 高级 ----
  const logLevel = selectInput(
    [
      { value: 'error', label: '只记录错误' },
      { value: 'warn', label: '错误 + 警告' },
      { value: 'info', label: '全部流程' },
      { value: 'debug', label: '调试' },
    ],
    settings.advanced.log_level,
  )

  body.append(
    section('通用', [field('外观', themeSelect), field('时区', timezoneSelect, '定时开关机与日报按此时区执行')]),
    section('通知', [
      telegramEnabled,
      field('Telegram Chat ID', telegramChatId),
      field('Telegram Bot Token', telegramToken),
      el('div', { class: 'divider' }),
      barkEnabled,
      field('Bark 服务器', barkUrl),
      field('Bark Device Key', barkKey),
      el(
        'div',
        { class: 'button-row' },
        ghostButton('测试 Telegram', () => void testNotify('telegram')),
        ghostButton('测试 Bark', () => void testNotify('bark')),
      ),
    ]),
    section('Cloudflare DNS 联动', [
      field('Zone ID', dnsZone),
      field('完整域名', dnsSuffix, '实例会以 <实例名>.<此域名> 发布 A 记录（仅 DNS，TTL 300）'),
      field('API Token', dnsToken, '需要该 Zone 的 DNS 编辑权限'),
    ]),
    section('每日推送', [reportEnabled, field('推送时间', reportTime), field('时区', reportTz)]),
    section('高级', [field('日志级别', logLevel)]),
    section('能力矩阵', [capabilityTable(settings)]),
  )

  async function testNotify(channel: string): Promise<void> {
    try {
      const submitted = await api.testNotify(channel)
      await runJob(submitted, '测试通知已发送')
    } catch (error) {
      reportError(error, '发送失败')
    }
  }

  async function save(): Promise<void> {
    try {
      await api.updateSettings({
        timezone: timezoneSelect.value,
        telegram: {
          enabled: telegramEnabled.querySelector('input')?.checked ?? false,
          chat_id: telegramChatId.value.trim(),
          token: telegramToken.value,
        },
        bark: {
          enabled: barkEnabled.querySelector('input')?.checked ?? false,
          server_url: barkUrl.value.trim(),
          device_key: barkKey.value,
        },
        cloudflare_dns: {
          zone_id: dnsZone.value.trim(),
          name_suffix: dnsSuffix.value.trim(),
          api_token: dnsToken.value,
        },
        daily_report: {
          enabled: reportEnabled.querySelector('input')?.checked ?? false,
          time: reportTime.value.trim(),
          timezone: reportTz.value,
          last_sent_date: settings.daily_report.last_sent_date,
        },
        advanced: { ...settings.advanced, log_level: logLevel.value },
      })
      toast('设置已保存', 'ok')
      await loadSettings()
      modal.close()
      onSaved()
    } catch (error) {
      reportError(error, '保存失败')
    }
  }
}

function section(title: string, children: (Node | null)[]): HTMLElement {
  return el(
    'section',
    { class: 'settings-section' },
    el('h3', { class: 'settings-title', text: title }),
    ...children.filter((node): node is Node => node !== null),
  )
}

/** 能力矩阵总览：把「不支持」明确展示出来。 */
function capabilityTable(settings: SettingsResponse): HTMLElement {
  const table = el('table', { class: 'capability-table' })
  const rows: [string, (caps: SettingsResponse['providers'][number]['capabilities']) => string][] = [
    ['流量监控', (caps) => (can(caps, 'traffic_monitor') ? '✅' : '—')],
    ['配额粒度', (caps) => (caps.quota_scope === 'account' ? '账号级' : '实例级')],
    ['余额查询', (caps) => (can(caps, 'balance_query') ? '✅' : '不支持')],
    ['开机 / 停机', (caps) => (can(caps, 'instance_power') ? '✅' : '不支持')],
    ['定时开关机', (caps) => (can(caps, 'scheduled_power') ? '✅' : '不支持')],
    ['阈值自动停机', (caps) => (can(caps, 'threshold_stop') ? '✅' : '不支持')],
    ['DNS 熔断', (caps) => (can(caps, 'threshold_dns_withdraw') ? '✅' : '不支持')],
    ['保活', (caps) => (can(caps, 'spot_keep_alive') ? '✅' : '不支持')],
  ]

  table.append(
    el(
      'thead',
      {},
      el(
        'tr',
        {},
        el('th', { text: '能力' }),
        ...settings.providers.map((provider) => el('th', { text: provider.name })),
      ),
    ),
  )
  const tbody = el('tbody')
  for (const [label, render] of rows) {
    tbody.append(
      el(
        'tr',
        {},
        el('td', { text: label }),
        ...settings.providers.map((provider) => el('td', { text: render(provider.capabilities) })),
      ),
    )
  }
  table.append(tbody)
  return table
}

export { OVER_LIMIT_ACTION_LABELS }
