/**
 * 设置弹窗（对齐 CDT-Monitor：顶部 .settings-tabs 标签页 + 2 列 .form-grid + 底部保存）
 */

import { api, type DnsGroup, type SettingsResponse } from '@/api/client'
import { can } from '@/lib/capabilities'
import { el, iconSvg } from '@/lib/dom'
import { icons, type IconNode } from '@/lib/icons'
import { loadSettings, reportError, runJob } from '@/lib/actions'
import { currentMode, setThemeMode, type ThemeMode } from '@/lib/theme'
import { toast } from '@/lib/store'
import {
  field,
  ghostButton,
  openModal,
  primaryButton,
  selectInput,
  textInput,
  toggle,
} from '@/components/Modal'

type SettingsTab = 'general' | 'notify' | 'ddns' | 'report' | 'system'

const BARK_LEVELS = [
  { value: 'active', label: '默认（active）' },
  { value: 'timeSensitive', label: '时效性（timeSensitive）' },
  { value: 'critical', label: '重要警告（critical）' },
]

export function openSettings(
  settings: SettingsResponse,
  onSaved: () => void,
  onOpenDevices: () => void,
  onOpenLogs: () => void,
): void {
  const saveButton = primaryButton('保存变更', () => void save())
  const footer = el(
    'div',
    { class: 'modal-actions' },
    ghostButton('登录设备', onOpenDevices),
    ghostButton('操作日志', onOpenLogs),
    el('span', { class: 'spacer' }),
    ghostButton('取消', () => modal.close()),
    saveButton,
  )

  // ---- 通用 & 安全 ----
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

  const turnstileEnabled = toggle('启用 Cloudflare Turnstile', settings.turnstile.enabled)
  const turnstileSiteKey = textInput(settings.turnstile.site_key ?? '', {
    placeholder: '0x4AAAAAAA...',
  })
  const turnstileSecretKey = textInput('', {
    type: 'password',
    placeholder: settings.turnstile.configured ? '留空不变' : 'Secret Key',
  })

  // ---- 通知 ----
  const telegramEnabled = toggle('启用 Telegram', settings.telegram.enabled)
  const telegramChatId = textInput(settings.telegram.chat_id ?? '', {
    placeholder: '-1001234567890',
  })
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

  // ---- DDNS 分组 ----
  const dnsGroupHost = el('div', { class: 'dns-groups', 'data-cap': 'dns_group' })
  let dnsGroups: DnsGroup[] = [...settings.dns_groups]

  function renderGroups(): void {
    dnsGroupHost.replaceChildren()
    if (dnsGroups.length === 0) {
      dnsGroupHost.append(el('p', { class: 'empty-hint', text: '暂无 DDNS 分组' }))
    }
    for (const group of dnsGroups) {
      const usage = group.usage ?? 0
      dnsGroupHost.append(
        el(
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
                text: `*.${group.suffix}${usage > 0 ? ` · ${usage} 项` : ''}${!group.configured ? ' · 配置不完整' : ''}`,
              }),
            ),
            el(
              'div',
              { class: 'account-editor__actions' },
              ghostButton('编辑', () => openGroupEditor(group)),
              ghostButton('删除', () => void removeGroup(group)),
            ),
          ),
        ),
      )
    }
  }

  function openGroupEditor(group?: DnsGroup): void {
    const name = textInput(group?.name ?? '', { placeholder: '主站 / 节点' })
    const zone = textInput(group?.zone_id ?? '', { placeholder: '32 位十六进制 Zone ID' })
    const suffix = textInput(group?.suffix ?? '', { placeholder: 'nodes.example.com' })
    const token = textInput('', {
      type: 'password',
      placeholder: group?.token_configured ? '留空不变' : 'Zone DNS Edit Token',
    })
    const result = el('p', { class: 'field-hint', text: '' })

    let savingGroup = false
    const saveGroupBtn = primaryButton('保存', () => void saveGroup())
    const testGroupBtn = ghostButton('测试连接', () => void testGroup())

    const saveGroup = async (): Promise<void> => {
      if (savingGroup) return
      const input = {
        id: group?.id,
        name: name.value.trim(),
        zone_id: zone.value.trim(),
        suffix: suffix.value.trim(),
        api_token: token.value,
      }
      savingGroup = true
      saveGroupBtn.disabled = true
      try {
        if (group) {
          await api.updateDnsGroup(group.id, input)
        } else {
          await api.createDnsGroup(input)
        }
        await reloadGroups()
        editor.close()
        toast(group ? '分组已更新' : '分组已创建', 'ok')
        onSaved()
      } catch (error) {
        reportError(error, '保存分组失败')
      } finally {
        savingGroup = false
        saveGroupBtn.disabled = false
      }
    }

    const testGroup = async (): Promise<void> => {
      if (testGroupBtn.disabled) return
      testGroupBtn.disabled = true
      try {
        const res = await api.testDnsGroup({
          id: group?.id,
          name: name.value.trim() || 'test',
          zone_id: zone.value.trim(),
          suffix: suffix.value.trim() || 'example.com',
          api_token: token.value,
        })
        result.textContent = `连接成功：Zone「${res.zone_name}」可写入`
        result.className = 'field-hint text-ok'
      } catch (error) {
        result.textContent = error instanceof Error ? error.message : '校验失败'
        result.className = 'field-hint text-danger'
      } finally {
        testGroupBtn.disabled = false
      }
    }

    const editor = openModal(
      group ? '编辑 DDNS 分组' : '新建 DDNS 分组',
      el(
        'div',
        { class: 'form-stack' },
        field('分组名称', name),
        field('Zone ID', zone),
        field('域名后缀', suffix, '<记录名>.<后缀>'),
        field('API Token', token, '留空不变'),
        result,
      ),
      el(
        'div',
        { class: 'modal-actions' },
        testGroupBtn,
        el('span', { class: 'spacer' }),
        ghostButton('取消', () => editor.close()),
        saveGroupBtn,
      ),
    )
  }

  async function removeGroup(group: DnsGroup): Promise<void> {
    const usage = group.usage ?? 0
    const hint = usage > 0 ? `\n将解绑 ${usage} 项规则的 DDNS。` : ''
    if (!confirm(`删除分组「${group.name}」？${hint}`)) return
    try {
      const res = await api.deleteDnsGroup(group.id)
      await reloadGroups()
      toast(res.unbound > 0 ? `已删除，${res.unbound} 项已解绑` : '分组已删除', 'ok')
      onSaved()
    } catch (error) {
      reportError(error, '删除失败')
    }
  }

  async function reloadGroups(): Promise<void> {
    const data = await api.listDnsGroups()
    dnsGroups = data.groups
    renderGroups()
    await loadSettings()
  }

  renderGroups()

  // ---- 日报 ----
  const reportEnabled = toggle('启用每日推送', settings.daily_report.enabled)
  const reportTime = textInput(settings.daily_report.time, { type: 'time', placeholder: '09:00' })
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
  const lockMinutes = textInput(
    String(Math.max(1, Math.round(settings.advanced.job_lock_ttl_ms / 60_000))),
    { type: 'number', min: '1', max: '30', step: '1' },
  )

  // ---- 分页内容 ----
  const panels: Record<SettingsTab, HTMLElement> = {
    general: el(
      'div',
      { class: 'settings-section form-stack' },
      el('div', { class: 'form-grid' }, field('外观', themeSelect), field('时区', timezoneSelect, '定时与日报时区')),
      el('div', { class: 'divider' }),
      turnstileEnabled,
      el(
        'div',
        { class: 'form-grid' },
        field('Turnstile Site Key', turnstileSiteKey),
        field('Turnstile Secret Key', turnstileSecretKey),
      ),
    ),
    notify: el(
      'div',
      { class: 'settings-section form-stack' },
      telegramEnabled,
      el('div', { class: 'form-grid' }, field('Telegram Chat ID', telegramChatId), field('Telegram Bot Token', telegramToken)),
      el('div', { class: 'divider' }),
      barkEnabled,
      el('div', { class: 'form-grid' }, field('Bark 服务器', barkUrl), field('Bark Device Key', barkKey)),
      el('div', { class: 'form-grid' }, field('普通通知级别', barkNormalLevel), field('告警通知级别', barkAlertLevel)),
      el(
        'div',
        { class: 'button-row' },
        ghostButton('测试 Telegram', () => void testNotify('telegram')),
        ghostButton('测试 Bark', () => void testNotify('bark')),
      ),
    ),
    ddns: el(
      'div',
      { class: 'settings-section account-settings' },
      el('div', { class: 'button-row' }, ghostButton('新建分组', () => openGroupEditor())),
      dnsGroupHost,
    ),
    report: el(
      'div',
      { class: 'settings-section form-stack' },
      reportEnabled,
      el('div', { class: 'form-grid' }, field('推送时间', reportTime), field('时区', reportTz)),
      settings.daily_report.last_sent_date
        ? el('p', { class: 'field-hint', text: `上次已发送：${settings.daily_report.last_sent_date}` })
        : null,
      el('div', { class: 'button-row' }, ghostButton('立即推送日报', () => void sendReportNow())),
    ),
    system: el(
      'div',
      { class: 'settings-section form-stack' },
      el(
        'div',
        { class: 'form-grid' },
        field('日志级别', logLevel),
        field('任务锁超时（分钟）', lockMinutes, '1–30 分钟'),
      ),
      el('div', { class: 'divider' }),
      el('p', { class: 'eyebrow', text: 'PROVIDER CAPABILITIES' }),
      capabilityTable(settings),
    ),
  }

  const tabs: [SettingsTab, string, IconNode][] = [
    ['general', '通用与安全', icons.shield],
    ['notify', '通知渠道', icons.bell],
    ['ddns', 'DDNS 分组', icons.globe],
    ['report', '每日推送', icons.clock],
    ['system', '高级与能力', icons.sliders],
  ]

  let activeTab: SettingsTab = 'general'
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

  function switchTab(next: SettingsTab): void {
    activeTab = next
    for (const [key] of tabs) {
      const active = key === activeTab
      tabButtons.get(key)?.classList.toggle('active', active)
      tabButtons.get(key)?.setAttribute('aria-selected', String(active))
      panels[key].hidden = !active
    }
  }
  switchTab('general')

  const body = el('div', { class: 'settings-shell' }, tabBar, contentHost)
  const modal = openModal('控制台设置', body, footer, {
    className: 'modal--settings',
    eyebrow: 'SYSTEM PREFERENCES',
  })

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

  let saving = false
  async function save(): Promise<void> {
    if (saving) return
    const lockMin = Number(lockMinutes.value || 5)
    if (!Number.isFinite(lockMin) || lockMin < 1 || lockMin > 30) {
      toast('任务锁超时需在 1–30 分钟之间', 'warn')
      return
    }
    saving = true
    saveButton.disabled = true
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
      toast('设置已保存', 'ok')
      await loadSettings()
      modal.close()
      onSaved()
    } catch (error) {
      reportError(error, '保存失败')
    } finally {
      saving = false
      saveButton.disabled = false
    }
  }
}

function capabilityTable(settings: SettingsResponse): HTMLElement {
  const table = el('table', { class: 'capability-table' })
  const rows: [string, (caps: SettingsResponse['providers'][number]['capabilities']) => string][] = [
    ['流量监控', (caps) => (can(caps, 'traffic_monitor') ? '✅' : '—')],
    ['配额粒度', (caps) => (caps.quota_scope === 'account' ? '账号级' : '实例级')],
    ['多实例 / 多区域', (caps) => (can(caps, 'multi_instance') ? '✅' : '单实例')],
    ['入 / 出向拆分', (caps) => (can(caps, 'usage_split_in_out') ? '✅' : '仅出向')],
    ['余额查询', (caps) => (can(caps, 'balance_query') ? '✅' : '不支持')],
    ['开机 / 停机', (caps) => (can(caps, 'instance_power') ? '✅' : '不支持')],
    ['定时开关机', (caps) => (can(caps, 'scheduled_power') ? '✅' : '不支持')],
    ['阈值自动停机', (caps) => (can(caps, 'threshold_stop') ? '✅' : '不支持')],
    ['DDNS / DNS 熔断', (caps) => (can(caps, 'threshold_dns_withdraw') ? '✅' : '不支持')],
    ['抢占式保活', (caps) => (can(caps, 'spot_keep_alive') ? '✅' : '不支持')],
    ['一键换 IP', (caps) => (can(caps, 'ip_rotate') ? '✅' : '不支持')],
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
