/**
 * 设置
 * ============================================================================
 * 六个分区：外观/时区、人机校验、通知、DDNS 分组、日报、高级 + 能力矩阵。
 */

import { api, type DnsGroup, type SettingsResponse } from '@/api/client'
import { can } from '@/lib/capabilities'
import { el } from '@/lib/dom'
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

const BARK_LEVELS = [
  { value: 'active', label: '默认（亮屏提示）' },
  { value: 'timeSensitive', label: '时效性通知（穿透专注模式）' },
  { value: 'critical', label: '重要警告（忽略静音）' },
]

export function openSettings(
  settings: SettingsResponse,
  onSaved: () => void,
  onOpenDevices: () => void,
  onOpenLogs: () => void,
): void {
  const body = el('div', { class: 'settings' })
  const saveButton = primaryButton('保存', () => void save())
  const footer = el(
    'div',
    { class: 'modal-actions' },
    ghostButton('登录设备', onOpenDevices),
    ghostButton('操作日志', onOpenLogs),
    el('span', { class: 'spacer' }),
    ghostButton('取消', () => modal.close()),
    saveButton,
  )
  const modal = openModal('设置', body, footer)

  // ---- 通用 / 外观 ----
  const themeSelect = selectInput(
    [
      { value: 'system', label: '跟随系统' },
      { value: 'light', label: '浅色' },
      { value: 'dark', label: '深色' },
    ],
    currentMode(),
  )
  themeSelect.addEventListener('change', () => {
    setThemeMode(themeSelect.value as ThemeMode)
  })

  const timezoneSelect = selectInput(
    settings.timezone_options.map(([value, label]) => ({ value, label })),
    settings.timezone,
  )

  // ---- 登录人机校验（Turnstile） ----
  const turnstileEnabled = toggle('登录启用 Cloudflare Turnstile', settings.turnstile.enabled)
  const turnstileSiteKey = textInput(settings.turnstile.site_key ?? '', {
    placeholder: '0x4AAAAAAA...',
  })
  const turnstileSecretKey = textInput('', {
    type: 'password',
    placeholder: settings.turnstile.configured ? '留空表示不修改' : 'Turnstile Secret Key',
  })

  // ---- 通知 ----
  const telegramEnabled = toggle('启用 Telegram', settings.telegram.enabled)
  const telegramChatId = textInput(settings.telegram.chat_id ?? '', {
    placeholder: '-1001234567890',
  })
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
  const barkNormalLevel = selectInput(BARK_LEVELS, settings.bark.normal_level || 'active')
  const barkAlertLevel = selectInput(BARK_LEVELS, settings.bark.alert_level || 'timeSensitive')

  // ---- DDNS 分组 ----
  const dnsGroupHost = el('div', { class: 'dns-groups', 'data-cap': 'dns_group' })
  let dnsGroups: DnsGroup[] = [...settings.dns_groups]

  function renderGroups(): void {
    dnsGroupHost.replaceChildren()
    if (dnsGroups.length === 0) {
      dnsGroupHost.append(
        el('p', {
          class: 'hint',
          text: '还没有 DDNS 分组。新建一个后，实例卡片上就能开启 DDNS 并选择它。',
        }),
      )
    }
    for (const group of dnsGroups) {
      const usage = group.usage ?? 0
      dnsGroupHost.append(
        el(
          'div',
          { class: 'dns-group-row' },
          el(
            'div',
            { class: 'dns-group-main' },
            el('span', { class: 'dns-group-name', text: group.name }),
            el('span', { class: 'dns-group-suffix', text: `*.${group.suffix}` }),
            usage > 0 ? el('span', { class: 'badge badge--muted', text: `${usage} 项` }) : null,
            !group.configured
              ? el('span', { class: 'badge badge--warn', text: '配置不完整' })
              : null,
          ),
          el(
            'div',
            { class: 'instance-actions' },
            ghostButton('编辑', () => openGroupEditor(group)),
            ghostButton('删除', () => void removeGroup(group)),
          ),
        ),
      )
    }
  }

  function openGroupEditor(group?: DnsGroup): void {
    const name = textInput(group?.name ?? '', { placeholder: '例如：主站 / 博客 / 测试' })
    const zone = textInput(group?.zone_id ?? '', { placeholder: '32 位十六进制 Zone ID' })
    const suffix = textInput(group?.suffix ?? '', { placeholder: 'lightsail.example.com' })
    const token = textInput('', {
      type: 'password',
      placeholder: group?.token_configured ? '留空表示不修改' : 'API Token（需 DNS 编辑权限）',
    })
    const result = el('p', { class: 'hint', text: '' })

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
        result.className = 'hint hint--ok'
      } catch (error) {
        result.textContent = error instanceof Error ? error.message : '校验失败'
        result.className = 'hint hint--error'
      } finally {
        testGroupBtn.disabled = false
      }
    }

    const editor = openModal(
      group ? '编辑 DDNS 分组' : '新建 DDNS 分组',
      el(
        'div',
        {},
        field('分组名称', name, '实例侧的选择框里会显示这个名字'),
        field('Zone ID', zone),
        field('域名后缀', suffix, '实例记录会成为 <记录名>.<此后缀>'),
        field('API Token', token, '仅存密文；留空表示沿用原 Token'),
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
    const hint =
      usage > 0
        ? `该分组正被 ${usage} 项规则使用，删除后这些规则的 DDNS 会被关闭。`
        : '删除后无法恢复。'
    if (!confirm(`删除分组「${group.name}」？\n${hint}`)) return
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
    // 同步全局 store，使配额编辑器立刻拿到最新分组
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

  body.append(
    section('通用', [
      field('外观', themeSelect),
      field('时区', timezoneSelect, '定时开关机与日报按此时区执行'),
    ]),
    section('登录安全', [
      turnstileEnabled,
      field('Turnstile Site Key', turnstileSiteKey),
      field('Turnstile Secret Key', turnstileSecretKey, '同时配置 Site Key 与 Secret Key 后生效'),
    ]),
    section('通知', [
      telegramEnabled,
      field('Telegram Chat ID', telegramChatId),
      field('Telegram Bot Token', telegramToken),
      el('div', { class: 'divider' }),
      barkEnabled,
      field('Bark 服务器', barkUrl),
      field('Bark Device Key', barkKey),
      field('普通通知级别', barkNormalLevel),
      field('告警通知级别', barkAlertLevel),
      el(
        'div',
        { class: 'button-row' },
        ghostButton('测试 Telegram', () => void testNotify('telegram')),
        ghostButton('测试 Bark', () => void testNotify('bark')),
      ),
    ]),
    section('DDNS 分组', [
      dnsGroupHost,
      el('div', { class: 'button-row' }, ghostButton('新建分组', () => openGroupEditor())),
      el('p', {
        class: 'hint',
        text: '配额规则里开启 DDNS 后，从这些分组里选一个即可；记录名默认取实例名。',
      }),
    ]),
    section('每日推送', [
      reportEnabled,
      field('推送时间', reportTime),
      field('时区', reportTz),
      settings.daily_report.last_sent_date
        ? el('p', {
            class: 'hint',
            text: `上次已发送：${settings.daily_report.last_sent_date}`,
          })
        : null,
      el('div', { class: 'button-row' }, ghostButton('立即推送日报', () => void sendReportNow())),
    ]),
    section('高级', [
      field('日志级别', logLevel),
      field('任务互斥锁超时（分钟）', lockMinutes, '防止异常中断的任务长期占锁（1–30 分钟）'),
    ]),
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
      toast('任务互斥锁超时需在 1–30 分钟之间', 'warn')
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

function section(title: string, children: (Node | null)[]): HTMLElement {
  return el(
    'section',
    { class: 'settings-section' },
    el('h3', { class: 'settings-title', text: title }),
    ...children.filter((node): node is Node => node !== null),
  )
}

/** 能力矩阵总览：把支持与不支持明确展示出来。 */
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
    ['删除实例', (caps) => (can(caps, 'instance_delete') ? '✅' : '不支持')],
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
