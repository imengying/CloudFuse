/**
 * 账号卡片（能力驱动 + CDT-Monitor 玻璃卡设计语言）
 * ============================================================================
 * 规则：判断控件显隐一律用 `can(caps, 'xxx')`，不允许厂商 ID 字符串分支。
 */

import { el, iconButton, iconSvg } from '@/lib/dom'
import type { AccountOverview, QuotaInfo } from '@/api/client'
import { formatTime, relativeTime } from '@/api/client'
import { can } from '@/lib/capabilities'
import { icons, type IconNode } from '@/lib/icons'
import { refreshAccount } from '@/lib/actions'
import { openHistory, preloadHistoryChart } from '@/components/HistoryModal'
import { toast } from '@/lib/store'

export interface AccountCardHandlers {
  onEdit: (account: AccountOverview) => void
  onQuotaEdit: (account: AccountOverview, quota: QuotaInfo) => void
  onPower: (account: AccountOverview, instanceKey: string, action: 'start' | 'stop') => void
  onSchedule: (account: AccountOverview, instanceKey: string) => void
  onRotateIp: (account: AccountOverview, instanceKey: string) => void
  onDelete: (account: AccountOverview) => void
}

const TRANSITIONAL_STATUSES = new Set(['pending', 'starting', 'stopping', 'shutting-down'])

function cardTone(account: AccountOverview): { tone: string; label: string } {
  if (!account.enabled) return { tone: 'negative', label: '已停用' }
  const instances = account.instances
  if (instances.length === 0) return { tone: 'neutral', label: account.verified_at ? '已连接' : '待同步' }
  const running = instances.filter((i) => i.status === 'running').length
  if (instances.some((i) => TRANSITIONAL_STATUSES.has(i.status))) {
    return { tone: 'warning', label: '变更中' }
  }
  if (running > 0) {
    return {
      tone: 'positive',
      label: instances.length === 1 ? '运行中' : `${running}/${instances.length} 运行中`,
    }
  }
  return { tone: 'negative', label: '已停止' }
}

export function accountCard(
  account: AccountOverview,
  handlers: AccountCardHandlers,
): HTMLElement {
  const hasAlert = account.quotas.some((q) => q.threshold_fired)

  return el(
    'article',
    {
      class: `glass-card account-card${hasAlert ? ' account-card--alert' : ''}`,
      'data-provider': account.provider,
    },
    header(account),
    tagsRow(account),
    quotaSection(account, handlers),
    warnings(account),
    footer(account, handlers),
  )
}

function tagsRow(account: AccountOverview): HTMLElement | null {
  const tags = account.tags ?? []
  if (tags.length === 0) return null
  return el(
    'div',
    { class: 'account-tags', 'data-cap': 'tags' },
    ...tags.map((tag) =>
      el('span', {
        class: `strategy-pill strategy-pill--${tag.tone}`,
        'data-tip': tag.tip || null,
        text: tag.text,
      }),
    ),
  )
}

function header(account: AccountOverview): HTMLElement {
  const caps = account.capabilities
  const { tone, label } = cardTone(account)

  const billing = el('div', { class: 'account-billing' })
  if (can(caps, 'balance_query')) {
    const balance = account.balance
    const parts: string[] = []
    if (balance?.cash_display) parts.push(`现金 ${balance.cash_display}`)
    if (balance?.credit_display) parts.push(`信用 ${balance.credit_display}`)
    const tip = parts.join(' · ')
    billing.append(
      el(
        'div',
        { 'data-cap': 'balance' },
        el('span', { text: '账户余额' }),
        balance && tip
          ? el('button', {
              class: 'balance-trigger',
              type: 'button',
              text: balance.display,
              'data-tip': tip,
              'data-cap': 'balance_detail',
              on: { click: () => toast(`余额明细：${tip}`, 'ok') },
            })
          : el('b', { text: balance ? balance.display : '未采样' }),
      ),
    )
  }

  return el(
    'header',
    { class: 'account-card__header' },
    el('div', { class: `status-icon ${tone}` }, iconSvg(icons.server, 20)),
    el(
      'div',
      { class: 'account-title' },
      el('h3', { text: account.name }),
      el('span', { text: `${account.provider_name} · ${caps.period_label}` }),
    ),
    el(
      'div',
      { class: 'account-card__side' },
      el('div', { class: `status-pill ${tone}` }, el('i', {}), el('span', { text: label })),
      can(caps, 'balance_query') ? billing : null,
    ),
  )
}

function quotaSection(account: AccountOverview, handlers: AccountCardHandlers): HTMLElement {
  const caps = account.capabilities
  const quotas = account.quotas

  if (quotas.length === 0 && account.instances.length === 0) {
    return el('div', { class: 'empty-hint' }, el('p', { text: '暂无采样数据，点击刷新开始采集' }))
  }

  const body = el('div', { class: 'quota-list' })
  if (quotas.length === 0) {
    body.append(el('p', { class: 'field-hint', text: '暂无流量采样' }))
  } else {
    for (const quota of quotas) {
      body.append(quotaRow(account, quota, handlers))
    }
  }

  if (account.instances.length > 0) {
    const list = el('div', { class: 'instance-list' })
    for (const instance of account.instances) {
      list.append(instanceRow(account, instance, handlers))
    }
    body.append(list)
  }

  return el(
    'section',
    { class: 'quota-section' },
    el(
      'div',
      { class: 'section-title' },
      el('span', { text: caps.quota_scope === 'account' ? '账号共享配额' : '实例套餐配额' }),
      el('span', { class: 'section-note', text: caps.period_label }),
    ),
    body,
  )
}

function quotaRow(
  account: AccountOverview,
  quota: QuotaInfo,
  handlers: AccountCardHandlers,
): HTMLElement {
  const caps = account.capabilities

  const fillTone =
    quota.tone === 'danger' ? 'danger' : quota.tone === 'warn' ? 'warning' : ''

  const bar = el(
    'div',
    {
      class: 'progress-track',
      role: 'progressbar',
      'aria-label': `${quota.label} 配额占用`,
      'aria-valuemin': '0',
      'aria-valuemax': '100',
      'aria-valuenow': String(Math.round(quota.bar_width)),
    },
    el(
      'span',
      { class: 'progress-track__clip' },
      el('i', { class: fillTone, style: `width:${quota.bar_width}%` }),
    ),
    quota.threshold_tick !== null
      ? el('span', {
          class: 'progress-threshold',
          'data-cap': 'threshold_tick',
          'data-tip': `告警阈值 ${quota.threshold_human ?? ''}`,
          style: `left:${quota.threshold_tick}%`,
        })
      : null,
  )

  const historyBtn = el(
    'button',
    {
      class: 'mini-icon',
      type: 'button',
      'aria-label': '历史流量',
      'data-tip': '历史流量',
      on: {
        click: () =>
          openHistory({ accountId: account.id, scope: quota.scope, subject: quota.subject }),
        pointerenter: () => preloadHistoryChart(),
        focus: () => preloadHistoryChart(),
      },
    },
    iconSvg(icons.chart, 16),
  )

  const thresholdBtn = el(
    'button',
    {
      class: 'mini-icon',
      type: 'button',
      'aria-label': '阈值与 DDNS',
      'data-tip': '阈值与 DDNS',
      on: { click: () => handlers.onQuotaEdit(account, quota) },
    },
    iconSvg(icons.sliders, 16),
  )

  const headline = el(
    'div',
    { class: 'traffic-value' },
    el(
      'div',
      {},
      el('strong', { text: quota.used_human }),
      quota.quota_human ? el('small', { text: ` / ${quota.quota_human}` }) : null,
    ),
    el('div', { class: 'control-group' }, historyBtn, thresholdBtn),
  )

  const details = [
    quota.percent_text
      ? el('span', { text: `${quota.percent_text} 已使用` })
      : el('span', { class: 'text-warn', text: '配额未知' }),
    quota.threshold_human
      ? el('span', { text: `阈值 ${quota.threshold_human}` })
      : el('span', { class: 'text-muted', text: '未设阈值' }),
    can(caps, 'usage_split_in_out')
      ? el('span', { class: 'text-muted', text: `入 ${quota.in_human} / 出 ${quota.out_human}` })
      : null,
  ].filter((node): node is HTMLElement => node !== null)

  const badges: Node[] = []
  if (quota.sample_status !== 'ok') {
    badges.push(el('span', { class: 'strategy-pill strategy-pill--warn', text: '数据过期' }))
  }
  if (quota.threshold_fired) {
    badges.push(
      el('span', {
        class: 'strategy-pill strategy-pill--danger',
        'data-cap': 'threshold_fired',
        text: '已超限',
      }),
    )
  }
  if (quota.dns_enabled) {
    if (!quota.dns_group_id) {
      badges.push(el('span', { class: 'strategy-pill strategy-pill--warn', text: 'DDNS 未选分组' }))
    } else {
      const name = quota.dns?.name ?? quota.dns_record_name ?? ''
      const group = quota.dns?.group_name
      const tipParts: string[] = []
      if (quota.dns?.published_ip) tipParts.push(`A：${quota.dns.published_ip}`)
      if (quota.dns?.published_ipv6) tipParts.push(`AAAA：${quota.dns.published_ipv6}`)
      if (tipParts.length === 0) {
        tipParts.push(quota.dns?.desired_state === 'withdrawn' ? '已摘除' : '未同步')
      }
      badges.push(
        el('span', {
          class: 'strategy-pill strategy-pill--info',
          'data-cap': 'dns_record',
          'data-tip': tipParts.join('\n'),
          text: group ? `${group} · ${name}` : name,
        }),
      )
      if (quota.dns?.desired_state === 'withdrawn') {
        badges.push(el('span', { class: 'strategy-pill strategy-pill--warn', text: 'DNS 已摘除' }))
      }
      if (quota.dns?.last_error) {
        badges.push(
          el('span', {
            class: 'strategy-pill strategy-pill--danger',
            'data-tip': quota.dns.last_error,
            text: 'DDNS 异常',
          }),
        )
      }
    }
  }

  return el(
    'div',
    { class: 'quota-row' },
    el(
      'div',
      { class: 'quota-head' },
      el('span', { class: 'quota-label', text: quota.label }),
      el('span', { class: 'quota-period', text: quota.period }),
    ),
    headline,
    bar,
    el('div', { class: 'progress-meta' }, ...details),
    badges.length > 0 ? el('div', { class: 'badge-row' }, ...badges) : null,
    quota.sample_error ? el('p', { class: 'quota-error', text: quota.sample_error }) : null,
  )
}

function isInstanceThresholdBlocked(account: AccountOverview, instanceKey: string): boolean {
  if (account.capabilities.quota_scope === 'instance') {
    return account.quotas.some((q) => q.subject === instanceKey && q.threshold_blocked)
  }
  return account.quotas.some((q) => q.threshold_blocked)
}

function hasScheduleConfigured(instance: AccountOverview['instances'][number]): boolean {
  const s = instance.schedule
  if (!s) return Boolean(instance.keep_alive)
  return Boolean(s.start_time || s.stop_time || s.start_cron || s.stop_cron || instance.keep_alive)
}

function instanceRow(
  account: AccountOverview,
  instance: AccountOverview['instances'][number],
  handlers: AccountCardHandlers,
): HTMLElement {
  const caps = account.capabilities
  const running = instance.status === 'running'
  const transitional = TRANSITIONAL_STATUSES.has(instance.status)
  const thresholdBlocked = isInstanceThresholdBlocked(account, instance.key)
  const keepAliveBlocked = running && can(caps, 'spot_keep_alive') && Boolean(instance.keep_alive)
  const actions: Node[] = []

  if (can(caps, 'instance_power')) {
    if (transitional) {
      const btn = el('button', {
        class: 'button button--secondary button--small',
        type: 'button',
        text: instance.status_label,
      }) as HTMLButtonElement
      btn.disabled = true
      actions.push(btn)
    } else if (running) {
      let armed = false
      let timer: number | null = null
      const btn = el('button', {
        class: 'button button--secondary button--small',
        type: 'button',
        text: '停止',
        'data-tip': keepAliveBlocked ? '保活开启中，需先关闭保活' : undefined,
        on: {
          click: () => {
            if (keepAliveBlocked) return
            if (!armed) {
              armed = true
              btn.textContent = '确认停止'
              btn.classList.remove('button--secondary')
              btn.classList.add('button--danger')
              timer = window.setTimeout(() => {
                armed = false
                btn.textContent = '停止'
                btn.classList.remove('button--danger')
                btn.classList.add('button--secondary')
                timer = null
              }, 4000)
              return
            }
            if (timer !== null) window.clearTimeout(timer)
            armed = false
            btn.textContent = '停止'
            btn.classList.remove('button--danger')
            btn.classList.add('button--secondary')
            handlers.onPower(account, instance.key, 'stop')
          },
        },
      }) as HTMLButtonElement
      btn.disabled = keepAliveBlocked
      actions.push(btn)
    } else {
      const btn = el('button', {
        class: 'button button--secondary button--small',
        type: 'button',
        text: '启动',
        'data-tip': thresholdBlocked ? '已熔断停机，调高阈值后可开机' : undefined,
        on: {
          click: () => {
            if (!thresholdBlocked) handlers.onPower(account, instance.key, 'start')
          },
        },
      }) as HTMLButtonElement
      btn.disabled = thresholdBlocked
      actions.push(btn)
    }
  }

  if (can(caps, 'ip_rotate')) {
    const rotateBtn = el('button', {
      class: 'button button--secondary button--small',
      type: 'button',
      text: '换 IP',
      'data-tip': transitional
        ? `${instance.status_label}，暂不可换 IP`
        : instance.static_ip
          ? '换新静态 IP 并释放旧地址'
          : '分配并绑定静态 IP',
      on: { click: () => handlers.onRotateIp(account, instance.key) },
    }) as HTMLButtonElement
    rotateBtn.disabled = transitional
    actions.push(rotateBtn)
  }

  if (can(caps, 'scheduled_power')) {
    actions.push(
      el('button', {
        class: 'button button--secondary button--small',
        type: 'button',
        text: hasScheduleConfigured(instance) ? '定时' : '设定时',
        on: { click: () => handlers.onSchedule(account, instance.key) },
      }),
    )
  }

  const meta: string[] = [instance.region]
  if (instance.bundle_id) meta.push(instance.bundle_id)

  let ipNotice: HTMLElement | null = null
  if (can(caps, 'instance_power') && can(caps, 'ip_rotate') && !running && !transitional) {
    const text = instance.static_ip ? '静态 IP 保留，开机不变' : '开机后会分配新的 IPv4'
    ipNotice = el('span', { class: 'instance-hint', 'data-cap': 'power', text })
  }

  return el(
    'div',
    { class: 'instance-row' },
    el(
      'div',
      { class: 'instance-main' },
      el('span', { class: `status-dot ${running ? 'is-on' : 'is-off'}`, 'aria-hidden': 'true' }),
      el('span', { class: 'instance-name', text: instance.name || instance.key }),
      el('span', { class: 'instance-status', text: instance.status_label }),
      el('span', { class: 'instance-meta', text: meta.join(' · ') }),
      addressLine(instance),
      can(caps, 'spot_keep_alive') && instance.spot
        ? el('span', { class: 'strategy-pill strategy-pill--neutral', text: '抢占式' })
        : null,
      instance.static_ip
        ? el('span', {
            class: 'strategy-pill strategy-pill--neutral',
            'data-cap': 'static_ip',
            'data-tip': '停机保留',
            text: '静态 IP',
          })
        : null,
      ipNotice,
    ),
    actions.length > 0 ? el('div', { class: 'instance-actions' }, ...actions) : null,
  )
}

function addressLine(instance: AccountOverview['instances'][number]): HTMLElement {
  const addresses = [
    { label: 'v4', full: instance.public_ip, masked: instance.public_ip_masked, fixed: false },
    { label: 'v6', full: instance.public_ipv6, masked: instance.public_ipv6_masked, fixed: true },
  ].filter(
    (item): item is { label: string; full: string; masked: string | null; fixed: boolean } =>
      item.full !== null,
  )

  if (addresses.length === 0) {
    return el('span', { class: 'account-address account-address--empty', text: '未分配公网地址' })
  }

  let visible = false
  const buttons = addresses.map((address) =>
    el('button', {
      class: 'account-address__value',
      type: 'button',
      'data-cap': 'address',
      'data-tip': '复制完整 IP',
      'aria-label': `复制完整 IPv${address.label.slice(1)} 地址`,
      on: { click: () => void copyText(address.full, '已复制公网 IP') },
    }),
  )

  const toggleBtn = el('button', {
    class: 'account-address__toggle',
    type: 'button',
    on: {
      click: () => {
        visible = !visible
        paint()
      },
    },
  })

  const paint = (): void => {
    buttons.forEach((node, index) => {
      const address = addresses[index]!
      node.textContent = visible ? address.full : (address.masked ?? address.full)
    })
    const label = visible ? '隐藏完整 IP' : '查看完整 IP'
    toggleBtn.setAttribute('aria-label', label)
    toggleBtn.setAttribute('data-tip', label)
    toggleBtn.replaceChildren(iconSvg(visible ? icons.eyeOff : icons.eye, 13))
  }
  paint()

  return el(
    'span',
    { class: 'account-address' },
    ...buttons,
    addresses.some((address) => address.fixed)
      ? el('span', { class: 'instance-address__tag', text: 'v6 固定' })
      : null,
    toggleBtn,
  )
}

async function copyText(text: string, successMessage: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    toast(successMessage, 'ok')
    return
  } catch {
    // 非安全上下文退回 execCommand
  }
  const area = document.createElement('textarea')
  area.value = text
  area.setAttribute('readonly', '')
  area.style.position = 'fixed'
  area.style.opacity = '0'
  document.body.append(area)
  area.select()
  const ok = document.execCommand('copy')
  area.remove()
  toast(ok ? successMessage : '复制失败', ok ? 'ok' : 'warn')
}

function warnings(account: AccountOverview): HTMLElement | null {
  const quotaErrors = account.quotas.filter((quota) => quota.sample_error)
  const messages: string[] = []
  if (account.last_error) messages.push(account.last_error)
  for (const quota of quotaErrors) {
    if (quota.sample_error && !messages.includes(quota.sample_error)) {
      messages.push(quota.sample_error)
    }
  }
  if (messages.length === 0) return null
  return el(
    'ul',
    { class: 'warning-list' },
    ...messages.map((message) => el('li', { text: message })),
  )
}

function footer(account: AccountOverview, handlers: AccountCardHandlers): HTMLElement {
  const sampled = account.quotas
    .map((quota) => quota.sampled_at)
    .filter((value): value is number => value !== null)
    .sort((a, b) => b - a)[0]
  const hasError = Boolean(account.last_error || account.quotas.some((q) => q.sample_status !== 'ok'))

  const refreshBtn = actionIcon('刷新账号', icons.refresh, () => {
    if (refreshBtn.disabled) return
    refreshBtn.disabled = true
    refreshBtn.classList.add('is-spinning')
    void refreshAccount(account.id).finally(() => {
      refreshBtn.disabled = false
      refreshBtn.classList.remove('is-spinning')
    })
  })

  return el(
    'footer',
    { class: 'account-card__footer' },
    el(
      'span',
      {
        class: hasError ? 'stale' : '',
        'data-tip': account.verified_at ? `凭据校验 ${formatTime(account.verified_at)}` : undefined,
      },
      iconSvg(icons.clock, 14),
      el('span', { text: sampled ? relativeTime(sampled) : '等待首次同步' }),
    ),
    el(
      'div',
      { class: 'control-group' },
      refreshBtn,
      actionIcon('编辑账号', icons.pencil, () => handlers.onEdit(account)),
      actionIcon('删除账号', icons.trash, () => handlers.onDelete(account), 'danger'),
    ),
  )
}

function actionIcon(
  label: string,
  icon: IconNode,
  onClick: () => void,
  tone?: 'danger',
): HTMLButtonElement {
  return iconButton({ label, icon, onClick, tone, size: 16 })
}
