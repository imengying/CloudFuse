/**
 * 账号卡片：**能力驱动渲染的唯一入口**
 * ============================================================================
 * 规则（整个文件只有这一条）：
 *
 * * 判断「要不要渲染某个控件」一律用 `can(caps, 'xxx')`；
 * * 不允许出现任何云厂商 ID 字符串比较。
 *
 * 于是任何厂商不支持的能力，对应的 DOM 根本不会被创建（而不是被 CSS 隐藏）。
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
  onDeleteInstance: (account: AccountOverview, instanceKey: string) => void
  onDelete: (account: AccountOverview) => void
}

const TRANSITIONAL_STATUSES = new Set(['pending', 'starting', 'stopping', 'shutting-down'])

/** 渲染一张账号卡片。 */
export function accountCard(
  account: AccountOverview,
  handlers: AccountCardHandlers,
): HTMLElement {
  const caps = account.capabilities

  return el(
    'article',
    { class: 'card account-card', 'data-provider': account.provider },
    header(account, handlers),
    tagsRow(account),
    can(caps, 'balance_query') ? balanceStrip(account) : null,
    quotaSection(account, handlers),
    warnings(account),
    footer(account, handlers),
  )
}

/**
 * 策略标签行：把「开了哪些自动化」集中在一处。
 * 文案与色阶由后端给出。
 */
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

// ---------------------------------------------------------------------------
// 头部
// ---------------------------------------------------------------------------

function header(account: AccountOverview, handlers: AccountCardHandlers): HTMLElement {
  const caps = account.capabilities
  const statusDot = el('span', {
    class: `status-dot ${account.enabled ? 'is-on' : 'is-off'}`,
    'aria-hidden': 'true',
  })

  const meta = [account.provider_name, caps.period_label]
  const singleQuota = account.quotas.length === 1 ? account.quotas[0] : null
  const refreshBtn = topIcon('刷新', icons.refresh, () => {
    if (refreshBtn.disabled) return
    refreshBtn.disabled = true
    refreshBtn.classList.add('is-spinning')
    void refreshAccount(account.id).finally(() => {
      refreshBtn.disabled = false
      refreshBtn.classList.remove('is-spinning')
    })
  })

  return el(
    'header',
    { class: 'card-head' },
    el(
      'div',
      { class: 'card-title' },
      el('h2', { text: account.name }),
      el(
        'div',
        { class: 'card-meta' },
        statusDot,
        el('span', { text: meta.join(' · ') }),
        account.enabled ? null : el('span', { class: 'badge badge--muted', text: '已停用' }),
      ),
    ),
    el(
      'div',
      { class: 'card-actions' },
      refreshBtn,
      singleQuota
        ? topIcon('配额与阈值', icons.settings, () => handlers.onQuotaEdit(account, singleQuota))
        : null,
      topIcon('编辑', icons.pencil, () => handlers.onEdit(account)),
      topIcon('删除', icons.trash, () => handlers.onDelete(account), 'danger'),
    ),
  )
}

/**
 * 余额条：只有 `balance_query` 为真时才会被调用。
 * 现金 / 信用分放在悬浮提示里，平时不制造视觉噪音。
 */
function balanceStrip(account: AccountOverview): HTMLElement {
  const balance = account.balance
  if (!balance) {
    return el(
      'div',
      { class: 'balance-strip', 'data-cap': 'balance' },
      el('span', { class: 'balance-label', text: '账户余额' }),
      el('strong', { class: 'balance-value', text: '未采样' }),
    )
  }

  const parts: string[] = []
  if (balance.cash_display !== null) parts.push(`现金 ${balance.cash_display}`)
  if (balance.credit_display !== null) parts.push(`信用 ${balance.credit_display}`)
  const tip = parts.length > 0 ? parts.join('\n') : ''

  return el(
    'div',
    { class: 'balance-strip', 'data-cap': 'balance' },
    el('span', { class: 'balance-label', text: '账户余额' }),
    el('strong', {
      class: 'balance-value',
      ...(tip ? { 'data-tip': tip, 'data-cap': 'balance_detail' } : {}),
      text: balance.display,
    }),
  )
}

// ---------------------------------------------------------------------------
// 配额与实例
// ---------------------------------------------------------------------------

function quotaSection(account: AccountOverview, handlers: AccountCardHandlers): HTMLElement {
  const caps = account.capabilities
  const quotas = account.quotas

  if (quotas.length === 0 && account.instances.length === 0) {
    return el(
      'div',
      { class: 'empty-hint' },
      el('p', { text: '尚无采样数据。点击右上角「刷新」开始采集。' }),
    )
  }

  const body = el('div', { class: 'quota-list' })

  if (quotas.length === 0) {
    body.append(el('p', { class: 'field-hint', text: '暂未采到流量用量，以下为已发现的实例：' }))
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

  const bar = el(
    'div',
    {
      class: 'meter',
      role: 'progressbar',
      'aria-label': `${quota.label} 配额占用`,
      'aria-valuemin': '0',
      'aria-valuemax': '100',
      'aria-valuenow': String(Math.round(quota.bar_width)),
    },
    el('div', {
      class: `meter-fill tone-${quota.tone}`,
      style: `width:${quota.bar_width}%`,
    }),
    quota.threshold_tick !== null
      ? el('span', {
          class: 'meter-tick',
          'data-cap': 'threshold_tick',
          'data-tip': `告警阈值 ${quota.threshold_human ?? ''}`,
          style: `left:${quota.threshold_tick}%`,
        })
      : null,
  )

  const headline = el(
    'div',
    { class: 'quota-value' },
    el('strong', { text: quota.used_human }),
    quota.quota_human ? el('small', { text: ` / ${quota.quota_human}` }) : null,
  )

  const details = [
    quota.percent_text
      ? el('span', { text: quota.percent_text })
      : el('span', { class: 'text-warn', text: '配额未知（请手动填写）' }),
    quota.threshold_human
      ? el('span', { text: `阈值 ${quota.threshold_human}` })
      : el('span', { class: 'text-muted', text: '未设阈值' }),
    can(caps, 'usage_split_in_out')
      ? el('span', { class: 'text-muted', text: `入 ${quota.in_human} / 出 ${quota.out_human}` })
      : null,
  ].filter((node): node is HTMLElement => node !== null)

  const badges: Node[] = []
  if (quota.sample_status !== 'ok') {
    badges.push(el('span', { class: 'badge badge--warn', text: '数据可能过期' }))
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
      badges.push(el('span', { class: 'badge badge--warn', text: 'DDNS 未选分组' }))
    } else {
      const name = quota.dns?.name ?? quota.dns_record_name ?? ''
      const group = quota.dns?.group_name
      const tipParts: string[] = []
      if (quota.dns?.published_ip) tipParts.push(`已发布：${quota.dns.published_ip}`)
      else if (quota.dns?.desired_state === 'withdrawn') tipParts.push('当前已从 Cloudflare 摘除')
      else tipParts.push('尚未同步到 Cloudflare')
      badges.push(
        el('span', {
          class: 'badge',
          'data-cap': 'dns_record',
          'data-tip': tipParts.join('\n'),
          text: group ? `${group} · ${name}` : name,
        }),
      )
      if (quota.dns?.desired_state === 'withdrawn') {
        badges.push(el('span', { class: 'badge badge--warn', text: 'DNS 已摘除' }))
      }
      if (quota.dns?.last_error) {
        badges.push(
          el('span', {
            class: 'badge badge--danger',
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
    el('div', { class: 'quota-detail' }, ...details),
    badges.length > 0 ? el('div', { class: 'badge-row' }, ...badges) : null,
    quota.sample_error ? el('p', { class: 'quota-error', text: quota.sample_error }) : null,
    el(
      'div',
      { class: 'quota-actions' },
      el('button', {
        class: 'button button--ghost button--small',
        type: 'button',
        text: '历史',
        on: {
          click: () =>
            openHistory({ accountId: account.id, scope: quota.scope, subject: quota.subject }),
          pointerenter: () => preloadHistoryChart(),
          focus: () => preloadHistoryChart(),
        },
      }),
      el('button', {
        class: 'button button--ghost button--small',
        type: 'button',
        text: '阈值',
        on: { click: () => handlers.onQuotaEdit(account, quota) },
      }),
    ),
  )
}

// ---------------------------------------------------------------------------
// 实例行（能力驱动）
// ---------------------------------------------------------------------------

function isInstanceThresholdBlocked(
  account: AccountOverview,
  instanceKey: string,
): boolean {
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

  // 电源操作：仅 instance_power
  if (can(caps, 'instance_power')) {
    if (transitional) {
      const btn = el('button', {
        class: 'button button--small',
        type: 'button',
        text: instance.status_label,
      }) as HTMLButtonElement
      btn.disabled = true
      actions.push(btn)
    } else if (running) {
      let armed = false
      let timer: number | null = null
      const btn = el('button', {
        class: 'button button--small',
        type: 'button',
        text: '停止',
        'data-tip': keepAliveBlocked
          ? '已开启保活，请先在定时设置中关闭保活再手动停机'
          : undefined,
        on: {
          click: () => {
            if (keepAliveBlocked) return
            if (!armed) {
              armed = true
              btn.textContent = '确认停止'
              btn.classList.add('button--danger')
              timer = window.setTimeout(() => {
                armed = false
                btn.textContent = '停止'
                btn.classList.remove('button--danger')
                timer = null
              }, 4000)
              return
            }
            if (timer !== null) window.clearTimeout(timer)
            armed = false
            btn.textContent = '停止'
            btn.classList.remove('button--danger')
            handlers.onPower(account, instance.key, 'stop')
          },
        },
      }) as HTMLButtonElement
      btn.disabled = keepAliveBlocked
      actions.push(btn)
    } else {
      const btn = el('button', {
        class: 'button button--small',
        type: 'button',
        text: '启动',
        'data-tip': thresholdBlocked
          ? '本账期已触发超限停机熔断，调高阈值后方可开机'
          : undefined,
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

  // 换 IP：仅 ip_rotate
  if (can(caps, 'ip_rotate')) {
    const rotateBtn = el('button', {
      class: 'button button--ghost button--small',
      type: 'button',
      text: '换 IP',
      'data-tip': transitional
        ? `实例当前「${instance.status_label}」，暂不可换 IP`
        : instance.static_ip
          ? '分配新的静态 IP 并释放旧地址'
          : '为这台实例分配并绑定一个静态 IP',
      on: { click: () => handlers.onRotateIp(account, instance.key) },
    }) as HTMLButtonElement
    rotateBtn.disabled = transitional
    actions.push(rotateBtn)
  }

  // 定时：仅 scheduled_power
  if (can(caps, 'scheduled_power')) {
    actions.push(
      el('button', {
        class: 'button button--ghost button--small',
        type: 'button',
        text: hasScheduleConfigured(instance) ? '定时' : '设定时',
        on: { click: () => handlers.onSchedule(account, instance.key) },
      }),
    )
  }

  // 删除实例：仅 instance_delete，危险样式 + 弹窗内二次输入实例名确认
  if (can(caps, 'instance_delete')) {
    const delBtn = el('button', {
      class: 'button button--ghost button--small button--danger',
      type: 'button',
      text: '删除',
      'data-tip': '删除实例并释放关联的静态 IP（不可撤销）',
      on: { click: () => handlers.onDeleteInstance(account, instance.key) },
    }) as HTMLButtonElement
    delBtn.disabled = transitional
    actions.push(delBtn)
  }

  const meta: string[] = [instance.region]
  if (instance.bundle_id) meta.push(instance.bundle_id)

  // 仅带动态/静态公网 IPv4 切换模型（ip_rotate）的厂商在停机后才释放动态 IPv4
  let ipNotice: HTMLElement | null = null
  if (can(caps, 'instance_power') && can(caps, 'ip_rotate') && !running && !transitional) {
    const text = instance.static_ip
      ? '已停机，静态 IP 保留，开机后地址不变'
      : instance.public_ip
        ? '开机后会分配新的 IPv4（IPv6 不变）'
        : '已停机，开机后分配新的 IPv4'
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
        ? el('span', { class: 'badge badge--muted', text: '抢占式' })
        : null,
      instance.static_ip
        ? el('span', {
            class: 'badge badge--muted',
            'data-cap': 'static_ip',
            'data-tip': '静态 IP：停机期间保留，开机后地址不变',
            text: '静态 IP',
          })
        : null,
      ipNotice,
    ),
    actions.length > 0 ? el('div', { class: 'instance-actions' }, ...actions) : null,
  )
}

/**
 * 公网地址行：默认显示遮罩后的地址，点眼睛展开，点地址复制完整值。
 */
function addressLine(instance: AccountOverview['instances'][number]): HTMLElement | null {
  const addresses = [
    { label: 'v4', full: instance.public_ip, masked: instance.public_ip_masked, fixed: false },
    { label: 'v6', full: instance.public_ipv6, masked: instance.public_ipv6_masked, fixed: true },
  ].filter(
    (item): item is { label: string; full: string; masked: string | null; fixed: boolean } =>
      item.full !== null,
  )

  if (addresses.length === 0) {
    return el('span', { class: 'instance-address instance-address--empty', text: '未分配公网地址' })
  }

  let visible = false
  const buttons = addresses.map((address) =>
    el('button', {
      class: 'instance-address__value',
      type: 'button',
      'data-cap': 'address',
      'data-tip': '点击复制完整地址',
      'aria-label': `复制完整 IPv${address.label.slice(1)} 地址`,
      on: { click: () => void copyText(address.full, '已复制公网 IP') },
    }),
  )

  const toggleBtn = el('button', {
    class: 'instance-address__toggle',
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
    { class: 'instance-address' },
    ...buttons,
    addresses.some((address) => address.fixed)
      ? el('span', { class: 'instance-address__tag', text: 'v6 固定' })
      : null,
    toggleBtn,
  )
}

/** 复制文本；失败时给出可执行的提示。 */
async function copyText(text: string, successMessage: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    toast(successMessage, 'ok')
    return
  } catch {
    // 非安全上下文（http）或权限被拒时退回 execCommand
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
  toast(ok ? successMessage : '复制失败，请手动选中', ok ? 'ok' : 'warn')
}

// ---------------------------------------------------------------------------
// 警告与页脚
// ---------------------------------------------------------------------------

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
  const singleQuota = account.quotas.length === 1 ? account.quotas[0] : null

  return el(
    'footer',
    { class: 'card-foot' },
    el('span', { text: sampled ? `采样于 ${relativeTime(sampled)}` : '尚未采样' }),
    account.verified_at
      ? el('span', { class: 'text-muted', text: `凭据校验 ${formatTime(account.verified_at)}` })
      : null,
    el('span', { class: 'spacer' }),
    singleQuota
      ? el('button', {
          class: 'button button--ghost button--small',
          type: 'button',
          text: '管理配额',
          on: { click: () => handlers.onQuotaEdit(account, singleQuota) },
        })
      : null,
  )
}

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

function topIcon(
  label: string,
  icon: IconNode,
  onClick: () => void,
  tone: 'default' | 'danger' = 'default',
): HTMLButtonElement {
  return iconButton({
    label,
    icon,
    onClick,
    tone: tone === 'danger' ? 'danger' : undefined,
    size: 16,
  })
}
