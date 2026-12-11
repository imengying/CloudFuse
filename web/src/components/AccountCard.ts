/**
 * 账号卡片：**能力驱动渲染的唯一入口**
 * ============================================================================
 * 规则（整个文件只有这一条）：
 *
 * * 判断「要不要渲染某个控件」一律用 `can(caps, 'xxx')`；
 * * 不允许出现 `provider === 'aws_lightsail'` 之类的厂商判断。
 *
 * 于是 AWS 卡片天然不会出现：余额、开/停机、定时开关机、保活、
 * 阈值自动停机选项 —— 因为这些能力的布尔值就是 false，
 * 对应的 DOM 根本不会被创建（而不是被 CSS 隐藏）。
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
  onQuotas: (account: AccountOverview) => void
  onDelete: (account: AccountOverview) => void
}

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
    // 余额：仅支持余额查询的厂商
    can(caps, 'balance_query') ? balanceStrip(account) : null,
    quotaSection(account, handlers),
    warnings(account),
    footer(account, handlers),
  )
}

/**
 * 策略标签行。
 *
 * 把「开了哪些自动化」集中在一处：分散在配额行里的徽标看不出全局，
 * 用户想知道「这台到底有没有开保活」得挨个找。文案与色阶由后端给出。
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
      topIcon('刷新', icons.refresh, () => void refreshAccount(account.id)),
      // 配额查询：仅 quota_query 的厂商
      can(caps, 'quota_query')
        ? topIcon('配额', icons.chart, () => handlers.onQuotas(account))
        : null,
      // 仅 scheduled_power 的厂商显示「DNS 同步」入口（DNS 是唯一熔断手段）
      can(caps, 'dns_linkage')
        ? topIcon('设置', icons.settings, () => handlers.onQuotaEdit(account, account.quotas[0]))
        : null,
      topIcon('编辑', icons.pencil, () => handlers.onEdit(account)),
      topIcon('删除', icons.trash, () => handlers.onDelete(account), 'danger'),
    ),
  )
}

/**
 * 余额条：只有 `balance_query` 为真时才会被调用。
 *
 * 现金 / 信用分放在悬浮提示里而不是直接铺在卡片上 —— 它们只在
 * 「余额够不够」的判断出问题时才需要看，平时是噪音。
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

  // 只列出确实有值的分项：接口不一定同时返回现金和信用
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
// 配额
// ---------------------------------------------------------------------------

function quotaSection(account: AccountOverview, handlers: AccountCardHandlers): HTMLElement {
  const caps = account.capabilities
  const quotas = account.quotas

  if (quotas.length === 0) {
    return el(
      'div',
      { class: 'empty-hint' },
      el('p', { text: '尚无采样数据。点击右上角「刷新」开始采集。' }),
    )
  }

  const body = el('div', { class: 'quota-list' })

  for (const quota of quotas) {
    body.append(quotaRow(account, quota, handlers))
  }

  // 实例明细：只要有实例就渲染。
  // 配额粒度决定的是「进度条挂在哪」，不是「要不要显示实例」——
  // 阿里云是账号级配额但同样绑定了 1 台 ECS，需要它的启停与状态。
  if (account.instances.length > 0) {
    const list = el('div', { class: 'instance-list' })
    for (const instance of account.instances) {
      list.append(instanceRow(account, instance, handlers))
    }
    body.append(list)
  }

  // 区域套餐池旁注。
  // 光帆按 (区域, 套餐) 聚合计费：同区域同套餐的实例共享一个额度池，
  // 池用超就产生超额费，**哪怕每台单看都没超**。
  // 这不是第二条配额 UI，只是实例条下方的一行提示。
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

  // 色阶、宽度、百分比、刻度位置全部由后端算好：
  // 前端只负责把它们塞进 DOM，不做任何数值判断或单位换算。
  const bar = el(
    'div',
    { class: 'meter', role: 'progressbar', 'aria-label': `${quota.label} 配额占用` },
    el('div', {
      class: `meter-fill tone-${quota.tone}`,
      style: `width:${quota.bar_width}%`,
    }),
    // 阈值刻度：让用户一眼看到「告警线在哪」，而不是只看当前占用
    quota.threshold_tick !== null
      ? el('span', {
          class: 'meter-tick',
          'data-cap': 'threshold_tick',
          'data-tip': `告警阈值 ${quota.threshold_human ?? ''}`,
          style: `left:${quota.threshold_tick}%`,
        })
      : null,
  )

  // 大号数字：已用 / 额度，与 CDT 的流量块一致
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
    // 入/出向拆分：仅 usage_split_in_out 的厂商
    can(caps, 'usage_split_in_out')
      ? el('span', { class: 'text-muted', text: `入 ${quota.in_human} / 出 ${quota.out_human}` })
      : null,
  ].filter((node): node is HTMLElement => node !== null)

  const badges: Node[] = []
  if (quota.sample_status !== 'ok') {
    badges.push(el('span', { class: 'badge badge--warn', text: '数据可能过期' }))
  }
  if (quota.threshold_fired) {
    // 「已超限」用胶囊而不是描边徽标：它是卡片上最需要被看见的状态
    badges.push(
      el('span', {
        class: 'strategy-pill strategy-pill--danger',
        'data-cap': 'threshold_fired',
        text: '已超限',
      }),
    )
  }
  if (quota.dns_enabled) {
    // 开了但没选分组 = 还不会发布，别用「DNS xxx」让人以为已经生效
    if (!quota.dns_group_id) {
      badges.push(el('span', { class: 'badge badge--warn', text: 'DDNS 未选分组' }))
    } else {
      const name = quota.dns?.name ?? quota.dns_record_name ?? ''
      const group = quota.dns?.group_name
      badges.push(
        el('span', {
          class: 'badge',
          'data-cap': 'dns_record',
          text: group ? `${group} · ${name}` : name,
        }),
      )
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
        text: '历史',
        on: {
          click: () => openHistory({ accountId: account.id, scope: quota.scope, subject: quota.subject }),
          // 悬停即开始下载图表模块：点下去时通常已就绪
          pointerenter: () => preloadHistoryChart(),
          focus: () => preloadHistoryChart(),
        },
      }),
      el('button', {
        class: 'button button--ghost button--small',
        text: '阈值',
        on: { click: () => handlers.onQuotaEdit(account, quota) },
      }),
    ),
  )
}

// ---------------------------------------------------------------------------
// 实例行（能力驱动）
// ---------------------------------------------------------------------------

function instanceRow(
  account: AccountOverview,
  instance: AccountOverview['instances'][number],
  handlers: AccountCardHandlers,
): HTMLElement {
  const caps = account.capabilities
  const running = instance.status === 'running'
  const actions: Node[] = []

  // 电源操作：仅 instance_power
  if (can(caps, 'instance_power')) {
    actions.push(
      el('button', {
        class: 'button button--small',
        text: running ? '停止' : '启动',
        on: {
          click: () => handlers.onPower(account, instance.key, running ? 'stop' : 'start'),
        },
      }),
    )
  }
  // 换 IP：仅 ip_rotate。放在电源按钮之后 —— 它是「保持运行但换地址」，
  // 比开关机更重的操作。
  if (can(caps, 'ip_rotate')) {
    actions.push(
      el('button', {
        class: 'button button--ghost button--small',
        text: '换 IP',
        'data-tip': instance.static_ip
          ? '分配新的静态 IP 并释放旧地址'
          : '为这台实例分配并绑定一个静态 IP',
        on: { click: () => handlers.onRotateIp(account, instance.key) },
      }),
    )
  }
  // 定时：仅 scheduled_power
  if (can(caps, 'scheduled_power')) {
    actions.push(
      el('button', {
        class: 'button button--ghost button--small',
        text: instance.schedule?.start_cron || instance.schedule?.stop_cron ? '定时' : '设定时',
        on: { click: () => handlers.onSchedule(account, instance.key) },
      }),
    )
  }

  // 删除实例：放在最后且用危险样式 —— 它不可撤销。
  // 必须确认实例当前是「已停机」才允许删除：运行中删除等于直接丢数据，
  // 而 AWS 本身也建议先停机。
  if (can(caps, 'instance_delete')) {
    actions.push(
      el('button', {
        class: 'button button--ghost button--small button--danger',
        text: '删除',
        'data-tip': '删除实例并释放关联的静态 IP（不可撤销）',
        on: { click: () => handlers.onDeleteInstance(account, instance.key) },
      }),
    )
  }

  const meta: string[] = [instance.region]
  if (instance.bundle_id) meta.push(instance.bundle_id)

  // 停机且支持电源操作：告诉用户开机后 IP 会不会变。
  //
  // 光帆停机后公网 IPv4 会被释放，开机重新分配 —— 这是个反直觉的点：
  // 用户如果拿旧 IP 写了白名单或 DNS，开机后就失效了。**但静态 IP 例外**，
  // 它在停机期间保留。所以这里必须按 static_ip 分开说，否则对静态 IP 用户
  // 是错误信息（他们会以为白名单失效了）。
  let ipNotice: HTMLElement | null = null
  if (can(caps, 'instance_power') && !running) {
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
      // 抢占式标记：仅 spot_keep_alive 的厂商
      can(caps, 'spot_keep_alive') && instance.spot
        ? el('span', { class: 'badge badge--muted', text: '抢占式' })
        : null,
      // 静态 IP 标记：只有它开机后地址不变，DDNS 也不必重新同步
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
 * 公网地址行。
 *
 * 默认显示**遮罩后**的地址（运维截图、共享屏幕时不该露出完整 IP），
 * 点眼睛才展开；点地址本身直接复制完整值。
 *
 * 遮罩文本由后端下发（`public_ip_masked`），前端只负责切换显示，
 * 不做字符串截取。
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
      'aria-label': `复制完整 IPv${address.label.slice(1)} 地址`,
      on: { click: () => void copyText(address.full, '已复制公网 IP') },
    }),
  )

  const toggle = el('button', {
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
    toggle.setAttribute('aria-label', label)
    toggle.replaceChildren(...[]) // 图标在下面统一插入，先清空再补
    toggle.append(iconSvg(visible ? icons.eyeOff : icons.eye, 13))
  }
  paint()

  return el(
    'span',
    { class: 'instance-address' },
    ...buttons,
    addresses.some((address) => address.fixed)
      ? el('span', { class: 'instance-address__tag', text: 'v6 固定' })
      : null,
    toggle,
  )
}

/** 复制文本；失败时给出可执行的提示，而不是静默什么都不发生。 */
async function copyText(text: string, successMessage: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    toast(successMessage, 'ok')
    return
  } catch {
    // 非安全上下文（http）或权限被拒时 clipboard 不可用，退回旧接口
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
  return el(
    'footer',
    { class: 'card-foot' },
    el('span', { text: sampled ? `采样于 ${relativeTime(sampled)}` : '尚未采样' }),
    account.verified_at
      ? el('span', { class: 'text-muted', text: `凭据校验 ${formatTime(account.verified_at)}` })
      : null,
    el('span', { class: 'spacer' }),
    el('button', {
      class: 'button button--ghost button--small',
      text: '管理配额',
      on: { click: () => handlers.onQuotaEdit(account, account.quotas[0]) },
    }),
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
