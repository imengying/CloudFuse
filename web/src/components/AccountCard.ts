/**
 * 实例卡片（能力驱动 + 完整对齐 CDT-Monitor 4 段式玻璃卡结构）
 * ============================================================================
 *   ┌ 头部：状态图标 · 名称 / 厂商·地域 / 公网 IP（遮盖+复制） · 状态胶囊 / 余额 / 额度 ┐
 *   ├ 标签：策略胶囊（保活 / 定时 / 抢占式 / 静态 IP / 异常提示）                      ┤
 *   ├ 流量：大号用量 + 历史图标 · 进度条 + 阈值刻度 · 百分比 / 阈值 / 入出向 / DDNS     ┤
 *   └ 底部：最近同步时间 · 设置 / 刷新 / 换 IP（支持时） / 开机·关机                     ┘
 *
 * 规则：判断控件显隐一律用 `can(caps, 'xxx')`，不允许厂商 ID 字符串分支。
 */

import { el, iconButton, iconSvg } from '@/lib/dom'
import type { AccountOverview, InstanceInfo, QuotaInfo } from '@/api/client'
import { formatTime, relativeTime } from '@/api/client'
import { can } from '@/lib/capabilities'
import { icons } from '@/lib/icons'
import { refreshAccount } from '@/lib/actions'
import { openHistory, preloadHistoryChart } from '@/components/HistoryModal'
import { toast } from '@/lib/store'

export interface AccountCardHandlers {
  onEdit: (account: AccountOverview) => void
  onPower: (account: AccountOverview, instanceKey: string, action: 'start' | 'stop') => void
  onRotateIp: (account: AccountOverview, instanceKey: string) => void
}

const TRANSITIONAL_STATUSES = new Set(['pending', 'starting', 'stopping', 'shutting-down'])

function cardTone(account: AccountOverview): { tone: string; label: string } {
  if (!account.enabled) return { tone: 'negative', label: '已停用' }
  const primary = account.instances[0]
  if (!primary || primary.status === 'unknown') {
    return { tone: 'neutral', label: account.verified_at ? '已连接' : '待同步' }
  }
  if (TRANSITIONAL_STATUSES.has(primary.status)) {
    return { tone: 'warning', label: primary.status_label || '变更中' }
  }
  if (primary.status === 'running') {
    return { tone: 'positive', label: '运行中' }
  }
  return { tone: 'negative', label: primary.status_label || '已停止' }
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
    quotaSection(account),
    warnings(account),
    footer(account, handlers),
  )
}

function header(account: AccountOverview): HTMLElement {
  const caps = account.capabilities
  const primary = account.instances[0]
  const primaryQuota = account.quotas[0]
  const { tone, label } = cardTone(account)

  const billing = el('div', { class: 'account-billing' })
  let hasBilling = false
  if (can(caps, 'balance_query')) {
    hasBilling = true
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
  if (primaryQuota?.quota_human) {
    hasBilling = true
    billing.append(
      el(
        'div',
        {},
        el('span', { text: '本月额度' }),
        el('b', { text: primaryQuota.quota_human }),
      ),
    )
  }

  const regionLabel = account.region_name || primary?.region_name || primary?.region || ''

  return el(
    'header',
    { class: 'account-card__header' },
    el(
      'div',
      { class: `status-icon ${tone}`, 'data-tip': account.provider_name },
      iconSvg(icons.server, 20),
    ),
    el(
      'div',
      { class: 'account-title' },
      el('h3', { text: account.name }),
      regionLabel ? el('span', { text: regionLabel }) : null,
      primary ? addressLine(primary) : null,
    ),
    el(
      'div',
      { class: 'account-card__side' },
      el('div', { class: `status-pill ${tone}` }, el('i', {}), el('span', { text: label })),
      hasBilling ? billing : null,
    ),
  )
}

function schedulePill(instance: InstanceInfo): HTMLElement | null {
  const s = instance.schedule
  if (!s) return null
  if (s.mode === 'advanced') {
    const start = s.start_cron?.trim()
    const stop = s.stop_cron?.trim()
    if (start && stop) {
      return el('span', {
        class: 'strategy-pill strategy-pill--neutral',
        'data-tip': `开机 ${start} · 关机 ${stop}`,
        text: 'Cron 启停',
      })
    }
    if (start) {
      return el('span', {
        class: 'strategy-pill strategy-pill--neutral',
        'data-tip': `开机 ${start}`,
        text: 'Cron 开机',
      })
    }
    if (stop) {
      return el('span', {
        class: 'strategy-pill strategy-pill--neutral',
        'data-tip': `关机 ${stop}`,
        text: 'Cron 关机',
      })
    }
    return null
  }
  const start = s.start_time?.trim()
  const stop = s.stop_time?.trim()
  if (start && stop) {
    return el('span', {
      class: 'strategy-pill strategy-pill--neutral',
      'data-tip': `每日 ${start} 开机 · ${stop} 关机`,
      text: `定时 ${start}-${stop}`,
    })
  }
  if (start) {
    return el('span', {
      class: 'strategy-pill strategy-pill--neutral',
      'data-tip': `每日 ${start} 开机`,
      text: `定时开 ${start}`,
    })
  }
  if (stop) {
    return el('span', {
      class: 'strategy-pill strategy-pill--neutral',
      'data-tip': `每日 ${stop} 关机`,
      text: `定时关 ${stop}`,
    })
  }
  return null
}

function tagsRow(account: AccountOverview): HTMLElement | null {
  const caps = account.capabilities
  const primary = account.instances[0]
  const pills: HTMLElement[] = (account.tags ?? []).map((tag) =>
    el('span', {
      class: `strategy-pill strategy-pill--${tag.tone}`,
      'data-tip': tag.tip || null,
      text: tag.text,
    }),
  )

  if (primary) {
    if (can(caps, 'scheduled_power')) {
      const sched = schedulePill(primary)
      if (sched) pills.push(sched)
    }
    if (can(caps, 'spot_keep_alive') && primary.spot) {
      pills.push(el('span', { class: 'strategy-pill strategy-pill--neutral', text: '抢占式' }))
    }
    if (primary.static_ip) {
      pills.push(
        el('span', {
          class: 'strategy-pill strategy-pill--neutral',
          'data-cap': 'static_ip',
          'data-tip': '停机保留',
          text: '静态 IP',
        }),
      )
    }
    if (can(caps, 'instance_power') && can(caps, 'ip_rotate') && primary.status === 'stopped' && (primary.static_ip || primary.public_ip)) {
      pills.push(
        el('span', {
          class: 'strategy-pill strategy-pill--warn',
          'data-cap': 'power',
          text: primary.static_ip ? '静态 IP 保留，开机不变' : '开机后会分配新的 IPv4',
        }),
      )
    }
  }

  if (pills.length === 0) return null
  return el('div', { class: 'account-tags', 'data-cap': 'tags' }, ...pills)
}

function quotaSection(account: AccountOverview): HTMLElement {
  const quotas = account.quotas
  if (quotas.length === 0) {
    return el('div', { class: 'empty-hint' }, el('p', { text: '等待流量同步' }))
  }
  const showPoolHead = quotas.length > 1
  return el(
    'section',
    { class: 'quota-section' },
    el(
      'div',
      { class: 'quota-list' },
      ...quotas.map((quota) => quotaRow(account, quota, showPoolHead)),
      account.monitored_pool
        ? el('small', {
            class: 'text-muted',
            text: account.monitored_pool,
            'data-tip': '只统计当前接入的实例，阈值按单台计算。实际费用以云账单为准。',
          })
        : null,
    ),
  )
}

function quotaRow(
  account: AccountOverview,
  quota: QuotaInfo,
  showPoolHead: boolean,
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
    iconSvg(icons.chart, 17),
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
    historyBtn,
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
        text: {
          idle: '已超限',
          requested: '已超限 · 等待停机确认',
          confirmed: '已超限 · 已停机',
          failed: '已超限 · 停机失败',
        }[quota.stop_state],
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
    { class: showPoolHead ? 'quota-row quota-row--pooled' : 'quota-row' },
    showPoolHead
      ? el(
          'div',
          { class: 'quota-head' },
          el('span', { class: 'quota-label', text: quota.label }),
          el('span', { class: 'quota-period', text: quota.period }),
        )
      : null,
    headline,
    bar,
    el('div', { class: 'progress-meta' }, ...details),
    badges.length > 0 ? el('div', { class: 'badge-row' }, ...badges) : null,
  )
}

function isInstanceThresholdBlocked(account: AccountOverview, instanceKey: string): boolean {
  if (account.capabilities.quota_scope === 'instance') {
    return account.quotas.some((q) => q.subject === instanceKey && q.threshold_blocked)
  }
  return account.quotas.some((q) => q.threshold_blocked)
}

function addressLine(instance: InstanceInfo): HTMLElement | null {
  const addresses = [
    { label: 'v4', full: instance.public_ip, masked: instance.public_ip_masked, fixed: false },
    { label: 'v6', full: instance.public_ipv6, masked: instance.public_ipv6_masked, fixed: true },
  ].filter(
    (item): item is { label: string; full: string; masked: string | null; fixed: boolean } =>
      item.full !== null,
  )

  if (addresses.length === 0) {
    if (instance.status === 'unknown') return null
    return el('div', { class: 'account-address account-address--empty', text: '未分配公网地址' })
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
    'div',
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
    if (quota.sample_error && !messages.some((message) => message.includes(quota.sample_error!))) {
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
  const caps = account.capabilities
  const primary = account.instances[0]
  const hasError = Boolean(
    account.last_error || account.quotas.some((q) => q.sample_status !== 'ok'),
  )

  const controls = el('div', { class: 'control-group' })

  controls.append(
    iconButton({
      label: '实例设置',
      icon: icons.settings,
      size: 16,
      onClick: () => handlers.onEdit(account),
    }),
  )

  const refreshBtn = iconButton({
    label: '刷新实例',
    icon: icons.refresh,
    size: 16,
    onClick: () => {
      if (refreshBtn.disabled) return
      refreshBtn.disabled = true
      refreshBtn.classList.add('is-spinning')
      void refreshAccount(account.id).finally(() => {
        refreshBtn.disabled = false
        refreshBtn.classList.remove('is-spinning')
      })
    },
  })
  controls.append(refreshBtn)

  if (primary) {
    const running = primary.status === 'running'
    const transitional = TRANSITIONAL_STATUSES.has(primary.status)
    const thresholdBlocked = isInstanceThresholdBlocked(account, primary.key)
    const keepAliveBlocked = running && can(caps, 'spot_keep_alive') && Boolean(primary.keep_alive)

    if (can(caps, 'ip_rotate') && !primary.static_ip && primary.public_ip && primary.status === 'running') {
      const rotateBtn = el('button', {
        class: 'button button--secondary button--small',
        type: 'button',
        text: '换 IP',
        'data-action': 'rotate-ip',
        'data-tip': transitional
          ? `${primary.status_label}，暂不可换 IP`
          : thresholdBlocked
            ? '已熔断停机，调高阈值后可换 IP'
            : '停机并重启以更换动态公网 IPv4（IPv6 不变）',
        on: {
          click: () => {
            if (!transitional && !thresholdBlocked) handlers.onRotateIp(account, primary.key)
          },
        },
      }) as HTMLButtonElement
      rotateBtn.disabled = transitional || thresholdBlocked
      controls.append(rotateBtn)
    }

    if (can(caps, 'instance_power')) {
      if (transitional) {
        const btn = iconButton({
          label: primary.status_label || '变更中',
          icon: icons.power,
          size: 16,
          onClick: () => {},
        })
        btn.disabled = true
        controls.append(btn)
      } else if (running) {
        let armed = false
        let timer: number | null = null
        const stopBtn = el(
          'button',
          {
            class: 'icon-button icon-button--danger',
            type: 'button',
            'aria-label': keepAliveBlocked ? '保活开启中，需先关闭保活' : '停止',
            'data-tip': keepAliveBlocked ? '保活开启中，需先关闭保活' : '停止',
            'data-action': 'stop',
            on: {
              click: () => {
                if (keepAliveBlocked) return
                if (!armed) {
                  armed = true
                  stopBtn.setAttribute('data-tip', '再次点击确认停止')
                  stopBtn.classList.add('is-armed')
                  toast('再次点击确认停止实例', 'warn')
                  timer = window.setTimeout(() => {
                    armed = false
                    stopBtn.setAttribute('data-tip', '停止')
                    stopBtn.classList.remove('is-armed')
                    timer = null
                  }, 4000)
                  return
                }
                if (timer !== null) window.clearTimeout(timer)
                armed = false
                stopBtn.setAttribute('data-tip', '停止')
                stopBtn.classList.remove('is-armed')
                handlers.onPower(account, primary.key, 'stop')
              },
            },
          },
          iconSvg(icons.power, 16),
        ) as HTMLButtonElement
        stopBtn.disabled = keepAliveBlocked
        controls.append(stopBtn)
      } else {
        const startBtn = el(
          'button',
          {
            class: 'icon-button icon-button--positive',
            type: 'button',
            'aria-label': thresholdBlocked ? '已熔断停机，调高阈值后可开机' : '启动',
            'data-tip': thresholdBlocked ? '已熔断停机，调高阈值后可开机' : '启动',
            'data-action': 'start',
            on: {
              click: () => {
                if (!thresholdBlocked) handlers.onPower(account, primary.key, 'start')
              },
            },
          },
          iconSvg(icons.play, 16),
        ) as HTMLButtonElement
        startBtn.disabled = thresholdBlocked
        controls.append(startBtn)
      }
    }
  }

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
      el('span', { 'data-role': 'updated-at', text: accountCardUpdatedText(account) }),
    ),
    controls,
  )
}

/** 卡片左下角相对时间文案（刷新时可原地更新而不重建节点）。 */
export function accountCardUpdatedText(account: AccountOverview): string {
  const sampled = account.quotas
    .map((quota) => quota.sampled_at)
    .filter((value): value is number => value !== null)
    .sort((a, b) => b - a)[0]
  return sampled ? relativeTime(sampled) : '等待首次同步'
}

/** 卡片渲染内容签名：忽略纯时间戳抖动，仅当可见字段变化时才更新 DOM。 */
export function accountCardSignature(account: AccountOverview): string {
  return JSON.stringify({
    name: account.name,
    provider: account.provider,
    region_name: account.region_name,
    enabled: account.enabled,
    last_error: account.last_error,
    config_version: account.config_version,
    balance: account.balance,
    monitored_pool: account.monitored_pool,
    instances: account.instances,
    tags: account.tags,
    quotas: account.quotas.map(({ sampled_at: _sampledAt, ...rest }) => rest),
  })
}
