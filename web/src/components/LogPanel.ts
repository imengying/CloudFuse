/**
 * 操作日志
 * ============================================================================
 * 直接展示 `event_logs`。`kind` 用徽标区分：阈值触发 / 动作 / 采集失败 / 定时。
 */

import { api, formatTime, type EventLog } from '@/api/client'
import { el } from '@/lib/dom'
import { reportError } from '@/lib/actions'
import { openModal, ghostButton } from '@/components/Modal'

const KIND_LABELS: Record<string, string> = {
  threshold_fired: '阈值触发',
  threshold_action: '自动化动作',
  threshold_cleared: '阈值解除',
  scheduled_power: '定时开关机',
  manual_power: '手动操作',
  collect_failed: '采集失败',
  alert_sent: '告警送达',
  dns_publish: 'DNS 发布',
  dns_withdraw: 'DNS 摘除',
}

export function openLogs(): void {
  const body = el('div', { class: 'log-panel' }, el('p', { class: 'empty-hint', text: '加载中…' }))
  const footer = el(
    'div',
    { class: 'modal-actions' },
    ghostButton('清空日志', () => void clear()),
    el('span', { class: 'spacer' }),
    ghostButton('关闭', () => modal.close()),
  )
  const modal = openModal('操作日志', body, footer)
  void reload()

  async function reload(): Promise<void> {
    try {
      const { events } = await api.events('?limit=200')
      body.replaceChildren(...(events.length === 0 ? [el('p', { class: 'empty-hint', text: '暂无记录' })] : events.map(logRow)))
    } catch (error) {
      reportError(error, '读取日志失败')
      body.replaceChildren(el('p', { class: 'text-danger', text: '读取失败' }))
    }
  }

  async function clear(): Promise<void> {
    try {
      await api.clearEvents()
      await reload()
    } catch (error) {
      reportError(error, '清空失败')
    }
  }
}

function logRow(log: EventLog): HTMLElement {
  const label = KIND_LABELS[log.kind] ?? log.kind
  const tone =
    log.kind === 'collect_failed'
      ? 'danger'
      : log.kind.startsWith('threshold')
        ? 'warn'
        : 'muted'
  return el(
    'div',
    { class: 'log-row' },
    el('span', { class: `badge badge--${tone}`, text: label }),
    el('span', { class: 'log-time', text: formatTime(log.created_at) }),
    el('span', { class: 'log-account', text: log.account_name ?? '—' }),
    el('span', { class: 'log-detail', text: log.detail || log.subject }),
  )
}
