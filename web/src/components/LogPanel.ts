/**
 * 操作日志
 * ============================================================================
 * 展示 `event_logs`，支持按类型与关键字筛选、刷新以及按当前筛选条件二次确认清空。
 */

import { api, formatTime, type EventLog } from '@/api/client'
import { el } from '@/lib/dom'
import { reportError } from '@/lib/actions'
import { toast } from '@/lib/store'
import { ghostButton, openModal, selectInput, textInput } from '@/components/Modal'

const KIND_LABELS: Record<string, string> = {
  threshold_fired: '阈值触发',
  threshold_action: '自动化动作',
  threshold_cleared: '阈值解除',
  scheduled_power: '定时开关机',
  schedule_start_blocked: '开机已阻止',
  spot_keep_alive: '抢占式保活',
  manual_power: '手动开关机',
  manual_rotate_ip: '手动换 IP',
  manual_delete_instance: '删除实例',
  collect_failed: '采集失败',
  collection_stalled: '采集停滞',
  alert_sent: '告警送达',
  daily_report: '每日推送',
  dns_publish: 'DNS 发布',
  dns_withdraw: 'DNS 摘除',
}

export function openLogs(): void {
  const kindSelect = selectInput(
    [
      { value: '', label: '全部类型' },
      ...Object.entries(KIND_LABELS).map(([value, label]) => ({ value, label })),
    ],
    '',
  )
  const keywordInput = textInput('', { placeholder: '搜索账号 / 实例 / 详情…' })
  const listHost = el('div', { class: 'log-list' }, el('p', { class: 'empty-hint', text: '加载中…' }))

  const toolbar = el(
    'div',
    { class: 'log-toolbar' },
    kindSelect,
    keywordInput,
    ghostButton('刷新', () => void reload()),
  )
  const body = el('div', { class: 'log-panel' }, toolbar, listHost)

  let clearArmed = false
  let clearTimer: number | null = null
  let searchTimer: number | null = null

  const clearButton = ghostButton('清空日志', () => void handleClear())
  const footer = el(
    'div',
    { class: 'modal-actions' },
    clearButton,
    el('span', { class: 'spacer' }),
    ghostButton('关闭', () => modal.close()),
  )

  const modal = openModal('操作日志', body, footer, {
    onClose: () => {
      if (clearTimer !== null) window.clearTimeout(clearTimer)
      if (searchTimer !== null) window.clearTimeout(searchTimer)
    },
  })

  function buildFilterQuery(withLimit: boolean): string {
    const params = new URLSearchParams()
    if (withLimit) params.set('limit', '200')
    if (kindSelect.value) params.set('kind', kindSelect.value)
    const kw = keywordInput.value.trim()
    if (kw) params.set('keyword', kw)
    const str = params.toString()
    return str ? `?${str}` : ''
  }

  function resetClearArm(): void {
    clearArmed = false
    clearButton.textContent = '清空日志'
    clearButton.classList.remove('button--danger')
    if (clearTimer !== null) {
      window.clearTimeout(clearTimer)
      clearTimer = null
    }
  }

  async function reload(): Promise<void> {
    try {
      const { events } = await api.events(buildFilterQuery(true))
      listHost.replaceChildren(
        ...(events.length === 0
          ? [el('p', { class: 'empty-hint', text: '暂无匹配记录' })]
          : events.map(logRow)),
      )
    } catch (error) {
      reportError(error, '读取日志失败')
      listHost.replaceChildren(el('p', { class: 'text-danger', text: '读取失败' }))
    }
  }

  async function handleClear(): Promise<void> {
    if (!clearArmed) {
      clearArmed = true
      const filtered = Boolean(kindSelect.value || keywordInput.value.trim())
      clearButton.textContent = filtered ? '确认清空筛选结果' : '确认清空全部日志'
      clearButton.classList.add('button--danger')
      clearTimer = window.setTimeout(resetClearArm, 4000)
      return
    }
    resetClearArm()
    try {
      const { removed } = await api.clearEvents(buildFilterQuery(false))
      toast(removed > 0 ? `已清空 ${removed} 条日志` : '没有可清空的日志', 'ok')
      await reload()
    } catch (error) {
      reportError(error, '清空失败')
    }
  }

  kindSelect.addEventListener('change', () => {
    resetClearArm()
    void reload()
  })
  keywordInput.addEventListener('input', () => {
    resetClearArm()
    if (searchTimer !== null) window.clearTimeout(searchTimer)
    searchTimer = window.setTimeout(() => {
      searchTimer = null
      void reload()
    }, 300)
  })

  void reload()
}

function logRow(log: EventLog): HTMLElement {
  const label = KIND_LABELS[log.kind] ?? log.kind
  const tone =
    log.kind === 'collect_failed' || log.kind === 'collection_stalled'
      ? 'danger'
      : log.kind.startsWith('threshold') || log.kind === 'schedule_start_blocked'
        ? 'warn'
        : 'muted'
  return el(
    'div',
    { class: 'log-row' },
    el('span', { class: `badge badge--${tone}`, text: label }),
    el('span', { class: 'log-time', text: formatTime(log.created_at) }),
    el('span', { class: 'log-account', text: log.account_name ?? '系统' }),
    el('span', { class: 'log-detail', text: log.detail || log.subject }),
  )
}
