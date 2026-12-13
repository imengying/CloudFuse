/**
 * 定时开关机编辑器（仅 scheduled_power 的厂商会打开它）
 * ============================================================================
 * 组件本身只按能力矩阵展示字段，后端会再做一次校验。
 */

import { api, type AccountOverview, type InstanceInfo } from '@/api/client'
import { can } from '@/lib/capabilities'
import { el } from '@/lib/dom'
import { reportError } from '@/lib/actions'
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

const CRON_PRESETS: { label: string; start: string; stop: string }[] = [
  { label: '早 8 晚 23', start: '0 8 * * *', stop: '0 23 * * *' },
  { label: '早 9 晚 22', start: '0 9 * * *', stop: '0 22 * * *' },
  { label: '工作日 9-21', start: '0 9 * * 1-5', stop: '0 21 * * 1-5' },
  { label: '清空', start: '', stop: '' },
]

/** 解析 `UTC+8` / `UTC-5:30` 为分钟偏移；无法解析时返回 null。 */
function parseUtcOffsetMinutes(tz: string): number | null {
  const m = /^UTC([+-])(\d{1,2})(?::(\d{2}))?$/i.exec(tz.trim())
  if (!m) return null
  const sign = m[1] === '-' ? -1 : 1
  const hours = Number(m[2])
  const mins = Number(m[3] ?? '0')
  return sign * (hours * 60 + mins)
}

export function formatInTimezone(ms: number, timezone: string): string {
  const offsetMin = parseUtcOffsetMinutes(timezone)
  if (offsetMin !== null) {
    const shifted = new Date(ms + offsetMin * 60_000)
    const pad = (n: number): string => String(n).padStart(2, '0')
    return `${pad(shifted.getUTCMonth() + 1)}/${pad(shifted.getUTCDate())} ${pad(shifted.getUTCHours())}:${pad(shifted.getUTCMinutes())}`
  }
  try {
    return new Intl.DateTimeFormat('zh-CN', {
      timeZone: timezone,
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).format(new Date(ms))
  } catch {
    return new Date(ms).toLocaleString('zh-CN', {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    })
  }
}

export function openScheduleEditor(
  account: AccountOverview,
  instance: InstanceInfo,
  timezone: string,
  onSaved: () => void,
): void {
  const schedule = instance.schedule
  const modeSelect = selectInput(
    [
      { value: 'simple', label: '每日固定时间' },
      { value: 'advanced', label: 'Cron 表达式（进阶）' },
    ],
    schedule?.mode === 'advanced' ? 'advanced' : 'simple',
  )
  const startTime = textInput(schedule?.start_time ?? '', {
    type: 'time',
    placeholder: '09:00',
  })
  const stopTime = textInput(schedule?.stop_time ?? '', { type: 'time', placeholder: '23:00' })
  const startCron = textInput(schedule?.start_cron ?? '', { placeholder: '0 9 * * *（每天 09:00）' })
  const stopCron = textInput(schedule?.stop_cron ?? '', { placeholder: '0 23 * * *（每天 23:00）' })

  const simpleFields = el(
    'div',
    { class: 'form-section' },
    field('每日开机时间', startTime),
    field('每日关机时间', stopTime, '留空 = 不启用'),
  )

  const presetRow = el(
    'div',
    { class: 'button-row' },
    ...CRON_PRESETS.map((preset) =>
      ghostButton(preset.label, () => {
        startCron.value = preset.start
        stopCron.value = preset.stop
        schedulePreview()
      }),
    ),
  )

  const startPreview = el('p', { class: 'field-hint', text: '' })
  const stopPreview = el('p', { class: 'field-hint', text: '' })

  const advancedFields = el(
    'div',
    { class: 'form-section' },
    field('快捷预设', presetRow),
    field('开机表达式（五字段 Cron）', startCron),
    startPreview,
    field('关机表达式（五字段 Cron）', stopCron),
    stopPreview,
  )

  const simplePreview = el('p', { class: 'field-hint', text: '' })
  let previewTimer: number | null = null
  let closed = false
  let previewSeq = 0

  function syncMode(): void {
    const advanced = modeSelect.value === 'advanced'
    simpleFields.hidden = advanced
    simplePreview.hidden = advanced
    advancedFields.hidden = !advanced
    schedulePreview()
  }

  const supportsKeepAlive = can(account.capabilities, 'spot_keep_alive')
  const keepAlive = supportsKeepAlive
    ? toggle('抢占式保活（回收后自动拉起）', instance.keep_alive ?? false)
    : null
  const stopMode = selectInput(
    [
      { value: 'StopCharging', label: '节省停机（StopCharging）' },
      { value: 'KeepCharging', label: '普通停机（KeepCharging）' },
    ],
    instance.stop_mode ?? 'StopCharging',
  )

  async function previewOne(
    expr: string,
    target: HTMLElement,
    label: string,
    seq: number,
  ): Promise<void> {
    if (!expr) {
      target.textContent = `${label}：未设置`
      return
    }
    try {
      const { next } = await api.cronPreview(expr, timezone)
      if (closed || seq !== previewSeq) return
      if (next.length === 0) {
        target.textContent = `${label}：无未来触发时间`
        return
      }
      target.textContent = `${label}未来触发：${next
        .slice(0, 3)
        .map((ms) => formatInTimezone(ms, timezone))
        .join(' · ')}`
    } catch (error) {
      if (closed || seq !== previewSeq) return
      target.textContent = `${label}：${error instanceof Error ? error.message : '表达式无效'}`
    }
  }

  function schedulePreview(): void {
    if (previewTimer !== null) {
      window.clearTimeout(previewTimer)
      previewTimer = null
    }
    if (modeSelect.value !== 'advanced') {
      const parts: string[] = []
      if (startTime.value) parts.push(`每天 ${startTime.value} 开机`)
      if (stopTime.value) parts.push(`每天 ${stopTime.value} 关机`)
      simplePreview.textContent =
        parts.length > 0 ? parts.join('，') : '未配置定时开关机'
      return
    }
    const startExpr = startCron.value.trim()
    const stopExpr = stopCron.value.trim()
    const seq = ++previewSeq
    if (!startExpr && !stopExpr) {
      startPreview.textContent = '开机：未设置'
      stopPreview.textContent = '关机：未设置'
      return
    }
    previewTimer = window.setTimeout(() => {
      previewTimer = null
      void Promise.all([
        previewOne(startExpr, startPreview, '开机', seq),
        previewOne(stopExpr, stopPreview, '关机', seq),
      ])
    }, 350)
  }

  modeSelect.addEventListener('change', syncMode)
  startCron.addEventListener('input', schedulePreview)
  stopCron.addEventListener('input', schedulePreview)
  startTime.addEventListener('input', schedulePreview)
  stopTime.addEventListener('input', schedulePreview)

  const body = el(
    'div',
    { class: 'form-stack' },
    el('h3', { class: 'form-title', text: instance.name || instance.key }),
    el('p', { class: 'field-hint', text: `时区：${timezone}` }),
    field('定时模式', modeSelect),
    simpleFields,
    simplePreview,
    advancedFields,
    field('停机模式', stopMode, '仅按量 / 抢占式生效'),
    keepAlive,
  )

  const saveButton = primaryButton('保存', () => void save())
  const footer = el(
    'div',
    { class: 'modal-actions' },
    ghostButton('取消', () => modal.close()),
    saveButton,
  )

  const modal = openModal('定时开关机', body, footer, {
    onClose: () => {
      closed = true
      if (previewTimer !== null) {
        window.clearTimeout(previewTimer)
        previewTimer = null
      }
    },
  })
  syncMode()

  let saving = false
  async function save(): Promise<void> {
    if (saving) return
    saving = true
    saveButton.disabled = true
    try {
      await api.schedule(account.id, instance.key, {
        keep_alive: keepAlive?.querySelector('input')?.checked ?? false,
        stop_mode: stopMode.value,
        mode: modeSelect.value,
        start_time: startTime.value.trim() || null,
        stop_time: stopTime.value.trim() || null,
        start_cron: startCron.value.trim() || null,
        stop_cron: stopCron.value.trim() || null,
      })
      toast('已保存', 'ok')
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
