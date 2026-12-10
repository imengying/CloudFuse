/**
 * 定时开关机编辑器（仅 scheduled_power 的厂商会打开它）
 * ============================================================================
 * 组件本身不做能力判断 —— 入口在账号卡片里已经由 `can(caps, 'scheduled_power')`
 * 决定是否存在。后端还有一次校验，因此这里只需把交互做好。
 */

import { api, type AccountOverview, type InstanceInfo } from '@/api/client'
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

export function openScheduleEditor(
  account: AccountOverview,
  instance: InstanceInfo,
  timezone: string,
  onSaved: () => void,
): void {
  const schedule = instance.schedule
  const modeSelect = selectInput(
    [
      { value: 'simple', label: '不启用（仅手动）' },
      { value: 'advanced', label: 'Cron 表达式' },
    ],
    schedule?.mode === 'advanced' ? 'advanced' : 'simple',
  )
  const startCron = textInput(schedule?.start_cron ?? '', { placeholder: '0 9 * * *（每天 09:00）' })
  const stopCron = textInput(schedule?.stop_cron ?? '', { placeholder: '0 23 * * *（每天 23:00）' })
  const keepAlive = toggle('抢占式实例保活（被回收后自动拉起）', instance.keep_alive ?? false)
  const stopMode = selectInput(
    [
      { value: 'StopCharging', label: '节省停机（不收计算资源费）' },
      { value: 'KeepCharging', label: '普通停机（保留资源继续计费）' },
    ],
    instance.stop_mode ?? 'StopCharging',
  )

  const preview = el('p', { class: 'field-hint', text: '' })
  let previewTimer: number | null = null

  function schedulePreview(): void {
    if (previewTimer !== null) window.clearTimeout(previewTimer)
    if (modeSelect.value !== 'advanced') {
      preview.textContent = '未启用定时开关机'
      return
    }
    const expression = startCron.value.trim() || stopCron.value.trim()
    if (!expression) {
      preview.textContent = '请填写开机或关机表达式'
      return
    }
    previewTimer = window.setTimeout(() => {
      void api
        .cronPreview(expression, timezone)
        .then(({ next }) => {
          if (next.length === 0) {
            preview.textContent = '该表达式没有未来触发时间'
            return
          }
          const format = (ms: number): string =>
            new Date(ms).toLocaleString('zh-CN', { hour12: false })
          preview.textContent = `未来触发：${next.slice(0, 3).map(format).join(' · ')}`
        })
        .catch((error: unknown) => {
          preview.textContent = error instanceof Error ? error.message : '表达式无效'
        })
    }, 400)
  }

  modeSelect.addEventListener('change', schedulePreview)
  startCron.addEventListener('input', schedulePreview)
  stopCron.addEventListener('input', schedulePreview)
  schedulePreview()

  const body = el(
    'div',
    {},
    el('h3', { class: 'form-title', text: instance.name || instance.key }),
    el('p', { class: 'field-hint', text: `时区：${timezone}（在设置里修改）` }),
    field('定时模式', modeSelect),
    field('开机表达式（五字段 Cron）', startCron),
    field('关机表达式（五字段 Cron）', stopCron),
    preview,
    field('停机模式', stopMode, '仅对按量付费 / 抢占式实例生效'),
    keepAlive,
  )

  const footer = el(
    'div',
    { class: 'modal-actions' },
    ghostButton('取消', () => modal.close()),
    primaryButton('保存', () => void save()),
  )

  const modal = openModal('定时开关机', body, footer)

  async function save(): Promise<void> {
    try {
      await api.schedule(account.id, instance.key, {
        keep_alive: keepAlive.querySelector('input')?.checked ?? false,
        stop_mode: stopMode.value,
        mode: modeSelect.value,
        start_cron: startCron.value.trim() || null,
        stop_cron: stopCron.value.trim() || null,
      })
      toast('已保存', 'ok')
      modal.close()
      onSaved()
    } catch (error) {
      reportError(error, '保存失败')
    }
  }
}
