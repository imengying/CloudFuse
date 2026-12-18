/**
 * 登录设备视图（嵌入设置弹窗的「系统」标签页）
 */

import { api, relativeTime } from '@/api/client'
import { el } from '@/lib/dom'
import { reportError } from '@/lib/actions'
import { toast } from '@/lib/store'
import { dangerButton, ghostButton } from '@/components/Modal'

export function createDevicesPanel(): { element: HTMLElement; refresh: () => void; dispose: () => void } {
  const listHost = el('div', { class: 'device-list' }, el('p', { class: 'empty-hint', text: '加载中…' }))
  const timers = new Set<number>()
  let kickOthersArmed = false
  let kickOthersTimer: number | null = null

  const clearTimer = (id: number | null): void => {
    if (id === null) return
    window.clearTimeout(id)
    timers.delete(id)
  }

  const schedule = (fn: () => void, ms: number): number => {
    const id = window.setTimeout(() => {
      timers.delete(id)
      fn()
    }, ms)
    timers.add(id)
    return id
  }

  const resetKickOthers = (): void => {
    kickOthersArmed = false
    kickOthersBtn.textContent = '踢出其他设备'
    clearTimer(kickOthersTimer)
    kickOthersTimer = null
  }

  const kickOthersBtn = dangerButton('踢出其他设备', () => void kickOthers())
  kickOthersBtn.hidden = true

  const header = el(
    'div',
    { class: 'settings-group-title' },
    el('span', { text: '登录设备' }),
    el('div', { class: 'button-row' }, ghostButton('刷新', () => void reload()), kickOthersBtn),
  )
  const element = el('div', { class: 'settings-group-block device-panel' }, header, listHost)

  async function kickOthers(): Promise<void> {
    if (kickOthersBtn.disabled) return
    if (!kickOthersArmed) {
      kickOthersArmed = true
      kickOthersBtn.textContent = '确认踢出其他设备'
      kickOthersTimer = schedule(resetKickOthers, 4000)
      return
    }
    resetKickOthers()
    kickOthersBtn.disabled = true
    try {
      const { removed } = await api.revokeOtherSessions()
      toast(removed > 0 ? `已下线 ${removed} 台设备` : '没有其他在线设备', 'ok')
      await reload()
    } catch (error) {
      reportError(error, '操作失败')
    } finally {
      kickOthersBtn.disabled = false
    }
  }

  async function reload(): Promise<void> {
    resetKickOthers()
    for (const id of timers) window.clearTimeout(id)
    timers.clear()
    try {
      const { sessions } = await api.sessions()
      kickOthersBtn.hidden = !sessions.some((s) => !s.current)
      if (sessions.length === 0) {
        listHost.replaceChildren(el('p', { class: 'empty-hint', text: '暂无在线设备' }))
        return
      }
      listHost.replaceChildren(
        ...sessions.map((session) => {
          let armed = false
          let rowTimer: number | null = null
          const kickBtn = el('button', {
            class: 'button button--secondary button--small',
            type: 'button',
            text: '踢出',
          }) as HTMLButtonElement
          const resetRow = (): void => {
            armed = false
            kickBtn.textContent = '踢出'
            kickBtn.classList.remove('button--danger')
            kickBtn.classList.add('button--secondary')
            clearTimer(rowTimer)
            rowTimer = null
          }
          kickBtn.addEventListener('click', () => {
            if (kickBtn.disabled) return
            if (!armed) {
              armed = true
              kickBtn.textContent = '确认踢出'
              kickBtn.classList.remove('button--secondary')
              kickBtn.classList.add('button--danger')
              rowTimer = schedule(resetRow, 4000)
              return
            }
            resetRow()
            kickBtn.disabled = true
            void api
              .revokeSession(session.sid)
              .then(() => {
                toast('已踢出', 'ok')
                return reload()
              })
              .catch((error) => {
                kickBtn.disabled = false
                reportError(error, '操作失败')
              })
          })
          return el(
            'div',
            { class: 'device-row' },
            el(
              'div',
              { class: 'device-row__info' },
              el('span', { class: 'device-name', text: session.device || '未知设备' }),
              el('span', {
                class: 'device-meta',
                text: `${session.ip} · ${relativeTime(session.last_seen_at)}`,
              }),
            ),
            session.current ? el('span', { class: 'badge badge--muted', text: '当前设备' }) : kickBtn,
          )
        }),
      )
    } catch (error) {
      reportError(error, '读取设备失败')
      listHost.replaceChildren(el('p', { class: 'text-danger', text: '读取失败' }))
    }
  }

  return {
    element,
    refresh: () => void reload(),
    dispose: () => {
      for (const id of timers) window.clearTimeout(id)
      timers.clear()
      kickOthersTimer = null
      kickOthersArmed = false
    },
  }
}
