/**
 * 登录设备视图（嵌入设置弹窗的「系统」标签页）
 */

import { api, relativeTime } from '@/api/client'
import { el } from '@/lib/dom'
import { reportError } from '@/lib/actions'
import { toast } from '@/lib/store'
import { dangerButton, ghostButton } from '@/components/Modal'

export function createDevicesPanel(): { element: HTMLElement; refresh: () => void } {
  const listHost = el('div', { class: 'device-list' }, el('p', { class: 'empty-hint', text: '加载中…' }))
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
    if (!window.confirm('踢出除当前外的所有登录设备？')) return
    try {
      const { removed } = await api.revokeOtherSessions()
      toast(removed > 0 ? `已下线 ${removed} 台设备` : '没有其他在线设备', 'ok')
      await reload()
    } catch (error) {
      reportError(error, '操作失败')
    }
  }

  async function reload(): Promise<void> {
    try {
      const { sessions } = await api.sessions()
      kickOthersBtn.hidden = !sessions.some((s) => !s.current)
      if (sessions.length === 0) {
        listHost.replaceChildren(el('p', { class: 'empty-hint', text: '暂无在线设备' }))
        return
      }
      listHost.replaceChildren(
        ...sessions.map((session) =>
          el(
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
            session.current
              ? el('span', { class: 'badge badge--muted', text: '当前设备' })
              : el('button', {
                  class: 'button button--secondary button--small',
                  type: 'button',
                  text: '踢出',
                  on: {
                    click: () => {
                      if (!window.confirm(`踢出「${session.device || '未知设备'}」？`)) return
                      void api
                        .revokeSession(session.sid)
                        .then(() => {
                          toast('已踢出', 'ok')
                          return reload()
                        })
                        .catch((error) => reportError(error, '操作失败'))
                    },
                  },
                }),
          ),
        ),
      )
    } catch (error) {
      reportError(error, '读取设备失败')
      listHost.replaceChildren(el('p', { class: 'text-danger', text: '读取失败' }))
    }
  }

  return { element, refresh: () => void reload() }
}
