/**
 * 登录设备
 * ============================================================================
 * 服务端只存掩码后的 IP 与粗粒度设备名，支持单独踢出或一键踢出其他设备。
 */

import { api, relativeTime } from '@/api/client'
import { el } from '@/lib/dom'
import { reportError } from '@/lib/actions'
import { toast } from '@/lib/store'
import { dangerButton, ghostButton, openModal } from '@/components/Modal'

export function openDevices(): void {
  const body = el('div', { class: 'device-panel' }, el('p', { class: 'empty-hint', text: '加载中…' }))
  const kickOthersBtn = dangerButton('踢出其他设备', () => void kickOthers())
  kickOthersBtn.hidden = true

  const modal = openModal(
    '登录设备',
    body,
    el(
      'div',
      { class: 'modal-actions' },
      kickOthersBtn,
      el('span', { class: 'spacer' }),
      ghostButton('关闭', () => modal.close()),
    ),
  )
  void reload()

  async function kickOthers(): Promise<void> {
    if (!window.confirm('确定将其他所有登录设备下线？当前设备不受影响。')) return
    try {
      const { removed } = await api.revokeOtherSessions()
      toast(removed > 0 ? `已下线 ${removed} 台其他设备` : '没有其他在线设备', 'ok')
      await reload()
    } catch (error) {
      reportError(error, '操作失败')
    }
  }

  async function reload(): Promise<void> {
    try {
      const { sessions } = await api.sessions()
      const hasOthers = sessions.some((session) => !session.current)
      kickOthersBtn.hidden = !hasOthers
      if (sessions.length === 0) {
        body.replaceChildren(el('p', { class: 'empty-hint', text: '暂无在线设备' }))
        return
      }
      body.replaceChildren(
        ...sessions.map((session) =>
          el(
            'div',
            { class: 'device-row' },
            el('span', { class: 'device-name', text: session.device || '未知设备' }),
            el('span', {
              class: 'device-meta',
              text: `${session.ip} · 最近 ${relativeTime(session.last_seen_at)}`,
            }),
            session.current
              ? el('span', { class: 'badge badge--muted', text: '当前设备' })
              : el('button', {
                  class: 'button button--ghost button--small',
                  type: 'button',
                  text: '退出',
                  on: {
                    click: () => {
                      if (!window.confirm(`确定踢出设备「${session.device || '未知设备'}」？`)) return
                      void api
                        .revokeSession(session.sid)
                        .then(() => {
                          toast('设备已退出', 'ok')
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
      body.replaceChildren(el('p', { class: 'text-danger', text: '读取登录设备失败' }))
    }
  }
}
