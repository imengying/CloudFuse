/**
 * 登录设备
 * ============================================================================
 * 服务端只存掩码后的 IP 与粗粒度设备名，这里直接展示。
 */

import { api, relativeTime } from '@/api/client'
import { el } from '@/lib/dom'
import { reportError } from '@/lib/actions'
import { ghostButton, openModal } from '@/components/Modal'

export function openDevices(): void {
  const body = el('div', { class: 'device-panel' }, el('p', { class: 'empty-hint', text: '加载中…' }))
  const modal = openModal(
    '登录设备',
    body,
    el('div', { class: 'modal-actions' }, ghostButton('关闭', () => modal.close())),
  )
  void reload()

  async function reload(): Promise<void> {
    try {
      const { sessions } = await api.sessions()
      body.replaceChildren(
        ...sessions.map((session) =>
          el(
            'div',
            { class: 'device-row' },
            el('span', { class: 'device-name', text: session.device || '未知设备' }),
            el('span', { class: 'device-meta', text: `${session.ip} · 最近 ${relativeTime(session.last_seen_at)}` }),
            session.current
              ? el('span', { class: 'badge badge--muted', text: '当前设备' })
              : el('button', {
                  class: 'button button--ghost button--small',
                  text: '退出',
                  on: {
                    click: () => {
                      void api
                        .revokeSession(session.sid)
                        .then(reload)
                        .catch((error) => reportError(error, '操作失败'))
                    },
                  },
                }),
          ),
        ),
      )
    } catch (error) {
      reportError(error, '读取设备失败')
    }
  }
}
