/**
 * Toast 容器（对齐 CDT-Monitor 卡片质感，配合 Popover API 浮于 <dialog> 之上）
 */

import { el, iconSvg } from '@/lib/dom'
import { icons } from '@/lib/icons'
import { dismissToast, type Toast } from '@/lib/store'

export function renderToasts(root: HTMLElement, toasts: Toast[]): void {
  const visible = toasts.slice(-4)
  root.replaceChildren(
    ...visible.map((toast) => {
      const closeBtn = el('button', {
        class: 'toast-close',
        type: 'button',
        'aria-label': '关闭提示',
        on: { click: () => dismissToast(toast.id) },
      })
      closeBtn.append(iconSvg(icons.close, 13))
      return el(
        'div',
        { class: `toast toast--${toast.tone}`, role: 'status' },
        iconSvg(toast.tone === 'ok' ? icons.check : icons.alert, 18),
        el('span', { text: toast.text }),
        closeBtn,
      )
    }),
  )
  const pop = root as HTMLElement & {
    showPopover?: () => void
    hidePopover?: () => void
  }
  if (typeof pop.showPopover === 'function' && typeof pop.hidePopover === 'function') {
    try {
      pop.hidePopover()
    } catch {
      // 未打开时忽略
    }
    if (visible.length > 0 && root.isConnected) {
      try {
        pop.showPopover()
      } catch {
        // 降级为普通 fixed 定位
      }
    }
  }
}
