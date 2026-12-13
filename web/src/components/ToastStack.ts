/**
 * Toast 容器
 * ============================================================================
 * 固定右上角，最多同时显示 4 条。用 `role="status"` 让读屏软件播报。
 */

import { el, iconSvg } from '@/lib/dom'

import { icons } from '@/lib/icons'
import { dismissToast, type Toast } from '@/lib/store'

export function renderToasts(root: HTMLElement, toasts: Toast[]): void {
  const visible = toasts.slice(-4)
  root.replaceChildren(
    ...visible.map((toast) => {
      const closeBtn = el('button', {
        class: 'icon-button',
        type: 'button',
        'aria-label': '关闭提示',
        on: { click: () => dismissToast(toast.id) },
      })
      closeBtn.append(iconSvg(icons.close, 14))
      return el(
        'div',
        { class: `toast toast--${toast.tone}`, role: 'status' },
        iconSvg(toast.tone === 'ok' ? icons.check : icons.alert, 14),
        el('span', { class: 'toast-text', text: toast.text }),
        closeBtn,
      )
    }),
  )
  // Popover API 把 Toast 容器提升到 Top Layer 顶部，避免被 <dialog>::backdrop 遮挡
  const pop = root as HTMLElement & {
    showPopover?: () => void
    hidePopover?: () => void
  }
  if (typeof pop.showPopover === 'function' && typeof pop.hidePopover === 'function') {
    try {
      pop.hidePopover()
    } catch {
      // 尚未处于打开状态时忽略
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
