/**
 * Toast 容器
 * ============================================================================
 * 固定右上角，最多同时显示 4 条。用 `role="status"` 让读屏软件播报。
 */

import { el, iconSvg } from '@/lib/dom'

import { icons } from '@/lib/icons'
import { dismissToast, type Toast } from '@/lib/store'

export function renderToasts(root: HTMLElement, toasts: Toast[]): void {
  root.replaceChildren(
    ...toasts.slice(-4).map((toast) => {
      const node = el(
        'div',
        { class: `toast toast--${toast.tone}`, role: 'status' },
        iconSvg(toast.tone === 'danger' ? icons.alert : icons.check, 14),
        el('span', { text: toast.text }),
        el('button', {
          class: 'icon-button',
          'aria-label': '关闭提示',
          on: { click: () => dismissToast(toast.id) },
        }),
      )
      return node
    }),
  )
}
