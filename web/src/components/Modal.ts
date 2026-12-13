/**
 * 模态框基座
 * ============================================================================
 * 原生 `<dialog>` + 一个薄封装。`<dialog>` 自带焦点陷阱、Esc 关闭与
 * 顶层渲染（top layer），不需要自己实现 z-index 与键盘处理。
 */

import { el, iconSvg } from '@/lib/dom'

import { icons } from '@/lib/icons'

export interface ModalHandle {
  dialog: HTMLDialogElement
  close: () => void
}

const activeModals = new Set<() => void>()

/** 关闭所有当前打开的模态框（用于 401 失效或登出切回登录页）。 */
export function closeAllModals(): void {
  for (const close of Array.from(activeModals)) {
    close()
  }
}

/**
 * 打开一个模态框。
 *
 * @param title   标题
 * @param content 正文
 * @param footer  底部按钮区
 */
export function openModal(
  title: string,
  content: HTMLElement,
  footer?: HTMLElement,
  options?: { onClose?: () => void },
): ModalHandle {
  const dialog = el('dialog', { class: 'modal' })
  let closed = false

  const close = (): void => {
    if (closed) return
    closed = true
    activeModals.delete(close)
    options?.onClose?.()
    if (dialog.open) dialog.close()
    dialog.remove()
  }
  activeModals.add(close)

  const head = el(
    'header',
    { class: 'modal-head' },
    el('h2', { text: title }),
    (() => {
      const button = el('button', {
        class: 'icon-button',
        type: 'button',
        'aria-label': '关闭',
        on: { click: close },
      })
      button.append(iconSvg(icons.close, 16))
      return button
    })(),
  )

  dialog.append(
    head,
    el('div', { class: 'modal-body' }, content),
    footer ? el('footer', { class: 'modal-foot' }, footer) : el('div'),
  )
  document.body.append(dialog)
  dialog.showModal()

  // 只有在遮罩上按下并松开时才关闭，避免输入框划选文字拖出边界误关弹窗
  let pointerDownOnBackdrop = false
  dialog.addEventListener('pointerdown', (event) => {
    pointerDownOnBackdrop = event.target === dialog
  })
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog && pointerDownOnBackdrop) close()
    pointerDownOnBackdrop = false
  })
  dialog.addEventListener('cancel', (event) => {
    event.preventDefault()
    close()
  })

  return { dialog, close }
}

const DIRECT_LABEL_TAGS = new Set(['INPUT', 'SELECT', 'TEXTAREA'])

/** 表单行：标签 + 控件 + 提示。复合控件用 `<div>` 包裹避免误触发内部按钮。 */
export function field(
  label: string,
  control: HTMLElement,
  hint?: string,
): HTMLElement {
  const wrapperTag = DIRECT_LABEL_TAGS.has(control.tagName) ? 'label' : 'div'
  return el(
    wrapperTag,
    { class: 'field' },
    el('span', { class: 'field-label', text: label }),
    control,
    hint ? el('span', { class: 'field-hint', text: hint }) : null,
  )
}

/** 主要按钮。 */
export function primaryButton(text: string, onClick: () => void): HTMLButtonElement {
  return el('button', {
    class: 'button button--primary',
    text,
    type: 'button',
    on: { click: onClick },
  })
}

/** 次级按钮。 */
export function ghostButton(text: string, onClick: () => void): HTMLButtonElement {
  return el('button', {
    class: 'button button--ghost',
    text,
    type: 'button',
    on: { click: onClick },
  })
}

/** 危险按钮。 */
export function dangerButton(text: string, onClick: () => void): HTMLButtonElement {
  return el('button', {
    class: 'button button--danger',
    text,
    type: 'button',
    on: { click: onClick },
  })
}

/** 输入框。 */
export function textInput(
  value: string,
  options: {
    type?: string
    placeholder?: string
    autocomplete?: string
    min?: string | number
    max?: string | number
    step?: string | number
  } = {},
): HTMLInputElement {
  return el('input', {
    class: 'input',
    type: options.type ?? 'text',
    value,
    placeholder: options.placeholder ?? '',
    autocomplete: options.autocomplete ?? 'off',
    min: options.min,
    max: options.max,
    step: options.step,
  })
}

/** 下拉选择。 */
export function selectInput(
  options: { value: string; label: string }[],
  value: string,
): HTMLSelectElement {
  const select = el('select', { class: 'input' })
  for (const option of options) {
    const node = el('option', { value: option.value, text: option.label })
    if (option.value === value) node.selected = true
    select.append(node)
  }
  return select
}

/** 开关。 */
export function toggle(label: string, checked: boolean, onChange?: (value: boolean) => void): HTMLElement {
  const input = el('input', { type: 'checkbox', class: 'switch-input' })
  input.checked = checked
  if (onChange) input.addEventListener('change', () => onChange(input.checked))
  return el('label', { class: 'switch' }, input, el('span', { class: 'switch-track' }), el('span', { text: label }))
}
