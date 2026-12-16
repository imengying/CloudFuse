/**
 * 模态框与表单控件基座（对齐 CDT-Monitor 视觉体系）
 */

import { el, iconSvg } from '@/lib/dom'
import { icons, type IconNode } from '@/lib/icons'

interface ModalHandle {
  dialog: HTMLDialogElement
  close: () => void
}

const activeModals = new Set<() => void>()

export function closeAllModals(): void {
  for (const close of Array.from(activeModals)) {
    close()
  }
}

export function openModal(
  title: string,
  content: HTMLElement,
  footer?: HTMLElement,
  options?: {
    onClose?: () => void
    className?: string
    eyebrow?: string
    subtitle?: HTMLElement | string
    subheader?: HTMLElement
  },
): ModalHandle {
  const dialog = el('dialog', {
    class: `modal${options?.className ? ` ${options.className}` : ''}`,
  })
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

  const subtitleNode =
    typeof options?.subtitle === 'string'
      ? el('p', { class: 'eyebrow modal-subtitle', text: options.subtitle })
      : (options?.subtitle ?? null)

  const titleWrap = el(
    'div',
    {},
    options?.eyebrow ? el('p', { class: 'eyebrow', text: options.eyebrow }) : null,
    el('h2', { text: title }),
    subtitleNode,
  )

  const closeBtn = el('button', {
    class: 'icon-button',
    type: 'button',
    'aria-label': '关闭',
    on: { click: close },
  })
  closeBtn.append(iconSvg(icons.close, 18))

  const head = el('header', { class: 'modal-head' }, titleWrap, closeBtn)

  dialog.append(head)
  if (options?.subheader) {
    dialog.append(el('div', { class: 'modal-subhead' }, options.subheader))
  }
  dialog.append(el('div', { class: 'modal-body' }, content))
  if (footer) {
    dialog.append(el('footer', { class: 'modal-foot' }, footer))
  }
  document.body.append(dialog)
  dialog.showModal()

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

export function inputShell(options: {
  icon?: IconNode
  input: HTMLInputElement | HTMLTextAreaElement
  trailing?: HTMLElement | null
}): HTMLElement {
  return el(
    'div',
    { class: 'input-shell' },
    options.icon ? iconSvg(options.icon, 17) : null,
    options.input,
    options.trailing ?? null,
  )
}

export function primaryButton(text: string, onClick: () => void): HTMLButtonElement {
  return el('button', {
    class: 'button button--primary',
    text,
    type: 'button',
    on: { click: onClick },
  })
}

export function ghostButton(text: string, onClick: () => void): HTMLButtonElement {
  return el('button', {
    class: 'button button--secondary',
    text,
    type: 'button',
    on: { click: onClick },
  })
}

export function dangerButton(text: string, onClick: () => void): HTMLButtonElement {
  return el('button', {
    class: 'button button--danger',
    text,
    type: 'button',
    on: { click: onClick },
  })
}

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

export function selectInput(
  options: { value: string; label: string; disabled?: boolean; hidden?: boolean }[],
  value: string,
): HTMLSelectElement {
  const select = el('select', { class: 'native-select' })
  for (const option of options) {
    const node = el('option', { value: option.value, text: option.label })
    if (option.disabled) node.disabled = true
    if (option.hidden) node.hidden = true
    if (option.value === value) node.selected = true
    select.append(node)
  }
  return select
}

export function toggle(
  label: string,
  checked: boolean,
  onChange?: (value: boolean) => void,
): HTMLElement {
  const input = el('input', { type: 'checkbox' })
  input.checked = checked
  if (onChange) input.addEventListener('change', () => onChange(input.checked))
  return el(
    'label',
    { class: 'toggle-row' },
    el('b', { text: label }),
    input,
    el('i', { class: 'toggle', 'aria-hidden': 'true' }, el('em', {})),
  )
}
