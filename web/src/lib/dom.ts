/**
 * 极简 DOM 工具（零运行时依赖，文本统一走 textContent）
 */

import { icons, type IconNode } from './icons'

export type Child = Node | string | number | null | undefined | false
export type Listeners = Record<string, (event: Event) => void>

export interface ElAttrs {
  class?: string
  on?: Listeners
  text?: string
  [key: string]: unknown
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: ElAttrs = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)

  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue

    if (key === 'class') {
      node.className = String(value)
      continue
    }
    if (key === 'text') {
      node.textContent = String(value)
      continue
    }
    if (key === 'on') {
      for (const [event, handler] of Object.entries(value as Listeners)) {
        node.addEventListener(event, handler)
      }
      continue
    }
    if (key === 'dataset') {
      Object.assign(node.dataset, value as Record<string, string>)
      continue
    }
    if (key === 'style' && typeof value === 'object') {
      Object.assign(node.style, value as Partial<CSSStyleDeclaration>)
      continue
    }
    if (key === 'value' && 'value' in node) {
      ;(node as HTMLInputElement).value = String(value)
      continue
    }
    if (key === 'checked' && 'checked' in node) {
      ;(node as HTMLInputElement).checked = Boolean(value)
      continue
    }
    if (typeof value === 'boolean') {
      if (value) node.setAttribute(key, '')
      continue
    }
    node.setAttribute(key, String(value))
  }

  for (const child of children) {
    if (child === null || child === undefined || child === false) continue
    node.append(typeof child === 'string' || typeof child === 'number' ? String(child) : child)
  }
  return node
}

export function mustGetById<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id)
  if (!node) throw new Error(`找不到挂载点 #${id}`)
  return node as T
}

export function iconSvg(
  iconNode: readonly (readonly [string, Record<string, string | number | undefined>])[],
  size = 14,
  className = '',
): SVGSVGElement {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('xmlns', 'http://www.w3.org/2000/svg')
  svg.setAttribute('width', String(size))
  svg.setAttribute('height', String(size))
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '2')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('stroke-linejoin', 'round')
  svg.setAttribute('aria-hidden', 'true')
  svg.setAttribute('class', className)
  svg.style.flexShrink = '0'

  for (const [tag, attrs] of iconNode) {
    const child = document.createElementNS('http://www.w3.org/2000/svg', tag)
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined) continue
      child.setAttribute(key, String(value))
    }
    svg.append(child)
  }
  return svg
}

export function iconButton(options: {
  label: string
  icon: IconNode
  onClick: () => void
  tone?: 'positive' | 'danger'
  disabled?: boolean
  className?: string
  size?: number
}): HTMLButtonElement {
  const button = el('button', {
    class: `icon-button${options.tone ? ` icon-button--${options.tone}` : ''}${options.className ? ` ${options.className}` : ''}`,
    type: 'button',
    'aria-label': options.label,
    'data-tip': options.label,
    on: { click: options.onClick },
  }) as HTMLButtonElement
  button.disabled = Boolean(options.disabled)
  button.append(iconSvg(options.icon, options.size ?? 18))
  return button
}

export function passwordToggleButton(input: HTMLInputElement): HTMLButtonElement {
  let visible = false
  const button = el('button', {
    class: 'input-action',
    type: 'button',
    'aria-label': '显示',
    'aria-pressed': 'false',
    'data-tip': '显示',
  }) as HTMLButtonElement

  const paint = (): void => {
    input.type = visible ? 'text' : 'password'
    const label = visible ? '隐藏' : '显示'
    button.setAttribute('aria-label', label)
    button.setAttribute('data-tip', label)
    button.setAttribute('aria-pressed', String(visible))
    button.replaceChildren(iconSvg(visible ? icons.eyeOff : icons.eye, 15))
  }

  button.addEventListener('click', () => {
    visible = !visible
    paint()
    input.focus({ preventScroll: true })
  })

  paint()
  return button
}

export function segmented<T extends string>(options: {
  value: T
  items: readonly (readonly [T, string])[]
  onChange: (value: T) => void
}): HTMLElement {
  return el(
    'div',
    { class: 'segmented', role: 'group' },
    ...options.items.map(([key, label]) =>
      el('button', {
        class: options.value === key ? 'active' : '',
        type: 'button',
        'data-value': key,
        'aria-pressed': String(options.value === key),
        text: label,
        on: { click: () => options.onChange(key) },
      }),
    ),
  )
}
