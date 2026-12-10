/**
 * 登录页
 * ============================================================================
 * Turnstile 只在后端下发了 site key 时才加载脚本 —— 默认不启用，
 * 因此绝大多数部署不会请求 challenges.cloudflare.com。
 */

import { login } from '@/lib/actions'
import { ApiError } from '@/api/client'
import { el } from '@/lib/dom'
import { toast } from '@/lib/store'
import { field, primaryButton, textInput } from '@/components/Modal'

interface TurnstileApi {
  render: (node: HTMLElement, options: { sitekey: string; theme?: string; callback: (token: string) => void }) => void
}

declare global {
  interface Window {
    turnstile?: TurnstileApi
  }
}

export function renderLogin(root: HTMLElement, siteKey: string): void {
  const username = textInput('', { placeholder: '管理员用户名', autocomplete: 'username' })
  const password = textInput('', { type: 'password', placeholder: '密码', autocomplete: 'current-password' })
  let turnstileToken = ''
  let submitting = false

  const errorBox = el('p', { class: 'form-error', role: 'alert' })
  const errorNode = el('div', { class: 'login-error' }, errorBox)
  errorNode.hidden = true

  function showError(message: string): void {
    errorBox.textContent = message
    errorNode.hidden = false
  }

  const submit = primaryButton('登录', () => void submitForm())

  const form = el(
    'form',
    { class: 'login-card', on: { submit: (event) => { event.preventDefault(); void submitForm() } } },
    el('h1', { text: 'CloudFuse' }),
    el('p', { class: 'login-sub', text: '多云流量监控与熔断' }),
    field('用户名', username),
    field('密码', password),
    turnstileHost(siteKey, (token) => {
      turnstileToken = token
    }),
    errorNode,
    submit,
  )

  async function submitForm(): Promise<void> {
    if (submitting) return
    if (siteKey && !turnstileToken) {
      showError('请先完成人机校验')
      return
    }
    submitting = true
    submit.disabled = true
    errorNode.hidden = true
    try {
      await login(username.value.trim(), password.value, turnstileToken)
    } catch (error) {
      if (error instanceof ApiError) {
        showError(error.message)
      } else {
        showError('登录失败，请稍后重试')
      }
    } finally {
      submitting = false
      submit.disabled = false
    }
  }

  root.replaceChildren(el('div', { class: 'login-shell' }, form))
  username.focus()
}

/** 装载 Turnstile。空 site key 时返回 null（不加载脚本）。 */
function turnstileHost(siteKey: string, onToken: (token: string) => void): HTMLElement | null {
  if (!siteKey) return null
  const host = el('div', { class: 'turnstile-host' })

  const mount = (): void => {
    window.turnstile?.render(host, {
      sitekey: siteKey,
      theme: document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
      callback: onToken,
    })
  }

  if (window.turnstile) {
    mount()
  } else {
    const script = el('script', {
      src: 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',
      async: true,
    })
    script.addEventListener('load', mount)
    script.addEventListener('error', () => toast('人机校验脚本加载失败', 'danger'))
    document.head.append(script)
  }
  return host
}
