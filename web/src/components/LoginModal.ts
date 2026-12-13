/**
 * 登录页
 * ============================================================================
 * Turnstile 只在后端下发了 site key 时才加载脚本 —— 默认不启用，
 * 因此绝大多数部署不会请求 challenges.cloudflare.com。
 */

import { login } from '@/lib/actions'
import { ApiError } from '@/api/client'
import { el, passwordToggleButton } from '@/lib/dom'
import { toast } from '@/lib/store'
import { field, textInput } from '@/components/Modal'

interface TurnstileApi {
  render: (
    node: HTMLElement,
    options: {
      sitekey: string
      theme?: string
      callback: (token: string) => void
      'expired-callback'?: () => void
      'error-callback'?: () => void
      'timeout-callback'?: () => void
    },
  ) => string
  reset?: (widgetId?: string) => void
  remove?: (widgetId?: string) => void
}

declare global {
  interface Window {
    turnstile?: TurnstileApi
  }
}

const TURNSTILE_SCRIPT_ID = 'cloudfuse-turnstile-script'

export function renderLogin(root: HTMLElement, siteKey: string, bootError = ''): () => void {
  const username = textInput('', { placeholder: '管理员用户名', autocomplete: 'username' })
  const password = textInput('', {
    type: 'password',
    placeholder: '密码',
    autocomplete: 'current-password',
  })
  const passwordRow = el('div', { class: 'password-wrap' }, password, passwordToggleButton(password))

  let turnstileToken = ''
  let submitting = false
  let widgetId: string | undefined
  let disposed = false

  const errorBox = el('p', { class: 'form-error', role: 'alert' })
  const errorNode = el('div', { class: 'login-error' }, errorBox)
  if (bootError) {
    errorBox.textContent = bootError
    errorNode.hidden = false
  } else {
    errorNode.hidden = true
  }

  function showError(message: string): void {
    errorBox.textContent = message
    errorNode.hidden = false
  }

  const submit = el('button', {
    class: 'button button--primary',
    type: 'submit',
    text: '登录',
  }) as HTMLButtonElement

  const host = turnstileHost(
    siteKey,
    (token) => {
      turnstileToken = token
    },
    () => {
      turnstileToken = ''
    },
    (id) => {
      if (disposed) {
        window.turnstile?.remove?.(id)
      } else {
        widgetId = id
      }
    },
  )

  const form = el(
    'form',
    {
      class: 'login-card',
      on: {
        submit: (event) => {
          event.preventDefault()
          void submitForm()
        },
      },
    },
    el('h1', { text: 'CloudFuse' }),
    el('p', { class: 'login-sub', text: '多云流量监控与熔断' }),
    field('用户名', username),
    field('密码', passwordRow),
    host,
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
      if (siteKey) {
        turnstileToken = ''
        if (widgetId !== undefined) window.turnstile?.reset?.(widgetId)
      }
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

  return () => {
    disposed = true
    if (widgetId !== undefined) {
      try {
        window.turnstile?.remove?.(widgetId)
      } catch {
        // 忽略已卸载节点的错误
      }
      widgetId = undefined
    }
  }
}

/** 装载 Turnstile。空 site key 时返回 null（不加载脚本）。 */
function turnstileHost(
  siteKey: string,
  onToken: (token: string) => void,
  onReset: () => void,
  onMounted: (widgetId: string) => void,
): HTMLElement | null {
  if (!siteKey) return null
  const host = el('div', { class: 'turnstile-host' })

  const mount = (): void => {
    if (!window.turnstile || !host.isConnected) return
    const id = window.turnstile.render(host, {
      sitekey: siteKey,
      theme: document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
      callback: onToken,
      'expired-callback': onReset,
      'timeout-callback': onReset,
      'error-callback': () => {
        onReset()
        toast('人机校验加载异常，请重试', 'warn')
      },
    })
    onMounted(id)
  }

  if (window.turnstile) {
    queueMicrotask(mount)
  } else {
    let script = document.getElementById(TURNSTILE_SCRIPT_ID) as HTMLScriptElement | null
    if (!script) {
      script = el('script', {
        id: TURNSTILE_SCRIPT_ID,
        src: 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',
        async: true,
      }) as HTMLScriptElement
      script.addEventListener('error', () => toast('人机校验脚本加载失败', 'danger'))
      document.head.append(script)
    }
    script.addEventListener('load', mount, { once: true })
  }
  return host
}
