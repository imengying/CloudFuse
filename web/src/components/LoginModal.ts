/**
 * 登录页（对齐 CDT-Monitor 视觉：居中 glass-card + 带图标凹槽输入框 + 实心主按钮）
 */

import { login } from '@/lib/actions'
import { ApiError } from '@/api/client'
import { el, iconSvg, passwordToggleButton } from '@/lib/dom'
import { icons } from '@/lib/icons'
import { toast } from '@/lib/store'
import { field, inputShell } from '@/components/Modal'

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
  const username = el('input', {
    type: 'text',
    placeholder: '管理员用户名',
    autocomplete: 'username',
    spellcheck: 'false',
  }) as HTMLInputElement
  const password = el('input', {
    type: 'password',
    placeholder: '请输入管理员密码',
    autocomplete: 'current-password',
  }) as HTMLInputElement

  let turnstileToken = ''
  let submitting = false
  let widgetId: string | undefined
  let disposed = false

  const errorBox = el('div', { class: 'inline-error', role: 'alert' })
  const showError = (message: string): void => {
    errorBox.hidden = false
    errorBox.replaceChildren(iconSvg(icons.alert, 16), el('span', { text: message }))
  }
  if (bootError) {
    showError(bootError)
  } else {
    errorBox.hidden = true
  }

  const submit = el(
    'button',
    { class: 'button button--primary button--full', type: 'submit' },
    el('span', { text: '登录' }),
  ) as HTMLButtonElement

  const syncSubmit = (): void => {
    submit.disabled = submitting
    submit.replaceChildren(
      ...(submitting
        ? [iconSvg(icons.spinner, 18, 'spin'), el('span', { text: '验证中…' })]
        : [el('span', { text: '登录' })]),
    )
  }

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
      class: 'glass-card auth-card',
      on: {
        submit: (event) => {
          event.preventDefault()
          void submitForm()
        },
      },
    },
    el('p', { class: 'eyebrow', text: 'CLOUDFUSE · ADMIN ACCESS' }),
    el('h1', { text: '欢迎回来' }),
    el('p', { class: 'muted', text: '使用管理员凭据进入多云流量控制台' }),
    el(
      'div',
      { class: 'form-stack' },
      field('管理员用户名', inputShell({ icon: icons.user, input: username })),
      field(
        '管理员密码',
        inputShell({ icon: icons.key, input: password, trailing: passwordToggleButton(password) }),
      ),
      host,
    ),
    errorBox,
    submit,
  )

  async function submitForm(): Promise<void> {
    if (submitting) return
    if (!username.value.trim() || !password.value) {
      showError('请填写用户名与密码')
      return
    }
    if (siteKey && !turnstileToken) {
      showError('请先完成人机校验')
      return
    }
    submitting = true
    errorBox.hidden = true
    syncSubmit()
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
      syncSubmit()
    }
  }

  root.replaceChildren(
    el('main', { class: 'login-shell' }, el('div', { class: 'login-card-stack' }, form)),
  )
  username.focus()

  return () => {
    disposed = true
    if (widgetId !== undefined) {
      try {
        window.turnstile?.remove?.(widgetId)
      } catch {
        // 忽略已卸载节点
      }
      widgetId = undefined
    }
  }
}

function turnstileHost(
  siteKey: string,
  onToken: (token: string) => void,
  onReset: () => void,
  onMounted: (widgetId: string) => void,
): HTMLElement | null {
  if (!siteKey) return null
  const host = el('div', { class: 'cf-turnstile' })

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
