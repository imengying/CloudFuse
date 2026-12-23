/**
 * 登录页（居中玻璃卡片 + Cloudflare Turnstile 通过后自动收起）
 */

import { login } from '@/lib/actions'
import { ApiError } from '@/api/client'
import { el, iconSvg, passwordToggleButton } from '@/lib/dom'
import { icons } from '@/lib/icons'
import { currentTheme, THEME_EVENT } from '@/lib/theme'
import { field, inputShell } from '@/components/Modal'

interface TurnstileApi {
  render: (
    node: HTMLElement,
    options: {
      sitekey: string
      theme?: string
      size?: string
      language?: string
      appearance?: string
      execution?: string
      'refresh-expired'?: string
      callback: (token: string) => void
      'expired-callback'?: () => void
      'error-callback'?: (errorCode?: string) => boolean | void
      'timeout-callback'?: () => void
      'unsupported-callback'?: () => void
    },
  ) => string
  reset?: (widgetId?: string) => void
  remove?: (widgetId?: string) => void
  getResponse?: (widgetId?: string) => string | undefined
}

declare global {
  interface Window {
    turnstile?: TurnstileApi
  }
}

const TURNSTILE_SCRIPT_URL = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
const TURNSTILE_TIMEOUT_MS = 10_000
const TURNSTILE_CONFIG_ERRORS = new Set(['110100', '110110', '110200', '400020'])

export function formatTurnstileError(errorCode?: string): string {
  const code = String(errorCode ?? '').trim()
  if (code === '110200') {
    return '人机校验域名未授权（110200）：请在 Cloudflare Turnstile 控制台将当前域名加入白名单'
  }
  if (code === '110100' || code === '110110' || code === '400020') {
    return `人机校验 Site Key 无效（${code}）：请检查配置`
  }
  if (code.startsWith('600')) {
    return `当前浏览器环境未通过人机校验（${code}），可关闭拦截插件、切换网络或更换浏览器后重试`
  }
  return code ? `人机校验出错（${code}），请重试` : '人机校验出错，请重试'
}

let turnstileScriptPromise: Promise<void> | null = null

function loadTurnstileScript(): Promise<void> {
  if (window.turnstile) return Promise.resolve()
  if (turnstileScriptPromise) return turnstileScriptPromise

  turnstileScriptPromise = new Promise((resolve, reject) => {
    const script = document.createElement('script')
    const finish = (error?: Error): void => {
      window.clearTimeout(timer)
      if (error) {
        script.remove()
        turnstileScriptPromise = null
        reject(error)
      } else {
        resolve()
      }
    }
    const timer = window.setTimeout(
      () => finish(new Error('Cloudflare Turnstile 加载超时')),
      TURNSTILE_TIMEOUT_MS,
    )
    script.src = TURNSTILE_SCRIPT_URL
    script.async = true
    script.defer = true
    script.onload = () => finish()
    script.onerror = () => finish(new Error('Cloudflare Turnstile 加载失败'))
    document.head.append(script)
  })
  return turnstileScriptPromise
}

export function renderLogin(root: HTMLElement, siteKey: string, bootError = ''): () => void {
  const key = siteKey.trim()
  const username = el('input', {
    type: 'text',
    placeholder: '请输入用户名',
    autocomplete: 'username',
    spellcheck: 'false',
  }) as HTMLInputElement
  const password = el('input', {
    type: 'password',
    placeholder: '请输入密码',
    autocomplete: 'current-password',
  }) as HTMLInputElement

  let turnstileToken = ''
  let turnstileFailed = false
  let submitting = false
  let widgetId: string | undefined
  let renderStarted = false
  let widgetVersion = 0
  let disposed = false

  const errorBox = el('div', { class: 'inline-error', role: 'alert' })
  const showError = (message: string): void => {
    errorBox.hidden = false
    errorBox.replaceChildren(iconSvg(icons.alert, 16), el('span', { text: message }))
  }
  const hideError = (): void => {
    errorBox.hidden = true
    errorBox.replaceChildren()
  }
  if (bootError) showError(bootError)
  else hideError()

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

  // Turnstile 区块：未启用时隐藏；启用后默认展示，校验通过即自动收起
  const widgetHost = el('div', { class: 'cf-turnstile' })
  const widgetSection = el(
    'div',
    {
      hidden: !key,
      'data-role': key ? 'turnstile-section' : 'turnstile-off',
    },
    widgetHost,
  )

  const removeWidget = (): void => {
    if (widgetId !== undefined && window.turnstile) {
      try {
        window.turnstile.remove?.(widgetId)
      } catch {
        // 忽略已卸载节点
      }
      widgetId = undefined
    }
    widgetHost.replaceChildren()
  }

  const resetWidget = (): void => {
    if (disposed || !key) return
    turnstileToken = ''
    turnstileFailed = false
    widgetSection.hidden = false
    if (widgetId !== undefined && window.turnstile) {
      window.turnstile.reset?.(widgetId)
    }
  }

  const mountWidget = async (): Promise<void> => {
    if (renderStarted || disposed || !key) return
    const version = widgetVersion
    renderStarted = true
    try {
      await loadTurnstileScript()
    } catch {
      if (!disposed && version === widgetVersion) {
        renderStarted = false
        showError('人机校验组件加载失败，填写密码后点击登录可重试')
      }
      return
    }
    if (disposed || version !== widgetVersion || !window.turnstile || widgetId !== undefined) {
      return
    }
    widgetId = window.turnstile.render(widgetHost, {
      sitekey: key,
      theme: currentTheme(),
      size: 'flexible',
      language: 'zh-cn',
      appearance: 'always',
      execution: 'render',
      'refresh-expired': 'auto',
      callback: (token: string) => {
        turnstileToken = token
        turnstileFailed = false
        widgetSection.hidden = true
        hideError()
      },
      'expired-callback': () => {
        turnstileToken = ''
        widgetSection.hidden = false
      },
      'timeout-callback': () => {
        turnstileToken = ''
        turnstileFailed = true
        widgetSection.hidden = false
        showError('人机校验已超时，请点击登录重试')
      },
      'error-callback': (errorCode?: string) => {
        // 不在此同步调用 reset()，避免配置错误或环境受限时陷入无限重置死循环
        turnstileToken = ''
        turnstileFailed = true
        widgetSection.hidden = false
        showError(formatTurnstileError(errorCode))
        return TURNSTILE_CONFIG_ERRORS.has(String(errorCode ?? '').trim())
      },
      'unsupported-callback': () => {
        turnstileToken = ''
        turnstileFailed = true
        widgetSection.hidden = false
        showError('当前浏览器不支持人机校验组件，请更换浏览器后重试')
      },
    })
  }

  const onThemeChange = (): void => {
    if (disposed || !key || widgetSection.hidden || widgetId === undefined) return
    widgetVersion += 1
    removeWidget()
    renderStarted = false
    turnstileToken = ''
    void mountWidget()
  }
  window.addEventListener(THEME_EVENT, onThemeChange)

  const currentToken = (): string => {
    if (turnstileToken) return turnstileToken
    if (widgetId !== undefined && window.turnstile?.getResponse) {
      try {
        const res = window.turnstile.getResponse(widgetId)
        if (res) turnstileToken = res
        return res ?? ''
      } catch {
        return ''
      }
    }
    return ''
  }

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
    el(
      'div',
      { class: 'auth-card__head' },
      el('span', { class: 'brand-mark', 'aria-hidden': 'true' }, iconSvg(icons.brandLogo, 22)),
      el('h1', { text: '欢迎回来' }),
    ),
    el(
      'div',
      { class: 'form-stack' },
      field('用户名', inputShell({ icon: icons.user, input: username })),
      field(
        '密码',
        inputShell({ icon: icons.key, input: password, trailing: passwordToggleButton(password) }),
      ),
      widgetSection,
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
    const token = currentToken()
    if (key && !token) {
      if (!renderStarted) {
        void mountWidget()
        return
      }
      if (turnstileFailed) {
        resetWidget()
        showError('正在重新加载人机校验，请完成后再登录')
        return
      }
      showError('人机校验尚未完成，请稍候重试')
      return
    }
    submitting = true
    hideError()
    syncSubmit()
    try {
      await login(username.value.trim(), password.value, token)
    } catch (error) {
      if (disposed) return
      resetWidget()
      showError(error instanceof ApiError ? error.message : '登录失败，请稍后重试')
    } finally {
      submitting = false
      syncSubmit()
    }
  }

  root.replaceChildren(
    el('main', { class: 'login-shell' }, el('div', { class: 'login-card-stack' }, form)),
  )
  username.focus()
  if (key) void mountWidget()

  return () => {
    disposed = true
    window.removeEventListener(THEME_EVENT, onThemeChange)
    removeWidget()
  }
}
