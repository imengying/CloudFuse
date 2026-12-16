/**
 * 主控制台外壳（完整对齐 CDT-Monitor：顶栏 4 按钮，全部配置收口于设置弹窗）
 */

import {
  api,
  onUnauthorized,
  type AccountOverview,
  type OverviewResponse,
  type OverviewSummary,
} from '@/api/client'
import type { AppState } from '@/lib/store'
import { clearToasts, store, toast } from '@/lib/store'
import { el, iconButton, iconSvg } from '@/lib/dom'
import { icons, type IconNode } from '@/lib/icons'
import {
  bootstrap,
  handleUnauthorized,
  loadOverview,
  loadSettings,
  loadSettingsModal,
  logout,
  preloadSettingsModal,
  refreshAll,
  reportError,
  runJob,
} from '@/lib/actions'
import { currentTheme, THEME_EVENT, toggleTheme } from '@/lib/theme'
import {
  accountCard,
  accountCardSignature,
  accountCardUpdatedText,
  type AccountCardHandlers,
} from '@/components/AccountCard'
import type { OpenSettingsOptions } from '@/components/SettingsModal'
import { renderLogin } from '@/components/LoginModal'
import { renderToasts } from '@/components/ToastStack'
import { closeAllModals } from '@/components/Modal'

const POLL_MS = 60_000

function brandLockup(centered = false): HTMLElement {
  return el(
    'div',
    { class: `brand-lockup${centered ? ' brand-lockup--center' : ''}` },
    el('span', { class: 'brand-mark', 'aria-hidden': 'true' }, iconSvg(icons.brandLogo, 22)),
    el('b', { text: 'CloudFuse' }),
  )
}

export class App {
  private readonly root: HTMLElement
  private readonly toastRoot: HTMLElement
  private grid: HTMLElement | null = null
  private emptyCard: HTMLButtonElement | null = null
  private metricStrip: HTMLElement | null = null
  private errorBanner: HTMLElement | null = null
  private refreshProgress: HTMLElement | null = null
  private refreshButton: HTMLButtonElement | null = null
  private settingsButton: HTMLButtonElement | null = null
  private mobileMenuButton: HTMLButtonElement | null = null
  private actionsBox: HTMLElement | null = null
  private pollTimer: number | null = null
  private logoutConfirmTimer: number | null = null
  private cancelSettingsPreload: (() => void) | null = null
  private cleanupThemeListener: (() => void) | null = null
  private cleanupMenuListeners: (() => void) | null = null
  private cleanupLogin: (() => void) | null = null
  private menuOpen = false
  private lastPhase: AppState['phase'] | null = null
  private lastLoginSiteKey = ''
  private lastOverview: OverviewResponse | null = null
  private lastOverviewLoading = false
  private lastOverviewError = ''
  private lastSummarySig = ''
  private lastOverviewAt = 0
  private readonly cards = new Map<number, { sig: string; node: HTMLElement }>()

  private readonly handlers: AccountCardHandlers = {
    onEdit: (account) => this.openSettingsModal({ editAccountId: account.id }),
    onPower: (account, instanceKey, action) => void this.power(account, instanceKey, action),
    onRotateIp: (account, instanceKey) => void this.rotateIp(account, instanceKey),
  }

  constructor(root: HTMLElement) {
    this.root = root
    this.toastRoot = el('div', { class: 'toast-stack', popover: 'manual' })
    document.body.append(this.toastRoot)
    onUnauthorized(handleUnauthorized)
    store.subscribe((state) => this.onStateChange(state))
  }

  start(): void {
    this.lastPhase = store.get().phase
    this.switchPhase(store.get())
    void bootstrap()

    document.addEventListener('visibilitychange', () => {
      if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
      this.pollTimer = null
      if (!document.hidden && store.get().phase === 'ready') {
        const elapsed = Date.now() - this.lastOverviewAt
        if (elapsed >= POLL_MS) {
          void this.poll()
        } else {
          this.schedulePoll(Math.max(1000, POLL_MS - elapsed))
        }
      }
    })
    window.addEventListener('beforeunload', () => {
      if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
      clearToasts()
    })
  }

  private schedulePoll(delay = POLL_MS): void {
    if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
    this.pollTimer = null
    if (document.hidden || store.get().phase !== 'ready') return
    this.pollTimer = window.setTimeout(() => {
      this.pollTimer = null
      void this.poll()
    }, delay)
  }

  private async poll(): Promise<void> {
    if (document.hidden || store.get().phase !== 'ready') return
    const state = store.get()
    if (!state.overviewLoading && !state.refreshingAll) await loadOverview()
    this.schedulePoll()
  }

  private onStateChange(state: Readonly<AppState>): void {
    if (state.phase !== this.lastPhase) {
      this.lastPhase = state.phase
      this.switchPhase(state)
    } else if (state.phase === 'ready') {
      this.updateShell(state)
    } else if (state.phase === 'unauthenticated') {
      const nextSiteKey = state.session?.turnstile_site_key ?? ''
      if (nextSiteKey !== this.lastLoginSiteKey) {
        this.switchPhase(state)
      }
    }
    renderToasts(this.toastRoot, [...state.toasts])
  }

  private switchPhase(state: Readonly<AppState>): void {
    this.teardown()
    if (state.phase === 'booting') {
      this.root.replaceChildren(
        el(
          'div',
          { class: 'center-stage center-stage--loading' },
          brandLockup(true),
          iconSvg(icons.spinner, 26, 'loading-glyph spin'),
        ),
      )
      return
    }
    if (state.phase === 'unauthenticated') {
      this.lastLoginSiteKey = state.session?.turnstile_site_key ?? ''
      this.cleanupLogin = renderLogin(this.root, this.lastLoginSiteKey, state.bootError)
      return
    }
    this.renderShell(state)
    this.schedulePoll()
  }

  private closeMenu(): void {
    if (!this.menuOpen) return
    this.menuOpen = false
    this.actionsBox?.classList.remove('open')
    this.mobileMenuButton?.setAttribute('aria-expanded', 'false')
  }

  private renderShell(state: Readonly<AppState>): void {
    const refreshButton = iconButton({
      label: '刷新全部',
      icon: icons.refresh,
      onClick: () => {
        this.closeMenu()
        void refreshAll()
      },
    })
    this.refreshButton = refreshButton

    const themeButton = iconButton({
      label: currentTheme() === 'dark' ? '切换到浅色' : '切换到深色',
      icon: currentTheme() === 'dark' ? icons.sun : icons.moon,
      onClick: () => {
        this.closeMenu()
        paintTheme(toggleTheme())
      },
    })
    const paintTheme = (theme = currentTheme()): void => {
      const icon = themeButton.querySelector('svg')
      if (icon) icon.replaceWith(iconSvg(theme === 'dark' ? icons.sun : icons.moon, 18))
      const tip = theme === 'dark' ? '切换到浅色' : '切换到深色'
      themeButton.dataset.tip = tip
      themeButton.setAttribute('aria-label', tip)
    }
    const onThemeChange = (): void => paintTheme()
    window.addEventListener(THEME_EVENT, onThemeChange)
    this.cleanupThemeListener = () => window.removeEventListener(THEME_EVENT, onThemeChange)

    let armedLogout = false
    const logoutButton = iconButton({
      label: '退出登录',
      icon: icons.logout,
      onClick: () => {
        if (!armedLogout) {
          armedLogout = true
          logoutButton.classList.add('icon-button--danger', 'is-armed')
          logoutButton.setAttribute('data-tip', '再次点击确认退出')
          logoutButton.setAttribute('aria-label', '再次点击确认退出')
          if (this.logoutConfirmTimer !== null) window.clearTimeout(this.logoutConfirmTimer)
          this.logoutConfirmTimer = window.setTimeout(() => {
            armedLogout = false
            logoutButton.classList.remove('icon-button--danger', 'is-armed')
            logoutButton.setAttribute('data-tip', '退出登录')
            logoutButton.setAttribute('aria-label', '退出登录')
            this.logoutConfirmTimer = null
          }, 3500)
          return
        }
        if (this.logoutConfirmTimer !== null) window.clearTimeout(this.logoutConfirmTimer)
        this.logoutConfirmTimer = null
        armedLogout = false
        this.closeMenu()
        void logout()
      },
    })

    const settingsButton = iconButton({
      label: '设置',
      icon: icons.settings,
      onClick: () => {
        this.closeMenu()
        void this.openSettingsModal()
      },
    })
    settingsButton.addEventListener('pointerenter', preloadSettingsModal)
    settingsButton.addEventListener('focus', preloadSettingsModal)
    this.settingsButton = settingsButton

    // 顶栏严格对齐 CDT-Monitor：刷新 / 主题 / 设置 / 退出
    const actions = el(
      'div',
      { class: 'topbar-actions', id: 'dashboard-actions' },
      refreshButton,
      themeButton,
      settingsButton,
      logoutButton,
    )
    this.actionsBox = actions

    const mobileBtn = iconButton({
      label: '菜单',
      icon: icons.menu,
      className: 'mobile-menu',
      onClick: () => {
        this.menuOpen = !this.menuOpen
        actions.classList.toggle('open', this.menuOpen)
        mobileBtn.setAttribute('aria-expanded', String(this.menuOpen))
      },
    })
    mobileBtn.setAttribute('aria-expanded', 'false')
    mobileBtn.setAttribute('aria-controls', 'dashboard-actions')
    this.mobileMenuButton = mobileBtn

    this.refreshProgress = el('span', { class: 'refresh-progress', role: 'status' })
    const header = el('header', { class: 'topbar' }, brandLockup(), this.refreshProgress, actions, mobileBtn)
    const onDocDown = (event: PointerEvent): void => {
      if (this.menuOpen && event.target instanceof Node && !header.contains(event.target)) {
        this.closeMenu()
      }
    }
    const onDocKey = (event: KeyboardEvent): void => {
      if (event.key === 'Escape' && this.menuOpen) this.closeMenu()
    }
    document.addEventListener('pointerdown', onDocDown)
    document.addEventListener('keydown', onDocKey)
    this.cleanupMenuListeners = () => {
      document.removeEventListener('pointerdown', onDocDown)
      document.removeEventListener('keydown', onDocKey)
    }

    const metrics = el('section', { class: 'metric-strip' })
    const banner = el('div', { class: 'error-banner', role: 'alert' })
    banner.hidden = true
    const grid = el('div', { class: 'account-grid' })

    const emptyCard = el(
      'button',
      {
        class: 'empty-state',
        type: 'button',
        on: {
          click: () => void this.openSettingsModal({ startWithAdd: true }),
          pointerenter: preloadSettingsModal,
          focus: preloadSettingsModal,
        },
      },
      iconSvg(icons.brandLogo, 36),
      el('h3', { text: '添加第一个云端实例' }),
      el('p', { text: '进入设置完成凭据与实例配置' }),
      el('span', {}, el('span', { text: '打开设置' }), iconSvg(icons.chevronRight, 16)),
    ) as HTMLButtonElement
    emptyCard.hidden = true

    this.metricStrip = metrics
    this.errorBanner = banner
    this.grid = grid
    this.emptyCard = emptyCard

    const shell = el('main', { class: 'app-shell' }, header, banner, metrics, grid, emptyCard)
    this.root.replaceChildren(shell)
    this.updateShell(state, true)
    this.scheduleSettingsPreload()
  }

  /** 进入主页后利用浏览器空闲期预加载设置弹窗 chunk，不阻塞首屏且消除首次点击延迟。 */
  private scheduleSettingsPreload(): void {
    this.cancelSettingsPreload?.()
    if (typeof window.requestIdleCallback === 'function') {
      const id = window.requestIdleCallback(() => {
        this.cancelSettingsPreload = null
        preloadSettingsModal()
      }, { timeout: 1500 })
      this.cancelSettingsPreload = () => window.cancelIdleCallback(id)
      return
    }
    const id = window.setTimeout(() => {
      this.cancelSettingsPreload = null
      preloadSettingsModal()
    }, 150)
    this.cancelSettingsPreload = () => window.clearTimeout(id)
  }

  private updateShell(state: Readonly<AppState>, force = false): void {
    if (!this.grid || !this.metricStrip || !this.errorBanner || !this.emptyCard) return

    if (this.refreshProgress) {
      this.refreshProgress.textContent = state.refreshingAll ? `刷新中 ${state.refreshProgress}` : ''
      this.refreshProgress.hidden = !state.refreshingAll
    }
    if (this.refreshButton) {
      const busy = state.refreshingAll || state.overviewLoading
      this.refreshButton.disabled = busy
      this.refreshButton.classList.toggle('is-spinning', busy)
    }

    const overviewChanged =
      force ||
      state.overview !== this.lastOverview ||
      state.overviewLoading !== this.lastOverviewLoading ||
      state.overviewError !== this.lastOverviewError

    if (!overviewChanged) return

    const overviewDataChanged = force || state.overview !== this.lastOverview
    this.lastOverview = state.overview
    this.lastOverviewLoading = state.overviewLoading
    this.lastOverviewError = state.overviewError

    if (state.overviewError) {
      this.errorBanner.hidden = false
      this.errorBanner.replaceChildren(
        iconSvg(icons.alert, 16),
        el('span', { text: `加载失败：${state.overviewError}` }),
        el('button', {
          class: 'button button--secondary button--small',
          type: 'button',
          text: '重试',
          on: { click: () => void loadOverview() },
        }),
      )
    } else {
      this.errorBanner.hidden = true
    }

    const overview = state.overview
    if (!overview) {
      if (this.lastSummarySig !== '__loading__') {
        this.lastSummarySig = '__loading__'
        this.metricStrip.replaceChildren(...metricCells(null, true))
      }
      this.emptyCard.hidden = state.overviewLoading
      this.grid.hidden = true
      return
    }

    if (overviewDataChanged) {
      this.lastOverviewAt = Date.now()
    }

    const summarySig = JSON.stringify(overview.summary)
    if (summarySig !== this.lastSummarySig) {
      this.lastSummarySig = summarySig
      this.metricStrip.replaceChildren(...metricCells(overview.summary, false))
    }

    if (!overviewDataChanged) return

    if (overview.accounts.length === 0) {
      this.cards.clear()
      this.grid.replaceChildren()
      this.grid.hidden = true
      this.emptyCard.hidden = false
      return
    }
    this.emptyCard.hidden = true
    this.grid.hidden = false
    this.reconcileAccountCards(overview.accounts)
  }

  /**
   * 按账号 ID 增量更新卡片 DOM：
   * - 未变化的卡片仅原地刷新相对时间，完全不触碰布局与动画；
   * - 有数据变动的卡片复用原 `<article>` 节点替换内部子节点，不重播 `stage-in` 入场动画；
   * - 仅对真正新增的账号挂载新卡片，彻底消除刷新闪烁。
   */
  private reconcileAccountCards(accounts: AccountOverview[]): void {
    if (!this.grid) return
    const nextIds = new Set(accounts.map((account) => account.id))
    for (const [id, entry] of this.cards) {
      if (!nextIds.has(id)) {
        entry.node.remove()
        this.cards.delete(id)
      }
    }

    let cursor: ChildNode | null = this.grid.firstChild
    for (const account of accounts) {
      const sig = accountCardSignature(account)
      const existing = this.cards.get(account.id)
      let node: HTMLElement

      if (existing) {
        node = existing.node
        if (existing.sig !== sig) {
          const fresh = accountCard(account, this.handlers)
          node.className = `${fresh.className} is-updated`
          node.replaceChildren(...Array.from(fresh.childNodes))
          existing.sig = sig
        } else {
          const updatedAt = node.querySelector<HTMLElement>('[data-role="updated-at"]')
          if (updatedAt) {
            const text = accountCardUpdatedText(account)
            if (updatedAt.textContent !== text) updatedAt.textContent = text
          }
        }
      } else {
        node = accountCard(account, this.handlers)
        this.cards.set(account.id, { sig, node })
      }

      if (node !== cursor) {
        this.grid.insertBefore(node, cursor)
      } else {
        cursor = cursor.nextSibling
      }
    }
  }

  private teardown(): void {
    closeAllModals()
    if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
    this.pollTimer = null
    if (this.logoutConfirmTimer !== null) window.clearTimeout(this.logoutConfirmTimer)
    this.logoutConfirmTimer = null
    this.cancelSettingsPreload?.()
    this.cancelSettingsPreload = null
    this.cleanupThemeListener?.()
    this.cleanupThemeListener = null
    this.cleanupMenuListeners?.()
    this.cleanupMenuListeners = null
    this.cleanupLogin?.()
    this.cleanupLogin = null
    this.grid = null
    this.emptyCard = null
    this.metricStrip = null
    this.errorBanner = null
    this.refreshProgress = null
    this.refreshButton = null
    this.settingsButton = null
    this.mobileMenuButton = null
    this.actionsBox = null
    this.menuOpen = false
    this.lastOverview = null
    this.lastOverviewLoading = false
    this.lastOverviewError = ''
    this.lastSummarySig = ''
    this.cards.clear()
    this.root.replaceChildren()
  }

  private loadingSettingsModal = false

  private setSettingsBusy(busy: boolean): void {
    if (!this.settingsButton) return
    this.settingsButton.classList.toggle('is-spinning', busy)
    this.settingsButton.setAttribute('aria-busy', String(busy))
  }

  private async openSettingsModal(options: OpenSettingsOptions = {}): Promise<void> {
    if (this.loadingSettingsModal) return
    this.loadingSettingsModal = true
    this.setSettingsBusy(true)
    try {
      const [{ openSettings }] = await Promise.all([
        loadSettingsModal(),
        store.get().settings ? Promise.resolve() : loadSettings(),
      ])
      const settings = store.get().settings
      if (store.get().phase === 'ready' && settings) openSettings(settings, options)
    } catch (error) {
      reportError(error, '设置加载失败')
    } finally {
      this.loadingSettingsModal = false
      this.setSettingsBusy(false)
    }
  }

  private async power(
    account: AccountOverview,
    instanceKey: string,
    action: 'start' | 'stop',
  ): Promise<void> {
    try {
      const submitted = await api.power(account.id, instanceKey, action)
      toast(action === 'start' ? '已提交开机…' : '已提交停机…', 'ok')
      await runJob(submitted, action === 'start' ? '开机成功' : '停机成功')
    } catch (error) {
      reportError(error, '操作失败')
    }
  }

  private async rotateIp(account: AccountOverview, instanceKey: string): Promise<void> {
    const instance = account.instances.find((item) => item.key === instanceKey)
    const name = instance?.name || instanceKey
    if (
      !window.confirm(
        `停止并重启「${name}」以更换动态公网 IPv4？\n期间会短暂断网，IPv6 地址保持不变。`,
      )
    ) {
      return
    }
    try {
      const submitted = await api.rotateIp(account.id, instanceKey)
      toast('已提交换 IP（停机重启中）…', 'ok')
      await runJob(submitted, '换 IP 完成')
    } catch (error) {
      reportError(error, '换 IP 失败')
    }
  }
}

function metricCells(summary: OverviewSummary | null, loading: boolean): HTMLElement[] {
  const [traffic, unit] = (summary?.used_human ?? '0 B').split(' ')
  const dash = (value: string): string => (loading || !summary ? '—' : value)

  return [
    cell({
      icon: icons.server,
      tone: 'blue',
      label: '实例总数',
      value: dash(String(summary?.accounts_total ?? 0)),
      suffix: loading ? '' : '台',
    }),
    cell({
      icon: icons.activity,
      tone: (summary?.instances_running ?? 0) > 0 ? 'green' : 'blue',
      label: '运行中',
      value: dash(String(summary?.instances_running ?? 0)),
      suffix: loading ? '' : '台',
    }),
    cell({
      icon: icons.chart,
      tone: 'cyan',
      label: '累计流量',
      value: dash(traffic ?? '0'),
      suffix: loading ? '' : unit ?? '',
    }),
    cell({
      icon: icons.alert,
      tone: (summary?.threshold_fired ?? 0) > 0 ? 'red' : 'amber',
      label: '阈值告警',
      value: dash(String(summary?.threshold_fired ?? 0)),
      suffix: loading ? '' : '项',
    }),
  ]
}

function cell(options: {
  icon: IconNode
  tone: string
  label: string
  value: string
  suffix: string
}): HTMLElement {
  return el(
    'article',
    { class: `metric metric--${options.tone}` },
    el('span', { class: 'metric-icon' }, iconSvg(options.icon, 20)),
    el(
      'div',
      { class: 'metric-body' },
      el('label', { text: options.label }),
      el(
        'strong',
        {},
        options.value,
        options.suffix ? el('small', { text: options.suffix }) : null,
      ),
    ),
  )
}
