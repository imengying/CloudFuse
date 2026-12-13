/**
 * 主控制台外壳（对齐 CDT-Monitor 视觉与交互结构）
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
  logout,
  refreshAll,
  reportError,
  runJob,
} from '@/lib/actions'
import { currentTheme, THEME_EVENT, toggleTheme } from '@/lib/theme'
import { accountCard, type AccountCardHandlers } from '@/components/AccountCard'
import { openCreateAccount, openEditAccount } from '@/components/AccountForm'
import { openQuotaEditor } from '@/components/QuotaEditor'
import { openScheduleEditor } from '@/components/ScheduleEditor'
import { openSettings } from '@/components/SettingsModal'
import { openLogs } from '@/components/LogPanel'
import { openDevices } from '@/components/SessionDevices'
import { renderLogin } from '@/components/LoginModal'
import { renderToasts } from '@/components/ToastStack'
import { closeAllModals } from '@/components/Modal'

const POLL_MS = 60_000

function brandLockup(centered = false): HTMLElement {
  return el(
    'div',
    { class: `brand-lockup${centered ? ' brand-lockup--center' : ''}` },
    el('span', { class: 'brand-mark', 'aria-hidden': 'true' }, iconSvg(icons.cloud, 22)),
    el('div', {}, el('b', { text: 'CloudFuse' }), el('span', { class: 'brand-sub', text: '多云流量监控' })),
  )
}

export class App {
  private readonly root: HTMLElement
  private readonly toastRoot: HTMLElement
  private grid: HTMLElement | null = null
  private emptyCard: HTMLButtonElement | null = null
  private metricStrip: HTMLElement | null = null
  private errorBanner: HTMLElement | null = null
  private refreshButton: HTMLButtonElement | null = null
  private mobileMenuButton: HTMLButtonElement | null = null
  private actionsBox: HTMLElement | null = null
  private pollTimer: number | null = null
  private logoutConfirmTimer: number | null = null
  private cleanupThemeListener: (() => void) | null = null
  private cleanupMenuListeners: (() => void) | null = null
  private cleanupLogin: (() => void) | null = null
  private menuOpen = false
  private lastPhase: AppState['phase'] | null = null
  private lastLoginSiteKey = ''
  private lastOverview: OverviewResponse | null = null
  private lastOverviewLoading = false
  private lastOverviewError = ''

  private readonly handlers: AccountCardHandlers = {
    onEdit: (account) => this.editAccount(account),
    onQuotaEdit: (account, quota) => {
      const settings = this.requireSettings()
      if (!settings) return
      openQuotaEditor(account, quota, settings, () => void loadOverview())
    },
    onPower: (account, instanceKey, action) => void this.power(account, instanceKey, action),
    onRotateIp: (account, instanceKey) => void this.rotateIp(account, instanceKey),
    onSchedule: (account, instanceKey) => {
      const instance = account.instances.find((item) => item.key === instanceKey)
      const settings = this.requireSettings()
      if (!instance || !settings) return
      openScheduleEditor(account, instance, settings.timezone, () => void loadOverview())
    },
    onDelete: (account) => void this.deleteAccount(account),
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
      if (!document.hidden && store.get().phase === 'ready') void this.poll()
    })
    window.addEventListener('beforeunload', () => {
      if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
      clearToasts()
    })
  }

  private schedulePoll(): void {
    if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
    this.pollTimer = null
    if (document.hidden || store.get().phase !== 'ready') return
    this.pollTimer = window.setTimeout(() => {
      this.pollTimer = null
      void this.poll()
    }, POLL_MS)
  }

  private async poll(): Promise<void> {
    if (store.get().phase === 'ready') await loadOverview()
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
        const next = toggleTheme()
        paintTheme(next)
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

    const actions = el(
      'div',
      { class: 'topbar-actions', id: 'dashboard-actions' },
      iconButton({
        label: '添加云账号',
        icon: icons.plus,
        onClick: () => {
          this.closeMenu()
          this.createAccount()
        },
      }),
      refreshButton,
      themeButton,
      iconButton({
        label: '日志',
        icon: icons.activity,
        onClick: () => {
          this.closeMenu()
          openLogs()
        },
      }),
      iconButton({
        label: '登录设备',
        icon: icons.devices,
        onClick: () => {
          this.closeMenu()
          openDevices()
        },
      }),
      iconButton({
        label: '设置',
        icon: icons.settings,
        onClick: () => {
          this.closeMenu()
          this.openSettings()
        },
      }),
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

    const header = el('header', { class: 'topbar' }, brandLockup(), actions, mobileBtn)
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
        on: { click: () => this.createAccount() },
      },
      iconSvg(icons.cloud, 35),
      el('h3', { text: '添加第一个云账号' }),
      el('p', { text: '支持阿里云 CDT 与 AWS 光帆多区域流量监控与熔断' }),
      el('span', {}, el('span', { text: '添加云账号' }), iconSvg(icons.chevronRight, 16)),
    ) as HTMLButtonElement
    emptyCard.hidden = true

    this.metricStrip = metrics
    this.errorBanner = banner
    this.grid = grid
    this.emptyCard = emptyCard

    const shell = el('main', { class: 'app-shell' }, header, banner, metrics, grid, emptyCard)
    this.root.replaceChildren(shell)
    this.updateShell(state, true)
  }

  private updateShell(state: Readonly<AppState>, force = false): void {
    if (!this.grid || !this.metricStrip || !this.errorBanner || !this.emptyCard) return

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
      this.metricStrip.replaceChildren(...metricCells(null, true))
      this.emptyCard.hidden = state.overviewLoading
      this.grid.hidden = true
      return
    }

    this.metricStrip.replaceChildren(...metricCells(overview.summary, false))

    if (!overviewDataChanged) return

    if (overview.accounts.length === 0) {
      this.grid.replaceChildren()
      this.grid.hidden = true
      this.emptyCard.hidden = false
      return
    }
    this.emptyCard.hidden = true
    this.grid.hidden = false
    this.grid.replaceChildren(
      ...overview.accounts.map((account) => accountCard(account, this.handlers)),
    )
  }

  private teardown(): void {
    closeAllModals()
    if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
    this.pollTimer = null
    if (this.logoutConfirmTimer !== null) window.clearTimeout(this.logoutConfirmTimer)
    this.logoutConfirmTimer = null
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
    this.refreshButton = null
    this.mobileMenuButton = null
    this.actionsBox = null
    this.menuOpen = false
    this.lastOverview = null
    this.lastOverviewLoading = false
    this.lastOverviewError = ''
    this.root.replaceChildren()
  }

  private requireSettings() {
    const settings = store.get().settings
    if (!settings) {
      toast('设置尚未加载，正在重试…', 'warn')
      void loadSettings()
      return null
    }
    return settings
  }

  private createAccount(): void {
    const settings = this.requireSettings()
    if (!settings) return
    openCreateAccount(settings, {
      onSaved: () => void loadOverview(),
      onDeleted: () => {},
    })
  }

  private editAccount(account: AccountOverview): void {
    const settings = this.requireSettings()
    if (!settings) return
    openEditAccount(account, settings, {
      onSaved: () => void loadOverview(),
      onDeleted: (target) => void this.deleteAccount(target),
    })
  }

  private async deleteAccount(account: AccountOverview): Promise<void> {
    if (!window.confirm(`删除账号「${account.name}」？关联历史、规则与已发布 DNS 记录将一并清理。`)) {
      return
    }
    try {
      await api.deleteAccount(account.id)
      toast('已删除', 'ok')
      await loadOverview()
    } catch (error) {
      reportError(error, '删除失败')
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
    const detail = instance?.static_ip
      ? '将分配新静态 IP 并释放旧地址。'
      : '将分配并绑定静态 IP（后续停机不释放）。'
    if (!window.confirm(`更换「${name}」公网 IP？\n${detail}旧地址立即失效。`)) return
    try {
      const submitted = await api.rotateIp(account.id, instanceKey)
      toast('已提交换 IP…', 'ok')
      await runJob(submitted, '换 IP 完成')
    } catch (error) {
      reportError(error, '换 IP 失败')
    }
  }

  private openSettings(): void {
    const settings = this.requireSettings()
    if (!settings) return
    openSettings(settings, () => void loadOverview(), openDevices, openLogs)
  }
}

function metricCells(summary: OverviewSummary | null, loading: boolean): HTMLElement[] {
  const dash = (value: string): string => (loading || !summary ? '—' : value)
  const disabled = summary ? summary.accounts_total - summary.accounts_enabled : 0

  return [
    cell({
      icon: icons.server,
      tone: 'blue',
      label: '云账号',
      value: dash(String(summary?.accounts_enabled ?? 0)),
      suffix: loading ? '' : '个',
      sub:
        loading || !summary
          ? ''
          : disabled > 0
            ? `${disabled} 个停用`
            : `共 ${summary.accounts_total} 个`,
    }),
    cell({
      icon: icons.activity,
      tone: (summary?.instances_running ?? 0) > 0 ? 'green' : 'blue',
      label: '运行中',
      value: dash(String(summary?.instances_running ?? 0)),
      suffix: loading ? '' : '台',
      sub: loading || !summary ? '' : `共 ${summary.instances_total} 台`,
    }),
    cell({
      icon: icons.chart,
      tone: 'cyan',
      label: '累计流量',
      value: dash(summary?.used_human ?? '0 B'),
      suffix: '',
      sub:
        loading || !summary
          ? ''
          : summary.worst_subject
            ? `最高 ${summary.worst_percent_text} · ${summary.worst_subject}`
            : '暂无采样',
    }),
    cell({
      icon: icons.alert,
      tone: (summary?.threshold_fired ?? 0) > 0 ? 'red' : 'amber',
      label: '阈值告警',
      value: dash(String(summary?.threshold_fired ?? 0)),
      suffix: loading ? '' : '项',
      sub: loading || !summary ? '' : summary.threshold_fired > 0 ? '本账期已触发' : '正常',
    }),
  ]
}

function cell(options: {
  icon: IconNode
  tone: string
  label: string
  value: string
  suffix: string
  sub: string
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
      options.sub ? el('span', { class: 'metric-sub', text: options.sub }) : null,
    ),
  )
}
