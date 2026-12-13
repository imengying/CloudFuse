/**
 * 主控制台外壳
 * ============================================================================
 * 结构：
 *
 *   app-shell
 *   ├ topbar        品牌 · 刷新/设置/日志/设备/退出
 *   ├ metric-strip  汇总（账号数 / 运行实例 / 本账期用量 / 超限数）
 *   ├ error-banner  概览失败提示
 *   └ account-grid  账号卡片
 *
 * 渲染策略：外壳构建一次，各区块按 `updateShell(state)` 增量刷新，
 * 且仅在概览数据/加载/错误状态变化时重建卡片，避免 Toast 提示打断用户
 * 正在展开的 IP 或按钮焦点。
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

export class App {
  private readonly root: HTMLElement
  private readonly toastRoot: HTMLElement
  private grid: HTMLElement | null = null
  private metricStrip: HTMLElement | null = null
  private errorBanner: HTMLElement | null = null
  private refreshButton: HTMLButtonElement | null = null
  private pollTimer: number | null = null
  private logoutConfirmTimer: number | null = null
  private cleanupThemeListener: (() => void) | null = null
  private cleanupLogin: (() => void) | null = null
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
    onDeleteInstance: (account, instanceKey) =>
      void this.deleteInstance(account, instanceKey),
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

  // -------------------------------------------------------------------------
  // 状态分发
  // -------------------------------------------------------------------------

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
      this.root.replaceChildren(el('div', { class: 'boot-screen' }, el('p', { text: '正在加载…' })))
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

  // -------------------------------------------------------------------------
  // 外壳
  // -------------------------------------------------------------------------

  private renderShell(state: Readonly<AppState>): void {
    const refreshButton = iconButton({
      label: '刷新全部',
      icon: icons.refresh,
      onClick: () => void refreshAll(),
    })
    this.refreshButton = refreshButton

    const themeButton = iconButton({
      label: '切换主题',
      icon: currentTheme() === 'dark' ? icons.sun : icons.moon,
      onClick: () => {
        const next = toggleTheme()
        const icon = themeButton.querySelector('svg')
        if (icon) icon.replaceWith(iconSvg(next === 'dark' ? icons.sun : icons.moon, 18))
      },
    })
    const onThemeChange = (): void => {
      const icon = themeButton.querySelector('svg')
      if (icon) icon.replaceWith(iconSvg(currentTheme() === 'dark' ? icons.sun : icons.moon, 18))
    }
    window.addEventListener(THEME_EVENT, onThemeChange)
    this.cleanupThemeListener = () => window.removeEventListener(THEME_EVENT, onThemeChange)

    let armedLogout = false
    const logoutButton = iconButton({
      label: '退出登录',
      icon: icons.logout,
      onClick: () => {
        if (!armedLogout) {
          armedLogout = true
          logoutButton.classList.add('icon-button--danger')
          logoutButton.setAttribute('data-tip', '再次点击确认退出')
          logoutButton.setAttribute('aria-label', '再次点击确认退出')
          if (this.logoutConfirmTimer !== null) window.clearTimeout(this.logoutConfirmTimer)
          this.logoutConfirmTimer = window.setTimeout(() => {
            armedLogout = false
            logoutButton.classList.remove('icon-button--danger')
            logoutButton.setAttribute('data-tip', '退出登录')
            logoutButton.setAttribute('aria-label', '退出登录')
            this.logoutConfirmTimer = null
          }, 4000)
          return
        }
        if (this.logoutConfirmTimer !== null) window.clearTimeout(this.logoutConfirmTimer)
        this.logoutConfirmTimer = null
        armedLogout = false
        void logout()
      },
    })

    const metrics = el('div', { class: 'metric-strip' })
    const banner = el('div', { class: 'error-banner' })
    banner.hidden = true
    const grid = el('div', { class: 'account-grid' })
    this.metricStrip = metrics
    this.errorBanner = banner
    this.grid = grid

    const shell = el(
      'div',
      { class: 'app-shell' },
      el(
        'header',
        { class: 'topbar' },
        el(
          'div',
          { class: 'brand' },
          el('img', {
            class: 'brand-mark',
            src: '/favicon.svg',
            alt: '',
            width: '26',
            height: '26',
            'aria-hidden': 'true',
          }),
          el('h1', { text: 'CloudFuse' }),
          el('span', { class: 'brand-sub', text: '多云流量监控' }),
        ),
        el(
          'div',
          { class: 'topbar-actions' },
          refreshButton,
          iconButton({ label: '设置', icon: icons.settings, onClick: () => this.openSettings() }),
          iconButton({ label: '日志', icon: icons.activity, onClick: openLogs }),
          iconButton({ label: '登录设备', icon: icons.devices, onClick: openDevices }),
          themeButton,
          logoutButton,
        ),
      ),
      metrics,
      banner,
      grid,
      el(
        'button',
        {
          class: 'fab',
          type: 'button',
          'aria-label': '添加账号',
          'data-tip': '添加云账号',
          on: { click: () => this.createAccount() },
        },
        iconSvg(icons.plus, 20),
      ),
    )
    this.root.replaceChildren(shell)
    this.updateShell(state, true)
  }

  private updateShell(state: Readonly<AppState>, force = false): void {
    if (!this.grid || !this.metricStrip || !this.errorBanner) return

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
        el('span', { text: `加载失败：${state.overviewError}` }),
        el('button', {
          class: 'button button--ghost button--small',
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
      if (!state.overviewLoading) {
        this.grid.replaceChildren(
          el('p', { class: 'empty-hint', text: '还没有云账号。点击右下角按钮开始。' }),
        )
      }
      return
    }

    this.metricStrip.replaceChildren(...metricCells(overview.summary, false))

    if (!overviewDataChanged) return

    if (overview.accounts.length === 0) {
      this.grid.replaceChildren(
        el('p', { class: 'empty-hint', text: '还没有云账号。点击右下角「+」添加第一个账号。' }),
      )
      return
    }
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
    this.cleanupLogin?.()
    this.cleanupLogin = null
    this.grid = null
    this.metricStrip = null
    this.errorBanner = null
    this.refreshButton = null
    this.lastOverview = null
    this.lastOverviewLoading = false
    this.lastOverviewError = ''
    this.root.replaceChildren()
  }

  // -------------------------------------------------------------------------
  // 操作
  // -------------------------------------------------------------------------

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
    if (!window.confirm(`确定删除账号「${account.name}」？用量历史与会话记录会一并清除。`)) return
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
      toast(action === 'start' ? '已提交开机，请稍候…' : '已提交停机，请稍候…', 'ok')
      await runJob(submitted, action === 'start' ? '开机成功' : '停机成功')
    } catch (error) {
      reportError(error, '操作失败')
    }
  }

  /**
   * 更换实例公网 IP。
   *
   * 这是**破坏性**操作（实例地址会变，白名单 / DNS 都要跟着改），
   * 所以必须让用户确认，而不是点一下就发出去。
   */
  private async rotateIp(account: AccountOverview, instanceKey: string): Promise<void> {
    const instance = account.instances.find((item) => item.key === instanceKey)
    const name = instance?.name || instanceKey
    const detail = instance?.static_ip
      ? '会分配一个新的静态 IP，并释放当前地址。'
      : '会为这台实例分配并绑定一个静态 IP（之后停机再开机地址不变）。'
    const confirmed = window.confirm(
      `确定要更换「${name}」的公网 IP 吗？\n\n${detail}\n\n` +
        '换完后当前地址立即失效，依赖它的白名单、SSH 配置与 DNS 记录都需要更新。',
    )
    if (!confirmed) return
    try {
      const submitted = await api.rotateIp(account.id, instanceKey)
      toast('已提交换 IP，正在操作…', 'ok')
      await runJob(submitted, '换 IP 完成')
    } catch (error) {
      reportError(error, '换 IP 失败')
    }
  }

  /**
   * 删除实例并释放关联静态 IP。
   *
   * 这是本项目里最不可逆的操作，所以确认方式比换 IP 更严：必须输入实例名
   * 才放行 —— 误点「删除」的代价是整台机器没了。
   */
  private async deleteInstance(
    account: AccountOverview,
    instanceKey: string,
  ): Promise<void> {
    const instance = account.instances.find((item) => item.key === instanceKey)
    const name = instance?.name || instanceKey
    const confirmed = window.confirm(
      `确定要删除实例「${name}」吗？\n\n` +
        '这台实例会被永久销毁，数据无法恢复。\n' +
        (instance?.static_ip ? '它绑定的静态 IP 会一并释放。\n' : '') +
        (instance?.public_ip ? `\n当前公网 IP：${instance.public_ip}` : ''),
    )
    if (!confirmed) return
    const typed = window.prompt(`请输入实例名「${name}」以确认删除：`)
    if (typed?.trim() !== name) {
      toast('实例名不一致，已取消删除', 'warn')
      return
    }
    try {
      const submitted = await api.deleteInstance(account.id, instanceKey)
      toast('已提交删除任务，请稍候…', 'ok')
      await runJob(submitted, '实例已删除')
    } catch (error) {
      reportError(error, '删除实例失败')
    }
  }

  private openSettings(): void {
    const settings = this.requireSettings()
    if (!settings) return
    openSettings(settings, () => void loadOverview(), openDevices, openLogs)
  }
}

/**
 * 顶栏四格汇总。
 *
 * 所有数值（含「占用最高的一项」与单位换算）都由后端 `summary` 给出 ——
 * 前端不排序、不比较、不做 toFixed。
 */
function metricCells(summary: OverviewSummary, loading: boolean): HTMLElement[] {
  const dash = (value: string): string => (loading ? '—' : value)
  const disabled = summary.accounts_total - summary.accounts_enabled

  return [
    cell({
      icon: icons.server,
      tone: 'blue',
      label: '账号',
      value: dash(String(summary.accounts_enabled)),
      suffix: loading ? '' : '个',
      sub: loading
        ? ''
        : disabled > 0
          ? `${disabled} 个已停用`
          : `共 ${summary.accounts_total} 个，全部启用`,
    }),
    cell({
      icon: icons.power,
      tone: summary.instances_running > 0 ? 'green' : 'muted',
      label: '运行中实例',
      value: dash(String(summary.instances_running)),
      suffix: loading ? '' : '台',
      sub: loading ? '' : `共 ${summary.instances_total} 台`,
    }),
    cell({
      icon: icons.chart,
      tone: 'cyan',
      label: '本账期用量',
      value: dash(summary.used_human),
      suffix: '',
      sub: loading
        ? ''
        : summary.worst_subject
          ? `最高 ${summary.worst_percent_text}：${summary.worst_subject}`
          : '暂无采样',
    }),
    cell({
      icon: icons.alert,
      tone: summary.threshold_fired > 0 ? 'red' : 'amber',
      label: '阈值告警',
      value: dash(String(summary.threshold_fired)),
      suffix: loading ? '' : '项',
      sub: loading ? '' : summary.threshold_fired > 0 ? '本账期已触发' : '一切正常',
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
      el('span', { class: 'metric-label', text: options.label }),
      el(
        'strong',
        { class: 'metric-value' },
        options.value,
        options.suffix ? el('small', { text: options.suffix }) : null,
      ),
      options.sub ? el('span', { class: 'metric-sub', text: options.sub }) : null,
    ),
  )
}
