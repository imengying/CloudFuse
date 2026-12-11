/**
 * 主控制台外壳
 * ============================================================================
 * 结构：
 *
 *   app-shell
 *   ├ topbar        品牌 · 刷新/设置/日志/设备/退出
 *   ├ metric-strip  汇总（账号数 / 最长配额占用 / 超限数）
 *   ├ error-banner  概览失败提示
 *   └ account-grid  账号卡片
 *
 * 渲染策略：外壳构建一次，各区块按 `update(state)` 增量刷新，
 * 避免轮询时重建整棵树（会丢失滚动位置与焦点）。
 */

import { api, type AccountOverview } from '@/api/client'
import type { AppState } from '@/lib/store'
import { clearToasts, store, toast } from '@/lib/store'
import { el, iconSvg, iconButton } from '@/lib/dom'
import { icons } from '@/lib/icons'
import { bootstrap, loadOverview, logout, refreshAll, reportError, runJob } from '@/lib/actions'
import { currentTheme, THEME_EVENT, toggleTheme } from '@/lib/theme'
import { accountCard, type AccountCardHandlers } from '@/components/AccountCard'
import { openCreateAccount, openEditAccount } from '@/components/AccountForm'
import { openQuotaEditor } from '@/components/QuotaEditor'
import { openScheduleEditor } from '@/components/ScheduleEditor'
import { openHistory } from '@/components/HistoryModal'
import { openSettings } from '@/components/SettingsModal'
import { openLogs } from '@/components/LogPanel'
import { openDevices } from '@/components/SessionDevices'
import { renderLogin } from '@/components/LoginModal'
import { renderToasts } from '@/components/ToastStack'
import { onUnauthorized } from '@/api/client'
import { handleUnauthorized } from '@/lib/actions'

const POLL_MS = 60_000

export class App {
  private readonly root: HTMLElement
  private grid: HTMLElement | null = null
  private metricStrip: HTMLElement | null = null
  private errorBanner: HTMLElement | null = null
  private toasts: HTMLElement | null = null
  private pollTimer: number | null = null
  private lastPhase: AppState['phase'] | null = null

  private readonly handlers: AccountCardHandlers = {
    onEdit: (account) => this.editAccount(account),
    onQuotaEdit: (account, quota) => {
      const settings = store.get().settings
      if (!settings) return
      openQuotaEditor(account, quota, settings, () => void loadOverview())
    },
    onPower: (account, instanceKey, action) => void this.power(account, instanceKey, action),
    onSchedule: (account, instanceKey) => {
      const instance = account.instances.find((item) => item.key === instanceKey)
      const settings = store.get().settings
      if (!instance || !settings) return
      openScheduleEditor(account, instance, settings.timezone, () => void loadOverview())
    },
    onDelete: (account) => void this.deleteAccount(account),
  }

  constructor(root: HTMLElement) {
    this.root = root
    onUnauthorized(handleUnauthorized)
    store.subscribe((state) => this.onStateChange(state))
  }

  start(): void {
    this.lastPhase = store.get().phase
    this.switchPhase(store.get())
    void bootstrap()
    this.schedulePoll()

    document.addEventListener('visibilitychange', () => {
      if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
      this.pollTimer = null
      if (!document.hidden) void this.poll()
    })
    window.addEventListener('beforeunload', () => {
      if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
      clearToasts()
    })
  }

  private schedulePoll(): void {
    if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
    this.pollTimer = null
    if (document.hidden) return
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
    }
    if (this.toasts) renderToasts(this.toasts, [...state.toasts])
  }

  private switchPhase(state: Readonly<AppState>): void {
    this.teardown()
    if (state.phase === 'booting') {
      this.root.replaceChildren(el('div', { class: 'boot-screen' }, el('p', { text: '正在加载…' })))
      return
    }
    if (state.phase === 'unauthenticated') {
      renderLogin(this.root, state.session?.turnstile_site_key ?? '')
      return
    }
    this.renderShell(state)
  }

  // -------------------------------------------------------------------------
  // 外壳
  // -------------------------------------------------------------------------

  private renderShell(state: Readonly<AppState>): void {
    const toasts = el('div', { class: 'toast-stack' })
    this.toasts = toasts

    const refreshButton = iconButton({
      label: '刷新全部',
      icon: icons.refresh,
      onClick: () => void refreshAll(),
    })

    const themeButton = iconButton({
      label: '切换主题',
      icon: currentTheme() === 'dark' ? icons.sun : icons.moon,
      onClick: () => {
        const next = toggleTheme()
        const icon = themeButton.querySelector('svg')
        if (icon) icon.replaceWith(iconSvg(next === 'dark' ? icons.sun : icons.moon, 18))
      },
    })
    window.addEventListener(THEME_EVENT, () => {
      const icon = themeButton.querySelector('svg')
      if (icon) icon.replaceWith(iconSvg(currentTheme() === 'dark' ? icons.sun : icons.moon, 18))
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
          // 标志与 favicon 是同一份 SVG：改一处不会两边不一致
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
          iconButton({ label: '退出登录', icon: icons.logout, onClick: () => void logout() }),
        ),
      ),
      metrics,
      banner,
      grid,
      el(
        'button',
        {
          class: 'fab',
          'aria-label': '添加账号',
          on: { click: () => this.createAccount() },
        },
        iconSvg(icons.plus, 20),
      ),
      toasts,
    )
    this.root.replaceChildren(shell)
    this.updateShell(state)
  }

  private updateShell(state: Readonly<AppState>): void {
    if (!this.grid || !this.metricStrip || !this.errorBanner) return
    const overview = state.overview

    if (state.overviewError) {
      this.errorBanner.hidden = false
      this.errorBanner.replaceChildren(
        el('span', { text: `加载失败：${state.overviewError}` }),
        el('button', { class: 'button button--ghost button--small', text: '重试', on: { click: () => void loadOverview() } }),
      )
    } else {
      this.errorBanner.hidden = true
    }

    if (!overview) {
      if (!state.overviewLoading) {
        this.grid.replaceChildren(el('p', { class: 'empty-hint', text: '还没有云账号。点击右下角按钮开始。' }))
      }
      return
    }

    this.metricStrip.replaceChildren(...metricCells(overview.accounts))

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
    if (this.pollTimer !== null) window.clearTimeout(this.pollTimer)
    this.pollTimer = null
    this.grid = null
    this.metricStrip = null
    this.errorBanner = null
    this.toasts = null
    this.root.replaceChildren()
  }

  // -------------------------------------------------------------------------
  // 操作
  // -------------------------------------------------------------------------

  private requireSettings() {
    const settings = store.get().settings
    if (!settings) {
      toast('设置尚未加载，请稍后重试', 'warn')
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
      await runJob(submitted, action === 'start' ? '已提交开机' : '已提交停机')
    } catch (error) {
      reportError(error, '操作失败')
    }
  }

  private openSettings(): void {
    const settings = this.requireSettings()
    if (!settings) return
    openSettings(
      settings,
      () => void loadOverview(),
      openDevices,
      openLogs,
    )
  }
}

/** 顶部汇总：账号数 / 最高占用 / 超限数。 */
function metricCells(accounts: AccountOverview[]): HTMLElement[] {
  const enabled = accounts.filter((account) => account.enabled)
  const quotas = accounts.flatMap((account) => account.quotas)
  const worst = quotas
    .filter((quota) => quota.percent !== null)
    .sort((a, b) => (b.percent ?? 0) - (a.percent ?? 0))[0]
  const overLimit = quotas.filter((quota) => quota.threshold_fired).length

  return [
    cell('账号', String(enabled.length), `${accounts.length} 个共${accounts.length === enabled.length ? '，全部启用' : `，${accounts.length - enabled.length} 个停用`}`),
    cell('最高配额占用', worst?.percent !== null && worst !== undefined ? `${worst.percent.toFixed(1)}%` : '—', worst?.label ?? '暂无采样'),
    cell('阈值触发', String(overLimit), overLimit > 0 ? '本账期' : '一切正常'),
  ]
}

function cell(label: string, value: string, sub: string): HTMLElement {
  return el(
    'div',
    { class: 'metric-cell' },
    el('span', { class: 'metric-label', text: label }),
    el('strong', { class: 'metric-value', text: value }),
    el('span', { class: 'metric-sub', text: sub }),
  )
}

export { openHistory }
