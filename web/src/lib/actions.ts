/**
 * 动作层
 * ============================================================================
 * 所有「会话探测 / 拉取概览 / 提交任务 / 登出」都集中在这里，
 * 组件只调用这些函数，不直接碰 api 与 store。
 */

import { ApiError, api, waitForJob, type AcceptedJob } from '@/api/client'
import { store, toast } from '@/lib/store'

/** 探测会话，已登录时顺带拿回概览与设置，单次请求直达主页。 */
export async function bootstrap(): Promise<void> {
  try {
    const session = await api.session(true)
    if (session.authenticated) {
      store.update({
        phase: 'ready',
        session,
        overview: session.overview ?? null,
        settings: session.settings ?? null,
        bootError: '',
      })
      if (!session.settings) void loadSettings()
      if (!session.overview) void loadOverview()
    } else {
      store.update({ phase: 'unauthenticated', session, bootError: '' })
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    store.update({ phase: 'unauthenticated', bootError: message })
  }
}

export async function login(
  username: string,
  password: string,
  turnstileToken: string,
): Promise<void> {
  const session = await api.login(username, password, turnstileToken)
  if (!session.authenticated) {
    throw new ApiError('登录会话未生效，请检查浏览器 Cookie 设置', 0)
  }
  store.update({
    phase: 'ready',
    session,
    overview: session.overview ?? null,
    settings: session.settings ?? null,
    bootError: '',
  })
  if (!session.settings) void loadSettings()
  if (!session.overview) void loadOverview()
}

export async function logout(): Promise<void> {
  try {
    await api.logout()
  } finally {
    endSession()
  }
}

export function handleUnauthorized(): void {
  if (store.get().phase !== 'ready') return
  endSession()
  toast('登录已失效，请重新登录', 'warn')
}

function endSession(): void {
  const siteKey = store.get().session?.turnstile_site_key ?? ''
  store.reset()
  store.update({
    phase: 'unauthenticated',
    session: { authenticated: false, turnstile_site_key: siteKey },
  })
  void refreshUnauthenticatedSession()
}

async function refreshUnauthenticatedSession(): Promise<void> {
  try {
    const session = await api.session(false)
    if (store.get().phase === 'unauthenticated' && !session.authenticated) {
      store.update({ session })
    }
  } catch {
    // 保留旧的 turnstile_site_key，不干扰登录页
  }
}

let overviewRequest = 0

/** 定时轮询可跳过重复请求。写入后的刷新始终读取最新快照。 */
export async function loadOverview(): Promise<void> {
  const { phase, session } = store.get()
  if (phase !== 'ready') return
  const requestId = ++overviewRequest
  const isCurrent = (): boolean => requestId === overviewRequest && store.get().session === session
  store.update({ overviewLoading: true })
  try {
    const overview = await api.overview()
    if (isCurrent()) store.update({ overview, overviewError: '', overviewLoading: false })
  } catch (error) {
    if (!isCurrent()) return
    if (error instanceof ApiError && error.isUnauthorized) return
    const message = error instanceof Error ? error.message : String(error)
    store.update({ overviewError: message, overviewLoading: false })
  }
}

let settingsRequest: { session: unknown; promise: Promise<void> } | null = null

export async function loadSettings(): Promise<void> {
  const { session } = store.get()
  if (settingsRequest && settingsRequest.session === session) {
    return settingsRequest.promise
  }
  const current: { session: unknown; promise: Promise<void> } = {
    session,
    promise: Promise.resolve(),
  }
  current.promise = (async () => {
    try {
      const settings = await api.settings()
      if (store.get().session === session) store.update({ settings })
    } catch (error) {
      if (store.get().session !== session || (error instanceof ApiError && error.isUnauthorized)) return
      const message = error instanceof Error ? error.message : String(error)
      toast(`读取设置失败：${message}`, 'danger')
    } finally {
      if (settingsRequest === current) settingsRequest = null
    }
  })()
  settingsRequest = current
  return current.promise
}

type SettingsModalModule = typeof import('@/components/SettingsModal')
let settingsModalPromise: Promise<SettingsModalModule> | null = null

/** 按需加载设置弹窗模块并缓存 Promise；失败时重置以便下次重试。 */
export function loadSettingsModal(): Promise<SettingsModalModule> {
  settingsModalPromise ??= import('@/components/SettingsModal').catch((error) => {
    settingsModalPromise = null
    throw error
  })
  return settingsModalPromise
}

/** 空闲或悬停时静默预加载设置弹窗 chunk，避免首次点击等待网络下载。 */
export function preloadSettingsModal(): void {
  void loadSettingsModal().catch(() => {})
}

/** 即使任务失败，也要展示已经写入的配置、采集错误和部分完成的结果。 */
export async function runJob(submitted: AcceptedJob, successText: string): Promise<boolean> {
  try {
    const job = await waitForJob(submitted.job_id, submitted.job_type === 'refresh_all' ? {
      timeoutMs: 300_000,
      onProgress: ({ completed, total }) => {
        const refreshProgress = `${completed}/${total}`
        if (store.get().refreshProgress !== refreshProgress) store.update({ refreshProgress })
      },
    } : {})
    const success = job.status === 'success'
    if (success) toast(job.result_msg || successText, 'ok')
    else toast(job.error_msg || '任务执行失败', 'danger')
    return success
  } catch (error) {
    reportError(error, '任务执行失败')
    return false
  } finally {
    await loadOverview()
  }
}

/** 刷新全部账号。 */
export async function refreshAll(): Promise<void> {
  if (store.get().refreshingAll) return
  store.update({ refreshingAll: true })
  try {
    const submitted = await api.refreshAll()
    toast('已提交刷新任务', 'ok')
    await runJob(submitted, '刷新完成')
  } catch (error) {
    reportError(error, '刷新失败')
  } finally {
    store.update({ refreshingAll: false, refreshProgress: '' })
  }
}

/** 刷新单个账号。 */
export async function refreshAccount(accountId: number): Promise<void> {
  try {
    const submitted = await api.refreshAccount(accountId)
    await runJob(submitted, '刷新完成')
  } catch (error) {
    reportError(error, '刷新失败')
  }
}

/** 统一下单失败处理：401 交给 handleUnauthorized。 */
export function reportError(error: unknown, fallback: string): void {
  if (error instanceof ApiError && error.isUnauthorized) return
  const message = error instanceof Error ? error.message : String(error)
  toast(message || fallback, 'danger')
}
