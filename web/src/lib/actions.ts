/**
 * 动作层
 * ============================================================================
 * 所有「会话探测 / 拉取概览 / 提交任务 / 登出」都集中在这里，
 * 组件只调用这些函数，不直接碰 api 与 store。
 */

import { ApiError, api, waitForJob, type AcceptedJob } from '@/api/client'
import { store, toast } from '@/lib/store'

/** 探测会话，已登录时顺带拿回概览，避免二次往返。 */
export async function bootstrap(): Promise<void> {
  try {
    const session = await api.session(true)
    if (session.authenticated) {
      store.update({
        phase: 'ready',
        session,
        overview: session.overview ?? null,
        bootError: '',
      })
      void loadSettings()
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
  await api.login(username, password, turnstileToken)
  await bootstrap()
  if (store.get().phase !== 'ready') {
    throw new ApiError('登录会话未生效，请检查浏览器 Cookie 设置', 0)
  }
}

export async function logout(): Promise<void> {
  const prevSiteKey = store.get().session?.turnstile_site_key ?? ''
  try {
    await api.logout()
  } finally {
    store.reset()
    store.update({
      phase: 'unauthenticated',
      session: { authenticated: false, turnstile_site_key: prevSiteKey },
    })
    void refreshUnauthenticatedSession()
  }
}

/** 会话失效：立刻回到登录页，保留 Turnstile 配置并刷新会话元数据。 */
export function handleUnauthorized(): void {
  if (store.get().phase === 'unauthenticated') return
  const prevSiteKey = store.get().session?.turnstile_site_key ?? ''
  store.reset()
  store.update({
    phase: 'unauthenticated',
    session: { authenticated: false, turnstile_site_key: prevSiteKey },
  })
  toast('登录已失效，请重新登录', 'warn')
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

export async function loadOverview(): Promise<void> {
  if (store.get().phase !== 'ready') return
  store.update({ overviewLoading: true })
  try {
    const overview = await api.overview()
    store.update({ overview, overviewError: '', overviewLoading: false })
  } catch (error) {
    if (error instanceof ApiError && error.isUnauthorized) return handleUnauthorized()
    const message = error instanceof Error ? error.message : String(error)
    store.update({ overviewError: message, overviewLoading: false })
  }
}

export async function loadSettings(): Promise<void> {
  try {
    const settings = await api.settings()
    store.update({ settings })
  } catch (error) {
    if (error instanceof ApiError && error.isUnauthorized) return handleUnauthorized()
    const message = error instanceof Error ? error.message : String(error)
    toast(`读取设置失败：${message}`, 'danger')
  }
}

/**
 * 提交一个任务并等待终态。
 *
 * 任务失败时把后端错误原样抛出，让调用方决定提示文案；
 * 这里只负责「轮询 + 刷新概览」。
 */
export async function runJob(submitted: AcceptedJob, successText: string): Promise<boolean> {
  try {
    const job = await waitForJob(submitted.job_id)
    if (job.status === 'success') {
      toast(job.result_msg || successText, 'ok')
      await loadOverview()
      return true
    }
    toast(job.error_msg || '任务执行失败', 'danger')
    return false
  } catch (error) {
    reportError(error, '任务执行失败')
    return false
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
    store.update({ refreshingAll: false })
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
  if (error instanceof ApiError && error.isUnauthorized) {
    handleUnauthorized()
    return
  }
  const message = error instanceof Error ? error.message : String(error)
  toast(message || fallback, 'danger')
}
