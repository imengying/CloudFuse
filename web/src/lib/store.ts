/**
 * 全局状态与订阅
 * ============================================================================
 * 一个极小的可观察状态：组件订阅它，动作函数修改它。
 *
 * 不用 Proxy 做响应式：控制台每次更新都是「整块数据换掉」（概览 / 设置），
 * 粗粒度订阅更可控，也避免深层代理的调试成本。
 */

import type { OverviewResponse, SessionResponse, SettingsResponse } from '@/api/client'

type Phase = 'booting' | 'unauthenticated' | 'ready'
type ToastTone = 'ok' | 'danger' | 'warn'

export interface Toast {
  id: number
  text: string
  tone: ToastTone
}

export interface AppState {
  phase: Phase
  bootError: string
  session: SessionResponse | null
  overview: OverviewResponse | null
  overviewLoading: boolean
  overviewError: string
  refreshingAll: boolean
  refreshProgress: string
  settings: SettingsResponse | null
  toasts: Toast[]
}

function initialState(): AppState {
  return {
    phase: 'booting',
    bootError: '',
    session: null,
    overview: null,
    overviewLoading: false,
    overviewError: '',
    refreshingAll: false,
    refreshProgress: '',
    settings: null,
    toasts: [],
  }
}

type Listener = (state: Readonly<AppState>) => void

class Store {
  private state: AppState = initialState()
  private listeners = new Set<Listener>()

  get(): Readonly<AppState> {
    return this.state
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  update(patch: Partial<AppState>): void {
    this.state = { ...this.state, ...patch }
    for (const listener of this.listeners) listener(this.state)
  }

  reset(): void {
    this.update(initialState())
  }
}

export const store = new Store()

// ---------------------------------------------------------------------------
// Toast
// ---------------------------------------------------------------------------

let toastId = 0
const TOAST_TTL_MS = 4200

export function toast(text: string, tone: ToastTone = 'ok'): void {
  const id = ++toastId
  store.update({ toasts: [...store.get().toasts, { id, text, tone }] })
  window.setTimeout(() => {
    store.update({ toasts: store.get().toasts.filter((item) => item.id !== id) })
  }, TOAST_TTL_MS)
}

export function dismissToast(id: number): void {
  store.update({ toasts: store.get().toasts.filter((item) => item.id !== id) })
}

export function clearToasts(): void {
  store.update({ toasts: [] })
}
