/**
 * 历史用量图表
 * ============================================================================
 * ECharts 通过动态 `import()` 按需加载：只在用户真正点开图表时才下载，
 * 不进入首屏 bundle。支持「24 小时（折线）」与「30 天（柱状）」切换，
 * 并展示时段新增用量、阈值参考线与深浅色主题联动。
 */

import { el, iconSvg, segmented } from '@/lib/dom'
import { api, humanBytes, type UsageHistoryResponse, type UsageSample } from '@/api/client'
import { icons } from '@/lib/icons'
import { openModal } from '@/components/Modal'
import { toast } from '@/lib/store'
import { currentTheme, THEME_EVENT } from '@/lib/theme'
import type echartsType from '@/lib/echarts'

let echartsPromise: Promise<typeof echartsType> | null = null

function loadECharts(): Promise<typeof echartsType> {
  echartsPromise ??= import('@/lib/echarts').then((module) => module.default)
  return echartsPromise
}

/** 悬停预加载图表 chunk；静默忽略失败。 */
export function preloadHistoryChart(): void {
  void loadECharts().catch(() => {
    echartsPromise = null
  })
}

export interface HistoryTarget {
  accountId: number
  scope: 'account' | 'instance'
  subject: string
}

export type HistoryRange = 'hourly' | 'daily'

export interface TimelineSlot {
  label: string
  usedBytes: number | null
  deltaBytes: number | null
  period: string | null
}

const HOUR_MS = 3_600_000
const DAY_MS = 86_400_000

/**
 * 把后端原始采样点规整成固定槽位时间轴（25 个小时槽或 31 个日槽），
 * 并计算同账期内相邻槽位的新增用量。
 *
 * `dayOffsetMinutes` 表示日账期时区偏移（阿里云 +480 北京时间，AWS 0 UTC），
 * 避免按 UTC 零点整除把北京时间的日采样错位一天。
 */
export function buildTimelineSlots(
  samples: UsageSample[],
  range: HistoryRange,
  nowMs = Date.now(),
  dayOffsetMinutes = 0,
): TimelineSlot[] {
  const step = range === 'hourly' ? HOUR_MS : DAY_MS
  const count = range === 'hourly' ? 25 : 31
  const offsetMs = range === 'daily' ? dayOffsetMinutes * 60_000 : 0
  const bucketOf = (ts: number): number =>
    Math.floor((ts + offsetMs) / step) * step - offsetMs
  const anchor = bucketOf(nowMs)
  const start = anchor - (count - 1) * step

  const byBucket = new Map<number, UsageSample>()
  for (const sample of samples) {
    const bucket = bucketOf(sample.recorded_at)
    const prev = byBucket.get(bucket)
    if (!prev || sample.recorded_at >= prev.recorded_at) {
      byBucket.set(bucket, sample)
    }
  }

  const slots: TimelineSlot[] = []
  let prevSample: UsageSample | null = null

  for (let i = 0; i < count; i += 1) {
    const ts = start + i * step
    const sample = byBucket.get(ts) ?? null
    const label =
      range === 'hourly'
        ? (() => {
            const d = new Date(ts)
            return `${String(d.getHours()).padStart(2, '0')}:00`
          })()
        : (() => {
            // 按账期所在时区格式化月/日，与浏览器本地时区无关
            const d = new Date(ts + offsetMs)
            return `${d.getUTCMonth() + 1}/${d.getUTCDate()}`
          })()

    let deltaBytes: number | null = null
    if (sample && prevSample && sample.period === prevSample.period) {
      deltaBytes = Math.max(0, sample.used_bytes - prevSample.used_bytes)
    }
    if (sample) prevSample = sample

    slots.push({
      label,
      usedBytes: sample ? sample.used_bytes : null,
      deltaBytes,
      period: sample ? sample.period : null,
    })
  }
  return slots
}

interface ChartLike {
  setOption: (option: unknown, notMerge?: boolean) => void
  resize: () => void
  dispose: () => void
}

/** 打开历史用量图表。 */
export function openHistory(target: HistoryTarget): void {
  const body = el('div', { class: 'history' }, spinner())
  let disposed = false
  let chart: ChartLike | null = null
  let cleanupListeners: (() => void) | null = null

  const disposeChart = (): void => {
    cleanupListeners?.()
    cleanupListeners = null
    if (chart) {
      chart.dispose()
      chart = null
    }
  }

  openModal('历史用量', body, undefined, {
    className: 'modal--chart',
    eyebrow: 'TRAFFIC HISTORY',
    onClose: () => {
      disposed = true
      disposeChart()
    },
  })

  void (async () => {
    try {
      const [data, echarts] = await Promise.all([
        api.history(target.accountId, target.scope, target.subject),
        loadECharts(),
      ])
      if (disposed) return
      renderHistory(body, data, echarts, (nextChart, cleanup) => {
        disposeChart()
        chart = nextChart
        cleanupListeners = cleanup
      })
    } catch (error) {
      if (disposed) return
      const message = error instanceof Error ? error.message : String(error)
      body.replaceChildren(el('p', { class: 'text-danger', text: `加载失败：${message}` }))
      toast(message, 'danger')
    }
  })()
}

function spinner(): HTMLElement {
  const node = el('div', { class: 'loading' })
  node.append(iconSvg(icons.spinner, 18))
  node.append(el('span', { text: '加载中…' }))
  return node
}

function renderHistory(
  container: HTMLElement,
  data: UsageHistoryResponse,
  echarts: { init: (node: HTMLElement) => ChartLike },
  register: (chart: ChartLike, cleanup: () => void) => void,
): void {
  const subtitleParts = [data.period, data.period_label]
  if (data.quota_bytes !== null) subtitleParts.push(`额度 ${humanBytes(data.quota_bytes)}`)
  if (data.threshold_bytes > 0) subtitleParts.push(`阈值 ${humanBytes(data.threshold_bytes)}`)

  let activeRange: HistoryRange = data.hourly.length > 0 ? 'hourly' : 'daily'
  const toolbarHost = el('div', { class: 'history-toolbar' })
  const chartBox = el('div', { class: 'chart chart--tall', id: 'cloudfuse-history-chart' })

  const head = el(
    'div',
    { class: 'history-head' },
    el('strong', { text: data.label }),
    el('span', { class: 'text-muted', text: subtitleParts.filter(Boolean).join(' · ') }),
  )

  if (data.hourly.length === 0 && data.daily.length === 0) {
    container.replaceChildren(head, el('p', { class: 'empty-hint', text: '暂无采样数据' }))
    return
  }

  let chart: ChartLike | null = null

  const paintChart = (): void => {
    if (!chart) return
    const samples = activeRange === 'hourly' ? data.hourly : data.daily
    const slots = buildTimelineSlots(
      samples,
      activeRange,
      Date.now(),
      data.day_offset_minutes ?? 0,
    )
    chart.setOption(buildOption(data, slots, activeRange, currentTheme() === 'dark'), true)
  }

  const paintToolbar = (): void => {
    toolbarHost.replaceChildren(
      segmented<HistoryRange>({
        value: activeRange,
        items: [
          ['hourly', '24 小时'],
          ['daily', '30 天'],
        ],
        onChange: (next) => {
          activeRange = next
          paintToolbar()
          paintChart()
        },
      }),
    )
  }

  paintToolbar()
  container.replaceChildren(head, toolbarHost, chartBox)

  requestAnimationFrame(() => {
    if (!chartBox.isConnected) return
    chart = echarts.init(chartBox)
    paintChart()
    const onResize = (): void => chart?.resize()
    const onTheme = (): void => paintChart()
    window.addEventListener('resize', onResize)
    window.addEventListener(THEME_EVENT, onTheme)
    register(chart, () => {
      window.removeEventListener('resize', onResize)
      window.removeEventListener(THEME_EVENT, onTheme)
    })
  })
}

function buildOption(
  data: UsageHistoryResponse,
  slots: TimelineSlot[],
  range: HistoryRange,
  dark: boolean,
): Record<string, unknown> {
  const accent = dark ? '#5aa2ff' : '#2563eb'
  const muted = dark ? '#9aa4b2' : '#64748b'
  const split = dark ? 'rgba(255,255,255,0.08)' : 'rgba(15,23,42,0.08)'
  const warn = '#f59e0b'
  const danger = '#ef4444'

  const markLineData: Record<string, unknown>[] = []
  if (data.threshold_bytes > 0) {
    markLineData.push({
      yAxis: data.threshold_bytes,
      lineStyle: { type: 'dashed', color: warn, width: 1.5 },
      label: {
        formatter: `阈值 ${humanBytes(data.threshold_bytes)}`,
        color: warn,
        fontSize: 11,
      },
    })
  }
  if (data.quota_bytes !== null) {
    markLineData.push({
      yAxis: data.quota_bytes,
      lineStyle: { type: 'dashed', color: danger, width: 1.2 },
      label: {
        formatter: `额度 ${humanBytes(data.quota_bytes)}`,
        color: danger,
        fontSize: 11,
      },
    })
  }

  const deltaLabel = range === 'hourly' ? '本小时新增' : '当日新增'

  const seriesItem: Record<string, unknown> =
    range === 'hourly'
      ? {
          type: 'line',
          smooth: true,
          connectNulls: false,
          showSymbol: false,
          data: slots.map((slot) => slot.usedBytes),
          lineStyle: { width: 2, color: accent },
          itemStyle: { color: accent },
          areaStyle: { opacity: 0.14, color: accent },
        }
      : {
          type: 'bar',
          barMaxWidth: 18,
          data: slots.map((slot) => slot.usedBytes),
          itemStyle: { color: accent, borderRadius: [4, 4, 0, 0] },
        }

  if (markLineData.length > 0) {
    seriesItem.markLine = {
      silent: true,
      symbol: 'none',
      data: markLineData,
    }
  }

  return {
    grid: { left: 64, right: 24, top: 24, bottom: 36 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: dark ? '#1f242c' : '#ffffff',
      borderColor: dark ? '#333b48' : '#e2e8f0',
      textStyle: { color: dark ? '#e5e7eb' : '#0f172a', fontSize: 12 },
      formatter: (params: { dataIndex: number }[]) => {
        const first = params[0]
        if (!first) return ''
        const slot = slots[first.dataIndex]
        if (!slot || slot.usedBytes === null) return `${slot?.label ?? ''}<br/>暂无采样`
        const lines = [slot.label, `账期累计：${humanBytes(slot.usedBytes)}`]
        if (slot.deltaBytes !== null) {
          lines.push(`${deltaLabel}：+${humanBytes(slot.deltaBytes)}`)
        }
        return lines.join('<br/>')
      },
    },
    xAxis: {
      type: 'category',
      data: slots.map((slot) => slot.label),
      axisLabel: { fontSize: 11, color: muted },
      axisLine: { lineStyle: { color: split } },
    },
    yAxis: {
      type: 'value',
      axisLabel: { fontSize: 11, color: muted, formatter: (value: number) => humanBytes(value) },
      splitLine: { lineStyle: { color: split } },
    },
    series: [seriesItem],
  }
}
