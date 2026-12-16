/**
 * 历史用量图表（对齐 CDT-Monitor 单色玻璃质感视觉体系）
 * ============================================================================
 * ECharts 通过动态 `import()` 按需加载：只在用户真正点开图表时才下载，
 * 不进入首屏 bundle。支持「24 小时（平滑折线）」与「30 天（圆角柱状）」切换，
 * 缺口不连线，阈值与曲线同数量级时绘制虚线参考，并随深浅色主题即时联动。
 */

import { el, iconSvg, segmented } from '@/lib/dom'
import { api, humanBytes, type TimelineSlot, type UsageHistoryResponse } from '@/api/client'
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

interface HistoryTarget {
  accountId: number
  scope: 'account' | 'instance'
  subject: string
  title?: string
}

type HistoryRange = 'hourly' | 'daily'

interface ChartLike {
  setOption: (option: unknown, notMerge?: boolean) => void
  resize: () => void
  dispose: () => void
}

interface ChartPalette {
  ink: string
  bar: string
  grid: string
  axisText: string
  tooltipBg: string
  tooltipBorder: string
  symbolBorder: string
  threshold: string
}

/** 根据当前生效主题返回单色高对比图表配色（对齐 CDT-Monitor）。 */
function chartPalette(dark: boolean): ChartPalette {
  if (dark) {
    return {
      ink: '#e6e9ed',
      bar: '#dce4ef',
      grid: 'rgba(164, 173, 185, .18)',
      axisText: '#9aa1ab',
      tooltipBg: 'rgba(32, 37, 44, .96)',
      tooltipBorder: 'rgba(164, 173, 185, .34)',
      symbolBorder: '#1b1f25',
      threshold: '#f08a94',
    }
  }
  return {
    ink: '#181a1d',
    bar: '#2c2f33',
    grid: 'rgba(163, 169, 177, .32)',
    axisText: '#6d727b',
    tooltipBg: 'rgba(252, 253, 253, .97)',
    tooltipBorder: 'rgba(118, 125, 135, .36)',
    symbolBorder: '#fcfdfd',
    threshold: '#bd3645',
  }
}

/** 纵轴刻度标签：保持十进制单位一致，同时去掉多余的 `.00` 让坐标轴更清爽。 */
function formatAxisBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0'
  return humanBytes(bytes).replace(/(\.\d*?[1-9])0+(\s+[A-Z]+)$/, '$1$2').replace(/\.00(\s+[A-Z]+)$/, '$1')
}

function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (ch) =>
    ch === '&'
      ? '&amp;'
      : ch === '<'
        ? '&lt;'
        : ch === '>'
          ? '&gt;'
          : ch === '"'
            ? '&quot;'
            : '&#39;',
  )
}

/** 打开历史用量图表。 */
export function openHistory(target: HistoryTarget): void {
  const subtitle = el('p', { class: 'eyebrow modal-subtitle' })
  const toolbarHost = el('div', { class: 'history-toolbar' })
  const chartHost = el('div', { class: 'chart-host', role: 'img' })
  const emptyState = el(
    'div',
    { class: 'subtle-empty' },
    iconSvg(icons.chart, 28),
    el('span', { text: '等待采样数据' }),
  )
  const loadingState = el(
    'div',
    { class: 'subtle-empty' },
    iconSvg(icons.chart, 28, 'spin'),
    el('span', { text: '加载中…' }),
  )
  chartHost.hidden = true
  emptyState.hidden = true

  const chartArea = el('div', { class: 'chart-area' }, chartHost, emptyState, loadingState)
  const body = el('div', { class: 'history' }, toolbarHost, chartArea)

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

  openModal(target.title || '历史流量', body, undefined, {
    className: 'modal--chart',
    eyebrow: 'TRAFFIC HISTORY',
    subtitle,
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

      loadingState.hidden = true
      const quotaText = data.quota_bytes !== null ? `额度 ${humanBytes(data.quota_bytes)}` : ''
      const thresholdText =
        data.threshold_bytes > 0 ? `阈值 ${humanBytes(data.threshold_bytes)}` : '未设阈值'
      subtitle.textContent = [data.period, quotaText, thresholdText].filter(Boolean).join(' · ')

      let activeRange: HistoryRange = data.hourly.length > 0 || data.daily.length === 0 ? 'hourly' : 'daily'

      const renderCurrentRange = (): void => {
        if (disposed) return
        const slots = activeRange === 'hourly' ? data.hourly_slots : data.daily_slots
        const sampled = slots.filter((slot) => slot.used_bytes !== null).length
        const hasData = sampled > 0
        emptyState.hidden = hasData
        chartHost.hidden = !hasData

        if (!hasData) {
          disposeChart()
          return
        }

        if (!chart) {
          chart = echarts.init(chartHost)
          const onResize = (): void => chart?.resize()
          const onTheme = (): void => renderCurrentRange()
          window.addEventListener('resize', onResize)
          window.addEventListener(THEME_EVENT, onTheme)
          cleanupListeners = () => {
            window.removeEventListener('resize', onResize)
            window.removeEventListener(THEME_EVENT, onTheme)
          }
        }
        chart.setOption(buildOption(data, slots, activeRange, sampled, currentTheme() === 'dark'), true)
        chart.resize()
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
              if (activeRange === next) return
              activeRange = next
              paintToolbar()
              renderCurrentRange()
            },
          }),
        )
      }

      paintToolbar()
      requestAnimationFrame(() => {
        if (!disposed && chartHost.isConnected) renderCurrentRange()
      })
    } catch (error) {
      if (disposed) return
      const message = error instanceof Error ? error.message : String(error)
      loadingState.hidden = true
      chartHost.hidden = true
      emptyState.hidden = true
      chartArea.replaceChildren(el('p', { class: 'text-danger', text: `加载失败：${message}` }))
      toast(message, 'danger')
    }
  })()
}

function buildOption(
  data: UsageHistoryResponse,
  slots: TimelineSlot[],
  range: HistoryRange,
  sampled: number,
  dark: boolean,
): Record<string, unknown> {
  const palette = chartPalette(dark)
  const values = slots.map((slot) => slot.used_bytes)
  const maxValue = values.reduce<number>((max, value) => Math.max(max, value ?? 0), 0)
  const threshold = data.threshold_bytes
  // 阈值与当前曲线在同数量级时画出虚线参考，避免当月刚起步时把纵轴撑高导致曲线贴底
  const showThresholdLine = threshold > 0 && (maxValue <= 0 || threshold <= maxValue * 2.5)
  const ceiling = Math.max(maxValue, showThresholdLine ? threshold : 0)
  const deltaLabel = range === 'hourly' ? '本小时新增' : '当日新增'

  const common = {
    animation: false,
    grid: { top: 18, right: 20, bottom: 6, left: 6, containLabel: true },
    tooltip: {
      trigger: 'axis',
      backgroundColor: palette.tooltipBg,
      borderColor: palette.tooltipBorder,
      borderWidth: 1,
      textStyle: { color: palette.ink, fontSize: 12 },
      extraCssText: 'border-radius:10px;box-shadow:0 16px 32px -20px rgba(15,23,42,.42)',
      formatter: (params: unknown) => {
        const list = Array.isArray(params) ? params : [params]
        const first = list[0] as { dataIndex?: number } | undefined
        const slot = first?.dataIndex !== undefined ? slots[first.dataIndex] : undefined
        if (!slot || slot.used_bytes === null) return ''
        const stamp = escapeHtml(slot.tooltip_label)
        const deltaLine =
          slot.delta_bytes !== null
            ? `<div style="color:${palette.axisText};margin-top:2px">${deltaLabel} +${humanBytes(slot.delta_bytes)}</div>`
            : ''
        const thresholdLine =
          threshold > 0
            ? `<div style="color:${palette.threshold};margin-top:2px">告警阈值 ${humanBytes(threshold)}</div>`
            : ''
        return `<div style="font-weight:600;margin-bottom:2px">${stamp}</div>累计 ${humanBytes(slot.used_bytes)}${deltaLine}${thresholdLine}`
      },
    },
    xAxis: {
      type: 'category',
      boundaryGap: range === 'daily',
      data: slots.map((slot) => slot.label),
      axisLabel: { color: palette.axisText, fontSize: 11, interval: range === 'hourly' ? 4 : 5 },
      axisTick: { show: false },
      axisLine: { show: false },
    },
    yAxis: {
      type: 'value',
      min: 0,
      max: ceiling > 0 ? ceiling * 1.15 : undefined,
      splitNumber: 4,
      axisLabel: {
        color: palette.axisText,
        fontSize: 11,
        formatter: (value: number) => formatAxisBytes(value),
      },
      splitLine: { lineStyle: { color: palette.grid } },
    },
  }

  const thresholdSeries = showThresholdLine
    ? [
        {
          type: 'line',
          name: '告警阈值',
          data: slots.map(() => threshold),
          symbol: 'none',
          silent: true,
          lineStyle: { width: 1.4, type: 'dashed', color: palette.threshold },
        },
      ]
    : []

  if (range === 'daily') {
    return {
      ...common,
      series: [
        {
          type: 'bar',
          name: '累计流量',
          data: values,
          barMaxWidth: 26,
          itemStyle: { color: palette.bar, borderRadius: [4, 4, 0, 0] },
        },
        ...thresholdSeries,
      ],
    }
  }

  return {
    ...common,
    series: [
      {
        type: 'line',
        name: '累计流量',
        data: values,
        // 缺口不连线，避免把没采样的时段画成平滑曲线
        connectNulls: false,
        smooth: 0.2,
        showSymbol: sampled <= 4,
        symbolSize: 6,
        lineStyle: { width: 2.25, color: palette.ink },
        itemStyle: { color: palette.ink, borderColor: palette.symbolBorder, borderWidth: 2 },
      },
      ...thresholdSeries,
    ],
  }
}
