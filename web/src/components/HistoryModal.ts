/**
 * 历史用量图表
 * ============================================================================
 * ECharts 通过动态 `import()` 按需加载：只在用户真正点开图表时才下载，
 * 不进入首屏 bundle。注册的模块见 `lib/echarts.ts`。
 */

import { el, iconSvg } from '@/lib/dom'

import { api, formatTime, humanBytes, type UsageHistoryResponse } from '@/api/client'
import { icons } from '@/lib/icons'
import { openModal } from '@/components/Modal'
import { toast } from '@/lib/store'
import type echartsType from '@/lib/echarts'

/**
 * ECharts 的共享加载 promise。
 *
 * 悬停预加载与真正打开图表都会调用它 —— 缓存 promise 保证只发一次
 * `import()`，不会因为先后触发而重复下载 chunk。
 */
let echartsPromise: Promise<typeof echartsType> | null = null

function loadECharts(): Promise<typeof echartsType> {
  echartsPromise ??= import('@/lib/echarts').then((module) => module.default)
  return echartsPromise
}

/**
 * 预加载图表模块。
 *
 * 由卡片的「历史」按钮在 `pointerenter` / `focus` 时调用：用户从悬停到
 * 点下通常有几百毫秒，足够把 chunk 拉下来，点开时图表几乎立即可见。
 * 失败时静默 —— 预加载不该产生任何用户可见的错误。
 */
export function preloadHistoryChart(): void {
  void loadECharts().catch(() => {
    // 预加载失败无关紧要：真正打开时会再走一次，并给出错误提示
    echartsPromise = null
  })
}

export interface HistoryTarget {
  accountId: number
  scope: 'account' | 'instance'
  subject: string
}

/** 打开历史用量图表。 */
export function openHistory(target: HistoryTarget): void {
  const body = el('div', { class: 'history' }, spinner())
  openModal('历史用量', body)

  void (async () => {
    try {
      const data = await api.history(target.accountId, target.scope, target.subject)
      body.replaceChildren(...renderHistory(data))
    } catch (error) {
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

function renderHistory(data: UsageHistoryResponse): Node[] {
  const nodes: Node[] = [
    el(
      'div',
      { class: 'history-head' },
      el('strong', { text: data.label }),
      el('span', { class: 'text-muted', text: `账期口径：${data.period_label}` }),
    ),
  ]

  if (data.hourly.length === 0 && data.daily.length === 0) {
    nodes.push(el('p', { class: 'empty-hint', text: '还没有足够的采样点。巡检每 5 分钟一次，稍后再看。' }))
    return nodes
  }

  const hourly = el('div', { class: 'chart', id: 'cloudfuse-chart-hourly' })
  const daily = el('div', { class: 'chart', id: 'cloudfuse-chart-daily' })
  nodes.push(
    el('h3', { class: 'chart-title', text: '按小时（当月累计）' }),
    hourly,
    el('h3', { class: 'chart-title', text: '按天（当月累计）' }),
    daily,
  )

  // 图表在节点挂载后再初始化（需要容器有尺寸）
  requestAnimationFrame(() => {
    void loadECharts().then((echarts) => {
      drawChart(echarts, hourly, data.hourly)
      drawChart(echarts, daily, data.daily)
    })
  })
  return nodes
}

interface ChartLike {
  setOption: (option: unknown) => void
  resize: () => void
  dispose: () => void
}

function drawChart(
  echarts: { init: (node: HTMLElement) => ChartLike },
  node: HTMLElement,
  samples: UsageHistoryResponse['hourly'],
): void {
  if (samples.length === 0) {
    node.append(el('p', { class: 'empty-hint', text: '暂无数据' }))
    return
  }
  const chart = echarts.init(node)
  const quota = samples.find((sample) => sample.quota_bytes !== null)?.quota_bytes ?? null
  chart.setOption({
    grid: { left: 56, right: 24, top: 24, bottom: 40 },
    tooltip: {
      trigger: 'axis',
      formatter: (params: { value: number; axisValue: string }[]) => {
        const point = params[0]
        if (!point) return ''
        return `${point.axisValue}<br/>累计 ${humanBytes(point.value)}`
      },
    },
    xAxis: {
      type: 'category',
      data: samples.map((sample) => formatTime(sample.recorded_at, false)),
      axisLabel: { fontSize: 11 },
    },
    yAxis: {
      type: 'value',
      axisLabel: { fontSize: 11, formatter: (value: number) => humanBytes(value) },
    },
    series: [
      {
        type: 'line',
        smooth: true,
        showSymbol: false,
        data: samples.map((sample) => sample.used_bytes),
        lineStyle: { width: 2 },
        areaStyle: { opacity: 0.15 },
        markLine:
          quota === null
            ? undefined
            : {
                silent: true,
                symbol: 'none',
                lineStyle: { type: 'dashed' },
                data: [{ yAxis: quota, label: { formatter: `套餐 ${humanBytes(quota)}` } }],
              },
      },
    ],
  })
  window.addEventListener('resize', () => chart.resize())
}
