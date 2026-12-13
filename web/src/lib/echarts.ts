/**
 * ECharts 按需注册
 * ============================================================================
 * 只被 `HistoryModal` 通过动态 `import()` 引入，因此单独打成一个 chunk，
 * 不进入首屏 bundle。
 */

import * as echarts from 'echarts/core'
import { BarChart, LineChart } from 'echarts/charts'
import { GridComponent, MarkLineComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

echarts.use([LineChart, BarChart, GridComponent, TooltipComponent, MarkLineComponent, CanvasRenderer])

export default echarts
