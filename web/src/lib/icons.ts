/**
 * 图标集合
 * ============================================================================
 * 按名引入实际用到的 Lucide 图标，保持首屏包体积精简。
 */

import {
  Activity,
  AlertTriangle,
  BarChart3,
  Check,
  Eye,
  EyeOff,
  Loader2,
  LogOut,
  MonitorSmartphone,
  Moon,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  Server,
  Settings,
  Sun,
  Trash2,
  X,
} from 'lucide'

/** 图标节点类型（与 lucide 的 `IconNode` 对齐）。 */
export type IconNode = readonly (readonly [string, Record<string, string | number | undefined>])[]

/** 语义化图标表。 */
export const icons = {
  activity: Activity as IconNode,
  alert: AlertTriangle as IconNode,
  chart: BarChart3 as IconNode,
  check: Check as IconNode,
  eye: Eye as IconNode,
  eyeOff: EyeOff as IconNode,
  spinner: Loader2 as IconNode,
  logout: LogOut as IconNode,
  devices: MonitorSmartphone as IconNode,
  pencil: Pencil as IconNode,
  plus: Plus as IconNode,
  power: Power as IconNode,
  refresh: RefreshCw as IconNode,
  server: Server as IconNode,
  settings: Settings as IconNode,
  trash: Trash2 as IconNode,
  close: X as IconNode,
  sun: Sun as IconNode,
  moon: Moon as IconNode,
} as const
