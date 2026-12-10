import { App } from '@/App'
import { mustGetById } from '@/lib/dom'
import { initTheme } from '@/lib/theme'
import './style.css'

/**
 * 应用入口。
 *
 * 首屏颜色已由 `theme-init.js` 落地（在 `<head>` 里同步执行），
 * 这里只装运行时同步（跟随系统、跨标签页）。
 */
initTheme()

const root = mustGetById('app')
const app = new App(root)
app.start()
