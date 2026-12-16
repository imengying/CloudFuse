import { fileURLToPath, URL } from 'node:url'
import { readFileSync } from 'node:fs'
import { defineConfig, transformWithOxc } from 'vite'

const themeInitPath = fileURLToPath(new URL('./src/theme-init.ts', import.meta.url))
const themeScript = async (): Promise<string> => {
  const { code } = await transformWithOxc(readFileSync(themeInitPath, 'utf8'), themeInitPath, {
    lang: 'ts',
    sourcemap: false,
  })
  return code
}

/**
 * 前端构建配置（纯 TypeScript，无框架）。
 *
 * 样式是手写 CSS（`src/style.css`），不经过任何 utility 框架的按需扫描 ——
 * 类名全部显式写出来，产物里不会有「没被扫到就丢样式」的隐患。
 *
 * 产物输出到 `web/dist`，由 Worker 的 `ASSETS` 绑定托管
 * （见根目录 wrangler.toml 的 `[assets]`）。
 *
 * `server.proxy` 只在 `bun run dev:web` 时生效：把 /api 转发到
 * 本地 wrangler dev（默认 8787）。前端与 API 必须同源——会话 Cookie 是
 * SameSite=Strict，跨端口会被浏览器丢弃。
 */
export default defineConfig({
  plugins: [{
    name: 'theme-init',
    configureServer(server) {
      server.middlewares.use('/theme-init.js', (_request, response, next) => {
        void themeScript()
          .then((code) => {
            response.setHeader('Content-Type', 'text/javascript; charset=utf-8')
            response.end(code)
          })
          .catch(next)
      })
    },
    async generateBundle() {
      this.emitFile({ type: 'asset', fileName: 'theme-init.js', source: await themeScript() })
    },
    transformIndexHtml: {
      order: 'post',
      handler: () => [{ tag: 'script', attrs: { src: '/theme-init.js' }, injectTo: 'head-prepend' }],
    },
  }],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
    rollupOptions: {
      output: {
        // ECharts 入口与依赖合并为单一异步 chunk，避免重复产出 0.1 kB 壳文件
        manualChunks(id) {
          const normalized = id.replace(/\\/g, '/')
          if (
            normalized.includes('node_modules/echarts') ||
            normalized.includes('node_modules/zrender') ||
            normalized.endsWith('/src/lib/echarts.ts')
          ) {
            return 'echarts'
          }
          if (normalized.includes('node_modules/lucide')) {
            return 'icons'
          }
          return undefined
        },
      },
    },
    chunkSizeWarningLimit: 900,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8787',
        changeOrigin: false,
      },
    },
  },
})
