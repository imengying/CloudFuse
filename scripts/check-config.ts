#!/usr/bin/env bun
/**
 * 配置自检
 * ============================================================================
 * 校验 wrangler.toml / Cargo.toml / package.json 三者一致，并强制几条
 * 项目硬性约束（禁止 SDK、禁止增加 runtime vars 等）。
 */

import { readFileSync } from 'node:fs'
import type { Unstable_RawConfig } from 'wrangler'

const config = Bun.TOML.parse(readFileSync('wrangler.toml', 'utf8')) as Unstable_RawConfig
const cargoRaw = readFileSync('Cargo.toml', 'utf8')
const crate = Bun.TOML.parse(cargoRaw) as { package?: { name?: string; edition?: string } }
const pkg: typeof import('../package.json') = JSON.parse(readFileSync('package.json', 'utf8'))
const webPkg: typeof import('../web/package.json') = JSON.parse(readFileSync('web/package.json', 'utf8'))
const nodeVersion = readFileSync('.node-version', 'utf8').trim()

const dependencies = {
  ...pkg.devDependencies,
  ...pkg.overrides,
  ...webPkg.dependencies,
  ...webPkg.devDependencies,
}
const date = config.compatibility_date
const validDate =
  typeof date === 'string' &&
  /^\d{4}-\d{2}-\d{2}$/.test(date) &&
  Number.isFinite(Date.parse(date)) &&
  new Date(date).toISOString().slice(0, 10) === date &&
  date <= new Date().toISOString().slice(0, 10)

/** 从 Cargo.toml 的 [dependencies] 段取依赖名。 */
const cargoDeps = Object.keys(
  (Bun.TOML.parse(cargoRaw) as { dependencies?: Record<string, unknown> }).dependencies ?? {},
)

const checks: [string, boolean][] = [
  ['Node 26 构建版本一致', /^26\.\d+\.\d+$/.test(nodeVersion) && pkg.engines.node === `>=${nodeVersion} <27` && webPkg.engines.node === pkg.engines.node],
  ['Node 类型定义使用 26', /^\^26\./.test(webPkg.devDependencies['@types/node'])],
  ['直接依赖及覆盖版本使用正式版', Object.values(dependencies).every((version) => typeof version === 'string' && /^[~^]?\d+\.\d+\.\d+$/.test(version))],
  ['静态资源绑定', config.assets?.binding === 'ASSETS'],
  ['静态资源目录', config.assets?.directory === './web/dist'],
  ['API 优先进入 Worker', Array.isArray(config.assets?.run_worker_first) && config.assets.run_worker_first.includes('/api/*')],
  ['D1 绑定', config.d1_databases?.some((db) => db.binding === 'DB' && db.database_name === 'cloudfuse') === true],
  ['五分钟巡检', config.triggers?.crons?.includes('*/5 * * * *') === true],
  ['任务队列绑定', config.queues?.producers?.some((q) => q.binding === 'TASKS' && q.queue === 'cloudfuse-tasks') === true],
  ['每次只处理一条队列消息', config.queues?.consumers?.some((q) => q.queue === 'cloudfuse-tasks' && q.max_batch_size === 1) === true],
  ['队列失败保留至死信队列', config.queues?.consumers?.some((q) => q.queue === 'cloudfuse-tasks' && q.dead_letter_queue === 'cloudfuse-tasks-dlq') === true],
  ['保留应用错误日志', config.observability?.logs?.enabled === true && config.observability?.logs?.head_sampling_rate === 1],
  ['关闭逐请求调用日志', config.observability?.logs?.invocation_logs === false],
  ['部署不重复构建', config.build === undefined],
  ['开启智能调度就近访问 D1', config.placement?.mode === 'smart'],
  ['关闭默认 workers.dev 与预览域名', config.workers_dev === false && config.preview_urls === false],
  ['Rust 定时器兼容', config.compatibility_flags?.includes('no_nodejs_global_timers') === true],
  ['只允许公网出站', config.compatibility_flags?.includes('global_fetch_strictly_public') === true],
  ['入口', config.main === 'build/worker/shim.mjs'],
  ['兼容日期有效且不晚于今天', validDate],
  ['项目名称一致', config.name === 'cloudfuse' && crate.package?.name === config.name && pkg.name === config.name],
  ['Rust edition 2024', crate.package?.edition === '2024'],
  ['允许部署后再配置运行时密钥', !config.secrets?.required?.length],
  ['业务配置存 D1', config.vars === undefined],
  // 硬性约束：禁止任何云厂商 SDK（AWS/阿里云/腾讯云等）。签名由 provider/ 手写。
  ['未引入云厂商 SDK（Rust）', !cargoDeps.some((name) => /^(aws-|aliyun|alibabacloud|tencentcloud)/.test(name))],
  ['未引入云厂商 SDK（前端）', !Object.keys(dependencies).some((name) => /^(@aws-sdk\/|aliyun-|@alicloud\/)/.test(name))],
  // 前端禁止框架与 utility CSS
  ['前端无框架依赖', !['react', 'react-dom', 'vue', 'svelte', 'solid-js', '@sveltejs/kit', 'tailwindcss', 'preact'].some((name) => name in dependencies)],
]

for (const [name, passed] of checks) console.log(`${passed ? '✔' : '✘'} ${name}`)
if (checks.some(([, passed]) => !passed)) process.exit(1)
console.log(`配置自检通过（${checks.length} 项）`)
