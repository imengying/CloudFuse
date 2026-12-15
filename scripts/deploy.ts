#!/usr/bin/env bun
/**
 * 检查构建产物和运行时配置，随后建库、建队列、迁移与发布。
 * ============================================================================
 * `bun run deploy` 执行本脚本，也是 Cloudflare 控制台的 Deploy command。
 *
 * 三步均可重复执行：
 *   1. 创建 D1 库与任务队列，已存在则跳过
 *   2. 应用 migrations/ 下未执行的 SQL（D1 按文件名记录）
 *   3. wrangler deploy
 *
 * wrangler.toml 不写 database_id，由 wrangler 按 database_name 解析绑定，
 * 首次部署无需先去控制台建库并回填 id。
 */

import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'

const DATABASE = 'cloudfuse'
const QUEUE = 'cloudfuse-tasks'

const log = (msg: string) => console.log(`\n\x1b[1;34m==> ${msg}\x1b[0m`)

function run(args: string[], capture = false) {
  const result = spawnSync('bun', ['x', 'wrangler', ...args], {
    encoding: 'utf8',
    stdio: capture ? ['inherit', 'pipe', 'pipe'] : 'inherit',
  })
  if (result.error) throw result.error
  const stdout = result.stdout ?? ''
  return { ok: result.status === 0, stdout, out: stdout + (result.stderr ?? '') }
}

/**
 * 确保 D1 存在。直接 `d1 create` 并按输出判断结果，不先 `d1 list`：
 * list 输出是带颜色码的人读表格，依其格式判断不可靠。create 幂等。
 */
function ensureDatabase(): void {
  log(`确保 D1 数据库 ${DATABASE} 存在`)
  const created = run(['d1', 'create', DATABASE, '--no-update-config'], true)
  if (created.ok) {
    console.log('    创建成功')
    return
  }
  if (/already exists|已存在|已经存在|duplicate/i.test(created.out)) {
    console.log('    已存在，继续')
    return
  }
  if (/CLOUDFLARE_API_TOKEN|not authenticated|wrangler login/i.test(created.out)) {
    console.error(created.out.trim())
    throw new Error(
      '缺少 Cloudflare 凭证。连接 GitHub 部署时 Cloudflare 会自动注入；' +
        '本地执行请先 `bunx wrangler login` 或设置 CLOUDFLARE_API_TOKEN。',
    )
  }
  console.error(created.out.trim())
  throw new Error('创建 D1 数据库失败')
}

function migrate(): void {
  log('应用数据库迁移')
  if (!run(['d1', 'migrations', 'apply', 'DB', '--remote']).ok) {
    throw new Error('应用数据库迁移失败')
  }
}

function ensureQueue(name: string): void {
  log(`确保队列 ${name} 存在`)
  const result = run(['queues', 'create', name], true)
  if (!result.ok && !/already exists|already taken|已存在|duplicate/i.test(result.out)) {
    console.error(result.out.trim())
    throw new Error('创建任务队列失败，请检查 API Token 的 Queues 编辑权限')
  }
}

function deploy(): void {
  log('发布 Worker')
  if (!run(['deploy']).ok) throw new Error('wrangler deploy 失败')
}

function checkRuntimeSettings(): void {
  log('检查 Worker 必需的运行时配置')
  const config = Bun.TOML.parse(readFileSync('wrangler.toml', 'utf8')) as { secrets: { required: string[] } }
  const result = run(['secret', 'list', '--format', 'json'], true)
  if (!result.ok) {
    throw new Error('无法读取 Worker 配置名称，请确认 cloudfuse 已创建且具备读取权限')
  }
  const configured = JSON.parse(result.stdout) as { name: string }[]
  const missing = config.secrets.required.filter((key) => !configured.some(({ name }) => name === key))
  if (missing.length) throw new Error(`请先在 Worker 的 Variables and Secrets 中配置 ${missing.join('、')}`)
}

export function deployWorker(): void {
  for (const file of ['build/worker/shim.mjs', 'web/dist/index.html']) {
    if (!existsSync(file)) throw new Error(`缺少构建产物 ${file}，请先运行 bun run build`)
  }
  checkRuntimeSettings()
  ensureDatabase()
  ensureQueue(QUEUE)
  ensureQueue(`${QUEUE}-dlq`)
  migrate()
  deploy()
  log('部署完成')
}

if (import.meta.main) {
  try {
    deployWorker()
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    console.error(`\n\x1b[1;31m部署失败：${message}\x1b[0m`)
    process.exit(1)
  }
}
