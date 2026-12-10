#!/usr/bin/env bun
/**
 * 部署脚本：检查构建产物 → 建库和队列 → 迁移 → 发布。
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
import { existsSync } from 'node:fs'

const DATABASE = 'cloudfuse'
const QUEUE = 'cloudfuse-tasks'

const log = (msg: string) => console.log(`\n\x1b[1;34m==> ${msg}\x1b[0m`)
const warn = (msg: string) => console.log(`\x1b[1;33m[warn] ${msg}\x1b[0m`)

function run(args: string[], capture = false): { ok: boolean; out: string } {
  const result = spawnSync('bun', ['x', 'wrangler', ...args], {
    encoding: 'utf8',
    stdio: capture ? ['inherit', 'pipe', 'pipe'] : 'inherit',
  })
  if (result.error) throw result.error
  return { ok: result.status === 0, out: `${result.stdout ?? ''}${result.stderr ?? ''}` }
}

/**
 * 确保 D1 存在。直接 `d1 create` 并按输出判断结果，不先 `d1 list`：
 * list 输出是带颜色码的人读表格，依其格式判断不可靠。create 幂等。
 */
function ensureDatabase(): void {
  log(`确保 D1 数据库 ${DATABASE} 存在`)
  const created = run(['d1', 'create', DATABASE], true)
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

function remindSecrets(): void {
  console.log(
    [
      '',
      '\x1b[1;33m运行时 Secret（Settings → Variables and Secrets，均为 Secret）\x1b[0m',
      '',
      '  MASTER_KEY       openssl rand -hex 32',
      '  ADMIN_USERNAME   管理员用户名',
      '  ADMIN_PASSWORD   管理员密码',
      '',
      '其余配置（云账号、人机校验、通知、日报、时区、Cloudflare DNS）在网页「设置」中维护。',
    ].join('\n'),
  )
}

function main(): void {
  for (const file of ['build/worker/shim.mjs', 'web/dist/index.html']) {
    if (!existsSync(file)) throw new Error(`缺少构建产物 ${file}，请先运行 bun run build`)
  }
  ensureDatabase()
  ensureQueue(QUEUE)
  ensureQueue(`${QUEUE}-dlq`)
  migrate()
  deploy()
  log('部署完成')
  remindSecrets()
}

try {
  main()
} catch (error) {
  const message = error instanceof Error ? error.message : String(error)
  console.error(`\n\x1b[1;31m部署失败：${message}\x1b[0m`)
  warn('若提示 D1 未绑定，请确认 wrangler.toml 的 database_name 与上面创建的名字一致。')
  process.exit(1)
}
