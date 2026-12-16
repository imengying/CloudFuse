#!/usr/bin/env bun
/**
 * 检查构建产物，随后建库、建队列、迁移与发布，并在发布后提示未配置的运行时密钥。
 * ============================================================================
 * `bun run deploy` 执行本脚本，也是 Cloudflare 控制台的 Deploy command。
 *
 * 三步均可重复执行：
 *   1. 创建 D1 库与任务队列，已存在则跳过
 *   2. 应用 migrations/ 下未执行的 SQL（D1 按文件名记录）
 *   3. wrangler deploy
 *
 * wrangler.toml 不写 database_id，由 wrangler 按 database_name 解析绑定；
 * 运行时密钥（MASTER_KEY / ADMIN_USERNAME / ADMIN_PASSWORD）支持部署后再到
 * Cloudflare 控制台 Settings → Variables and Secrets 中添加，不阻断首次发布。
 */

import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'

const DATABASE = 'cloudfuse'
const QUEUE = 'cloudfuse-tasks'
const REQUIRED_SECRETS = ['MASTER_KEY', 'ADMIN_USERNAME', 'ADMIN_PASSWORD'] as const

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
  if (result.ok) {
    console.log('    创建成功')
    return
  }
  if (/already exists|already taken|已存在|duplicate/i.test(result.out)) {
    console.log('    已存在，继续')
    return
  }
  console.error(result.out.trim())
  throw new Error('创建任务队列失败，请检查 API Token 的 Queues 编辑权限')
}

function deploy(): void {
  log('发布 Worker')
  if (!run(['deploy']).ok) throw new Error('wrangler deploy 失败')
}

/** 部署后检查并提示缺失的运行时 Secret，绝不阻断部署成功。 */
function remindRuntimeSettings(): void {
  const result = run(['secret', 'list', '--format', 'json'], true)
  let missing: string[] = [...REQUIRED_SECRETS]
  let verified = false
  if (result.ok) {
    try {
      const configured = JSON.parse(result.stdout) as { name?: string }[]
      if (Array.isArray(configured)) {
        verified = true
        missing = REQUIRED_SECRETS.filter((key) => !configured.some(({ name }) => name === key))
      }
    } catch {
      // 输出格式异常时退回通用提示
    }
  }
  if (verified && missing.length === 0) return

  const descriptions: Record<(typeof REQUIRED_SECRETS)[number], string> = {
    MASTER_KEY: 'openssl rand -hex 32（加密全部密文并签名会话，务必备份）',
    ADMIN_USERNAME: '面板登录用户名',
    ADMIN_PASSWORD: '面板登录密码',
  }
  const heading = verified
    ? `检测到尚未配置的运行时 Secret（${missing.join('、')}）`
    : '请确认已在 Worker 中配置以下运行时 Secret'
  console.log(
    [
      '',
      `\x1b[1;33m${heading}\x1b[0m`,
      '前往 Cloudflare 控制台 → Settings → Variables and Secrets（类型选 Secret）：',
      '',
      ...missing.map((key) => `  ${key.padEnd(16)} ${descriptions[key as (typeof REQUIRED_SECRETS)[number]]}`),
      '',
      '其余业务配置（云账号、DDNS、通知、Turnstile、日报、时区）在网页「设置」中维护。',
    ].join('\n'),
  )
}

export function deployWorker(): void {
  for (const file of ['build/worker/shim.mjs', 'web/dist/index.html']) {
    if (!existsSync(file)) throw new Error(`缺少构建产物 ${file}，请先运行 bun run build`)
  }
  ensureDatabase()
  ensureQueue(QUEUE)
  ensureQueue(`${QUEUE}-dlq`)
  migrate()
  deploy()
  log('部署完成')
  remindRuntimeSettings()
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
