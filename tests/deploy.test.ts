import { expect, mock, test } from 'bun:test'

const calls: string[] = []
const required = ['MASTER_KEY', 'ADMIN_USERNAME', 'ADMIN_PASSWORD']
let names: string[] = []
let secretListFails = false
let existing = false

mock.module('node:child_process', () => ({
  spawnSync: (_cmd: string, args: string[]) => {
    const command = args.slice(2).join(' ')
    calls.push(command)
    if (command === 'secret list --format json') {
      if (secretListFails) {
        return { status: 1, stdout: '', stderr: 'permission denied' }
      }
      return {
        status: 0,
        stdout: JSON.stringify(names.map((name) => ({ name }))),
        stderr: 'Wrangler warning',
      }
    }
    if (existing && command.includes('create')) return { status: 1, stderr: 'already exists' }
    return { status: 0 }
  },
}))
mock.module('node:fs', () => ({
  existsSync: () => true,
}))
const { deployWorker } = await import('../scripts/deploy.ts')

const expectedOrder = [
  'd1 create cloudfuse --no-update-config',
  'queues create cloudfuse-tasks',
  'queues create cloudfuse-tasks-dlq',
  'd1 migrations apply DB --remote',
  'deploy',
  'secret list --format json',
]

function runDeployCaptured(): string {
  const lines: string[] = []
  const originalLog = console.log
  console.log = (...args: unknown[]) => {
    lines.push(args.map(String).join(' '))
  }
  try {
    deployWorker()
  } finally {
    console.log = originalLog
  }
  return lines.join('\n')
}

test('缺少运行时密钥时仍可先完成部署，部署后再检查并提示', () => {
  calls.length = 0
  names = []
  secretListFails = false
  existing = false
  const output = runDeployCaptured()
  expect(calls).toEqual(expectedOrder)
  expect(output).toContain('检测到尚未配置的运行时 Secret（MASTER_KEY、ADMIN_USERNAME、ADMIN_PASSWORD）')
})

test('部署后读取密钥列表失败也不阻断发布', () => {
  calls.length = 0
  names = []
  secretListFails = true
  existing = true
  const output = runDeployCaptured()
  expect(calls).toEqual(expectedOrder)
  expect(output).toContain('请确认已在 Worker 中配置以下运行时 Secret')
})

for (const reuse of [false, true]) {
  test(reuse ? '已有 D1 和队列时继续迁移并发布' : '创建资源并在迁移成功后发布', () => {
    calls.length = 0
    names = required
    secretListFails = false
    existing = reuse
    const output = runDeployCaptured()
    expect(calls).toEqual(expectedOrder)
    expect(output).not.toContain('Variables and Secrets')
  })
}
