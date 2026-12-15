import { expect, mock, test } from 'bun:test'

const calls: string[] = []
const required = ['ADMIN_USERNAME', 'ADMIN_PASSWORD', 'MASTER_KEY']
let names: string[] = []
let existing = false

mock.module('node:child_process', () => ({
  spawnSync: (_cmd: string, args: string[]) => {
    const command = args.slice(2).join(' ')
    calls.push(command)
    if (command === 'secret list --format json') {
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
  readFileSync: () => `[secrets]\nrequired = ${JSON.stringify(required)}`,
}))
const { deployWorker } = await import('../scripts/deploy.ts')

test('忽略标准错误中的警告，缺少运行时配置时在创建任何资源之前停止', () => {
  calls.length = 0
  names = required.slice(0, 2)
  expect(deployWorker).toThrow('MASTER_KEY')
  expect(calls).toEqual(['secret list --format json'])
})

for (const reuse of [false, true]) {
  test(reuse ? '已有 D1 和队列时继续迁移' : '创建资源并在迁移成功后发布', () => {
    calls.length = 0
    names = required
    existing = reuse
    deployWorker()
    expect(calls).toEqual([
      'secret list --format json',
      'd1 create cloudfuse --no-update-config',
      'queues create cloudfuse-tasks',
      'queues create cloudfuse-tasks-dlq',
      'd1 migrations apply DB --remote',
      'deploy',
    ])
  })
}
