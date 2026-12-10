/**
 * Worker 集成测试（Miniflare + 真实 D1 + 全量拦截出站请求）
 * ============================================================================
 * 覆盖重点是**能力边界**，而不是逐行覆盖率：
 *
 * 1. 登录 / 会话 / 越权拦截；
 * 2. 阿里云：采样 → 阈值 → 停机 → 通知（一条完整链路）；
 * 3. AWS：采样 → 账本幂等 → 跨月归零 → 通知；
 * 4. **AWS 零启停**：`POST /power` 返回 403 且出站请求数不变；
 * 5. 告警「恰好一次」：同一账期重复巡检只推一次；
 * 6. 包体积由 `scripts/check-bundle.ts` 单独把关。
 *
 * 所有出站请求都被 `outboundService` 拦截，绝不访问真实云账号。
 */

import assert from 'node:assert/strict'
import { readFile, mkdtemp, rm } from 'node:fs/promises'
import { resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { Miniflare, type Request as MiniflareRequest } from 'miniflare'
import type { D1Database } from '@cloudflare/workers-types'
import type { FixtureState, LightsailInstance } from './types.ts'

// ---------------------------------------------------------------------------
// 夹具
// ---------------------------------------------------------------------------

const state: FixtureState = {
  requests: 0,
  metricCalls: 0,
  instancesCalls: 0,
  powerCalls: 0,
  notifications: 0,
  notifyFailed: false,
  lastTelegram: null,
  lastBark: null,
  dnsCalls: 0,
  dnsDeletes: 0,
  dnsRecords: [],
  cdtDomesticGb: 0,
  cdtOverseasGb: 0,
  cdtFailed: false,
  balance: 128.5,
  lightsailInstances: [],
  lightsailTraffic: {},
  lightsailFailed: false,
  turnstileStatus: 200,
}

function resetState(): void {
  state.requests = 0
  state.metricCalls = 0
  state.instancesCalls = 0
  state.powerCalls = 0
  state.notifications = 0
  state.notifyFailed = false
  state.lastTelegram = null
  state.lastBark = null
  state.dnsCalls = 0
  state.dnsDeletes = 0
  state.dnsRecords = []
  state.cdtFailed = false
  state.lightsailFailed = false
}

const testDirectory = await mkdtemp(resolve(tmpdir(), 'cloudfuse-test-'))

/** 今天（UTC `YYYY-MM-DD`）。 */
function utcToday(): string {
  return new Date().toISOString().slice(0, 10)
}

/** 昨天（UTC `YYYY-MM-DD`）—— 整日已过完，适合做「当日总量」断言。 */
function utcYesterday(): string {
  return new Date(Date.now() - 86_400_000).toISOString().slice(0, 10)
}

/**
 * UTC 日 → 该日的小时桶指标序列。
 *
 * 只生成**已经闭合**的桶（`bucketEnd <= now`）：CloudWatch 不会返回未来的
 * 数据点，夹具若包含未来点，断言会与真实行为不符。
 *
 * 已过完的整天必然产出全部 4 个桶，因此用「昨天」做总量断言是稳定的；
 * 用「今天」则只能断言下界。
 */
function metricSeries(day: string, bytes: number): { timestamp: number; sum: number }[] {
  const dayStart = Date.parse(`${day}T00:00:00Z`) / 1000
  const now = Math.floor(Date.now() / 1000)
  const buckets = Array.from({ length: 4 }, (_, index) => ({
    timestamp: dayStart + index * 6 * 3600,
    sum: bytes / 4,
  })).filter((point) => point.timestamp + 6 * 3600 <= now)
  return buckets
}

const mf = new Miniflare({
  modules: [
    { type: 'ESModule', path: resolve('build/index.js') },
    { type: 'CompiledWasm', path: resolve('build/index_bg.wasm') },
  ],
  compatibilityDate: '2026-10-01',
  compatibilityFlags: ['no_nodejs_global_timers'],
  d1Databases: ['DB'],
  kvNamespaces: [],
  queueProducers: { TASKS: 'cloudfuse-tasks' },
  queueConsumers: { 'cloudfuse-tasks': { maxBatchSize: 1, maxBatchTimeout: 0, retryDelay: 1 } },
  bindings: {
    MASTER_KEY: 'ab'.repeat(32),
    ADMIN_USERNAME: 'review',
    ADMIN_PASSWORD: 'test-password-only',
  },
  outboundService: async (request: MiniflareRequest) => {
    state.requests += 1
    const url = new URL(request.url)

    // ---- Telegram ----
    if (url.origin === 'https://api.telegram.org') {
      state.notifications += 1
      const body = await request.text()
      state.lastTelegram = { path: url.pathname, body }
      if (state.notifyFailed) {
        return Response.json({ ok: false, description: 'fixture failure' }, { status: 500 })
      }
      return Response.json({ ok: true, result: {} })
    }

    // ---- Bark ----
    if (url.pathname.endsWith('/push')) {
      state.notifications += 1
      const body = await request.text()
      state.lastBark = { path: url.pathname, body }
      if (state.notifyFailed) {
        return Response.json({ code: 500, message: 'fixture failure' }, { status: 500 })
      }
      return Response.json({ code: 200, message: 'success' })
    }

    // ---- Cloudflare DNS ----
    if (url.hostname === 'api.cloudflare.com') {
      state.dnsCalls += 1
      assert.match(request.headers.get('authorization') ?? '', /^Bearer /)
      const parts = url.pathname.split('/')
      const zoneId = parts[4] ?? ''
      const recordId = parts[6]
      const ok = (result: unknown) => Response.json({ success: true, result })
      if (request.method === 'GET') {
        assert.equal(url.searchParams.get('type'), 'A')
        const name = url.searchParams.get('name')
        const content = url.searchParams.get('content')
        return ok(
          state.dnsRecords.filter(
            (record) => record.zoneId === zoneId && record.name === name && record.content === content,
          ),
        )
      }
      if (request.method === 'DELETE') {
        state.dnsDeletes += 1
        const index = state.dnsRecords.findIndex((record) => record.id === recordId)
        if (index >= 0) state.dnsRecords.splice(index, 1)
        return ok({ id: recordId })
      }
      const body = (await request.json()) as { name: string; content: string }
      assert.equal(body.name.endsWith('.example.com'), true)
      const record = { id: recordId ?? `record-${state.dnsCalls}`, zoneId, ...body }
      if (request.method === 'PATCH' && recordId) {
        const index = state.dnsRecords.findIndex((item) => item.id === recordId)
        if (index >= 0) state.dnsRecords[index] = record
      } else {
        state.dnsRecords.push(record)
      }
      return ok(record)
    }

    // ---- Turnstile ----
    if (url.hostname === 'challenges.cloudflare.com') {
      if (state.turnstileStatus !== 200) {
        return new Response('upstream error', { status: state.turnstileStatus })
      }
      const form = new URLSearchParams(await request.text())
      return Response.json({ success: form.get('response') === 'valid-token' })
    }

    // ---- AWS Lightsail（JSON 1.1）----
    if (url.hostname.startsWith('lightsail.')) {
      const target = request.headers.get('x-amz-target') ?? ''
      // SigV4 头必须齐全
      assert.match(request.headers.get('authorization') ?? '', /^AWS4-HMAC-SHA256 Credential=/)
      assert.match(request.headers.get('x-amz-date') ?? '', /^\d{8}T\d{6}Z$/)

      if (state.lightsailFailed) {
        return Response.json(
          { __type: 'ServiceException', message: 'fixture failure' },
          { status: 500 },
        )
      }

      if (target.endsWith('.GetInstances')) {
        state.instancesCalls += 1
        assert.equal(request.method, 'POST')
        return Response.json({
          instances: state.lightsailInstances.map(toLightsailJson),
        })
      }

      if (target.endsWith('.GetRegions')) {
        return Response.json({ regions: [{ name: 'us-east-1' }] })
      }

      if (target.endsWith('.GetInstanceMetricData')) {
        state.metricCalls += 1
        const body = (await request.json()) as {
          metricName: string
          startTime: number
          endTime: number
        }
        // 断言请求的时间窗：整点对齐，且从「UTC 昨天 00:00」开始（覆盖两个整日）
        assert.equal(body.endTime % 3600, 0, 'endTime 必须整点对齐')
        assert.equal(body.startTime % 86_400, 0, 'startTime 必须对齐到 UTC 零点')
        const expectedStart =
          Math.floor(Date.now() / 1000 / 86_400) * 86_400 - 48 * 3600
        assert.equal(
          body.startTime,
          expectedStart,
          'startTime 应为 UTC 昨天 00:00（回溯 48 小时）',
        )

        const points: { timestamp: number; sum: number }[] = []
        for (const [day, traffic] of Object.entries(state.lightsailTraffic)) {
          const bytes = body.metricName === 'NetworkIn' ? traffic.inBytes : traffic.outBytes
          for (const point of metricSeries(day, bytes)) {
            if (point.timestamp >= body.startTime && point.timestamp < body.endTime) {
              points.push(point)
            }
          }
        }
        return Response.json({
          metricName: body.metricName,
          metricData: points.map((point) => ({
            timestamp: point.timestamp,
            unit: 'Bytes',
            statistics: { Sum: point.sum },
          })),
        })
      }

      return Response.json(
        { __type: 'InvalidInputException', message: `unexpected target ${target}` },
        { status: 400 },
      )
    }

    // ---- 阿里云 RPC ----
    const action = url.searchParams.get('Action') ?? ''
    if (url.hostname.startsWith('cdt.')) {
      if (state.cdtFailed) {
        return Response.json({ Code: 'ServiceUnavailable', Message: 'fixture', RequestId: 'r' }, { status: 503 })
      }
      assert.equal(action, 'ListCdtInternetTraffic')
      return Response.json({
        RequestId: 'r',
        TrafficDetails: [
          { BusinessRegionId: 'cn-hangzhou', Traffic: Math.round(state.cdtDomesticGb * 1e9) },
          { BusinessRegionId: 'cn-hongkong', Traffic: Math.round(state.cdtOverseasGb * 1e9) },
        ],
      })
    }
    if (url.hostname.startsWith('ecs.')) {
      if (action === 'StartInstance' || action === 'StopInstance') {
        state.powerCalls += 1
        return Response.json({ RequestId: 'r' })
      }
      if (action === 'DescribeInstances') {
        return Response.json({
          RequestId: 'r',
          Instances: {
            Instance: [
              {
                InstanceId: 'i-fixture',
                InstanceName: 'ecs-1',
                InstanceType: 'ecs.t6-c1m1.large',
                RegionId: 'cn-hongkong',
                ZoneId: 'cn-hongkong-b',
                Status: 'Running',
                EipAddress: { IpAddress: '47.0.0.9' },
                VpcAttributes: { PrivateIpAddress: ['10.0.0.9'] },
                SpotStrategy: 'NoSpot',
              },
            ],
          },
        })
      }
      return Response.json({ RequestId: 'r', NetworkInterfaceSets: { NetworkInterfaceSet: [] } })
    }
    if (url.hostname.startsWith('business.')) {
      return Response.json({
        Data: { AvailableAmount: String(state.balance), Currency: 'CNY', AvailableCashAmount: String(state.balance), CreditAmount: '0' },
      })
    }
    if (url.hostname.startsWith('sts.')) {
      return Response.json({ AccountId: '1234567890123456' })
    }

    throw new Error(`未拦截的出站请求：${url.origin}${url.pathname}`)
  },
})

function toLightsailJson(instance: LightsailInstance) {
  return {
    name: instance.name,
    bundleId: instance.bundleId,
    blueprintId: 'amazon_linux_2023',
    state: { name: instance.state, code: 16 },
    location: { regionName: instance.region, availabilityZone: `${instance.region}a` },
    ipv4Address: instance.ipv4,
    ipv6Addresses: [],
    privateIpAddress: '172.26.0.9',
  }
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

const db = await mf.getD1Database('DB')
const base = 'https://cloudfuse.test'

async function applyMigrations(): Promise<void> {
  const sql = await readFile('migrations/0001_init.sql', 'utf8')
  const statements = sql
    .split(';')
    .map((statement) => statement.trim())
    .filter((statement) => statement.length > 0)
  for (const statement of statements) {
    await (db as D1Database).prepare(statement).run()
  }
}

let cookie = ''

async function login(): Promise<void> {
  if (cookie) return
  const response = await mf.dispatchFetch(`${base}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: base },
    body: JSON.stringify({ username: 'review', password: 'test-password-only', turnstile_token: '' }),
  })
  assert.equal(response.status, 200, await response.clone().text())
  const setCookie = response.headers.get('set-cookie')
  assert.ok(setCookie, '登录应下发会话 Cookie')
  cookie = setCookie.split(';')[0] ?? ''
}

async function call(path: string, init: RequestInit = {}) {
  await login()
  return mf.dispatchFetch(`${base}${path}`, {
    ...init,
    headers: {
      Cookie: cookie,
      Origin: base,
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...((init.headers as Record<string, string> | undefined) ?? {}),
    },
  } as Parameters<typeof mf.dispatchFetch>[1])
}

async function json<T>(response: { text(): Promise<string> }): Promise<T> {
  const text = await response.text()
  return JSON.parse(text) as T
}

/** 轮询任务直到终态。 */
async function waitJob(jobId: string): Promise<{ status: string; error_msg: string | null }> {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    const response = await call(`/api/v1/jobs/${jobId}`)
    const job = await json<{ status: string; error_msg: string | null }>(response)
    if (job.status === 'success' || job.status === 'failed') return job
    await new Promise((resolve) => setTimeout(resolve, 120))
  }
  throw new Error('任务超时')
}

async function createAccount(body: unknown): Promise<number> {
  const response = await call('/api/v1/accounts', { method: 'POST', body: JSON.stringify(body) })
  const payload = await json<{ account_id: number; job_id: string }>(response)
  assert.equal(response.status, 201, JSON.stringify(payload))
  await waitJob(payload.job_id)
  return payload.account_id
}

async function refreshAccount(id: number): Promise<void> {
  const response = await call(`/api/v1/accounts/${id}/refresh`, { method: 'POST' })
  const job = await json<{ job_id: string }>(response)
  const result = await waitJob(job.job_id)
  assert.notEqual(result.status, 'pending')
}

async function setQuotaRule(accountId: number, body: Record<string, unknown>) {
  return call(`/api/v1/accounts/${accountId}/quota-rules`, {
    method: 'PUT',
    body: JSON.stringify(body),
  })
}

// ---------------------------------------------------------------------------
// 测试框架
// ---------------------------------------------------------------------------

const tests: [string, () => Promise<void>][] = []
const test = (name: string, fn: () => Promise<void>): void => {
  tests.push([name, fn])
}

// ===========================================================================
// 1. 认证
// ===========================================================================

test('未登录访问受保护接口返回 401', async () => {
  const response = await mf.dispatchFetch(`${base}/api/v1/overview`)
  assert.equal(response.status, 401)
  const body = await json<{ code: string }>(response)
  assert.equal(body.code, 'unauthenticated')
})

test('登录后可以读取概览，登出后失效', async () => {
  await login()
  const overview = await call('/api/v1/overview')
  assert.equal(overview.status, 200)

  const logout = await call('/api/v1/auth/logout', { method: 'POST' })
  assert.equal(logout.status, 200)
  const after = await mf.dispatchFetch(`${base}/api/v1/overview`, {
    headers: { Cookie: cookie },
  })
  assert.equal(after.status, 401)
  cookie = ''
})

test('跨站写请求被拒绝', async () => {
  await login()
  const response = await mf.dispatchFetch(`${base}/api/v1/refresh`, {
    method: 'POST',
    headers: { Cookie: cookie, Origin: 'https://evil.example' },
  })
  assert.equal(response.status, 403)
})

// ===========================================================================
// 2. Provider 元数据（能力矩阵下发）
// ===========================================================================

test('/providers 下发的能力矩阵与硬性约束一致', async () => {
  const response = await call('/api/v1/providers')
  const providers = await json<
    {
      id: string
      capabilities: Record<string, unknown>
      allowed_over_limit_actions: string[]
      quota_scope: string
      credential_fields: { key: string }[]
    }[]
  >(response)
  assert.equal(providers.length, 2)

  const aws = providers.find((item) => item.id === 'aws_lightsail')
  assert.ok(aws)
  assert.equal(aws.capabilities.balance_query, false)
  assert.equal(aws.capabilities.instance_power, false)
  assert.equal(aws.capabilities.scheduled_power, false)
  assert.equal(aws.capabilities.threshold_stop, false)
  assert.equal(aws.capabilities.threshold_dns_withdraw, true)
  assert.equal(aws.quota_scope, 'instance')
  assert.deepEqual(aws.allowed_over_limit_actions, ['notify_only', 'withdraw_dns'])
  assert.ok(aws.credential_fields.some((field) => field.key === 'session_token'))

  const aliyun = providers.find((item) => item.id === 'aliyun_cdt')
  assert.ok(aliyun)
  assert.equal(aliyun.capabilities.instance_power, true)
  assert.equal(aliyun.quota_scope, 'account')
  assert.ok(aliyun.allowed_over_limit_actions.includes('stop_and_notify'))
})

// ===========================================================================
// 3. AWS 光帆
// ===========================================================================

test('AWS：添加账号并采集实例流量', async () => {
  resetState()
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  // 用「UTC 昨天」的完整整日流量：窗口必然完整覆盖，断言才稳定
  state.lightsailTraffic = {
    [utcYesterday()]: { inBytes: 30_000_000_000, outBytes: 70_000_000_000 },
  }

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 测试',
    credentials: {
      access_key_id: 'AKIDEXAMPLE',
      secret_access_key: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
    },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })

  await refreshAccount(accountId)
  assert.equal(state.instancesCalls > 0, true, '应调用 GetInstances')
  assert.equal(state.metricCalls, 2, '应分别调用 NetworkIn / NetworkOut')

  const overview = await json<{
    accounts: {
      id: number
      quotas: { used_bytes: number; in_bytes: number; out_bytes: number; quota_bytes: number | null }[]
      instances: { key: string; bundle_id: string | null }[]
    }[]
  }>(await call('/api/v1/overview'))

  const account = overview.accounts.find((item) => item.id === accountId)
  assert.ok(account)
  assert.equal(account.instances[0]?.bundle_id, 'nano_3_0')
  const quota = account.quotas[0]
  assert.ok(quota)
  assert.equal(quota.in_bytes, 30_000_000_000, '入向流量应被计入')
  assert.equal(quota.out_bytes, 70_000_000_000, '出向流量应被计入')
  assert.equal(quota.used_bytes, 100_000_000_000, '额度按入 + 出计算')
  assert.equal(quota.quota_bytes, 1_000_000_000_000, 'nano 套餐 1 TB')
})

test('AWS：重复采集幂等（用量不翻倍）', async () => {
  resetState()
  state.lightsailTraffic = {
    [utcYesterday()]: { inBytes: 10_000_000_000, outBytes: 20_000_000_000 },
  }
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 幂等',
    credentials: { access_key_id: 'AKIDEXAMPLE', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })

  await refreshAccount(accountId)
  const first = await json<{ accounts: { id: number; quotas: { used_bytes: number }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const firstUsed = first.accounts.find((item) => item.id === accountId)?.quotas[0]?.used_bytes

  await refreshAccount(accountId)
  await refreshAccount(accountId)
  const second = await json<{ accounts: { id: number; quotas: { used_bytes: number }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const secondUsed = second.accounts.find((item) => item.id === accountId)?.quotas[0]?.used_bytes

  assert.equal(firstUsed, 30_000_000_000)
  assert.equal(secondUsed, firstUsed, '重复采集不得累加（日账本覆盖写）')
})

test('AWS：跨月数据不计入本月', async () => {
  resetState()
  // 上月最后一天 vs 昨天：断言只有「本月」的整日被计入
  const now = new Date()
  const lastMonthEnd = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 0))
  const previousMonthDay = lastMonthEnd.toISOString().slice(0, 10)
  const yesterday = utcYesterday()
  state.lightsailTraffic = {
    [previousMonthDay]: { inBytes: 900_000_000_000, outBytes: 900_000_000_000 },
  }
  // 昨天可能已是本月（若今天是 2 号以后），此时应被计入
  if (yesterday.startsWith(utcToday().slice(0, 7))) {
    state.lightsailTraffic[yesterday] = { inBytes: 1_000_000_000, outBytes: 1_000_000_000 }
  }
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 跨月',
    credentials: { access_key_id: 'AKIDEXAMPLE', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const overview = await json<{ accounts: { id: number; quotas: { used_bytes: number; period: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const quota = overview.accounts.find((item) => item.id === accountId)?.quotas[0]
  assert.ok(quota)
  const expectedInMonth = yesterday.startsWith(utcToday().slice(0, 7)) ? 2_000_000_000 : 0
  assert.equal(
    quota.used_bytes,
    expectedInMonth,
    '只统计当前 UTC 当月，上月流量必须被排除',
  )
})

/** 最关键的一条：AWS 账号永远不能触发任何电源调用。 */
test('AWS：电源接口返回 403 且不产生任何出站请求', async () => {
  resetState()
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 边界',
    credentials: { access_key_id: 'AKIDEXAMPLE', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })

  const before = state.requests
  for (const action of ['start', 'stop']) {
    const response = await call(
      `/api/v1/accounts/${accountId}/instances/web-1/power`,
      { method: 'POST', body: JSON.stringify({ action }) },
    )
    assert.equal(response.status, 403, `${action} 必须被拒绝`)
    const body = await json<{ code: string }>(response)
    assert.equal(body.code, 'capability_unsupported')
  }
  assert.equal(state.powerCalls, 0, '不得发出任何启停请求')
  assert.equal(state.requests, before, '被拒绝的请求不应产生任何出站调用')
})

test('AWS：超限动作不接受 stop_and_notify', async () => {
  resetState()
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 动作校验',
    credentials: { access_key_id: 'AKIDEXAMPLE', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const rejected = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'web-1',
    label: 'web-1',
    threshold_bytes: 1_000_000_000,
    over_limit_action: 'stop_and_notify',
    alert_enabled: true,
    dns_enabled: false,
  })
  assert.equal(rejected.status, 403)
  assert.equal((await json<{ code: string }>(rejected)).code, 'capability_unsupported')

  const accepted = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'web-1',
    label: 'web-1',
    threshold_bytes: 1_000_000_000,
    over_limit_action: 'withdraw_dns',
    alert_enabled: true,
    dns_enabled: true,
  })
  assert.equal(accepted.status, 200)
})

test('配额粒度必须与厂商能力匹配', async () => {
  const accounts = await json<{ accounts: { id: number; provider: string }[] }>(
    await call('/api/v1/overview'),
  )
  const aws = accounts.accounts.find((item) => item.provider === 'aws_lightsail')
  const aliyun = accounts.accounts.find((item) => item.provider === 'aliyun_cdt')
  assert.ok(aws)

  // AWS 不接受账号级规则
  const wrong = await setQuotaRule(aws.id, {
    scope: 'account',
    subject: '',
    label: 'x',
    threshold_bytes: 1,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: false,
  })
  assert.equal(wrong.status, 400)
  assert.equal((await json<{ code: string }>(wrong)).code, 'quota_scope_mismatch')

  if (aliyun) {
    const aliyunWrong = await setQuotaRule(aliyun.id, {
      scope: 'instance',
      subject: 'i-fixture',
      label: 'x',
      threshold_bytes: 1,
      over_limit_action: 'notify_only',
      alert_enabled: true,
      dns_enabled: false,
    })
    assert.equal(aliyunWrong.status, 400)
  }
})

// ===========================================================================
// 4. 阿里云 CDT
// ===========================================================================

test('阿里云：两个配额池 + 余额 + 实例', async () => {
  resetState()
  state.cdtDomesticGb = 1
  state.cdtOverseasGb = 50
  state.balance = 66.6

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云测试',
    credentials: { access_key_id: 'LTAI-test', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const overview = await json<{
    accounts: {
      id: number
      quotas: { subject: string; used_bytes: number; quota_bytes: number | null; scope: string }[]
      instances: { key: string; public_ip: string | null; spot?: boolean; schedule?: unknown }[]
    }[]
  }>(await call('/api/v1/overview'))

  const account = overview.accounts.find((item) => item.id === accountId)
  assert.ok(account)
  assert.equal(account.quotas.length, 2, '阿里云产出内地 / 非内地两个主体')
  const domestic = account.quotas.find((quota) => quota.subject === 'domestic')
  const overseas = account.quotas.find((quota) => quota.subject === 'overseas')
  assert.equal(domestic?.used_bytes, 1_000_000_000)
  assert.equal(domestic?.quota_bytes, 20_000_000_000, '内地额度 20 GB')
  assert.equal(overseas?.used_bytes, 50_000_000_000)
  assert.equal(overseas?.quota_bytes, 200_000_000_000, '非内地额度 200 GB')
  // 阿里云实例带电源相关字段
  assert.equal(account.instances[0]?.key, 'i-fixture')
  assert.ok(account.instances[0]?.schedule, '阿里云应下发定时配置')

  // 余额必须真正落库并下发（而不是永远为 null）
  const withBalance = await json<{
    accounts: { id: number; balance: { amount: number; currency: string | null; display: string } | null }[]
  }>(await call('/api/v1/overview'))
  const balance = withBalance.accounts.find((item) => item.id === accountId)?.balance
  assert.ok(balance, '阿里云应下发余额')
  assert.equal(balance.amount, 66.6)
  assert.equal(balance.currency, 'CNY')
  assert.equal(balance.display, '¥66.60')
})

test('AWS：不下发余额字段', async () => {
  const overview = await json<{
    accounts: { provider: string; balance: unknown }[]
  }>(await call('/api/v1/overview'))
  for (const account of overview.accounts.filter((item) => item.provider === 'aws_lightsail')) {
    assert.equal(account.balance, null, 'AWS 不得下发余额')
  }
})

test('阿里云：阈值触发后停机并通知（恰好一次）', async () => {
  resetState()
  state.cdtDomesticGb = 19.5
  state.balance = 10

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云熔断',
    credentials: { access_key_id: 'LTAI-test', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })

  // 先配好通知渠道
  const settings = await call('/api/v1/settings', {
    method: 'PUT',
    body: JSON.stringify({
      telegram: { enabled: true, chat_id: '-100123', token: '123:ABC' },
    }),
  })
  assert.equal(settings.status, 200)

  // 阈值设为 19 GB（内地池已用 19.5 GB）
  const rule = await setQuotaRule(accountId, {
    scope: 'account',
    subject: 'domestic',
    label: '中国内地流量池',
    threshold_bytes: 19_000_000_000,
    over_limit_action: 'stop_and_notify',
    alert_enabled: true,
    dns_enabled: false,
  })
  assert.equal(rule.status, 200)

  await refreshAccount(accountId)
  assert.equal(state.powerCalls, 1, '应下发一次停机指令')
  assert.equal(state.notifications, 1, '应发送一次告警')

  // 再跑两轮：不得重复停机或重复告警
  await refreshAccount(accountId)
  await refreshAccount(accountId)
  assert.equal(state.powerCalls, 1, '同一账期不得重复停机')
  assert.equal(state.notifications, 1, '同一账期不得重复告警')

  // 事件日志里应有阈值触发与动作记录
  const events = await json<{ events: { kind: string }[] }>(
    await call(`/api/v1/events?account_id=${accountId}`),
  )
  const kinds = events.events.map((event) => event.kind)
  assert.ok(kinds.includes('threshold_fired'), '应记录阈值触发')
  assert.ok(kinds.includes('threshold_action'), '应记录自动化动作')
})

test('阿里云：采集失败不写 0，而是标记 stale', async () => {
  resetState()
  state.cdtDomesticGb = 5
  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云失败',
    credentials: { access_key_id: 'LTAI-test', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const before = await json<{ accounts: { id: number; quotas: { subject: string; used_bytes: number; sample_status: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const beforeUsed = before.accounts
    .find((item) => item.id === accountId)
    ?.quotas.find((quota) => quota.subject === 'domestic')?.used_bytes
  assert.equal(beforeUsed, 5_000_000_000)

  // 让 CDT 失败
  state.cdtFailed = true
  await refreshAccount(accountId)

  const after = await json<{ accounts: { id: number; quotas: { subject: string; used_bytes: number; sample_status: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const quota = after.accounts
    .find((item) => item.id === accountId)
    ?.quotas.find((entry) => entry.subject === 'domestic')
  assert.ok(quota)
  assert.equal(quota.used_bytes, beforeUsed, '采集失败必须保留上次数值，不能写成 0')
  assert.equal(quota.sample_status, 'stale', '应标记为过期')
})

// ===========================================================================
// 5. 收尾
// ===========================================================================

let failed = 0
try {
  await applyMigrations()
  for (const [name, fn] of tests) {
    try {
      await fn()
      console.log(`✔ ${name}`)
    } catch (error) {
      failed += 1
      console.error(`✘ ${name}`)
      console.error(`  ${error instanceof Error ? error.stack ?? error.message : String(error)}`)
    }
  }
} finally {
  await mf.dispose()
  await rm(testDirectory, { recursive: true, force: true })
}

console.log(`\n${tests.length - failed}/${tests.length} 通过`)
if (failed > 0) process.exit(1)
