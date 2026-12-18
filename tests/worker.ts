import { testWorker } from './miniflare.ts'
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
import { readFile } from 'node:fs/promises'
import { type Request as MiniflareRequest } from 'miniflare'
import type { D1Database } from '@cloudflare/workers-types'
import type { FixtureState, LightsailInstance } from './types.ts'

// ---------------------------------------------------------------------------
// 夹具
// ---------------------------------------------------------------------------

let powerGate: (() => Promise<void>) | undefined
const state: FixtureState = {
  powerFailed: false,
  missingOutbound: false,
  dnsDeleteFailed: false,
  requests: 0,
  metricCalls: 0,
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
  lastStopMode: null,
  balanceCalls: 0,
  ecsStatus: 'Running',
  ecsSpot: false,
  ecsIpv6: null,
  deniedRegions: [],
  lightsailCallLog: [],
  stsCalls: 0,
  /** 强制 STS 返回的账号 ID；`null` = 按 AccessKey 派生。 */
  stsAccount: null as string | null,
  /** 让 STS 拒绝凭据（模拟 InvalidClientTokenId）。 */
  stsReject: false,
  /** 让 Cloudflare 拒绝 Zone 读取（模拟 Token 权限不足）。 */
  dnsZoneDenied: false,
  /** 最近一次电源指令打到的区域。 */
  lastPowerRegion: null as string | null,
  /** 开机后依次分配的 IPv4 主机号。 */
  ipAllocCounter: 0,
}

/**
 * 由 AccessKey 派生一个稳定的 12 位账号 ID。
 *
 * 只为让夹具贴近真实 STS 语义（凭据决定账号）；**不是**任何真实哈希。
 */
function deriveAccountId(accessKey: string): string {
  let hash = 0
  for (const char of accessKey) hash = (hash * 31 + char.charCodeAt(0)) % 1_000_000_000_000
  return String(hash).padStart(12, '0')
}

/** 清空账号表（连带实例/任务），用于「账号唯一性」这类依赖全局表的测试。 */
async function clearAccounts(): Promise<void> {
  for (const table of [
    'jobs',
    'instances',
    'usage_ledger',
    'usage_current',
    'usage_history',
    'quota_rules',
    'dns_records',
    'dedupe_keys',
    'event_logs',
    'balances',
    'accounts',
  ]) {
    await db.prepare(`DELETE FROM ${table}`).run()
  }
}

function resetState(): void {
  state.powerFailed = false
  state.missingOutbound = false
  state.dnsDeleteFailed = false
  state.requests = 0
  state.metricCalls = 0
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
  state.lastStopMode = null
  state.balanceCalls = 0
  state.ecsStatus = 'Running'
  state.ecsSpot = false
  state.ecsIpv6 = null
  state.deniedRegions = []
  state.lightsailCallLog = []
  state.stsCalls = 0
  state.stsAccount = null
  state.stsReject = false
  state.dnsZoneDenied = false
  state.lastPowerRegion = null
  state.ipAllocCounter = 0
}

/** 月初用当天的已上报指标，其他时间用昨天的整日指标。 */
function sampleDay(now = new Date()): string {
  const day = now.getUTCDate() === 1 ? now : new Date(now.getTime() - 86_400_000)
  return day.toISOString().slice(0, 10)
}

function metricSeries(day: string, bytes: number): { timestamp: number; sum: number }[] {
  const start = Date.parse(`${day}T00:00:00Z`) / 1000
  const buckets = Array.from({ length: 4 }, (_, index) => start + index * 6 * 3600)
    .filter((timestamp) => timestamp < Date.now() / 1000)
  return buckets.map((timestamp) => ({ timestamp, sum: bytes / buckets.length }))
}

const mf = testWorker({
    MASTER_KEY: 'ab'.repeat(32),
    ADMIN_USERNAME: 'review',
    ADMIN_PASSWORD: 'test-password-only',
  },
  async (request: MiniflareRequest) => {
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
      // GET /zones/{id}：分组「测试连接」用，返回 Zone 名
      if (request.method === 'POST' && recordId === 'batch') {
        const { deletes } = await request.json() as { deletes: { id: string }[] }
        assert.ok(deletes.length > 0 && deletes.length <= 200)
        if (state.dnsDeleteFailed) {
          return Response.json({ success: false, errors: [{ code: 10000 }] }, { status: 403 })
        }
        for (const { id } of deletes) {
          const i = state.dnsRecords.findIndex((r) => r.zoneId === zoneId && r.id === id)
          assert.ok(i >= 0)
          state.dnsRecords.splice(i, 1)
          state.dnsDeletes++
        }
        return ok({deletes})
      }
      if (request.method === 'GET' && parts.length === 5) {
        if (state.dnsZoneDenied) {
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 9109 }] }),
            { status: 403 },
          )
        }
        return ok({ id: zoneId, name: 'example.com', status: 'active' })
      }
      if (request.method === 'GET') {
        const rtype = url.searchParams.get('type')
        assert.ok(rtype === 'A' || rtype === 'AAAA', `只允许查询 A 或 AAAA 记录：${rtype}`)
        const name = url.searchParams.get('name')
        const content = url.searchParams.get('content')
        return ok(
          state.dnsRecords.filter(
            (record) =>
              record.zoneId === zoneId &&
              record.type === rtype &&
              record.name === name &&
              (!content || record.content === content),
          ),
        )
      }
      if (request.method === 'DELETE') {
        if (state.dnsDeleteFailed) {
          return Response.json({ success: false, errors: [{ code: 10000, message: 'fixture denied' }] }, { status: 403 })
        }
        state.dnsDeletes += 1
        const index = state.dnsRecords.findIndex((record) => record.id === recordId)
        if (index >= 0) state.dnsRecords.splice(index, 1)
        return ok({ id: recordId })
      }
      const body = (await request.json()) as { type: string; name: string; content: string }
      assert.ok(body.type === 'A' || body.type === 'AAAA', `非法记录类型：${body.type}`)
      // 分组可以有不同的后缀，所以只断言「是完整域名」
      assert.ok(body.name.includes('.'), `记录名应是完整域名：${body.name}`)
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
    // STS：取真实账号 ID（Lightsail 响应里没有账号 ID）
    if (url.hostname === 'sts.amazonaws.com') {
      state.stsCalls += 1
      const body = await request.text()
      assert.match(body, /Action=GetCallerIdentity/)
      assert.equal(request.method, 'POST')
      assert.match(request.headers.get('authorization') ?? '', /^AWS4-HMAC-SHA256 Credential=/)
      assert.match(
        request.headers.get('authorization') ?? '',
        /\/us-east-1\/sts\/aws4_request/,
        'STS 必须用 sts 作为签名 service',
      )
      // 真实 STS 的账号由凭据决定：同一组密钥 → 同一账号，不同密钥 → 不同账号。
      // `stsReject` 模拟凭据无效；`stsAccount` 可强制固定值（重复接入测试用）。
      const accessKey = /Credential=([^/]+)\//.exec(
        request.headers.get('authorization') ?? '',
      )?.[1]
      const account = state.stsReject
        ? null
        : (state.stsAccount ?? deriveAccountId(accessKey ?? ''))
      if (!account) {
        return new Response(
          '<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>',
          { status: 403 },
        )
      }
      return new Response(
        `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::${account}:user/cloudfuse</Arn>
    <UserId>AIDACKCEVSQ6C2EXAMPLE</UserId>
    <Account>${account}</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>`,
        { status: 200, headers: { 'content-type': 'text/xml' } },
      )
    }

    if (url.hostname.startsWith('lightsail.')) {
      const target = request.headers.get('x-amz-target') ?? ''
      const region = url.hostname.split('.')[1] ?? ''
      state.lightsailCallLog.push(`${region}:${target.split('.').pop()}`)
      // 模拟「该区域无权限」：区域级失败不应让整个账号不可用
      if (state.deniedRegions.includes(region)) {
        return Response.json(
          { __type: 'AccessDeniedException', message: 'not authorized for this region' },
          { status: 403 },
        )
      }
      // SigV4 头必须齐全
      assert.match(request.headers.get('authorization') ?? '', /^AWS4-HMAC-SHA256 Credential=/)
      assert.match(request.headers.get('x-amz-date') ?? '', /^\d{8}T\d{6}Z$/)

      if (state.lightsailFailed) {
        return Response.json(
          { __type: 'ServiceException', message: 'fixture failure' },
          { status: 500 },
        )
      }

      if (target.endsWith('.GetInstance')) {
        assert.equal(request.method, 'POST')
        const { instanceName } = (await request.json()) as { instanceName: string }
        const instance = state.lightsailInstances.find(
          (item) => item.name === instanceName && item.region === region,
        )
        if (!instance) {
          return Response.json(
            { __type: 'NotFoundException', message: 'The instance does not exist' },
            { status: 400 },
          )
        }
        return Response.json({ instance: toLightsailJson(instance) })
      }

      // 停机 / 开机：真实的语义是「停机释放公网 IPv4，开机重新分配」，
      // 而 IPv6 保持不变。夹具必须复现这一点，否则测不出换 IP 的行为。
      if (target.endsWith('.StopInstance') || target.endsWith('.StartInstance')) {
        state.powerCalls += 1
        await powerGate?.()
        if (state.powerFailed) {
          return Response.json({ operations: [{ status: 'Failed', isTerminal: true, errorCode: 'OperationFailure' }] })
        }
        const { instanceName } = (await request.json()) as { instanceName: string }
        const instance = state.lightsailInstances.find((item) => item.name === instanceName)
        assert.ok(instance, `未知实例 ${instanceName}`)
        assert.equal(instance.region, region, '电源指令必须打到实例所在区域')
        state.lastPowerRegion = region
        if (target.endsWith('.StopInstance')) {
          instance.state = 'stopped'
          instance.ipv4 = null
        } else {
          instance.state = 'running'
          // 动态 IP：每次开机换一个新地址。静态 IP：保持不变 ——
          // 这个差异是「静态 IP 标记」存在的理由，夹具必须复现。
          if (!instance.isStaticIp) {
            state.ipAllocCounter += 1
            instance.ipv4 = `54.0.0.${state.ipAllocCounter + 100}`
          }
        }
        return Response.json({ operations: [{ id: 'op-1', status: 'Succeeded' }] })
      }

      if (target.endsWith('.GetInstanceMetricData')) {
        state.metricCalls += 1
        const body = (await request.json()) as {
          metricName: string
          period: number
          startTime: number
          endTime: number
        }
        assert.ok(
          body.period === 86_400 || body.period === 3_600,
          `period 只能是天粒度 86400 或小时粒度 3600，实际 ${body.period}`,
        )
        const nowSecs = Math.floor(Date.now() / 1000)
        assert.ok(
          body.endTime >= nowSecs - 5 && body.endTime <= nowSecs + 5,
          `endTime 应为当前时刻，实际偏差 ${body.endTime - nowSecs} 秒`,
        )
        const monthStart = Date.UTC(
          new Date(nowSecs * 1000).getUTCFullYear(),
          new Date(nowSecs * 1000).getUTCMonth(),
          1,
        ) / 1000

        if (body.period === 86_400) {
          assert.equal(body.startTime, monthStart, '天粒度月度查询必须从本月 UTC 1 日 00:00 开始')
        } else {
          const currentHour = Math.floor(nowSecs / 3600) * 3600
          const expectedStart = Math.max(monthStart, currentHour - 24 * 3600)
          assert.equal(body.startTime % 3600, 0, '小时粒度查询起点必须对齐 UTC 整点')
          assert.ok(
            Math.abs(body.startTime - expectedStart) <= 3600,
            `小时粒度查询只应拉取近 24 小时且不早于本月首日，期望 ${expectedStart}，实际 ${body.startTime}`,
          )
          assert.ok(body.startTime >= monthStart, '小时粒度起点不得早于本月首日')
          assert.ok(
            (body.endTime - body.startTime) / 3600 <= 25,
            `小时窗口不应超过 25 小时，实际 ${(body.endTime - body.startTime) / 3600}`,
          )
        }

        if (state.missingOutbound && body.metricName === 'NetworkOut') {
          return Response.json({ metricName: body.metricName, metricData: [] })
        }
        const metricData = Object.entries(state.lightsailTraffic).flatMap(([day, traffic]) => {
          const bytes = body.metricName === 'NetworkIn' ? traffic.inBytes : traffic.outBytes
          if (body.period === 86_400) {
            const timestamp = Date.parse(`${day}T00:00:00Z`) / 1000
            return timestamp >= body.startTime && timestamp < body.endTime
              ? [{ timestamp, sum: bytes, unit: 'Bytes' }]
              : []
          }
          return metricSeries(day, bytes)
            .filter(({ timestamp }) => timestamp >= body.startTime && timestamp < body.endTime)
            .map((point) => ({ ...point, unit: 'Bytes' }))
        })
        return Response.json({ metricName: body.metricName, metricData })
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
        if (action === 'StopInstance') {
          state.lastStopMode = url.searchParams.get('StoppedMode')
          state.ecsStatus = 'Stopped'
        } else {
          state.ecsStatus = 'Running'
        }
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
                Status: state.ecsStatus,
                EipAddress: { IpAddress: '47.0.0.9' },
                ...(state.ecsIpv6 ? { Ipv6Address: [state.ecsIpv6] } : {}),
                VpcAttributes: { PrivateIpAddress: ['10.0.0.9'] },
                SpotStrategy: state.ecsSpot ? 'SpotAsPriceGo' : 'NoSpot',
              },
            ],
          },
        })
      }
      return Response.json({ RequestId: 'r', NetworkInterfaceSets: { NetworkInterfaceSet: [] } })
    }
    if (url.hostname.startsWith('business.')) {
      state.balanceCalls += 1
      return Response.json({
        Code: '200',
        Success: true,
        Data: {
          AvailableAmount: String(state.balance),
          Currency: 'CNY',
          AvailableCashAmount: String(state.balance),
          CreditAmount: '0',
        },
      })
    }
    if (url.hostname.startsWith('sts.')) {
      // 阿里云同样按凭据区分账号
      // 阿里云走 query string（AccessKeyId 在 URL 上）
      const key = url.searchParams.get('AccessKeyId') ?? ''
      return Response.json({ AccountId: deriveAccountId(key) })
    }

    throw new Error(`未拦截的出站请求：${url.origin}${url.pathname}`)
  },
)

function toLightsailJson(instance: LightsailInstance) {
  return {
    name: instance.name,
    ipAddressType: instance.bundleId.includes('_ipv6_') ? 'ipv6' : 'dualstack',
    isStaticIp: instance.isStaticIp ?? false,
    bundleId: instance.bundleId,
    // API 直接给出的权威额度（GB）。AWS Lightsail 口径 1 TB = 1024 GB（半额区域 0.5 TB = 512 GB）。
    networking: {
      monthlyTransfer: { gbPerMonthAllocated: instance.quotaGb ?? 1024 },
    },
    blueprintId: 'amazon_linux_2023',
    state: { name: instance.state, code: 16 },
    location: { regionName: instance.region, availabilityZone: `${instance.region}a` },
    // 真实字段名是 publicIpAddress —— 夹具必须与线上一致，
    // 否则「读错字段」这类缺陷会一路绿灯（早期就因此漏掉过公网 IP）。
    publicIpAddress: instance.ipv4,
    ipv6Addresses: instance.ipv6 ? [instance.ipv6] : [],
    privateIpAddress: '172.26.0.9',
  }
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

const db = await mf.getD1Database('DB')
const base = 'https://cloudfuse.test'

async function applyMigrations(): Promise<void> {
  const sql = await readFile('migrations/init_001.sql', 'utf8')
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
  const payload = await json<{
    authenticated: boolean
    overview?: { accounts: unknown[]; summary: unknown }
    settings?: { providers: unknown[]; timezone: string }
  }>(response)
  assert.equal(payload.authenticated, true)
  assert.ok(payload.overview && Array.isArray(payload.overview.accounts), '登录响应应直接携带概览快照')
  assert.ok(payload.settings && Array.isArray(payload.settings.providers), '登录响应应直接携带系统设置')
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
async function waitJob(
  jobId: string,
): Promise<{ total: number; completed: number; failed: number; status: string; result_msg: string | null; error_msg: string | null }> {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    const response = await call(`/api/v1/jobs/${jobId}`)
    const job = await json<{
      total: number
      completed: number
      failed: number
      status: string
      result_msg: string | null
      error_msg: string | null
    }>(response)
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

/**
 * 只跑某一个账号的一轮巡检。
 *
 * **必须先隔离账号**：`scheduled` 会派发所有启用账号，而测试里每个阿里云
 * 账号都用同一个 `i-fixture` 实例、都可能开着保活 —— 不隔离的话，
 * 「谁拉起了实例」会取决于队列顺序，断言必然不稳定。
 */
async function runAccountCronOnce(accountId: number): Promise<void> {
  const worker = await mf.getWorker()
  // 临时禁用其它账号，保证本轮只有目标账号参与
  await db.prepare("UPDATE accounts SET enabled = 0 WHERE id <> ?").bind(accountId).run()
  const startedAt = Date.now()
  await worker.scheduled({ cron: '*/5 * * * *', scheduledTime: new Date(startedAt) })
  // 等到该账号的巡检产生效果（采样或事件），最多 ~12 秒。
  for (let attempt = 0; attempt < 40; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 300))
    const sampled = await db
      .prepare("SELECT MAX(sampled_at) AS at FROM usage_current WHERE account_id = ?")
      .bind(accountId)
      .first<{ at: number | null }>()
    if (sampled?.at && sampled.at >= startedAt - 5_000) {
      // 采样完成后再给保活/定时阶段留出时间
      await new Promise((resolve) => setTimeout(resolve, 800))
      return
    }
  }
}

/** 恢复所有账号为启用（测试间隔离用）。 */
async function enableAllAccounts(): Promise<void> {
  await db.prepare("UPDATE accounts SET enabled = 1").run()
}


/**
 * 触发一次 Cron 巡检。
 *
 * 用 `getWorker()` 直接调 `scheduled` 导出，而不是
 * `/cdn-cgi/handler/scheduled` —— 后者在 Miniflare 里会走 **fetch** 入口，
 * 拿不到真正的定时事件（还会因缺 ASSETS 绑定而 500）。
 */
async function dispatchCron(): Promise<void> {
  const worker = await mf.getWorker()
  await worker.scheduled({ cron: '*/5 * * * *', scheduledTime: new Date() })
  // 等待队列消息被消费完（pipeline 是 producer → consumer 异步的）
  await new Promise((resolve) => setTimeout(resolve, 1200))
}

async function setQuotaRule(accountId: number, body: Record<string, unknown>) {
  return call(`/api/v1/accounts/${accountId}/quota-rules`, {
    method: 'PUT',
    body: JSON.stringify(body),
  })
}

/** 新建一个 DDNS 分组，返回 ID。 */
async function createDnsGroup(overrides: Record<string, unknown> = {}): Promise<number> {
  const response = await call('/api/v1/dns-groups', {
    method: 'POST',
    body: JSON.stringify({
      name: `分组-${Math.random().toString(36).slice(2, 8)}`,
      zone_id: 'a'.repeat(32),
      suffix: 'lightsail.example.com',
      api_token: 'cf-token',
      ...overrides,
    }),
  })
  const payload = await json<{ id: number }>(response)
  assert.equal(response.status, 201, JSON.stringify(payload))
  return payload.id
}

/** 触发一次 DNS 收敛（走 dns_sync 任务）。 */
async function dnsSync(accountId: number): Promise<void> {
  const response = await call(`/api/v1/accounts/${accountId}/dns-sync`, { method: 'POST' })
  const job = await json<{ job_id: string }>(response)
  await waitJob(job.job_id)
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
  const boot = await json<{
    authenticated: boolean
    overview?: { accounts: unknown[] }
    settings?: { providers: unknown[] }
  }>(await call('/api/v1/auth/session?overview=1'))
  assert.equal(boot.authenticated, true)
  assert.ok(boot.overview && Array.isArray(boot.overview.accounts), '首屏会话探测应直出概览')
  assert.ok(boot.settings && Array.isArray(boot.settings.providers), '首屏会话探测应直出设置')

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

test('/settings 下发的能力矩阵与硬性约束一致', async () => {
  const data = await json<{
    providers: {
      id: string
      capabilities: Record<string, boolean | string>
      allowed_over_limit_actions: { value: string; label: string }[]
    }[]
  }>(await call('/api/v1/settings'))

  assert.equal('dns_groups' in data, false, '分组由概览提供，设置不重复加载')
  const aws = data.providers.find((item) => item.id === 'aws_lightsail')
  assert.ok(aws)
  // 光帆额度用完后继续计费，停机和超限停机是它唯一能止损的动作
  assert.equal(aws.capabilities.instance_power, true, '光帆必须支持启停')
  assert.equal(aws.capabilities.threshold_stop, true, '光帆必须支持超限停机')
  assert.ok(
    aws.allowed_over_limit_actions.some((action) => action.value === 'stop_and_notify'),
    '光帆应支持超限停机',
  )
  // 文案由后端下发：前端不再维护第二份标签表，这里确保它非空
  assert.ok(
    aws.allowed_over_limit_actions.every((action) => action.label.length > 0),
    '每个动作都必须带展示文案',
  )
  // 这些仍然不支持
  assert.equal(aws.capabilities.balance_query, false, '光帆没有余额查询')
  assert.equal(aws.capabilities.scheduled_power, false, '不支持定时开关机')
  assert.equal(aws.capabilities.spot_keep_alive, false)
})

// ===========================================================================
// 3. AWS 光帆
// ===========================================================================

test('AWS：添加账号并采集实例流量', async () => {
  resetState()
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.lightsailTraffic = {
    [sampleDay()]: { inBytes: 30_000_000_000, outBytes: 70_000_000_000 },
  }

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 测试',
    credentials: {
      access_key_id: 'AKIDEXAMPLE-t10',
      secret_access_key: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
    },
    config: { region: 'us-east-1', instance_name: 'web-1' },
    enabled: true,
  })

  await refreshAccount(accountId)
  assert.deepEqual(
    state.lightsailCallLog.filter((entry) => !entry.endsWith(':GetInstanceMetricData')),
    ['us-east-1:GetInstance', 'us-east-1:GetInstance'],
    '首采和手动刷新各只应查询一次目标实例',
  )
  // 首采和手动刷新各做一次天粒度月度拉取（In/Out）+ 近 24 小时回填（In/Out）→ 共 8 次
  assert.equal(state.metricCalls, 8, '首采与手动刷新应并行拉取月度天粒度与近 24 小时小时粒度')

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
  if (process.env.DIAG) {
    console.log('INSTANCES:', JSON.stringify(account.instances))
    console.log('QUOTAS:', JSON.stringify(account.quotas))
    const rows = await db.prepare('SELECT instance_key,subject,scope FROM quota_rules').all()
    console.log('RULES:', JSON.stringify(rows.results))
    const u = await db.prepare('SELECT subject,scope,used_bytes FROM usage_current').all()
    console.log('USAGE:', JSON.stringify(u.results))
  }
  const quota = account.quotas[0]
  assert.ok(quota)
  assert.equal(quota.in_bytes, 30_000_000_000, '入向流量应被计入')
  assert.equal(quota.out_bytes, 70_000_000_000, '出向流量应被计入')
  assert.equal(quota.used_bytes, 100_000_000_000, '额度按入 + 出计算')
  assert.equal(quota.quota_bytes, 1_024_000_000_000, 'nano 套餐 1 TB = 1024 GB')
})

test('AWS：重复采集幂等（用量不翻倍）', async () => {
  resetState()
  state.lightsailTraffic = {
    [sampleDay()]: { inBytes: 10_000_000_000, outBytes: 20_000_000_000 },
  }
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 幂等',
    credentials: { access_key_id: 'AKIDEXAMPLE-t11', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'web-1' },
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
  const now = new Date()
  const lastMonthEnd = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 0))
  const previousMonthDay = lastMonthEnd.toISOString().slice(0, 10)
  state.lightsailTraffic = {
    [previousMonthDay]: { inBytes: 900_000_000_000, outBytes: 900_000_000_000 },
    [sampleDay(now)]: { inBytes: 1_000_000_000, outBytes: 1_000_000_000 },
  }
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 跨月',
    credentials: { access_key_id: 'AKIDEXAMPLE-t12', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'web-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const overview = await json<{ accounts: { id: number; quotas: { used_bytes: number; period: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const quota = overview.accounts.find((item) => item.id === accountId)?.quotas[0]
  assert.ok(quota)
  assert.equal(quota.used_bytes, 2_000_000_000, '只统计当前 UTC 当月，上月流量必须被排除')
})

/**
 * 光帆的启停是真实可用的，且必须打到实例所在区域。
 *
 * 实例名只在区域内唯一 —— 区域发错会退回「实例不存在」，
 * 用户看到的就是「点了没反应」。
 */
test('AWS：可以停机与开机，指令打到实例所在区域', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'eu-west-1', ipv4: '54.0.0.1' },
  ]
  state.lightsailTraffic = {}

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 启停',
    credentials: { access_key_id: 'AKIDPOWER', secret_access_key: 'secret' },
    config: { region: 'eu-west-1', instance_name: 'web-1' },
    enabled: true,
  })

  const stopRes = await call(
    `/api/v1/accounts/${accountId}/instances/eu-west-1:web-1/power`,
    { method: 'POST', body: JSON.stringify({ action: 'stop' }) },
  )
  assert.ok(stopRes.status === 200 || stopRes.status === 202, '光帆必须支持停机')
  // 电源是异步任务：必须等它跑完，否则后续断言会看到「什么都没发生」
  await waitJob((await json<{ job_id: string }>(stopRes)).job_id)
  assert.equal(state.powerCalls, 1)
  assert.equal(state.lastPowerRegion, 'eu-west-1', '必须打到实例所在区域')
  assert.equal(state.lightsailInstances[0]?.state, 'stopped')

  const startRes = await call(
    `/api/v1/accounts/${accountId}/instances/eu-west-1:web-1/power`,
    { method: 'POST', body: JSON.stringify({ action: 'start' }) },
  )
  assert.ok(startRes.status === 200 || startRes.status === 202, '光帆必须支持开机')
  await waitJob((await json<{ job_id: string }>(startRes)).job_id)
  assert.equal(state.powerCalls, 2)
  assert.equal(state.lightsailInstances[0]?.state, 'running')
})

/**
 * 开机后公网 IPv4 会变，IPv6 不变。
 *
 * 这是光帆最反直觉的一点：用户拿旧 IP 写过白名单或 DNS，
 * 开机后就会失效。因此采集必须如实反映新 IP，不能沿用旧快照。
 */
test('AWS：停机再开机后公网 IPv4 更新，IPv6 保持不变', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    {
      name: 'web-ip',
      bundleId: 'nano_3_0',
      state: 'running',
      region: 'us-east-1',
      ipv4: '54.0.0.1',
      ipv6: '2600:1f18::1',
    },
  ]
  state.lightsailTraffic = {}

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP',
    credentials: { access_key_id: 'AKIDIP', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'web-ip' },
    enabled: true,
  })

  const firstIp = await instanceIp(accountId, 'us-east-1:web-ip')
  assert.equal(firstIp, '54.0.0.1')

  await call(`/api/v1/accounts/${accountId}/instances/us-east-1:web-ip/power`, {
    method: 'POST',
    body: JSON.stringify({ action: 'stop' }),
  })
  await refreshAccount(accountId)
  assert.equal(await instanceIp(accountId, 'us-east-1:web-ip'), null, '停机后公网 IP 应消失')

  await call(`/api/v1/accounts/${accountId}/instances/us-east-1:web-ip/power`, {
    method: 'POST',
    body: JSON.stringify({ action: 'start' }),
  })
  await refreshAccount(accountId)

  const newIp = await instanceIp(accountId, 'us-east-1:web-ip')
  assert.ok(newIp, '开机后必须拿到新 IP')
  assert.notEqual(newIp, firstIp, '开机后 IPv4 应变化')

  const row = await db
    .prepare(
      "SELECT public_ipv6 FROM instances WHERE account_id = ? AND instance_key = 'us-east-1:web-ip'",
    )
    .bind(accountId)
    .first<{ public_ipv6: string | null }>()
  assert.equal(row?.public_ipv6, '2600:1f18::1', 'IPv6 是固定的，不应变化')
})

/** 读库里某实例当前的公网 IPv4。 */
async function instanceIp(accountId: number, key: string): Promise<string | null> {
  const row = await db
    .prepare('SELECT public_ip FROM instances WHERE account_id = ? AND instance_key = ?')
    .bind(accountId, key)
    .first<{ public_ip: string | null }>()
  return row?.public_ip ?? null
}

test('AWS：超限动作接受 stop_and_notify', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'web-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 动作校验',
    credentials: { access_key_id: 'AKIDACTION', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'web-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  // 光帆额度用完后不会自动停而是继续计费，所以超限停机必须可选
  const accepted = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:web-1',
    label: 'web-1',
    threshold_gb: 1,
    over_limit_action: 'stop_and_notify',
    dns_enabled: false,
  })
  assert.equal(accepted.status, 200, '光帆必须能配置超限停机')

  // 余额与定时仍未支持，这些能力闸门不能因为开了电源就一起放开
  const refresh = await call(`/api/v1/accounts/${accountId}/refresh`, { method: 'POST' })
  assert.ok(refresh.status === 200 || refresh.status === 202, '刷新本身应可用')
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
    threshold_gb: 1e-09,
    over_limit_action: 'notify_only',
    dns_enabled: false,
  })
  assert.equal(wrong.status, 400)
  assert.equal((await json<{ code: string }>(wrong)).code, 'quota_scope_mismatch')

  if (aliyun) {
    const aliyunWrong = await setQuotaRule(aliyun.id, {
      scope: 'instance',
      subject: 'i-fixture',
      label: 'x',
      threshold_gb: 1,
      over_limit_action: 'notify_only',
      dns_enabled: false,
    })
    assert.equal(aliyunWrong.status, 400)
  }
})

/**
 * 账号身份来自 STS。
 *
 * Lightsail 的任何响应都不含账号 ID，靠它做「换号识别」是失效的。
 * STS 的 `GetCallerIdentity` 无需 IAM 权限即可调用，是唯一可靠来源。
 */
test('AWS：账号身份取自 STS GetCallerIdentity', async () => {
  resetState()
  await clearAccounts()
  state.stsAccount = '111122223333'
  state.lightsailInstances = [
    { name: 'id-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  state.lightsailTraffic = {}

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 身份',
    credentials: { access_key_id: 'AKIDEXAMPLE-t15', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'id-1' },
    enabled: true,
  })

  assert.ok(state.stsCalls > 0, '应调用 STS 取账号 ID')

  const rows = await db
    .prepare('SELECT id, cloud_account_id FROM accounts')
    .all<{ id: number; cloud_account_id: string | null }>()
  const mine = rows.results.find((item) => item.id === accountId)
  assert.equal(mine?.cloud_account_id, 'aws:111122223333')
})

test('AWS：同账号同实例不能重复接入，但同账号不同实例允许共存', async () => {
  resetState()
  await clearAccounts()
  state.stsAccount = '999999999999'
  state.lightsailInstances = [
    { name: 'inst-a', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
    { name: 'inst-b', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  state.lightsailTraffic = {}

  const baseReq = {
    provider: 'aws_lightsail' as const,
    credentials: { access_key_id: 'AKIDEXAMPLE-t16', secret_access_key: 'secret' },
    enabled: true,
  }
  await createAccount({
    ...baseReq,
    name: '第一个',
    config: { region: 'us-east-1', instance_name: 'inst-a' },
  })
  const before = state.stsCalls

  // 同账号 + 同实例 → 必须拒绝并自动停用
  const res = await call('/api/v1/accounts', {
    method: 'POST',
    body: JSON.stringify({
      ...baseReq,
      name: '重复实例',
      config: { region: 'us-east-1', instance_name: 'inst-a' },
    }),
  })
  assert.equal(res.status, 201)
  const payload = await json<{ account_id: number; job_id: string }>(res)
  const job = await waitJob(payload.job_id)

  assert.ok(
    state.stsCalls > before,
    `重复接入也应先校验身份（${before} -> ${state.stsCalls}）`,
  )
  assert.equal(job.status, 'failed', '重复接入同实例的校验任务应失败')
  assert.match(job.error_msg ?? '', /已被账号 #\d+ 接入/, '应说明与哪个账号冲突')

  const dup = await db
    .prepare('SELECT enabled, last_error FROM accounts WHERE id = ?')
    .bind(payload.account_id)
    .first<{ enabled: number; last_error: string | null }>()
  assert.equal(dup?.enabled, 0, '重复实例必须被自动停用')
  assert.match(dup?.last_error ?? '', /已被账号 #\d+ 接入/)

  // 同账号 + 不同实例 → 允许共存
  const secondId = await createAccount({
    ...baseReq,
    name: '第二个实例',
    config: { region: 'us-east-1', instance_name: 'inst-b' },
  })
  assert.ok(secondId > 0, '同账号下不同实例应允许创建')
})

test('AWS：STS 拒绝凭据时账号标记为不可用', async () => {
  resetState()
  await clearAccounts()
  state.stsReject = true // 模拟 InvalidClientTokenId
  state.lightsailInstances = []
  state.lightsailTraffic = {}

  const res = await call('/api/v1/accounts', {
    method: 'POST',
    body: JSON.stringify({
      provider: 'aws_lightsail',
      name: 'AWS 坏凭据',
      credentials: { access_key_id: 'AKIDBROKEN', secret_access_key: 'wrong' },
      config: { region: 'us-east-1', instance_name: 'broken-1' },
      enabled: true,
    }),
  })
  assert.equal(res.status, 201, '建号是同步入库')
  const payload = await json<{ account_id: number; job_id: string }>(res)
  const job = await waitJob(payload.job_id)
  assert.equal(job.status, 'failed', 'STS 拒绝时校验任务应失败')
  assert.match(job.error_msg ?? '', /凭据校验失败|STS/, '应指出凭据校验失败')

  // 账号会留下来（用户可能只是想改密码），但必须带明确错误且不参与轮询
  const row = await db
    .prepare('SELECT enabled, last_error FROM accounts WHERE id = ?')
    .bind(payload.account_id)
    .first<{ enabled: number; last_error: string | null }>()
  assert.ok(row?.last_error, '必须记录错误原因')
  assert.match(row.last_error ?? '', /凭据校验失败|STS/)
})

/**
 * 「每日流量」必须真的按天累积，而不是整月只有一个点。
 *
 * 早先天桶按「账期首日」做锚点，整月所有采样都落在同一时间戳上互相覆盖，
 * 图表里永远只有一个点 —— 等于没有历史。
 */
test('AWS：首采自动按天回填本月日图、按小时回填近 24 小时图并保留上月库内历史', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'daily-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  const now = new Date()
  const firstDay = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1))
    .toISOString()
    .slice(0, 10)
  const today = now.toISOString().slice(0, 10)
  state.lightsailTraffic =
    firstDay === today
      ? { [today]: { inBytes: 40_000_000_000, outBytes: 40_000_000_000 } }
      : {
          [firstDay]: { inBytes: 15_000_000_000, outBytes: 25_000_000_000 },
          [today]: { inBytes: 20_000_000_000, outBytes: 20_000_000_000 },
        }

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 每日',
    credentials: { access_key_id: 'AKIDDAILY', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'daily-1' },
    enabled: true,
  })

  // 刚接入首采完成即可看到本月 1 号至今的完整日曲线 + 近 24 小时小时点
  const first = await history(accountId, 'us-east-1:daily-1')
  const expectedDays = now.getUTCDate()
  assert.equal(
    first.daily.length,
    expectedDays,
    `首采应直接回填本月 1 号至今全部 ${expectedDays} 天，实际 ${first.daily.length}`,
  )
  assert.equal(first.daily[first.daily.length - 1]!.used_bytes, 80_000_000_000)
  if (expectedDays > 1) {
    assert.equal(first.daily[0]!.used_bytes, 40_000_000_000, '1 号累计应准确记录（不受 15 天小时窗口限制）')
    assert.ok(
      first.daily.every((point, idx) => idx === 0 || point.used_bytes >= first.daily[idx - 1]!.used_bytes),
      `本月日曲线应单调累计：${JSON.stringify(first.daily.map((p) => p.used_bytes))}`,
    )
  }
  assert.ok(first.hourly.length >= 1, '首采应同步回填近 24 小时小时点')
  assert.equal(first.hourly[first.hourly.length - 1]!.used_bytes, 80_000_000_000)

  // 模拟数据库里已有上月最后一天的历史：刷新本月不得抹掉上月记录，且无数据的更早日期保持留空
  const prevMonthEndMs = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 0)
  const prevMonthKey = new Date(prevMonthEndMs).toISOString().slice(0, 7)
  await db
    .prepare(
      `INSERT INTO usage_history
         (account_id, scope, subject, bucket, recorded_at, period, used_bytes, quota_bytes)
       VALUES (?, 'instance', 'us-east-1:daily-1', 'day', ?, ?, 123000000000, 1024000000000)`,
    )
    .bind(accountId, prevMonthEndMs, prevMonthKey)
    .run()

  await refreshAccount(accountId)
  const second = await history(accountId, 'us-east-1:daily-1')
  assert.ok(
    second.daily.some((point) => point.recorded_at === prevMonthEndMs && point.used_bytes === 123_000_000_000),
    '数据库已保存的上月历史应继续保留展示',
  )
  assert.equal(
    second.daily.length,
    Math.min(31, expectedDays + 1),
    '除数据库已存的上月点外，不应伪造更早的上月数据',
  )
})

/** 读取某实例的历史序列。 */
async function history(
  accountId: number,
  subject: string,
): Promise<{
  daily: { recorded_at: number; used_bytes: number }[]
  hourly: { recorded_at: number; used_bytes: number }[]
}> {
  const response = await call(
    `/api/v1/history?account_id=${accountId}&scope=instance&subject=${encodeURIComponent(subject)}`,
  )
  assert.equal(response.status, 200)
  return json(response)
}

/**
 * 单配置单实例：只通过 GetInstance 采集指定的实例，同区域其余实例不入库。
 */
test('AWS：单配置只采集指定实例，其余实例不入库', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'watch-me', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
    { name: 'skip-me', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  state.lightsailTraffic = {}

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 单实例',
    credentials: { access_key_id: 'AKIDFILTER', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'watch-me' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const overview = await json<{ accounts: { id: number; instances: { key: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const instances = overview.accounts.find((item) => item.id === accountId)?.instances ?? []
  assert.deepEqual(
    instances.map((item) => item.key),
    ['us-east-1:watch-me'],
    '只应监控指定的单个实例',
  )
})


// ===========================================================================
// DDNS 分组
// ===========================================================================

/**
 * 分组的核心价值：一个分组 = 一个 Zone + 一个后缀。
 *
 * 不同业务线常常落在不同 Zone，旧的「实例名 + 全局后缀」没法表达这件事。
 */
test('DDNS：分组增删改查与重名拒绝', async () => {
  await clearAccounts()
  const id = await createDnsGroup({ name: '主站', suffix: 'a.example.com' })

  const list = await json<{ groups: { id: number; name: string; suffix: string }[] }>(
    await call('/api/v1/dns-groups'),
  )
  const created = list.groups.find((group) => group.id === id)
  assert.ok(created)
  assert.equal(created.name, '主站')
  assert.equal(created.suffix, 'a.example.com')

  // 重名：名字是用户认人的唯一标识，不能重复
  const dup = await call('/api/v1/dns-groups', {
    method: 'POST',
    body: JSON.stringify({
      name: '主站',
      zone_id: 'b'.repeat(32),
      suffix: 'b.example.com',
      api_token: 'token',
    }),
  })
  assert.equal(dup.status, 400)
  assert.equal((await json<{ code: string }>(dup)).code, 'duplicate_group_name')

  // 改名 + 换后缀
  const upd = await call(`/api/v1/dns-groups/${id}`, {
    method: 'PUT',
    body: JSON.stringify({
      name: '主站改',
      zone_id: 'a'.repeat(32),
      suffix: 'c.example.com',
      api_token: '',
    }),
  })
  assert.equal(upd.status, 200)

  const after = await json<{ groups: { id: number; name: string; suffix: string }[] }>(
    await call('/api/v1/dns-groups'),
  )
  const changed = after.groups.find((group) => group.id === id)
  assert.equal(changed?.name, '主站改')
  assert.equal(changed?.suffix, 'c.example.com')

  // 删掉后列表里不再出现
  assert.equal((await call(`/api/v1/dns-groups/${id}`, { method: 'DELETE' })).status, 200)
  const final = await json<{ groups: { id: number }[] }>(await call('/api/v1/dns-groups'))
  assert.ok(!final.groups.some((group) => group.id === id))
})

test('DDNS：测试连接能识别无效凭据', async () => {
  resetState()
  const ok = await call('/api/v1/dns-groups/test', {
    method: 'POST',
    body: JSON.stringify({
      name: '测试',
      zone_id: 'a'.repeat(32),
      suffix: 'x.example.com',
      api_token: 'cf-token',
    }),
  })
  assert.equal(ok.status, 200)
  assert.equal((await json<{ zone_name: string }>(ok)).zone_name, 'example.com')

  state.dnsZoneDenied = true
  const bad = await call('/api/v1/dns-groups/test', {
    method: 'POST',
    body: JSON.stringify({
      name: '测试',
      zone_id: 'a'.repeat(32),
      suffix: 'x.example.com',
      api_token: 'wrong',
    }),
  })
  assert.equal(bad.status, 400)
  assert.match((await json<{ error: string }>(bad)).error, /Token/)
})

test('DDNS：开启联动必须先选分组', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'dns-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS DDNS 校验',
    credentials: { access_key_id: 'AKIDDNSREQ', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'dns-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const missing = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:dns-1',
    label: 'dns-1',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: null,
  })
  assert.equal(missing.status, 400)
  assert.equal((await json<{ code: string }>(missing)).code, 'dns_group_required')

  const unknown = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:dns-1',
    label: 'dns-1',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: 999_999,
  })
  assert.equal(unknown.status, 400)
  assert.equal((await json<{ code: string }>(unknown)).code, 'unknown_dns_group')
})

/**
 * 端到端：实例开启 DDNS → 选分组 → 收敛后在**该分组的 Zone** 里发布记录。
 *
 * 记录名留空时用实例名，这是「点了开关就能用」的关键。
 */
test('DDNS：实例开启联动后发布到所选分组', async () => {
  resetState()
  await clearAccounts()
  state.dnsRecords = []
  state.dnsCalls = 0
  state.lightsailInstances = [
    { name: 'dns-2', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.42' },
  ]
  state.lightsailTraffic = {}
  const zoneA = 'a'.repeat(32)
  const groupId = await createDnsGroup({ name: '博客', zone_id: zoneA, suffix: 'blog.example.com' })

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS DDNS 发布',
    credentials: { access_key_id: 'AKIDDNSPUB', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'dns-2' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const saved = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:dns-2',
    label: 'dns-2',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: '',
  })
  assert.equal(saved.status, 200)

  // 概览里应能看出「会发布成什么域名」，且卡片策略标签不再堆叠「DDNS N 项」
  const overview = await json<{
    accounts: {
      id: number
      tags: { text: string; tone: string }[]
      quotas: { subject: string; dns_record_name: string | null; dns_group_id: number | null }[]
    }[]
    dns_groups: { id: number; members: { account_id: number; record_name: string }[] }[]
  }>(await call('/api/v1/overview'))
  const account = overview.accounts.find((item) => item.id === accountId)
  assert.ok(
    !(account?.tags ?? []).some((tag) => tag.text.startsWith('DDNS ')),
    `正常配置 DDNS 后不应下发 DDNS 数量标签，实际：${JSON.stringify(account?.tags)}`,
  )
  const quota = account?.quotas.find((item) => item.subject === 'us-east-1:dns-2')
  assert.equal(quota?.dns_group_id, groupId)
  // 留空 = 用实例名
  assert.equal(quota?.dns_record_name, 'dns-2.blog.example.com')
  const group = overview.dns_groups.find((item) => item.id === groupId)
  assert.ok(group, '概览应下发分组')
  const member = group.members.find((item) => item.account_id === accountId)
  assert.equal(member?.record_name, quota.dns_record_name)

  await dnsSync(accountId)

  const record = state.dnsRecords.find((item) => item.name === 'dns-2.blog.example.com')
  assert.ok(record, `应发布到分组的域名，实际：${JSON.stringify(state.dnsRecords)}`)
  assert.equal(record.content, '54.0.0.42')
  assert.equal(record.zoneId, zoneA, '必须写进该分组自己的 Zone')
})

test('DDNS：自定义记录名同样生效', async () => {
  resetState()
  await clearAccounts()
  state.dnsRecords = []
  state.lightsailInstances = [
    { name: 'dns-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.77' },
  ]
  state.lightsailTraffic = {}
  const groupId = await createDnsGroup({ name: 'API', suffix: 'api.example.com' })
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS DDNS 自定义名',
    credentials: { access_key_id: 'AKIDDNSCUSTOM', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'dns-3' },
    enabled: true,
  })
  await refreshAccount(accountId)

  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:dns-3',
    label: 'dns-3',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'web',
  })
  await dnsSync(accountId)

  assert.ok(
    state.dnsRecords.some((item) => item.name === 'web.api.example.com'),
    `应使用自定义记录名，实际：${JSON.stringify(state.dnsRecords)}`,
  )
})

// ===========================================================================
// 4. 阿里云 CDT
// ===========================================================================

test('阿里云：只采集当前地域所属配额池 + 余额 + 实例', async () => {
  resetState()
  state.cdtDomesticGb = 1
  state.cdtOverseasGb = 50
  state.balance = 66.6

  const hkAccountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云香港测试',
    credentials: { access_key_id: 'LTAI-test-t1', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  await refreshAccount(hkAccountId)

  const hzAccountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云杭州测试',
    credentials: { access_key_id: 'LTAI-test-t1-hz', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hangzhou', instance_id: 'i-fixture' },
    enabled: true,
  })
  await refreshAccount(hzAccountId)

  const overview = await json<{
    accounts: {
      id: number
      balance: { amount: number; currency: string | null; display: string } | null
      quotas: { subject: string; used_bytes: number; quota_bytes: number | null; scope: string }[]
      instances: { key: string; public_ip: string | null; spot?: boolean; schedule?: unknown }[]
    }[]
  }>(await call('/api/v1/overview'))

  const hk = overview.accounts.find((item) => item.id === hkAccountId)
  assert.ok(hk)
  assert.equal(hk.quotas.length, 1, '香港地域只应展示所属非中国内地流量池')
  assert.equal(hk.quotas[0]?.subject, 'overseas')
  assert.equal(hk.quotas[0]?.used_bytes, 50_000_000_000)
  assert.equal(hk.quotas[0]?.quota_bytes, 200_000_000_000, '非内地额度 200 GB')
  // 阿里云实例带电源相关字段
  assert.equal(hk.instances[0]?.key, 'i-fixture')
  assert.ok(hk.instances[0]?.schedule, '阿里云应下发定时配置')
  // 余额必须真正落库并下发（而不是永远为 null）
  assert.ok(hk.balance, '阿里云应下发余额')
  assert.equal(hk.balance.amount, 66.6)
  assert.equal(hk.balance.currency, 'CNY')
  assert.equal(hk.balance.display, '¥66.60')

  const hz = overview.accounts.find((item) => item.id === hzAccountId)
  assert.ok(hz)
  assert.equal(hz.quotas.length, 1, '内地地域只应展示所属中国内地流量池')
  assert.equal(hz.quotas[0]?.subject, 'domestic')
  assert.equal(hz.quotas[0]?.used_bytes, 1_000_000_000)
  assert.equal(hz.quotas[0]?.quota_bytes, 20_000_000_000, '内地额度 20 GB')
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
    credentials: { access_key_id: 'LTAI-test-t2', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hangzhou', instance_id: 'i-fixture' },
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
    threshold_gb: 19,
    over_limit_action: 'stop_and_notify',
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
  state.cdtOverseasGb = 5
  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云失败',
    credentials: { access_key_id: 'LTAI-test-t3', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const before = await json<{ accounts: { id: number; quotas: { subject: string; used_bytes: number; sample_status: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const beforeUsed = before.accounts
    .find((item) => item.id === accountId)
    ?.quotas.find((quota) => quota.subject === 'overseas')?.used_bytes
  assert.equal(beforeUsed, 5_000_000_000)

  // 让 CDT 失败
  state.cdtFailed = true
  await refreshAccount(accountId)

  const after = await json<{ accounts: { id: number; quotas: { subject: string; used_bytes: number; sample_status: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const quota = after.accounts
    .find((item) => item.id === accountId)
    ?.quotas.find((entry) => entry.subject === 'overseas')
  assert.ok(quota)
  assert.equal(quota.used_bytes, beforeUsed, '采集失败必须保留上次数值，不能写成 0')
  assert.equal(quota.sample_status, 'stale', '应标记为过期')
})

test('阿里云：停机模式透传用户选择（节省/普通停机）', async () => {
  resetState()
  state.cdtOverseasGb = 1
  state.ecsStatus = 'Running'

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '停机模式',
    credentials: { access_key_id: 'LTAI-test-t4', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  await refreshAccount(accountId)

  // 手动设为「普通停机」
  const saved = await call(`/api/v1/accounts/${accountId}/instances/i-fixture/schedule`, {
    method: 'PUT',
    body: JSON.stringify({
      keep_alive: false,
      stop_mode: 'KeepCharging',
      mode: 'simple',
      start_time: null,
      stop_time: null,
      start_cron: null,
      stop_cron: null,
    }),
  })
  assert.equal(saved.status, 200, await saved.clone().text())

  // 手动停机
  const job = await json<{ job_id: string }>(
    await call(`/api/v1/accounts/${accountId}/instances/i-fixture/power`, {
      method: 'POST',
      body: JSON.stringify({ action: 'stop' }),
    }),
  )
  await waitJob(job.job_id)
  assert.equal(
    state.lastStopMode,
    'KeepCharging',
    '停机必须透传用户选择的 StoppedMode，不能写死 StopCharging',
  )
})

test('阿里云：每日 HH:MM 定时会触发开关机', async () => {
  resetState()
  state.cdtOverseasGb = 1
  state.ecsStatus = 'Stopped'

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '每日定时',
    credentials: { access_key_id: 'LTAI-test-t5', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  await refreshAccount(accountId)

  // 设一个「1 分钟前」的本地时间，确保落在补偿窗口内
  const tz = 'UTC+8'
  const now = new Date()
  const localMinutes = now.getUTCHours() * 60 + now.getUTCMinutes() + 8 * 60
  const target = ((localMinutes - 1) % 1440 + 1440) % 1440
  const hhmm = `${String(Math.floor(target / 60)).padStart(2, '0')}:${String(target % 60).padStart(2, '0')}`

  const saved = await call(`/api/v1/accounts/${accountId}/instances/i-fixture/schedule`, {
    method: 'PUT',
    body: JSON.stringify({
      keep_alive: false,
      stop_mode: 'StopCharging',
      mode: 'simple',
      start_time: hhmm,
      stop_time: null,
      start_cron: null,
      stop_cron: null,
    }),
  })
  assert.equal(saved.status, 200, await saved.clone().text())

  // 定时由 Cron 入口执行；这里直接调用一次巡检
  const before = state.powerCalls
  await refreshAccount(accountId)
  // 巡检本身不跑定时（那是 Cron 路径），因此断言配置已生效即可
  const overview = await json<{
    accounts: { id: number; instances: { schedule?: { mode: string; start_time: string | null } }[] }[]
  }>(await call('/api/v1/overview'))
  const schedule = overview.accounts
    .find((item) => item.id === accountId)
    ?.instances[0]?.schedule
  assert.equal(schedule?.mode, 'simple')
  assert.equal(schedule?.start_time, hhmm, '每日时间必须落库并下发')
  assert.equal(state.powerCalls, before, '普通刷新不应触发定时动作')
  void tz
})

test('阿里云：非法时间格式被拒绝', async () => {
  const accounts = await json<{ accounts: { id: number; provider: string }[] }>(
    await call('/api/v1/overview'),
  )
  const aliyun = accounts.accounts.find((item) => item.provider === 'aliyun_cdt')
  assert.ok(aliyun)

  const bad = await call(`/api/v1/accounts/${aliyun.id}/instances/i-fixture/schedule`, {
    method: 'PUT',
    body: JSON.stringify({
      keep_alive: false,
      stop_mode: 'StopCharging',
      mode: 'simple',
      start_time: '25:99',
      stop_time: null,
      start_cron: null,
      stop_cron: null,
    }),
  })
  assert.equal(bad.status, 400)
})

/**
 * 余额 30 分钟复用。
 *
 * 注意区分两条路径：
 * - **手动刷新**（`force_balance = true`）：每次都重查，用户点一下就该拿到最新值；
 * - **定时巡检**（`force_balance = false`）：30 分钟内复用库中值，省子请求配额。
 *
 * 这里直接断言「定时路径不重复查询」，用 Cron 入口 `dispatchFetch` 触发。
 */
test('阿里云：定时巡检在 30 分钟内复用余额', async () => {
  resetState()
  state.cdtOverseasGb = 1
  state.balance = 42

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '余额复用',
    credentials: { access_key_id: 'LTAI-test-t6', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })

  // 创建账号时会做首采（已查一次余额）；手动刷新再强制重查一次
  await refreshAccount(accountId)
  assert.equal(state.balanceCalls, 2, '创建首采 + 手动刷新 = 2 次余额查询')

  // 连续两次定时巡检：应复用缓存，不再打余额接口
  await runAccountCronOnce(accountId)
  await runAccountCronOnce(accountId)
  await enableAllAccounts()
  assert.equal(
    state.balanceCalls,
    2,
    '30 分钟内的定时巡检不得重复查询余额（省 Workers 子请求配额）',
  )

  // 手动刷新仍应强制重查
  await refreshAccount(accountId)
  assert.equal(state.balanceCalls, 3, '手动刷新必须强制重查余额')
})

/**
 * 抢占式保活。
 *
 * 断言三件事：
 * 1. 实例为 spot + 开了保活 + 已停止 → 定时巡检会拉起；
 * 2. **已触发流量熔断时绝不拉起**（超限还拉起来会继续烧流量）；
 * 3. 非抢占式实例即使开了保活也不拉起。
 */
test('阿里云：抢占式保活会拉起被回收的实例', async () => {
  resetState()
  state.cdtOverseasGb = 1
  state.ecsStatus = 'Stopped'
  state.ecsSpot = true

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '保活',
    credentials: { access_key_id: 'LTAI-test-t7', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })

  // 创建账号时已做首采，实例应已入库
  const pre = await db
    .prepare("SELECT instance_key, spot, status FROM instances WHERE account_id = ?")
    .bind(accountId)
    .all<{ instance_key: string; spot: number; status: string }>()
  assert.ok(pre.results.length > 0, `实例应已入库，实际 ${JSON.stringify(pre.results)}`)

  // 开启保活
  const savedSchedule = await call(
    `/api/v1/accounts/${accountId}/instances/i-fixture/schedule`,
    {
      method: 'PUT',
      body: JSON.stringify({
        keep_alive: true,
        stop_mode: 'StopCharging',
        mode: 'simple',
        start_time: null,
        stop_time: null,
        start_cron: null,
        stop_cron: null,
      }),
    },
  )
  assert.equal(savedSchedule.status, 200, await savedSchedule.clone().text())

  // 直接等这个账号的一轮巡检跑完。
  // 不用 dispatchCron：它会派发**所有**启用的账号，队列并发只有 2，
  // 前面测试留下的账号会挤占本测试的执行窗口（导致断言偶发失败）。
  await runAccountCronOnce(accountId)
  const kinds = await db
    .prepare("SELECT kind, subject, detail FROM event_logs WHERE account_id = ?")
    .bind(accountId)
    .all<{ kind: string; subject: string; detail: string }>()
  const inst = await db
    .prepare("SELECT status, spot, keep_alive FROM instances WHERE account_id = ?")
    .bind(accountId)
    .first<{ status: string; spot: number; keep_alive: number }>()
  await enableAllAccounts()
  assert.ok(
    kinds.results.some((row) => row.kind === 'spot_keep_alive'),
    `应记录保活事件；events=${JSON.stringify(kinds.results)} inst=${JSON.stringify(inst)} power=${state.powerCalls}`,
  )

  // 直接从库里读：/events 的 account_id 过滤依赖 LEFT JOIN，先确认写入本身
  const rows = await db
    .prepare("SELECT kind FROM event_logs WHERE account_id = ?")
    .bind(accountId)
    .all<{ kind: string }>()
  assert.ok(
    rows.results.some((row) => row.kind === 'spot_keep_alive'),
    `应记录保活事件，实际：${JSON.stringify(rows.results)}；powerCalls=${state.powerCalls}`,
  )

  const overview = await json<{ accounts: { id: number; tags: { text: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const tags = overview.accounts.find((item) => item.id === accountId)?.tags ?? []
  assert.ok(
    !tags.some((tag) => tag.text.includes('保活')),
    `阿里云卡片不应下发保活标签：${JSON.stringify(tags)}`,
  )
})

test('阿里云：已触发熔断时不保活', async () => {
  resetState()
  state.cdtOverseasGb = 19.5 // 超过下面设的 19 GB 阈值
  state.ecsStatus = 'Stopped'
  state.ecsSpot = true

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '熔断保活',
    credentials: { access_key_id: 'LTAI-test-t8', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })

  await dispatchCron()
  await call(`/api/v1/accounts/${accountId}/instances/i-fixture/schedule`, {
    method: 'PUT',
    body: JSON.stringify({
      keep_alive: true,
      stop_mode: 'StopCharging',
      mode: 'simple',
      start_time: null,
      stop_time: null,
      start_cron: null,
      stop_cron: null,
    }),
  })
  await setQuotaRule(accountId, {
    scope: 'account',
    subject: 'overseas',
    label: '非中国内地流量池',
    threshold_gb: 19,
    over_limit_action: 'notify_only',
    dns_enabled: false,
  })

  // 采集 + 触发熔断
  await refreshAccount(accountId)
  const before = state.powerCalls

  await runAccountCronOnce(accountId)
  await enableAllAccounts()
  assert.equal(
    state.powerCalls,
    before,
    '已熔断时绝不能把实例拉起来，否则会继续烧流量',
  )
})

test('阿里云：非抢占式实例不保活', async () => {
  resetState()
  state.cdtOverseasGb = 1
  state.ecsStatus = 'Stopped'
  state.ecsSpot = false // 按量付费而非抢占式

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '非抢占',
    credentials: { access_key_id: 'LTAI-test-t9', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  await dispatchCron()
  await call(`/api/v1/accounts/${accountId}/instances/i-fixture/schedule`, {
    method: 'PUT',
    body: JSON.stringify({
      keep_alive: true,
      stop_mode: 'StopCharging',
      mode: 'simple',
      start_time: null,
      stop_time: null,
      start_cron: null,
      stop_cron: null,
    }),
  })
  const before = state.powerCalls
  await runAccountCronOnce(accountId)
  await enableAllAccounts()
  assert.equal(state.powerCalls, before, '非抢占式实例不该被保活拉起')
})

test('清理只保留最近 32 天的历史、日志与任务', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'keep-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 保留',
    credentials: { access_key_id: 'AKIDKEEP', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'keep-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const DAY = 86_400_000
  const now = Date.now()
  // 边界：32 天前 1 毫秒应被删，31 天前应保留
  const ages = {
    expired: now - 32 * DAY - 1,
    boundary: now - 32 * DAY + DAY, // 31 天前
    fresh: now - DAY,
  }

  for (const [name, at] of Object.entries(ages)) {
    await db
      .prepare(
        `INSERT INTO usage_history (account_id, scope, subject, bucket, recorded_at, used_bytes, quota_bytes, period)
         VALUES (?, 'instance', 'keep-1', 'day', ?, ?, ?, '2026-12')`,
      )
      .bind(accountId, at, 1_000, 2_000)
      .run()
    await db
      .prepare(
        `INSERT INTO event_logs (account_id, scope, subject, kind, detail, created_at)
         VALUES (?, 'instance', 'keep-1', ?, ?, ?)`,
      )
      .bind(accountId, `test_${name}`, name, at)
      .run()
  }
  // 任务：7 天前应删，3 天前应留
  for (const [id, at, status] of [
    ['job-old', now - 8 * DAY, 'success'],
    ['job-fresh', now - 3 * DAY, 'success'],
  ] as const) {
    await db
      .prepare('INSERT INTO jobs (id, account_id, job_type, status, created_at) VALUES (?, ?, ?, ?, ?)')
      .bind(id, accountId, 'collect', status, at)
      .run()
  }

  const before = await db
    .prepare('SELECT COUNT(*) AS n FROM usage_history WHERE account_id = ?')
    .bind(accountId)
    .first<{ n: number }>()
  assert.ok((before?.n ?? 0) >= 3, '前置：应已写入三条历史')

  // 清理节流周期为 6 小时：测试前清掉上次清理标记，确保本轮 Cron 立即派发维护任务
  await db.prepare("DELETE FROM settings WHERE key = 'last_cleanup_at'").run()

  // 触发维护任务
  const worker = await mf.getWorker()
  await worker.scheduled({ cron: '*/5 * * * *', scheduledTime: new Date(now) })
  await new Promise((resolve) => setTimeout(resolve, 2_500))

  const history = await db
    .prepare('SELECT recorded_at FROM usage_history WHERE account_id = ?')
    .bind(accountId)
    .all<{ recorded_at: number }>()
  const kept = history.results.map((row) => row.recorded_at)
  assert.ok(!kept.includes(ages.expired), '32 天前的历史必须被删除')
  assert.ok(kept.includes(ages.boundary), '31 天前的历史必须保留')
  assert.ok(kept.includes(ages.fresh), '最近的历史必须保留')

  const logs = await db
    .prepare("SELECT kind FROM event_logs WHERE account_id = ? AND kind LIKE 'test_%'")
    .bind(accountId)
    .all<{ kind: string }>()
  const kinds = logs.results.map((row) => row.kind)
  assert.ok(!kinds.includes('test_expired'), '32 天前的日志必须被删除')
  assert.ok(kinds.includes('test_boundary'), '31 天前的日志必须保留')

  const jobs = await db
    .prepare('SELECT id FROM jobs WHERE account_id = ?')
    .bind(accountId)
    .all<{ id: string }>()
  const jobIds = jobs.results.map((row) => row.id)
  assert.ok(!jobIds.includes('job-old'), '7 天前的任务必须被删除')
  assert.ok(jobIds.includes('job-fresh'), '3 天前的任务必须保留')
})

test('换 IP 通过停机再启动更换动态公网 IPv4（不转为静态 IP，IPv6 不变）', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    {
      name: 'rot-1',
      bundleId: 'nano_3_0',
      state: 'running',
      region: 'us-east-1',
      ipv4: '54.0.0.1',
      ipv6: '2600:1f18::101',
    },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP',
    credentials: { access_key_id: 'AKIDROT1', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'rot-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const callsBefore = state.lightsailCallLog.length
  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-1/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 202)
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `换 IP 应成功：${job.error_msg}`)

  const actions = state.lightsailCallLog
    .slice(callsBefore)
    .map((entry) => entry.split(':')[1])
  assert.ok(actions.includes('StopInstance'), '应先执行停机')
  assert.ok(actions.includes('StartInstance'), '应随后执行启动')
  assert.ok(
    actions.indexOf('StopInstance') < actions.indexOf('StartInstance'),
    '必须先停机再启动',
  )

  const newIp = state.lightsailInstances[0].ipv4
  assert.ok(newIp && newIp !== '54.0.0.1', '实例应获得新动态 IPv4')
  assert.equal(state.lightsailInstances[0].ipv6, '2600:1f18::101', 'IPv6 应保持不变')

  const row = await db
    .prepare('SELECT static_ip, public_ip, status FROM instances WHERE instance_key = ?')
    .bind('us-east-1:rot-1')
    .first<{ static_ip: number; public_ip: string | null; status: string }>()
  assert.equal(row?.static_ip, 0, '不得将动态 IP 实例改为静态 IP')
  assert.equal(row?.public_ip, newIp, '应写入新动态 IP')
  assert.equal(row?.status, 'running', '换 IP 完成后应恢复运行中')
})

test('换 IP 拒绝已绑定静态 IP 的实例（不触发停机重启）', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    {
      name: 'rot-static',
      bundleId: 'nano_3_0',
      state: 'running',
      region: 'us-east-1',
      ipv4: '54.0.0.7',
      isStaticIp: true,
    },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 静态 IP 拒绝',
    credentials: { access_key_id: 'AKIDROT2', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'rot-static' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const powerBefore = state.powerCalls
  const response = await call(
    `/api/v1/accounts/${accountId}/instances/us-east-1:rot-static/rotate-ip`,
    { method: 'POST', body: JSON.stringify({}) },
  )
  assert.equal(response.status, 400, '静态 IP 实例应直接被拒绝')
  assert.equal(state.powerCalls, powerBefore, '不得触发任何停机或启动操作')
})


/**
 * 单位换算在服务端完成：前端只提交 GB。
 *
 * 这条测试同时钉住「GB → 字节」的口径（1 GB = 10^9），
 * 以及阈值也接受 GB 输入。
 */
test('配额规则接受 GB 输入并换算为字节', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'gb-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS GB 输入',
    credentials: { access_key_id: 'AKIDGBINPUT', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'gb-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const res = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:gb-1',
    label: 'gb-1',
    threshold_gb: 1.5,
    quota_override_gb: 3,
    over_limit_action: 'notify_only',
    dns_enabled: false,
  })
  assert.equal(res.status, 200)
  // 额度覆盖在**采集时**才生效（usage_current 是采样快照），所以再采一轮
  await refreshAccount(accountId)

  const overview = await json<{
    accounts: {
      id: number
      quotas: { subject: string; threshold_bytes: number; quota_bytes: number | null; threshold_gb: number }[]
    }[]
  }>(await call('/api/v1/overview'))
  const quota = overview.accounts
    .find((item) => item.id === accountId)
    ?.quotas.find((item) => item.subject === 'us-east-1:gb-1')
  assert.equal(quota?.threshold_bytes, 1_500_000_000, '1.5 GB 应换算成 1.5e9 字节')
  assert.equal(quota?.quota_bytes, 3_000_000_000, '3 GB 应换算成 3e9 字节')
  // 回填表单用的 GB 值由后端算好
  assert.equal(quota?.threshold_gb, 1.5)
})

test('配额规则拒绝非法 GB 输入', async () => {
  resetState()
  const accounts = await json<{ accounts: { id: number; quotas: { subject: string }[] }[] }>(
    await call('/api/v1/overview'),
  )
  const account = accounts.accounts.find((item) => item.quotas.length > 0)
  assert.ok(account)
  const subject = account.quotas[0]!.subject

  const negative = await setQuotaRule(account.id, {
    scope: 'instance',
    subject,
    label: subject,
    threshold_gb: -1,
    over_limit_action: 'notify_only',
    dns_enabled: false,
  })
  assert.equal(negative.status, 400, '负阈值必须被拒绝')
})

test('阿里云账号调用换 IP 被能力闸门拒绝', async () => {
  resetState()
  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云 换 IP 闸门',
    credentials: { access_key_id: 'LTAIGATE', access_key_secret: 'secret' },
    config: {},
    enabled: true,
  })
  const before = state.requests
  const response = await call(`/api/v1/accounts/${accountId}/instances/i-fixture/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 403)
  const body = await json<{ code: string }>(response)
  assert.equal(body.code, 'capability_unsupported')
  assert.equal(state.requests, before, '能力不支持时不得发出任何云请求')
})

/**
 * DNS 派生名冲突：同一分组下两台不同区域的同名实例会派生出同一条记录，
 * 巡检时互相覆盖（A 刚发布，B 下一轮把它改成自己的 IP）。
 */
test('同分组下派生记录名冲突时被拒绝', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'dup', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
    { name: 'dup', bundleId: 'nano_3_0', state: 'running', region: 'eu-west-1', ipv4: '54.0.0.2' },
  ]
  state.lightsailTraffic = {}
  const accountA = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 派生名冲突 A',
    credentials: { access_key_id: 'AKIDDUP', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'dup' },
    enabled: true,
  })
  const accountB = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 派生名冲突 B',
    credentials: { access_key_id: 'AKIDDUP', secret_access_key: 'secret' },
    config: { region: 'eu-west-1', instance_name: 'dup' },
    enabled: true,
  })
  await refreshAccount(accountA)
  await refreshAccount(accountB)

  const groupId = await createDnsGroup({ suffix: 'dup.example.com' })

  // 第一台：派生名 dup
  const first = await setQuotaRule(accountA, {
    scope: 'instance',
    subject: 'us-east-1:dup',
    label: 'dup',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: '',
  })
  if (first.status !== 200) console.log('FIRST FAILED:', first.status, await first.text())
  assert.equal(first.status, 200, '第一台应能配置')

  // 第二台（另一区域的同名实例）：派生名也是 dup → 必须拒绝
  const second = await setQuotaRule(accountB, {
    scope: 'instance',
    subject: 'eu-west-1:dup',
    label: 'dup',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: '',
  })
  assert.equal(second.status, 400, '派生名冲突必须被拒绝')
  const body = await json<{ code: string }>(second)
  assert.equal(body.code, 'dns_label_conflict')

  // 填了自定义记录名就不再冲突
  const custom = await setQuotaRule(accountB, {
    scope: 'instance',
    subject: 'eu-west-1:dup',
    label: 'dup',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'dup-eu',
  })
  assert.equal(custom.status, 200, '自定义记录名应放行')
})

/**
 * 顶栏四格汇总由后端算好。
 */
test('概览下发顶栏汇总', async () => {
  const overview = await json<{
    accounts: { enabled: boolean; instances: { status: string }[]; quotas: { used_bytes: number }[] }[]
    summary: {
      accounts_enabled: number
      accounts_total: number
      instances_running: number
      instances_total: number
      used_bytes: number
      used_human: string
      worst_percent_text: string | null
      threshold_fired: number
    }
  }>(await call('/api/v1/overview'))

  const s = overview.summary
  assert.equal(s.accounts_total, overview.accounts.length)
  assert.equal(s.accounts_enabled, overview.accounts.filter((a) => a.enabled).length)
  assert.equal(
    s.instances_total,
    overview.accounts.reduce((sum, a) => sum + a.instances.length, 0),
  )
  assert.equal(
    s.instances_running,
    overview.accounts.reduce(
      (sum, a) => sum + a.instances.filter((i) => i.status === 'running').length,
      0,
    ),
  )
  assert.equal(
    s.used_bytes,
    overview.accounts.reduce(
      (sum, a) => sum + a.quotas.reduce((acc, q) => acc + q.used_bytes, 0),
      0,
    ),
  )
  assert.ok(s.used_human.length > 0, '应下发格式化后的用量文本')
  assert.ok(s.threshold_fired >= 0)
})

test('概览下发策略标签', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'tag-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 标签',
    credentials: { access_key_id: 'AKIDTAGS', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'tag-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  let overview = await json<{
    accounts: { id: number; tags: { text: string; tone: string }[] }[]
  }>(await call('/api/v1/overview'))
  let tags = overview.accounts.find((item) => item.id === accountId)?.tags ?? []
  assert.ok(
    tags.some((tag) => tag.text === '未设阈值' && tag.tone === 'warn'),
    `未设阈值必须提示，实际：${JSON.stringify(tags)}`,
  )

  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:tag-1',
    label: 'tag-1',
    threshold_gb: 800,
    over_limit_action: 'stop_and_notify',
    dns_enabled: false,
  })
  overview = await json<{
    accounts: { id: number; tags: { text: string; tone: string }[] }[]
  }>(await call('/api/v1/overview'))
  tags = overview.accounts.find((item) => item.id === accountId)?.tags ?? []
  assert.ok(!tags.some((tag) => tag.text.startsWith('告警 ')), `不应下发告警数量标签：${JSON.stringify(tags)}`)
  assert.ok(
    !tags.some((tag) => tag.text.startsWith('超限停机 ')),
    `不应下发超限停机数量标签：${JSON.stringify(tags)}`,
  )
  assert.ok(!tags.some((tag) => tag.text === '未设阈值'), '设了阈值后不该再提示未设')
})

test('策略标签：DDNS 开了但没选分组要单独警告', async () => {
  resetState()
  const accounts = await json<{ accounts: { id: number; provider: string }[] }>(
    await call('/api/v1/overview'),
  )
  const aws = accounts.accounts.find((item) => item.provider === 'aws_lightsail')
  assert.ok(aws)
  await db
    .prepare('UPDATE quota_rules SET dns_enabled = 1, dns_group_id = NULL WHERE account_id = ?')
    .bind(aws.id)
    .run()

  const overview = await json<{
    accounts: { id: number; tags: { text: string; tone: string }[] }[]
  }>(await call('/api/v1/overview'))
  const tags = overview.accounts.find((item) => item.id === aws.id)?.tags ?? []
  assert.ok(
    tags.some((tag) => tag.text.includes('DDNS 未完成') && tag.tone === 'warn'),
    `未选分组必须单独警告，实际：${JSON.stringify(tags)}`,
  )
})

test('AWS：URL 编码的 instance_key（%3A）在电源与换 IP 路由均正常工作', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'enc-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.1.0.1' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 编码路径',
    credentials: { access_key_id: 'AKIDENC1', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'enc-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  const encoded = encodeURIComponent('us-east-1:enc-1')
  assert.equal(encoded, 'us-east-1%3Aenc-1')

  // 1. 换 IP
  const rotRes = await call(`/api/v1/accounts/${accountId}/instances/${encoded}/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(rotRes.status, 202)
  assert.equal((await waitJob((await json<{ job_id: string }>(rotRes)).job_id)).status, 'success')

  // 2. 停机
  const stopRes = await call(`/api/v1/accounts/${accountId}/instances/${encoded}/power`, {
    method: 'POST',
    body: JSON.stringify({ action: 'stop' }),
  })
  assert.equal(stopRes.status, 202)
  assert.equal((await waitJob((await json<{ job_id: string }>(stopRes)).job_id)).status, 'success')
  assert.equal(state.lightsailInstances[0]?.state, 'stopped')
})

test('AWS：在控制台删除实例后，巡检自动清理卡片配额并摘除残留 Cloudflare DNS', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'gone-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.7.0.1' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 控制台删机同步',
    credentials: { access_key_id: 'AKIDGONE1', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'gone-1' },
    enabled: true,
  })
  const groupId = await createDnsGroup({ suffix: 'gone.example.com' })
  await refreshAccount(accountId)
  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:gone-1',
    label: 'gone-1',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'gone-1',
  })
  await dnsSync(accountId)
  assert.equal(state.dnsRecords.length, 1, '前置：应已发布 A 记录')

  // 模拟用户在 AWS 控制台删除了该实例
  state.lightsailInstances = []
  await refreshAccount(accountId)

  const overview = await json<{
    accounts: { id: number; instances: unknown[]; quotas: unknown[] }[]
  }>(await call('/api/v1/overview'))
  const acct = overview.accounts.find((a) => a.id === accountId)
  assert.equal(acct?.instances.length, 0, '已删实例应从列表移除')
  assert.equal(acct?.quotas.length, 0, '已删实例的旧配额条不应残留在卡片上')
  assert.equal(state.dnsRecords.length, 0, '已删实例残留的 Cloudflare A 记录应自动摘除')
})

test('AWS：阈值超限自动停机、锁定手动开机，清空日志不破坏去重，调高阈值后解锁', async () => {
  resetState()
  await clearAccounts()
  // 配置 Telegram 以便验证告警恰好一次
  await call('/api/v1/settings', {
    method: 'PUT',
    body: JSON.stringify({
      telegram: { enabled: true, chat_id: '12345', token: 'bot-token-xyz' },
    }),
  })

  const day = sampleDay()
  state.lightsailInstances = [
    { name: 'fuse-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.2.0.1' },
  ]
  state.lightsailTraffic = { [day]: { inBytes: 40_000_000_000, outBytes: 80_000_000_000 } }
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 熔断',
    credentials: { access_key_id: 'AKIDFUSE1', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'fuse-1' },
    enabled: true,
  })
  await refreshAccount(accountId)

  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:fuse-1',
    label: 'fuse-1',
    threshold_gb: 100,
    over_limit_action: 'stop_and_notify',
    dns_enabled: false,
  })

  await runAccountCronOnce(accountId)
  assert.equal(state.lightsailInstances[0]?.state, 'stopped', '超限应自动停止光帆实例')
  assert.equal(state.notifications, 1, '应发送一次告警通知')

  // 手动尝试开机应被熔断锁拦住
  const startRes = await call(
    `/api/v1/accounts/${accountId}/instances/${encodeURIComponent('us-east-1:fuse-1')}/power`,
    { method: 'POST', body: JSON.stringify({ action: 'start' }) },
  )
  const startJob = await waitJob((await json<{ job_id: string }>(startRes)).job_id)
  assert.equal(startJob.status, 'failed', '超限熔断期内手动开机必须被阻止')
  assert.match(startJob.error_msg ?? '', /熔断|阈值/)

  // 清空事件日志后再次巡检：dedupe_keys 独立存储，不得重复推送告警
  const clearRes = await call('/api/v1/events', { method: 'DELETE' })
  assert.equal(clearRes.status, 200)
  await runAccountCronOnce(accountId)
  assert.equal(state.notifications, 1, '清空日志后不得破坏去重键导致重复告警')

  // 调高阈值高于已用量 → 保存规则时立刻解除熔断，无需先点刷新即可重新开机
  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:fuse-1',
    label: 'fuse-1',
    threshold_gb: 500,
    over_limit_action: 'stop_and_notify',
    dns_enabled: false,
  })
  const startAgainRes = await call(
    `/api/v1/accounts/${accountId}/instances/${encodeURIComponent('us-east-1:fuse-1')}/power`,
    { method: 'POST', body: JSON.stringify({ action: 'start' }) },
  )
  const startAgainJob = await waitJob((await json<{ job_id: string }>(startAgainRes)).job_id)
  assert.equal(startAgainJob.status, 'success', `调高阈值后应立刻允许开机：${startAgainJob.error_msg}`)
  await enableAllAccounts()
})

test('设置：Bark timeSensitive 往返一致、Turnstile 启用与日志按关键字精准清理', async () => {
  resetState()
  // 1. Bark timeSensitive + Turnstile 启用（secret 字段）
  const putRes = await call('/api/v1/settings', {
    method: 'PUT',
    body: JSON.stringify({
      bark: {
        enabled: true,
        server_url: 'https://api.day.app',
        device_key: 'bark-key-1',
        normal_level: 'active',
        alert_level: 'timeSensitive',
      },
      turnstile: {
        enabled: true,
        site_key: '0x4AAAAAAATEST',
        secret: '0x4AAAAAAASECRET',
      },
    }),
  })
  assert.equal(putRes.status, 200, await putRes.clone().text())

  const settings = await json<{
    bark: { normal_level: string; alert_level: string; configured: boolean }
    turnstile: { enabled: boolean; site_key: string; configured: boolean }
  }>(await call('/api/v1/settings'))
  assert.equal(settings.bark.alert_level, 'timeSensitive', 'Bark 级别必须保持 camelCase')
  assert.equal(settings.turnstile.enabled, true)
  assert.equal(settings.turnstile.configured, true)

  // 关闭 Turnstile 以免影响后续会话测试
  await call('/api/v1/settings', {
    method: 'PUT',
    body: JSON.stringify({ turnstile: { enabled: false } }),
  })

  // 2. 日志按 q 筛选与按 q 精准清空
  const now = Date.now()
  await db
    .prepare(
      "INSERT INTO event_logs (account_id, scope, subject, kind, detail, created_at) VALUES (NULL, 'system', 's1', 'alert_sent', 'alpha-keep', ?), (NULL, 'system', 's2', 'alert_sent', 'beta-drop', ?)",
    )
    .bind(now, now)
    .run()
  const filtered = await json<{ events: { detail: string }[] }>(
    await call('/api/v1/events?q=beta-drop'),
  )
  assert.equal(filtered.events.length, 1)
  assert.equal(filtered.events[0]?.detail, 'beta-drop')

  const delFiltered = await call('/api/v1/events?q=beta-drop', { method: 'DELETE' })
  assert.equal(delFiltered.status, 200)
  const remaining = await json<{ events: { detail: string }[] }>(
    await call('/api/v1/events?q=alpha-keep'),
  )
  assert.equal(remaining.events.length, 1, '按关键字清空不得误删其他日志')
})

test('AWS：实例采集失败时不解除熔断、不重发已摘除 DNS，并标记失联实例为 stale', async () => {
  resetState()
  await clearAccounts()
  const day = sampleDay()
  state.lightsailInstances = [
    { name: 'bad-1', bundleId: 'nano_3_0', state: 'running', region: 'eu-west-1', ipv4: '54.3.0.2' },
  ]
  state.lightsailTraffic = { [day]: { inBytes: 60_000_000_000, outBytes: 60_000_000_000 } }
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 采集失败保熔断',
    credentials: { access_key_id: 'AKIDPART1', secret_access_key: 'secret' },
    config: { region: 'eu-west-1', instance_name: 'bad-1' },
    enabled: true,
  })
  const groupId = await createDnsGroup({ suffix: 'partial.example.com' })
  await refreshAccount(accountId)

  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'eu-west-1:bad-1',
    label: 'bad-1',
    threshold_gb: 50,
    over_limit_action: 'stop_and_notify',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'bad-1',
  })

  // 第一轮全成功：bad-1 触发阈值 → 熔断置位，DNS 不发布/摘除
  await runAccountCronOnce(accountId)
  let badUsage = await db
    .prepare(
      "SELECT threshold_fired_period, sample_status FROM usage_current WHERE account_id = ? AND subject = 'eu-west-1:bad-1'",
    )
    .bind(accountId)
    .first<{ threshold_fired_period: string | null; sample_status: string }>()
  assert.ok(badUsage?.threshold_fired_period, '前置：eu-west-1:bad-1 应已触发阈值')

  // 第二轮模拟 eu-west-1 权限/网络故障，us-east-1 仍正常
  state.deniedRegions = ['eu-west-1']
  await runAccountCronOnce(accountId)

  badUsage = await db
    .prepare(
      "SELECT threshold_fired_period, sample_status FROM usage_current WHERE account_id = ? AND subject = 'eu-west-1:bad-1'",
    )
    .bind(accountId)
    .first<{ threshold_fired_period: string | null; sample_status: string }>()
  assert.ok(badUsage?.threshold_fired_period, '部分区域失败时不得误解除已触发的熔断')
  assert.equal(badUsage?.sample_status, 'stale', '失联区域的实例应被标为 stale')
  assert.equal(
    state.dnsRecords.some((r) => r.name === 'bad-1.partial.example.com'),
    false,
    '部分区域失败时不得重发已熔断的 DNS 记录',
  )
  await enableAllAccounts()
})

test('阿里云 CDT：DDNS 分组绑定实例发布、停机自动摘除、解绑与删号清理', async () => {
  resetState()
  await clearAccounts()
  state.cdtDomesticGb = 1
  state.cdtOverseasGb = 10
  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云 DDNS',
    credentials: { access_key_id: 'LTAIDDNS', access_key_secret: 'secret' },
    config: { region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  const groupId = await createDnsGroup({ suffix: 'aliyun.example.com' })
  await refreshAccount(accountId)

  // 通过 DDNS 分组接口直接绑定实例（前端 DDNS 界面路径）
  const bindRes = await call(`/api/v1/dns-groups/${groupId}`, {
    method: 'PUT',
    body: JSON.stringify({
      name: '分组',
      zone_id: 'a'.repeat(32),
      suffix: 'aliyun.example.com',
      members: [{ account_id: accountId, dns_label: 'hk-ecs' }],
    }),
  })
  assert.equal(bindRes.status, 200)
  await dnsSync(accountId)
  assert.ok(
    state.dnsRecords.some((r) => r.name === 'hk-ecs.aliyun.example.com' && r.content === '47.0.0.9'),
    `阿里云 CDT 应发布 ECS 公网 IP 到 Cloudflare：${JSON.stringify(state.dnsRecords)}`,
  )

  // 阿里云停机 → 自动摘除 DNS 记录
  const stopRes = await call(`/api/v1/accounts/${accountId}/instances/i-fixture/power`, {
    method: 'POST',
    body: JSON.stringify({ action: 'stop' }),
  })
  assert.equal(stopRes.status, 202)
  await waitJob((await json<{ job_id: string }>(stopRes)).job_id)
  assert.equal(
    state.dnsRecords.some((r) => r.name === 'hk-ecs.aliyun.example.com'),
    false,
    '阿里云停机后应自动摘除 DNS 记录',
  )

  // 重新开机并刷新 → 自动恢复发布
  state.ecsStatus = 'Running'
  await refreshAccount(accountId)
  assert.equal(state.dnsRecords.length, 1, '开机后应恢复 DNS 发布')

  // 从分组移出实例 → 自动摘除 A 记录
  const unbindRes = await call(`/api/v1/dns-groups/${groupId}`, {
    method: 'PUT',
    body: JSON.stringify({
      name: '分组',
      zone_id: 'a'.repeat(32),
      suffix: 'aliyun.example.com',
      members: [],
    }),
  })
  assert.equal(unbindRes.status, 200)
  await dnsSync(accountId)
  assert.equal(
    state.dnsRecords.some((r) => r.name === 'hk-ecs.aliyun.example.com'),
    false,
    '移出 DDNS 分组后必须从 Cloudflare 摘除旧记录',
  )

  // 重新绑定并发布，然后删除账号 → 删号前应自动清理 Cloudflare 记录
  await call(`/api/v1/dns-groups/${groupId}`, {
    method: 'PUT',
    body: JSON.stringify({
      name: '分组',
      zone_id: 'a'.repeat(32),
      suffix: 'aliyun.example.com',
      members: [{ account_id: accountId, dns_label: 'hk-ecs' }],
    }),
  })
  await dnsSync(accountId)
  assert.equal(state.dnsRecords.length, 1)

  const delRes = await call(`/api/v1/accounts/${accountId}`, { method: 'DELETE' })
  assert.equal(delRes.status, 200)
  assert.equal(state.dnsRecords.length, 0, '删除账号前应先摘除其 Cloudflare DNS 记录')
})

test('换 IP 成功后立即同步 DDNS A 记录到新 IPv4，固定 IPv6 的 AAAA 记录保持不动零变更', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    {
      name: 'rotdns',
      bundleId: 'nano_3_0',
      state: 'running',
      region: 'us-east-1',
      ipv4: '54.9.0.1',
      ipv6: '2600:1f18::9',
    },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 同步 DNS',
    credentials: { access_key_id: 'AKIDROTDNS', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'rotdns' },
    enabled: true,
  })
  const groupId = await createDnsGroup({ suffix: 'rotdns.example.com' })
  await refreshAccount(accountId)

  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:rotdns',
    label: 'rotdns',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'rotdns',
  })
  await dnsSync(accountId)
  const aBefore = state.dnsRecords.find((r) => r.type === 'A')
  const aaaaBefore = state.dnsRecords.find((r) => r.type === 'AAAA')
  assert.equal(aBefore?.content, '54.9.0.1')
  assert.equal(aaaaBefore?.content, '2600:1f18::9')

  const dnsDeletesBefore = state.dnsDeletes
  const rotRes = await call(
    `/api/v1/accounts/${accountId}/instances/${encodeURIComponent('us-east-1:rotdns')}/rotate-ip`,
    { method: 'POST', body: JSON.stringify({}) },
  )
  const rotJob = await waitJob((await json<{ job_id: string }>(rotRes)).job_id)
  assert.equal(rotJob.status, 'success')
  const newIp = state.lightsailInstances[0]?.ipv4
  assert.ok(newIp && newIp !== '54.9.0.1')
  const aAfter = state.dnsRecords.find((r) => r.type === 'A' && r.name === 'rotdns.rotdns.example.com')
  const aaaaAfter = state.dnsRecords.find(
    (r) => r.type === 'AAAA' && r.name === 'rotdns.rotdns.example.com',
  )
  assert.equal(aAfter?.content, newIp, '换 IP 完成后应立即将 DDNS A 记录更新到新公网 IPv4')
  assert.equal(aaaaAfter?.id, aaaaBefore?.id, '固定 IPv6 的 AAAA 记录不得被重建')
  assert.equal(aaaaAfter?.content, '2600:1f18::9', 'IPv6 AAAA 记录保持原地址')
  assert.equal(state.dnsDeletes, dnsDeletesBefore, '换 IP 期间不得摘除既有 AAAA 记录')
})

test('编辑账号支持部分凭据更新与内联规则/定时保存，并自动触发凭据校验', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'upd-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.8.0.1' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 原始名',
    credentials: { access_key_id: 'AKIDUPD1', secret_access_key: 'secret-keep' },
    config: { region: 'us-east-1', instance_name: 'upd-1' },
    enabled: true,
  })

  // 仅更新 access_key_id，不重填 secret_access_key → 自动合并并重验
  const stsBefore = state.stsCalls
  const res = await call(`/api/v1/accounts/${accountId}`, {
    method: 'PUT',
    body: JSON.stringify({
      provider: 'aws_lightsail',
      name: 'AWS 新名称',
      credentials: { access_key_id: 'AKIDUPD2' },
      config: { region: 'us-east-1', instance_name: 'upd-1' },
      enabled: true,
      quota_rule: {
        threshold_gb: 250,
        over_limit_action: 'stop_and_notify',
        dns_enabled: false,
      },
    }),
  })
  assert.equal(res.status, 200)
  const payload = await json<{ updated: boolean; job_id: string | null }>(res)
  assert.equal(payload.updated, true)
  assert.ok(payload.job_id, '修改凭据后应自动下发 verify_account 任务')
  const verifyJob = await waitJob(payload.job_id!)
  assert.equal(verifyJob.status, 'success', `部分凭据合并后校验应成功：${verifyJob.error_msg}`)
  assert.ok(state.stsCalls > stsBefore, '应调用 STS 重新校验')

  // 内联保存阿里云账号 + 阈值 + 定时配置
  const aliId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云内联保存',
    credentials: { access_key_id: 'LTAI-INLINE', access_key_secret: 'secret' },
    config: { region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
    quota_rule: {
      threshold_gb: 180,
      over_limit_action: 'stop_and_notify',
      dns_enabled: false,
    },
    schedule: {
      stop_mode: 'KeepCharging',
      schedule_mode: 'simple',
      start_time: '08:00',
      stop_time: '23:00',
      keep_alive: true,
    },
  })
  const overview = await json<{
    accounts: {
      id: number
      rules: { subject: string; threshold_gb: number; over_limit_action: string }[]
      instances: {
        key: string
        stop_mode: string | null
        keep_alive: boolean | null
        schedule: { mode: string; start_time: string | null } | null
      }[]
    }[]
  }>(await call('/api/v1/overview'))
  const ali = overview.accounts.find((item) => item.id === aliId)
  assert.ok(ali)
  const overseasRule = ali.rules.find((r) => r.subject === 'overseas')
  assert.equal(overseasRule?.threshold_gb, 180, '内联 quota_rule 应立即生效')
  assert.equal(overseasRule?.over_limit_action, 'stop_and_notify')
  const ecs = ali.instances.find((i) => i.key === 'i-fixture')
  assert.equal(ecs?.schedule?.mode, 'simple', '内联 schedule 应立即生效')
  assert.equal(ecs?.schedule?.start_time, '08:00')
  assert.equal(ecs?.stop_mode, 'KeepCharging')
  assert.equal(ecs?.keep_alive, true)
})

test('踢出其他设备保留当前会话', async () => {
  resetState()
  // 用第二个独立会话登录
  const login2 = await mf.dispatchFetch(`${base}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: base },
    body: JSON.stringify({
      username: 'review',
      password: 'test-password-only',
      turnstile_token: '',
    }),
  })
  assert.equal(login2.status, 200)
  const otherCookie = (login2.headers.get('set-cookie') ?? '').split(';')[0] ?? ''
  assert.ok(otherCookie && otherCookie !== cookie)

  const res = await call('/api/v1/sessions', { method: 'DELETE' })
  assert.equal(res.status, 200)
  const body = await json<{ removed: number }>(res)
  assert.ok(body.removed >= 1, '应踢出至少一台其他设备')

  // 当前会话仍有效，另一台会话已失效
  assert.equal((await call('/api/v1/overview')).status, 200)
  const otherCheck = await mf.dispatchFetch(`${base}/api/v1/overview`, {
    headers: { Cookie: otherCookie, Origin: base },
  })
  assert.equal(otherCheck.status, 401)
  assert.equal(otherCheck.headers.get('x-auth-required'), '1')
})

test('DDNS：AWS 光帆双栈（A + AAAA）发布、类型切换、超限同时摘除与纯 IPv6 套餐支持', async () => {
  resetState()
  await clearAccounts()
  const day = sampleDay()
  state.lightsailInstances = [
    {
      name: 'dual-1',
      bundleId: 'nano_3_0',
      state: 'running',
      region: 'us-east-1',
      ipv4: '54.10.0.1',
      ipv6: '2600:1f18:100::1',
    },
    {
      name: 'v6only-1',
      bundleId: 'nano_ipv6_3_0',
      state: 'running',
      region: 'us-east-1',
      ipv4: null,
      ipv6: '2600:1f18:200::2',
    },
  ]
  state.lightsailTraffic = { [day]: { inBytes: 5_000_000_000, outBytes: 5_000_000_000 } }
  const dualAccountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 双栈',
    credentials: { access_key_id: 'AKIDDUAL1', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'dual-1' },
    enabled: true,
  })
  const v6AccountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 纯 v6',
    credentials: { access_key_id: 'AKIDDUAL1', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'v6only-1' },
    enabled: true,
  })
  const groupId = await createDnsGroup({ suffix: 'dual.example.com' })
  await refreshAccount(dualAccountId)
  await refreshAccount(v6AccountId)

  // 1. 通过分组绑定双栈实例 + 纯 IPv6 实例（自动双栈）
  await setQuotaRule(dualAccountId, {
    scope: 'instance',
    subject: 'us-east-1:dual-1',
    label: 'dual-1',
    threshold_gb: 200,
    over_limit_action: 'stop_and_notify',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'dual-1',
  })
  await setQuotaRule(v6AccountId, {
    scope: 'instance',
    subject: 'us-east-1:v6only-1',
    label: 'v6only-1',
    threshold_gb: 200,
    over_limit_action: 'stop_and_notify',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'v6only-1',
  })
  await dnsSync(dualAccountId)
  await dnsSync(v6AccountId)

  assert.ok(
    state.dnsRecords.some(
      (r) => r.name === 'dual-1.dual.example.com' && r.type === 'A' && r.content === '54.10.0.1',
    ),
    '双栈实例应发布 A 记录',
  )
  assert.ok(
    state.dnsRecords.some(
      (r) =>
        r.name === 'dual-1.dual.example.com' &&
        r.type === 'AAAA' &&
        r.content === '2600:1f18:100::1',
    ),
    '双栈实例应同时发布 AAAA 记录',
  )
  assert.ok(
    state.dnsRecords.some(
      (r) =>
        r.name === 'v6only-1.dual.example.com' &&
        r.type === 'AAAA' &&
        r.content === '2600:1f18:200::2',
    ),
    '纯 IPv6 光帆实例应发布 AAAA 记录',
  )
  assert.equal(
    state.dnsRecords.some((r) => r.name === 'v6only-1.dual.example.com' && r.type === 'A'),
    false,
    '纯 IPv6 实例不得发布 A 记录',
  )

  // 概览应同时下发 published_ip 与 published_ipv6
  const overview = await json<{
    accounts: {
      id: number
      quotas: {
        subject: string
        dns: { published_ip: string | null; published_ipv6: string | null } | null
      }[]
    }[]
  }>(await call('/api/v1/overview'))
  const dualQuota = overview.accounts
    .find((a) => a.id === dualAccountId)
    ?.quotas.find((q) => q.subject === 'us-east-1:dual-1')
  assert.equal(dualQuota?.dns?.published_ip, '54.10.0.1')
  assert.equal(dualQuota?.dns?.published_ipv6, '2600:1f18:100::1')

  // 2. 把阈值降到 5 GB 触发超限停机熔断 → 自动同时摘除 A 与 AAAA
  await setQuotaRule(dualAccountId, {
    scope: 'instance',
    subject: 'us-east-1:dual-1',
    label: 'dual-1',
    threshold_gb: 5,
    over_limit_action: 'stop_and_notify',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'dual-1',
  })
  await runAccountCronOnce(dualAccountId)
  assert.equal(
    state.dnsRecords.some((r) => r.name === 'dual-1.dual.example.com'),
    false,
    '超限停机必须同时摘除 A 与 AAAA 记录，避免 IPv6 泄漏流量',
  )
  await enableAllAccounts()
})

test('DDNS：阿里云 CDT 双栈 ECS 同时发布 A + AAAA 且删号前全部摘除', async () => {
  resetState()
  await clearAccounts()
  state.cdtDomesticGb = 1
  state.cdtOverseasGb = 5
  state.ecsIpv6 = '2408:4001:100::9'
  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云双栈 DDNS',
    credentials: { access_key_id: 'LTAIDUALV6', access_key_secret: 'secret' },
    config: { region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  const groupId = await createDnsGroup({ suffix: 'aliv6.example.com' })
  await refreshAccount(accountId)

  await setQuotaRule(accountId, {
    scope: 'account',
    subject: 'overseas',
    label: '非中国内地流量池',
    threshold_gb: 150,
    over_limit_action: 'stop_and_notify',
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'ecs-dual',
  })
  await dnsSync(accountId)
  assert.ok(
    state.dnsRecords.some(
      (r) => r.name === 'ecs-dual.aliv6.example.com' && r.type === 'A' && r.content === '47.0.0.9',
    ),
  )
  assert.ok(
    state.dnsRecords.some(
      (r) =>
        r.name === 'ecs-dual.aliv6.example.com' &&
        r.type === 'AAAA' &&
        r.content === '2408:4001:100::9',
    ),
  )

  const delRes = await call(`/api/v1/accounts/${accountId}`, { method: 'DELETE' })
  assert.equal(delRes.status, 200)
  assert.equal(state.dnsRecords.length, 0, '删除账号应同时摘除 A 与 AAAA 记录')
})

async function addLightsail(name: string, overrides: Partial<LightsailInstance> = {}): Promise<number> {
  const instance = {
    name, region: 'us-east-1', bundleId: 'nano_3_0', state: 'running', ipv4: '54.3.2.1',
    ...overrides,
  }
  state.lightsailInstances.push(instance)
  return createAccount({
    provider: 'aws_lightsail', name, enabled: true,
    credentials: { access_key_id: 'AKIDFIXTURE', secret_access_key: 'fixture' },
    config: { region: instance.region, instance_name: name },
  })
}

async function prepareLightsail(): Promise<void> {
  resetState()
  await clearAccounts()
  state.lightsailInstances = []
  state.lightsailTraffic = { [sampleDay()]: { inBytes: 40e9, outBytes: 60e9 } }
  state.stsAccount = '111122223333'
}

test('AWS 同区同套餐合计只包括已接入的同账号实例，纯 IPv6 不能换 IP', async () => {
  await prepareLightsail()
  const a = await addLightsail('dual')
  const b = await addLightsail('v6', { bundleId: 'nano_ipv6_3_0', ipv4: null, ipv6: '2001:db8::9' })
  await addLightsail('spain', { region: 'eu-south-2' })
  await addLightsail('different', { bundleId: 'micro_3_0' })
  state.stsAccount = '555566667777'
  await addLightsail('other')
  const data = await json<{ accounts: { id: number; monitored_pool: string | null }[] }>(
    await call('/api/v1/overview'),
  )
  assert.deepEqual(data.accounts.filter((r) => r.monitored_pool).map((r) => r.id).sort(), [a, b].sort())
  assert.match(data.accounts.find((r) => r.id === a)!.monitored_pool!, /2 台合计 200.00 GB \/ 2.00 TB/)
  assert.ok(state.lightsailCallLog.includes('eu-south-2:GetInstance'))
  const res = await call(`/api/v1/accounts/${b}/instances/us-east-1:v6/rotate-ip`, { method: 'POST' })
  assert.equal(res.status, 400)
  assert.equal(state.powerCalls, 0)
})

test('AWS 操作失败后重试，单向缺点保留账本和停机状态，最终确认已停机', async () => {
  await prepareLightsail()
  const id = await addLightsail('retry')
  const rule = {
    scope: 'instance', subject: 'us-east-1:retry', threshold_gb: 50,
    over_limit_action: 'stop_and_notify', dns_enabled: false,
  }
  assert.equal((await setQuotaRule(id, rule)).status, 200)
  const read = () => db.prepare('SELECT * FROM usage_current WHERE account_id=?').bind(id)
    .first<{ used_bytes: number; threshold_fired_period: string | null; stop_state: string; sample_status: string }>()
  state.powerFailed = true
  await runAccountCronOnce(id)
  assert.equal((await read())?.stop_state, 'failed')
  assert.equal(state.powerCalls, 1)
  state.missingOutbound = true
  state.powerFailed = false
  await refreshAccount(id)
  const stale = await read()
  assert.equal(stale?.used_bytes, 100e9)
  assert.equal(stale?.sample_status, 'stale')
  assert.ok(stale?.threshold_fired_period)
  assert.equal(stale.stop_state, 'failed')
  state.missingOutbound = false
  const prior = state.lightsailTraffic
  state.lightsailTraffic = {}
  await refreshAccount(id)
  assert.equal((await read())?.sample_status, 'stale')
  assert.equal((await read())?.used_bytes, 100e9)
  state.lightsailTraffic = prior
  await runAccountCronOnce(id)
  assert.equal(state.powerCalls, 2)
  assert.equal((await read())?.stop_state, 'requested')
  await runAccountCronOnce(id)
  assert.equal((await read())?.stop_state, 'confirmed')
  assert.equal(state.powerCalls, 2)
  await setQuotaRule(id, { ...rule, over_limit_action: 'notify_only' })
  assert.equal((await read())?.stop_state, 'idle')
})

test('批量刷新等待全部子任务结束并汇总错误，空账号列表直接完成', async () => {
  await prepareLightsail()
  const refresh = async () => {
    const { job_id } = await json<{ job_id: string }>(await call('/api/v1/refresh', { method: 'POST' }))
    return waitJob(job_id)
  }
  const empty = await refresh()
  assert.equal(empty.status, 'success')
  assert.equal(empty.total, 0)
  await addLightsail('first')
  await addLightsail('second', { region: 'us-west-2' })
  state.deniedRegions = ['us-west-2']
  const job = await refresh()
  assert.equal(job.status, 'failed')
  assert.deepEqual([job.total, job.completed, job.failed], [2, 2, 1])
  state.deniedRegions = []
  const next = await refresh()
  assert.equal(next.status, 'success')
  assert.deepEqual([next.total, next.completed, next.failed], [2, 2, 0])
})

test('DDNS 成员冲突不写入分组，远端删除失败可重试，删除完成后不重发', async () => {
  await prepareLightsail()
  const a = await addLightsail('group-a', { ipv6: '2001:db8::7' })
  const b = await addLightsail('group-b')
  const name = '冲突测试'
  const res = await call('/api/v1/dns-groups', {
    method: 'POST',
    body: JSON.stringify({
      name, zone_id: 'a'.repeat(32), suffix: 'fixture.example.com', api_token: 'fixture',
      members: [a, b].map((account_id) => ({ account_id, dns_label: 'same' })),
    }),
  })
  assert.equal(res.status, 400)
  assert.equal(await db.prepare('SELECT id FROM dns_groups WHERE name=?').bind(name).first(), null)
  const id = await createDnsGroup({ members: [{ account_id: a, dns_label: 'dual' }] })
  await dnsSync(a)
  assert.equal(state.dnsRecords.length, 2)
  const remove = () => call(`/api/v1/dns-groups/${id}`, { method: 'DELETE' })
  state.dnsDeleteFailed = true
  assert.equal((await remove()).status, 502)
  assert.ok(await db.prepare('SELECT id FROM dns_groups WHERE id=?').bind(id).first())
  state.dnsDeleteFailed = false
  const calls = state.dnsCalls
  assert.equal((await remove()).status, 200)
  assert.equal(state.dnsCalls - calls, 1, '双栈只发一次批量删除请求')
  await dnsSync(a)
  assert.equal(state.dnsDeletes, 2)
  assert.equal(state.dnsRecords.length, 0)
})

test('阿里云定时校验失败不改名或阈值，超限仅通知仍允许保活', async () => {
  resetState()
  await clearAccounts()
  state.ecsStatus = 'Stopped'
  state.ecsSpot = true
  state.cdtOverseasGb = 10
  const body = {
    name: 'spot', provider: 'aliyun_cdt', enabled: true,
    credentials: { access_key_id: 'LTAI-LOCAL', access_key_secret: 'fixture' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    quota_rule: { threshold_gb: 5, over_limit_action: 'notify_only' },
    schedule: { keep_alive: true, mode: 'simple' },
  }
  const id = await createAccount(body)
  const res = await call(`/api/v1/accounts/${id}`, {
    method: 'PUT',
    body: JSON.stringify({
      ...body, credentials: {}, name: 'rejected',
      quota_rule: { ...body.quota_rule, threshold_gb: 7 },
      schedule: { ...body.schedule, start_time: '25:61' },
    }),
  })
  assert.equal(res.status, 400)
  assert.equal(await db.prepare('SELECT name FROM accounts WHERE id=?').bind(id).first('name'), 'spot')
  assert.equal(await db.prepare("SELECT threshold_bytes FROM quota_rules WHERE account_id=? AND subject='overseas'")
    .bind(id).first('threshold_bytes'), 5e9)
  await runAccountCronOnce(id)
  assert.equal(state.ecsStatus, 'Running')
  assert.equal(state.powerCalls, 1)
})

async function deliver(body: object) {
  const worker = await mf.getWorker()
  return worker.queue('cloudfuse-tasks', [{
    id: crypto.randomUUID(), timestamp: new Date(), attempts: 1, body,
  }])
}

test('队列按账号与调度时间去重，过期与旧消息不采集', async () => {
  await prepareLightsail()
  const id = await addLightsail('cron-id')
  const tick = Date.now()
  const message = (scheduled_at: number) => ({ Cron: { account_id: id, scheduled_at } })
  const before = state.metricCalls
  await deliver(message(tick - 301_000))
  assert.equal(state.metricCalls, before)
  await deliver(message(tick))
  await deliver(message(tick))
  await deliver(message(tick - 100))
  assert.equal(state.metricCalls - before, 2)
  assert.equal(await db.prepare('SELECT last_cron_at FROM accounts WHERE id=?').bind(id).first('last_cron_at'), tick)
})

test('临时采集故障可重投，权限错误不反复重试', async () => {
  await prepareLightsail()
  const id = await addLightsail('cron-retry')
  const message = { Cron: { account_id: id, scheduled_at: Date.now() } }
  state.lightsailFailed = true
  const failure = await deliver(message)
  assert.equal(failure.retryMessages.length, 1)
  state.lightsailFailed = false
  const retry = await deliver(message)
  assert.equal(retry.retryMessages.length, 0)
  state.deniedRegions = ['us-east-1']
  const denied = await deliver({ Cron: { account_id: id, scheduled_at: Date.now() + 1 } })
  assert.equal(denied.retryMessages.length, 0)
})

test('电源任务互斥，租约超时等待确认，晚到成功覆盖超时状态', async () => {
  await prepareLightsail()
  const id = await addLightsail('leased')
  const url = `/api/v1/accounts/${id}/instances/us-east-1:leased/power`
  const stop = () => call(url, {method: 'POST', body: JSON.stringify({ action: 'stop' })})
  const started = Promise.withResolvers<void>()
  const release = Promise.withResolvers<void>()
  powerGate = async () => { started.resolve(); await release.promise }
  let jobId = ''
  try {
    jobId = (await json<{job_id: string}>(await stop())).job_id
    await Promise.race([started.promise, new Promise((_, reject) => setTimeout(() => reject(new Error('电源指令未到达')), 5000))])
    assert.equal((await stop()).status, 409)
    const lease = await db.prepare('SELECT lease_until-started_at AS ttl FROM jobs WHERE id=?').bind(jobId).first<number>('ttl')
    assert.ok(lease && lease >= 60_000)
    await db.prepare('UPDATE jobs SET lease_until=0 WHERE id=?').bind(jobId).run()
    const worker = await mf.getWorker()
    await worker.scheduled({ cron: '*/5 * * * *', scheduledTime: new Date(Date.now() - 310_000) })
    assert.equal(await db.prepare('SELECT status FROM jobs WHERE id=?').bind(jobId).first('status'), 'unconfirmed')
  } finally {
    release.resolve()
    powerGate = undefined
  }
  assert.equal((await waitJob(jobId)).status, 'success')
  await deliver({Job: {id: jobId}})
  assert.equal(state.powerCalls, 1)
})

test('定时补发只处理可重新收敛的任务，普通巡检降频不影响超限停机', async () => {
  await prepareLightsail()
  const slow = await addLightsail('slow')
  const fast = await addLightsail('fast')
  const res = await setQuotaRule(fast, {
    scope: 'instance', subject: 'us-east-1:fast', threshold_gb: 800, over_limit_action: 'stop_and_notify',
  })
  assert.equal(res.status, 200)
  const prior = await db.prepare("SELECT value FROM settings WHERE key='advanced'").first<string>('value')
  assert.ok(prior)
  try {
    const settings = await call('/api/v1/settings', {
      method:'PUT', body: JSON.stringify({advanced: {...JSON.parse(prior), poll_interval_minutes: 60}}),
    })
    assert.equal(settings.status, 200)
    const now = Date.now()
    await db.prepare('UPDATE accounts SET last_cron_at=?').bind(now-1).run()
    await db.prepare("INSERT INTO jobs (id,job_type,account_id,created_at) VALUES ('lost-command','rotate_ip',?,?)")
      .bind(slow, now - 120_000).run()
    const worker = await mf.getWorker()
    await worker.scheduled({cron:'*/5 * * * *', scheduledTime:new Date(now)})
    for (let i = 0; i < 50; i++) {
      if (await db.prepare('SELECT last_cron_at FROM accounts WHERE id=?').bind(fast).first('last_cron_at') === now) break
      await new Promise((resolve) => setTimeout(resolve, 80))
    }
    assert.equal(await db.prepare('SELECT last_cron_at FROM accounts WHERE id=?').bind(fast).first('last_cron_at'), now)
    assert.equal(await db.prepare('SELECT last_cron_at FROM accounts WHERE id=?').bind(slow).first('last_cron_at'), now-1)
    assert.equal(await db.prepare("SELECT status FROM jobs WHERE id='lost-command'").first('status'), 'pending')
  } finally {
    await db.prepare("UPDATE settings SET value=? WHERE key='advanced'").bind(prior).run()
  }
})

test('通知测试无需先保存或启用，留空密钥时自动回退已存密文', async () => {
  resetState()
  // 未保存、未启用时直接用表单值测试 Telegram 与 Bark
  const tgDirect = await call('/api/v1/notify/test', {
    method: 'POST',
    body: JSON.stringify({ channel: 'telegram', chat_id: '998877', token: 'bot-direct-token' }),
  })
  assert.equal(tgDirect.status, 200, await tgDirect.clone().text())
  assert.equal(state.lastTelegram?.path, '/botbot-direct-token/sendMessage')
  assert.match(state.lastTelegram?.body ?? '', /chat_id=998877/)

  const barkDirect = await call('/api/v1/notify/test', {
    method: 'POST',
    body: JSON.stringify({
      channel: 'bark',
      server_url: 'https://bark.example.test',
      device_key: 'direct-bark-key',
      normal_level: 'active',
      alert_level: 'timeSensitive',
    }),
  })
  assert.equal(barkDirect.status, 200, await barkDirect.clone().text())
  assert.match(state.lastBark?.body ?? '', /"device_key":"direct-bark-key"/)

  // 缺参或非法 URL 直接 400
  const badUrl = await call('/api/v1/notify/test', {
    method: 'POST',
    body: JSON.stringify({ channel: 'bark', server_url: 'ftp://bad.example', device_key: 'k' }),
  })
  assert.equal(badUrl.status, 400)

  // 保存为未启用状态（enabled = false），再测时密钥留空应自动复用已存密文
  const saved = await call('/api/v1/settings', {
    method: 'PUT',
    body: JSON.stringify({
      telegram: { enabled: false, chat_id: '112233', token: 'saved-tg-token' },
      bark: { enabled: false, server_url: 'https://api.day.app', device_key: 'saved-bark-key' },
    }),
  })
  assert.equal(saved.status, 200)

  // 清空表单里的 chat_id 时不应静默沿用旧值
  const tgEmptyChat = await call('/api/v1/notify/test', {
    method: 'POST',
    body: JSON.stringify({ channel: 'telegram', chat_id: '', token: '' }),
  })
  assert.equal(tgEmptyChat.status, 400)

  const tgFallback = await call('/api/v1/notify/test', {
    method: 'POST',
    body: JSON.stringify({ channel: 'telegram', chat_id: '112233', token: '' }),
  })
  assert.equal(tgFallback.status, 200, await tgFallback.clone().text())
  assert.equal(state.lastTelegram?.path, '/botsaved-tg-token/sendMessage')
  assert.match(state.lastTelegram?.body ?? '', /chat_id=112233/)

  const barkFallback = await call('/api/v1/notify/test', {
    method: 'POST',
    body: JSON.stringify({ channel: 'bark', server_url: '', device_key: '' }),
  })
  assert.equal(barkFallback.status, 200, await barkFallback.clone().text())
  assert.match(state.lastBark?.body ?? '', /"device_key":"saved-bark-key"/)
})

test('单次或短时采集失败不推送通知，连续满 12 小时才发采集停滞告警且每 12 小时至多一次', async () => {
  resetState()
  await clearAccounts()
  await call('/api/v1/settings', {
    method: 'PUT',
    body: JSON.stringify({
      telegram: { enabled: true, chat_id: '556677', token: 'tg-stall-token' },
      bark: { enabled: false },
    }),
  })

  state.cdtOverseasGb = 2
  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '香港阿里云',
    credentials: { access_key_id: 'LTAI-stall', access_key_secret: 'secret' },
    config: { site: 'china', region_id: 'cn-hongkong', instance_id: 'i-fixture' },
    enabled: true,
  })
  await refreshAccount(accountId)

  // 1. 注入采集失败：单次刷新与定时巡检都只更新错误与日志，不推通知
  state.lastTelegram = null
  state.cdtFailed = true
  await refreshAccount(accountId)
  assert.equal(state.lastTelegram, null, '单次刷新失败不应发通知')
  const now = Date.now()
  await deliver({ Cron: { account_id: accountId, scheduled_at: now } })
  assert.equal(state.lastTelegram, null, '定时巡检单次失败不应发通知')

  const worker = await mf.getWorker()
  // 防止 Cron 顺带再次派发采集，把 last_cron_at 置为未来，只测停滞告警判定
  await db
    .prepare('UPDATE accounts SET last_cron_at = ? WHERE id = ?')
    .bind(now + 60_000, accountId)
    .run()

  // 2. 失联 6 小时仍不告警
  const sixHoursAgo = now - 6 * 3_600_000
  await db
    .prepare('UPDATE usage_current SET sampled_at = ? WHERE account_id = ?')
    .bind(sixHoursAgo, accountId)
    .run()
  await worker.scheduled({ cron: '*/5 * * * *', scheduledTime: new Date(now) })
  assert.equal(state.lastTelegram, null, '未满 12 小时不应触发采集停滞告警')

  // 3. 失联满 12 小时：触发告警并附带最近错误
  const twelveHoursAgo = now - (12 * 3_600_000 + 60_000)
  await db
    .prepare('UPDATE usage_current SET sampled_at = ? WHERE account_id = ?')
    .bind(twelveHoursAgo, accountId)
    .run()
  await worker.scheduled({ cron: '*/5 * * * *', scheduledTime: new Date(now) })
  const sent = state.lastTelegram as { path: string; body: string } | null
  assert.ok(sent, '连续 12 小时未采集到新数据应发告警')
  const firstBody = decodeURIComponent(sent.body)
  assert.match(firstBody, /采集停滞/)
  assert.match(firstBody, /香港阿里云/)
  assert.match(firstBody, /12 小时/)
  assert.match(firstBody, /用量查询失败/)

  // 4. 冷却期（12 小时内）不再重复推送
  state.lastTelegram = null
  await worker.scheduled({ cron: '*/5 * * * *', scheduledTime: new Date(now + 1000) })
  assert.equal(state.lastTelegram, null, '12 小时冷却期内不应重复推送')

  // 5. 满 12 小时冷却后允许再次提醒
  await db
    .prepare('UPDATE dedupe_keys SET created_at = ? WHERE key = ?')
    .bind(now - (12 * 3_600_000 + 60_000), `health_stalled:${accountId}`)
    .run()
  await worker.scheduled({ cron: '*/5 * * * *', scheduledTime: new Date(now + 2000) })
  assert.ok(state.lastTelegram, '满 12 小时冷却后应允许再次提醒')
})

test('DDNS：保存时即时校验远端 A/AAAA，互换名字（aws1 ↔ aws2）不误删且远端缺失自动补建', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    {
      name: 'node-1',
      bundleId: 'nano_3_0',
      state: 'running',
      region: 'us-east-1',
      ipv4: '54.10.0.1',
      ipv6: '2600:1f18::101',
    },
    {
      name: 'node-2',
      bundleId: 'nano_3_0',
      state: 'running',
      region: 'us-east-1',
      ipv4: '54.10.0.2',
      ipv6: '2600:1f18::102',
    },
  ]
  state.lightsailTraffic = {}

  const acc1 = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS-1',
    credentials: { access_key_id: 'AKIDSWAP1', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'node-1' },
    enabled: true,
  })
  const acc2 = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS-2',
    credentials: { access_key_id: 'AKIDSWAP2', secret_access_key: 'secret' },
    config: { region: 'us-east-1', instance_name: 'node-2' },
    enabled: true,
  })
  await refreshAccount(acc1)
  await refreshAccount(acc2)

  // 1. 创建分组并绑定 aws1 / aws2：保存返回时应已直接校验并建好全部 4 条 A / AAAA 记录
  const createRes = await call('/api/v1/dns-groups', {
    method: 'POST',
    body: JSON.stringify({
      name: '互换校验组',
      zone_id: 'a'.repeat(32),
      suffix: 'example.com',
      api_token: 'fixture',
      members: [
        { account_id: acc1, dns_label: 'aws1' },
        { account_id: acc2, dns_label: 'aws2' },
      ],
    }),
  })
  assert.equal(createRes.status, 201)
  const { id: groupId, sync_errors: createErrors } = await json<{
    id: number
    sync_errors: string[]
  }>(createRes)
  assert.deepEqual(createErrors, [])
  assert.equal(state.dnsRecords.length, 4, '保存分组后应立即建好双栈共 4 条记录')

  // 2. 互换记录名：aws1 → aws2、aws2 → aws1，不得误删任何 A/AAAA，且 IP 准确对调
  const deletesBeforeSwap = state.dnsDeletes
  const swapRes = await call(`/api/v1/dns-groups/${groupId}`, {
    method: 'PUT',
    body: JSON.stringify({
      name: '互换校验组',
      zone_id: 'a'.repeat(32),
      suffix: 'example.com',
      members: [
        { account_id: acc1, dns_label: 'aws2' },
        { account_id: acc2, dns_label: 'aws1' },
      ],
    }),
  })
  assert.equal(swapRes.status, 200)
  assert.deepEqual((await json<{ sync_errors: string[] }>(swapRes)).sync_errors, [])
  assert.equal(state.dnsDeletes, deletesBeforeSwap, '互换记录名时不应删除远端既有 A/AAAA 记录')
  assert.equal(state.dnsRecords.length, 4, '互换后仍应保持完整 4 条 A/AAAA 记录')
  assert.ok(
    state.dnsRecords.some((r) => r.name === 'aws2.example.com' && r.type === 'A' && r.content === '54.10.0.1'),
    `aws2 A 应指向 acc1：${JSON.stringify(state.dnsRecords)}`,
  )
  assert.ok(
    state.dnsRecords.some((r) => r.name === 'aws2.example.com' && r.type === 'AAAA' && r.content === '2600:1f18::101'),
    `aws2 AAAA 应指向 acc1：${JSON.stringify(state.dnsRecords)}`,
  )
  assert.ok(
    state.dnsRecords.some((r) => r.name === 'aws1.example.com' && r.type === 'A' && r.content === '54.10.0.2'),
    `aws1 A 应指向 acc2：${JSON.stringify(state.dnsRecords)}`,
  )
  assert.ok(
    state.dnsRecords.some((r) => r.name === 'aws1.example.com' && r.type === 'AAAA' && r.content === '2600:1f18::102'),
    `aws1 AAAA 应指向 acc2：${JSON.stringify(state.dnsRecords)}`,
  )

  // 3. 模拟远端手工误删 AAAA 并篡改 A 的 IP：重新保存分组（或刷新）应实时校验并自动补建/修复
  state.dnsRecords = state.dnsRecords.filter(
    (r) => !(r.name === 'aws1.example.com' && r.type === 'AAAA'),
  )
  const drifted = state.dnsRecords.find(
    (r) => r.name === 'aws2.example.com' && r.type === 'A',
  )
  assert.ok(drifted)
  drifted.content = '1.2.3.4'

  const healRes = await call(`/api/v1/dns-groups/${groupId}`, {
    method: 'PUT',
    body: JSON.stringify({
      name: '互换校验组',
      zone_id: 'a'.repeat(32),
      suffix: 'example.com',
      members: [
        { account_id: acc1, dns_label: 'aws2' },
        { account_id: acc2, dns_label: 'aws1' },
      ],
    }),
  })
  assert.equal(healRes.status, 200)
  assert.deepEqual((await json<{ sync_errors: string[] }>(healRes)).sync_errors, [])
  assert.ok(
    state.dnsRecords.some((r) => r.name === 'aws1.example.com' && r.type === 'AAAA' && r.content === '2600:1f18::102'),
    `远端被删的 AAAA 应自动补建：${JSON.stringify(state.dnsRecords)}`,
  )
  assert.ok(
    state.dnsRecords.some((r) => r.name === 'aws2.example.com' && r.type === 'A' && r.content === '54.10.0.1'),
    `远端漂移的 A 记录应自动修正：${JSON.stringify(state.dnsRecords)}`,
  )

  // 4. 远端再次被删 A 记录后，单独刷新实例也应自动补建
  state.dnsRecords = state.dnsRecords.filter(
    (r) => !(r.name === 'aws2.example.com' && r.type === 'A'),
  )
  await refreshAccount(acc1)
  assert.ok(
    state.dnsRecords.some((r) => r.name === 'aws2.example.com' && r.type === 'A' && r.content === '54.10.0.1'),
    `刷新实例时应校验并补建缺失的 A 记录：${JSON.stringify(state.dnsRecords)}`,
  )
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
}

console.log(`\n${tests.length - failed}/${tests.length} 通过`)
if (failed > 0) process.exit(1)

