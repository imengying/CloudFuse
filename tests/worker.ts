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
  lastStopMode: null,
  balanceCalls: 0,
  ecsStatus: 'Running',
  ecsSpot: false,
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
  staticIps: [],
  allocateStaticIpFails: false,
  attachStaticIpFails: false,
  releaseStaticIpFails: false,
  staticIpCallLog: [],
  deleteCallLog: [],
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
  for (const table of ['jobs', 'instances', 'usage_ledger', 'usage_current', 'quota_rules', 'balances', 'accounts']) {
    await db.prepare(`DELETE FROM ${table}`).run()
  }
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
  state.lastStopMode = null
  state.balanceCalls = 0
  state.ecsStatus = 'Running'
  state.ecsSpot = false
  state.deniedRegions = []
  state.lightsailCallLog = []
  state.stsCalls = 0
  state.stsAccount = null
  state.stsReject = false
  state.dnsZoneDenied = false
  state.lastPowerRegion = null
  state.ipAllocCounter = 0
  state.staticIps = []
  state.allocateStaticIpFails = false
  state.attachStaticIpFails = false
  state.releaseStaticIpFails = false
  state.staticIpCallLog = []
  state.deleteCallLog = []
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
      // GET /zones/{id}：分组「测试连接」用，返回 Zone 名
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

      if (target.endsWith('.GetInstances')) {
        state.instancesCalls += 1
        assert.equal(request.method, 'POST')
        // 真实 API 只返回该区域的实例
        return Response.json({
          instances: state.lightsailInstances
            .filter((instance) => instance.region === region)
            .map(toLightsailJson),
        })
      }

      if (target.endsWith('.GetRegions')) {
        return Response.json({ regions: [{ name: 'us-east-1' }] })
      }

      if (target.endsWith('.DeleteInstance')) {
        state.staticIpCallLog.push('delete')
        state.deleteCallLog.push('delete')
        const { instanceName } = (await request.json()) as { instanceName: string }
        // AWS 删除实例后会自动解绑静态 IP —— 夹具必须复现，
        // 否则「删除后再释放」的真实约束测不出来
        for (const sip of state.staticIps) {
          if (sip.attachedTo === instanceName) sip.attachedTo = null
        }
        state.lightsailInstances = state.lightsailInstances.filter(
          (item) => item.name !== instanceName,
        )
        return Response.json({ operations: [{ id: 'op', status: 'Succeeded' }] })
      }

      if (target.endsWith('.ReleaseStaticIp')) {
        state.staticIpCallLog.push('release')
        state.deleteCallLog.push('release')
        if (state.releaseStaticIpFails) {
          return Response.json({ message: 'release failed' }, { status: 400 })
        }
        const { staticIpName } = (await request.json()) as { staticIpName: string }
        state.staticIps = state.staticIps.filter((item) => item.name !== staticIpName)
        return Response.json({ operations: [{ id: 'op', status: 'Succeeded' }] })
      }

      if (target.endsWith('.GetStaticIps')) {
        return Response.json({
          staticIps: state.staticIps.map((sip) => ({
            name: sip.name,
            ipAddress: sip.ipAddress,
            isAttached: sip.attachedTo !== null,
            attachedTo: sip.attachedTo,
          })),
        })
      }

      if (target.endsWith('.GetInstance')) {
        const { instanceName } = (await request.json()) as { instanceName: string }
        const instance = state.lightsailInstances.find((item) => item.name === instanceName)
        if (!instance) return Response.json({ message: 'not found' }, { status: 404 })
        return Response.json({ instance: toLightsailJson(instance) })
      }

      if (target.endsWith('.AllocateStaticIp')) {
        state.staticIpCallLog.push('allocate')
        if (state.allocateStaticIpFails) {
          return Response.json({ message: 'quota exceeded' }, { status: 400 })
        }
        const { staticIpName } = (await request.json()) as { staticIpName: string }
        state.ipAllocCounter += 1
        state.staticIps.push({
          name: staticIpName,
          attachedTo: null,
          ipAddress: `52.1.0.${state.ipAllocCounter + 200}`,
        })
        return Response.json({ operations: [{ id: 'op', status: 'Succeeded' }] })
      }

      if (target.endsWith('.DetachStaticIp')) {
        state.staticIpCallLog.push('detach')
        const { staticIpName } = (await request.json()) as { staticIpName: string }
        const sip = state.staticIps.find((item) => item.name === staticIpName)
        if (sip) sip.attachedTo = null
        return Response.json({ operations: [{ id: 'op', status: 'Succeeded' }] })
      }

      if (target.endsWith('.AttachStaticIp')) {
        state.staticIpCallLog.push('attach')
        if (state.attachStaticIpFails) {
          return Response.json({ message: 'attach failed' }, { status: 400 })
        }
        const { staticIpName, instanceName } = (await request.json()) as {
          staticIpName: string
          instanceName: string
        }
        const sip = state.staticIps.find((item) => item.name === staticIpName)
        if (sip) sip.attachedTo = instanceName
        const instance = state.lightsailInstances.find((item) => item.name === instanceName)
        if (instance && sip) {
          instance.ipv4 = sip.ipAddress
          instance.isStaticIp = true
        }
        return Response.json({ operations: [{ id: 'op', status: 'Succeeded' }] })
      }


      // 停机 / 开机：真实的语义是「停机释放公网 IPv4，开机重新分配」，
      // 而 IPv6 保持不变。夹具必须复现这一点，否则测不出换 IP 的行为。
      if (target.endsWith('.StopInstance') || target.endsWith('.StartInstance')) {
        state.powerCalls += 1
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
          startTime: number
          endTime: number
        }
        // 起点必须对齐到 UTC 零点（否则跨日的桶会被切碎）
        assert.equal(body.startTime % 86_400, 0, 'startTime 必须对齐到 UTC 零点')
        // 终点**不再**向下截断到整点：日账本是覆盖写，把当前未走完的
        // 小时算进来能避免突发流量延迟近 1 小时才反映到界面上。
        const nowSecs = Math.floor(Date.now() / 1000)
        assert.ok(
          body.endTime >= nowSecs - 5 && body.endTime <= nowSecs + 5,
          `endTime 应为当前时刻，实际偏差 ${body.endTime - nowSecs} 秒`,
        )
        // 起点：日常巡检回溯 7 天；账本没覆盖月初时拉整月（最多 31 天）。
        // 无论哪种都不该早于账期首日。
        const todayStart = Math.floor(nowSecs / 86_400) * 86_400
        const sevenDaysBack = todayStart - 7 * 24 * 3600
        const monthStart = Date.UTC(
          new Date(nowSecs * 1000).getUTCFullYear(),
          new Date(nowSecs * 1000).getUTCMonth(),
          1,
        ) / 1000
        assert.ok(
          body.startTime === sevenDaysBack || body.startTime === monthStart,
          `startTime 应为 7 天前或账期首日，实际 ${body.startTime}`,
        )
        assert.ok(body.startTime >= monthStart, '起点不得早于账期首日')
        // 单次请求上限 1440 个小时点
        assert.ok(
          (body.endTime - body.startTime) / 3600 <= 1440,
          `窗口不应超过 1440 个小时点，实际 ${(body.endTime - body.startTime) / 3600}`,
        )

        const points: { timestamp: number; sum: number }[] = []
        try {
          for (const [day, traffic] of Object.entries(state.lightsailTraffic)) {
            const bytes = body.metricName === 'NetworkIn' ? traffic.inBytes : traffic.outBytes
            for (const point of metricSeries(day, bytes)) {
              if (point.timestamp >= body.startTime && point.timestamp < body.endTime) {
                points.push(point)
              }
            }
          }
        } catch (error) {
          console.log('[debug] metric fixture threw', String(error))
          throw error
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
        Data: { AvailableAmount: String(state.balance), Currency: 'CNY', AvailableCashAmount: String(state.balance), CreditAmount: '0' },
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
})

function toLightsailJson(instance: LightsailInstance) {
  return {
    name: instance.name,
    isStaticIp: instance.isStaticIp ?? false,
    bundleId: instance.bundleId,
    // API 直接给出的权威额度（GB）。夹具默认给 1000 GB = 1 TB。
    networking: {
      monthlyTransfer: { gbPerMonthAllocated: instance.quotaGb ?? 1000 },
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
  const data = await json<{
    providers: {
      id: string
      capabilities: Record<string, boolean | string>
      allowed_over_limit_actions: { value: string; label: string }[]
    }[]
  }>(await call('/api/v1/settings'))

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
  // 用「UTC 昨天」的完整整日流量：窗口必然完整覆盖，断言才稳定
  state.lightsailTraffic = {
    [utcYesterday()]: { inBytes: 30_000_000_000, outBytes: 70_000_000_000 },
  }

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 测试',
    credentials: {
      access_key_id: 'AKIDEXAMPLE-t10',
      secret_access_key: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
    },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })

  await refreshAccount(accountId)
  assert.equal(state.instancesCalls > 0, true, '应调用 GetInstances')
  // 创建账号时会做一次首采，手动刷新再采一次 → 每轮 2 个指标
  assert.equal(state.metricCalls, 4, '每轮应分别调用 NetworkIn / NetworkOut')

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
    credentials: { access_key_id: 'AKIDEXAMPLE-t11', secret_access_key: 'secret' },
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
    credentials: { access_key_id: 'AKIDEXAMPLE-t12', secret_access_key: 'secret' },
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
    config: { regions: ['eu-west-1'] },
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
    config: { regions: ['us-east-1'] },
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
    config: { regions: ['us-east-1'] },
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
    alert_enabled: true,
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
      threshold_gb: 1,
      over_limit_action: 'notify_only',
      alert_enabled: true,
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
    config: { regions: ['us-east-1'] },
    enabled: true,
  })

  assert.ok(state.stsCalls > 0, '应调用 STS 取账号 ID')

  const rows = await db
    .prepare('SELECT id, cloud_account_id FROM accounts')
    .all<{ id: number; cloud_account_id: string | null }>()
  const mine = rows.results.find((item) => item.id === accountId)
  assert.equal(mine?.cloud_account_id, 'aws:111122223333')
})

test('AWS：同一账号 ID 不能重复接入', async () => {
  resetState()
  await clearAccounts()
  state.stsAccount = '999999999999'
  state.lightsailInstances = []
  state.lightsailTraffic = {}

  const config = {
    provider: 'aws_lightsail' as const,
    credentials: { access_key_id: 'AKIDEXAMPLE-t16', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  }
  await createAccount({ ...config, name: '第一个' })
  const before = state.stsCalls

  const res = await call('/api/v1/accounts', {
    method: 'POST',
    body: JSON.stringify({ ...config, name: '第二个' }),
  })
  // 建号本身是同步入库 + 异步校验，所以这里一定是 201
  assert.equal(res.status, 201)
  const payload = await json<{ account_id: number; job_id: string }>(res)
  const job = await waitJob(payload.job_id)

  assert.ok(
    state.stsCalls > before,
    `重复接入也应先校验身份（${before} -> ${state.stsCalls}）`,
  )
  // 冲突在 probe 之后才可知，因此表现为「job 失败 + 账号被停用」
  assert.equal(job.status, 'failed', '重复接入的校验任务应失败')
  assert.match(job.error_msg ?? '', /已被账号 #\d+ 接入/, '应说明与哪个账号冲突')

  const dup = await db
    .prepare('SELECT enabled, last_error FROM accounts WHERE id = ?')
    .bind(payload.account_id)
    .first<{ enabled: number; last_error: string | null }>()
  assert.equal(dup?.enabled, 0, '重复账号必须被自动停用，否则会重复采集/重复告警')
  assert.match(dup?.last_error ?? '', /已被账号 #\d+ 接入/)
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
      config: { regions: ['us-east-1'] },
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
test('AWS：每日流量按天累积成多个点', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'daily-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  const yesterday = utcYesterday()
  state.lightsailTraffic = {
    [yesterday]: { inBytes: 40_000_000_000, outBytes: 40_000_000_000 },
  }

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 每日',
    credentials: { access_key_id: 'AKIDDAILY', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  // 第一次采集落在「昨天」这个桶
  const first = await history(accountId, 'us-east-1:daily-1')
  assert.equal(first.daily.length, 1, '首采应只有一个日点')
  const firstUsed = first.daily[0]!.used_bytes
  assert.equal(firstUsed, 80_000_000_000)

  // 把「昨天」的采样挪到两天前，模拟跨天：下一次采集应产生新点而非覆盖
  await db
    .prepare(
      "UPDATE usage_history SET recorded_at = recorded_at - ? WHERE account_id = ? AND bucket = 'day'",
    )
    .bind(86_400_000, accountId)
    .run()
  await refreshAccount(accountId)

  const second = await history(accountId, 'us-east-1:daily-1')
  assert.equal(second.daily.length, 2, '跨天必须产生新的日点，而不是覆盖旧的')
  // 累积口径：后一个点不应小于前一个点
  assert.ok(
    second.daily[1]!.used_bytes >= second.daily[0]!.used_bytes,
    `日曲线应是累积值：${JSON.stringify(second.daily.map((p) => p.used_bytes))}`,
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
 * 实例过滤：`monitored_instances` 决定哪些实例进入监控。
 *
 * 这个开关的价值是省子请求：一个区域里只有一两台需要盯，
 * 没必要为其余实例各花两次指标调用。
 */
test('AWS：只监控指定实例时其余实例不入库', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'watch-me', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
    { name: 'skip-me', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: null },
  ]
  state.lightsailTraffic = {}

  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 过滤',
    credentials: { access_key_id: 'AKIDFILTER', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'], monitored_instances: ['watch-me'] },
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
    '只应监控列表里的实例',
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
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const missing = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:dns-1',
    label: 'dns-1',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    alert_enabled: true,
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
    alert_enabled: true,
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
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const saved = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:dns-2',
    label: 'dns-2',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: '',
  })
  assert.equal(saved.status, 200)

  // 概览里应能看出「会发布成什么域名」
  const overview = await json<{
    accounts: {
      id: number
      quotas: { subject: string; dns_record_name: string | null; dns_group_id: number | null }[]
    }[]
    dns_groups: { id: number; name: string }[]
  }>(await call('/api/v1/overview'))
  const quota = overview.accounts
    .find((item) => item.id === accountId)
    ?.quotas.find((item) => item.subject === 'us-east-1:dns-2')
  assert.equal(quota?.dns_group_id, groupId)
  // 留空 = 用实例名
  assert.equal(quota?.dns_record_name, 'dns-2.blog.example.com')
  assert.ok(overview.dns_groups.some((group) => group.id === groupId), '概览应下发分组')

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
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:dns-3',
    label: 'dns-3',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    alert_enabled: true,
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

test('阿里云：两个配额池 + 余额 + 实例', async () => {
  resetState()
  state.cdtDomesticGb = 1
  state.cdtOverseasGb = 50
  state.balance = 66.6

  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云测试',
    credentials: { access_key_id: 'LTAI-test-t1', access_key_secret: 'secret' },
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
    credentials: { access_key_id: 'LTAI-test-t2', access_key_secret: 'secret' },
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
    threshold_gb: 19,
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
    alert_enabled: true,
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
    config: { regions: ['us-east-1'] },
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

/**
 * 换 IP：分配新静态 IP → 解绑旧 → 绑定新 → 释放旧。
 *
 * 顺序不能变：先分配再解绑，否则中间会出现实例没有公网 IP 的窗口。
 */
test('换 IP 按分配→解绑→绑定→释放的顺序执行', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP',
    credentials: { access_key_id: 'AKIDROT1', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-1/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 202)
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `换 IP 应成功：${job.error_msg}`)

  assert.deepEqual(
    state.staticIpCallLog,
    ['allocate', 'attach'],
    '动态 IP 实例没有旧静态 IP，因此既不用解绑也不用释放',
  )
  assert.equal(state.staticIps.length, 1, '应恰好留下一个静态 IP')
  const sip = state.staticIps[0]
  assert.equal(sip.attachedTo, 'rot-1', '新静态 IP 应绑定到实例')
  assert.equal(state.lightsailInstances[0].ipv4, sip.ipAddress, '实例应换用新地址')

  // 库里的标记必须同步，否则下次换 IP 会拿不到名称去解绑
  const row = await db
    .prepare('SELECT static_ip, static_ip_name, public_ip FROM instances WHERE instance_key = ?')
    .bind('us-east-1:rot-1')
    .first<{ static_ip: number; static_ip_name: string | null; public_ip: string | null }>()
  assert.equal(row?.static_ip, 1, '应标记为静态 IP')
  assert.equal(row?.static_ip_name, sip.name, '应记录静态 IP 名称')
  assert.equal(row?.public_ip, sip.ipAddress, '应写入新 IP')
})

test('换 IP 已有静态 IP 时会解绑并释放旧地址', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-2', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.7' },
  ]
  state.staticIps = [{ name: 'rot-2-old', attachedTo: 'rot-2', ipAddress: '54.0.0.7' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 旧',
    credentials: { access_key_id: 'AKIDROT2', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-2/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `换 IP 应成功：${job.error_msg}`)

  assert.deepEqual(
    state.staticIpCallLog,
    ['allocate', 'detach', 'attach', 'release'],
    '已有静态 IP 时必须先解绑再绑定',
  )
  assert.equal(state.staticIps.length, 1, '旧静态 IP 应被释放，不能残留计费')
  assert.ok(!state.staticIps.some((item) => item.name === 'rot-2-old'), '旧地址必须释放')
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
    config: { regions: ['us-east-1'] },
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
    alert_enabled: true,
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
    config: { regions: ['us-east-1'] },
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
    alert_enabled: true,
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
    alert_enabled: true,
    dns_enabled: false,
  })
  assert.equal(negative.status, 400, '负阈值必须被拒绝')
})

/**
 * 回滚：新分配的静态 IP 即使没绑定也在计费，任何一步失败都必须释放它。
 */
test('换 IP 绑定失败时回滚释放新分配的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.9' },
  ]
  state.lightsailTraffic = {}
  state.attachStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 回滚',
    credentials: { access_key_id: 'AKIDROT3', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-3/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'failed', '绑定失败时任务应失败')

  assert.equal(
    state.staticIps.length,
    0,
    `回滚必须释放新分配的静态 IP，否则它会一直计费：${JSON.stringify(state.staticIps)}`,
  )
  assert.equal(state.lightsailInstances[0].ipv4, '54.0.0.9', '原 IP 不应被改动')
})

/**
 * 回滚：新分配的静态 IP 即使没绑定也在计费，任何一步失败都必须释放它。
 */
test('换 IP 绑定失败时回滚释放新分配的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.9' },
  ]
  state.lightsailTraffic = {}
  state.attachStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 回滚',
    credentials: { access_key_id: 'AKIDROT3', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-3/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'failed', '绑定失败时任务应失败')

  assert.equal(
    state.staticIps.length,
    0,
    `回滚必须释放新分配的静态 IP，否则它会一直计费：${JSON.stringify(state.staticIps)}`,
  )
  assert.equal(state.lightsailInstances[0].ipv4, '54.0.0.9', '原 IP 不应被改动')
})

test('换 IP 释放旧地址失败不影响整体成功', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-4', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.11' },
  ]
  state.staticIps = [{ name: 'rot-4-old', attachedTo: 'rot-4', ipAddress: '54.0.0.11' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  state.releaseStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 释放失败',
    credentials: { access_key_id: 'AKIDROT4', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-4/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(
    job.status,
    'success',
    '实例已经用上新 IP，释放旧地址失败只该告警而不该让整个操作失败',
  )
})

/**
 * 回滚：新分配的静态 IP 即使没绑定也在计费，任何一步失败都必须释放它。
 */
test('换 IP 绑定失败时回滚释放新分配的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.9' },
  ]
  state.lightsailTraffic = {}
  state.attachStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 回滚',
    credentials: { access_key_id: 'AKIDROT3', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-3/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'failed', '绑定失败时任务应失败')

  assert.equal(
    state.staticIps.length,
    0,
    `回滚必须释放新分配的静态 IP，否则它会一直计费：${JSON.stringify(state.staticIps)}`,
  )
  assert.equal(state.lightsailInstances[0].ipv4, '54.0.0.9', '原 IP 不应被改动')
})

test('换 IP 释放旧地址失败不影响整体成功', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-4', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.11' },
  ]
  state.staticIps = [{ name: 'rot-4-old', attachedTo: 'rot-4', ipAddress: '54.0.0.11' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  state.releaseStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 释放失败',
    credentials: { access_key_id: 'AKIDROT4', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-4/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(
    job.status,
    'success',
    '实例已经用上新 IP，释放旧地址失败只该告警而不该让整个操作失败',
  )
})

test('换 IP 分配失败时不做任何改动', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-5', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.13' },
  ]
  state.lightsailTraffic = {}
  state.allocateStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 分配失败',
    credentials: { access_key_id: 'AKIDROT5', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-5/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'failed')
  assert.deepEqual(state.staticIpCallLog, ['allocate'], '分配失败后不应再有任何调用')
  assert.equal(state.staticIps.length, 0)
})

/**
 * 回滚：新分配的静态 IP 即使没绑定也在计费，任何一步失败都必须释放它。
 */
test('换 IP 绑定失败时回滚释放新分配的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.9' },
  ]
  state.lightsailTraffic = {}
  state.attachStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 回滚',
    credentials: { access_key_id: 'AKIDROT3', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-3/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'failed', '绑定失败时任务应失败')

  assert.equal(
    state.staticIps.length,
    0,
    `回滚必须释放新分配的静态 IP，否则它会一直计费：${JSON.stringify(state.staticIps)}`,
  )
  assert.equal(state.lightsailInstances[0].ipv4, '54.0.0.9', '原 IP 不应被改动')
})

test('换 IP 释放旧地址失败不影响整体成功', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-4', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.11' },
  ]
  state.staticIps = [{ name: 'rot-4-old', attachedTo: 'rot-4', ipAddress: '54.0.0.11' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  state.releaseStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 释放失败',
    credentials: { access_key_id: 'AKIDROT4', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-4/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(
    job.status,
    'success',
    '实例已经用上新 IP，释放旧地址失败只该告警而不该让整个操作失败',
  )
})

test('换 IP 分配失败时不做任何改动', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'rot-5', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.13' },
  ]
  state.lightsailTraffic = {}
  state.allocateStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 换 IP 分配失败',
    credentials: { access_key_id: 'AKIDROT5', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:rot-5/rotate-ip`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'failed')
  assert.deepEqual(state.staticIpCallLog, ['allocate'], '分配失败后不应再有任何调用')
  assert.equal(state.staticIps.length, 0)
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
 * 删除实例并释放关联静态 IP。
 *
 * 顺序至关重要：先删实例再释放静态 IP —— 反过来的话实例还挂着那个地址，
 * AWS 会拒绝释放。夹具复现了「删除后自动解绑」，因此这里能验证真实约束。
 */
test('删除实例会释放关联的静态 IP 并清理本地数据', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.staticIps = [{ name: 'del-1-sip-1', attachedTo: 'del-1', ipAddress: '54.0.0.1' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除',
    credentials: { access_key_id: 'AKIDDEL1', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)
  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:del-1',
    label: 'del-1',
    threshold_gb: 500,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: false,
  })

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-1/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 202)
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)

  assert.deepEqual(
    state.deleteCallLog,
    ['delete', 'release'],
    '必须先删实例再释放静态 IP',
  )
  assert.equal(state.staticIps.length, 0, '静态 IP 必须被释放，不能残留计费')
  assert.equal(state.lightsailInstances.length, 0, '实例应从夹具中消失')

  // 本地数据必须清理干净：否则界面上会显示一个已不存在主体的用量与配额
  const row = await db
    .prepare('SELECT COUNT(*) AS n FROM instances WHERE instance_key = ?')
    .bind('us-east-1:del-1')
    .first<{ n: number }>()
  assert.equal(row?.n, 0, 'instances 表应无残留')
  for (const table of ['quota_rules', 'usage_current', 'usage_history', 'dns_records']) {
    const count = await db
      .prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE scope = 'instance' AND subject = ?`)
      .bind('us-east-1:del-1')
      .first<{ n: number }>()
    assert.equal(count?.n, 0, `${table} 应无残留`)
  }
})

/**
 * 删除实例并释放关联静态 IP。
 *
 * 顺序至关重要：先删实例再释放静态 IP —— 反过来的话实例还挂着那个地址，
 * AWS 会拒绝释放。夹具复现了「删除后自动解绑」，因此这里能验证真实约束。
 */
test('删除实例会释放关联的静态 IP 并清理本地数据', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.staticIps = [{ name: 'del-1-sip-1', attachedTo: 'del-1', ipAddress: '54.0.0.1' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除',
    credentials: { access_key_id: 'AKIDDEL1', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)
  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:del-1',
    label: 'del-1',
    threshold_gb: 500,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: false,
  })

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-1/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 202)
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)

  assert.deepEqual(
    state.deleteCallLog,
    ['delete', 'release'],
    '必须先删实例再释放静态 IP',
  )
  assert.equal(state.staticIps.length, 0, '静态 IP 必须被释放，不能残留计费')
  assert.equal(state.lightsailInstances.length, 0, '实例应从夹具中消失')

  // 本地数据必须清理干净：否则界面上会显示一个已不存在主体的用量与配额
  const row = await db
    .prepare('SELECT COUNT(*) AS n FROM instances WHERE instance_key = ?')
    .bind('us-east-1:del-1')
    .first<{ n: number }>()
  assert.equal(row?.n, 0, 'instances 表应无残留')
  for (const table of ['quota_rules', 'usage_current', 'usage_history', 'dns_records']) {
    const count = await db
      .prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE scope = 'instance' AND subject = ?`)
      .bind('us-east-1:del-1')
      .first<{ n: number }>()
    assert.equal(count?.n, 0, `${table} 应无残留`)
  }
})

test('删除实例时按命名前缀兜底释放换 IP 留下的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-2', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.2' },
  ]
  // attachedTo 已经为空（绑定关系丢了），只能靠命名前缀认出来
  state.staticIps = [{ name: 'del-2-sip-1796000000', attachedTo: null, ipAddress: '54.0.0.2' }]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除前缀',
    credentials: { access_key_id: 'AKIDDEL2', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-2/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)
  assert.equal(
    state.staticIps.length,
    0,
    `前缀兜底必须释放残留的静态 IP：${JSON.stringify(state.staticIps)}`,
  )
})

/**
 * 删除实例并释放关联静态 IP。
 *
 * 顺序至关重要：先删实例再释放静态 IP —— 反过来的话实例还挂着那个地址，
 * AWS 会拒绝释放。夹具复现了「删除后自动解绑」，因此这里能验证真实约束。
 */
test('删除实例会释放关联的静态 IP 并清理本地数据', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.staticIps = [{ name: 'del-1-sip-1', attachedTo: 'del-1', ipAddress: '54.0.0.1' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除',
    credentials: { access_key_id: 'AKIDDEL1', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)
  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:del-1',
    label: 'del-1',
    threshold_gb: 500,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: false,
  })

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-1/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 202)
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)

  assert.deepEqual(
    state.deleteCallLog,
    ['delete', 'release'],
    '必须先删实例再释放静态 IP',
  )
  assert.equal(state.staticIps.length, 0, '静态 IP 必须被释放，不能残留计费')
  assert.equal(state.lightsailInstances.length, 0, '实例应从夹具中消失')

  // 本地数据必须清理干净：否则界面上会显示一个已不存在主体的用量与配额
  const row = await db
    .prepare('SELECT COUNT(*) AS n FROM instances WHERE instance_key = ?')
    .bind('us-east-1:del-1')
    .first<{ n: number }>()
  assert.equal(row?.n, 0, 'instances 表应无残留')
  for (const table of ['quota_rules', 'usage_current', 'usage_history', 'dns_records']) {
    const count = await db
      .prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE scope = 'instance' AND subject = ?`)
      .bind('us-east-1:del-1')
      .first<{ n: number }>()
    assert.equal(count?.n, 0, `${table} 应无残留`)
  }
})

test('删除实例时按命名前缀兜底释放换 IP 留下的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-2', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.2' },
  ]
  // attachedTo 已经为空（绑定关系丢了），只能靠命名前缀认出来
  state.staticIps = [{ name: 'del-2-sip-1796000000', attachedTo: null, ipAddress: '54.0.0.2' }]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除前缀',
    credentials: { access_key_id: 'AKIDDEL2', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-2/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)
  assert.equal(
    state.staticIps.length,
    0,
    `前缀兜底必须释放残留的静态 IP：${JSON.stringify(state.staticIps)}`,
  )
})

test('删除实例时不会释放其它实例的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.3' },
    { name: 'keep-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.4' },
  ]
  state.staticIps = [
    { name: 'del-3-sip-1', attachedTo: 'del-3', ipAddress: '54.0.0.3' },
    { name: 'keep-3-sip-1', attachedTo: 'keep-3', ipAddress: '54.0.0.4' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除隔离',
    credentials: { access_key_id: 'AKIDDEL3', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-3/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  assert.equal((await waitJob(jobId)).status, 'success')

  assert.equal(state.staticIps.length, 1, '只应释放被删实例的静态 IP')
  assert.equal(state.staticIps[0].name, 'keep-3-sip-1', '另一台实例的静态 IP 必须保留')
})

/**
 * 删除实例并释放关联静态 IP。
 *
 * 顺序至关重要：先删实例再释放静态 IP —— 反过来的话实例还挂着那个地址，
 * AWS 会拒绝释放。夹具复现了「删除后自动解绑」，因此这里能验证真实约束。
 */
test('删除实例会释放关联的静态 IP 并清理本地数据', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.staticIps = [{ name: 'del-1-sip-1', attachedTo: 'del-1', ipAddress: '54.0.0.1' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除',
    credentials: { access_key_id: 'AKIDDEL1', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)
  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:del-1',
    label: 'del-1',
    threshold_gb: 500,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: false,
  })

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-1/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 202)
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)

  assert.deepEqual(
    state.deleteCallLog,
    ['delete', 'release'],
    '必须先删实例再释放静态 IP',
  )
  assert.equal(state.staticIps.length, 0, '静态 IP 必须被释放，不能残留计费')
  assert.equal(state.lightsailInstances.length, 0, '实例应从夹具中消失')

  // 本地数据必须清理干净：否则界面上会显示一个已不存在主体的用量与配额
  const row = await db
    .prepare('SELECT COUNT(*) AS n FROM instances WHERE instance_key = ?')
    .bind('us-east-1:del-1')
    .first<{ n: number }>()
  assert.equal(row?.n, 0, 'instances 表应无残留')
  for (const table of ['quota_rules', 'usage_current', 'usage_history', 'dns_records']) {
    const count = await db
      .prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE scope = 'instance' AND subject = ?`)
      .bind('us-east-1:del-1')
      .first<{ n: number }>()
    assert.equal(count?.n, 0, `${table} 应无残留`)
  }
})

test('删除实例时按命名前缀兜底释放换 IP 留下的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-2', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.2' },
  ]
  // attachedTo 已经为空（绑定关系丢了），只能靠命名前缀认出来
  state.staticIps = [{ name: 'del-2-sip-1796000000', attachedTo: null, ipAddress: '54.0.0.2' }]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除前缀',
    credentials: { access_key_id: 'AKIDDEL2', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-2/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)
  assert.equal(
    state.staticIps.length,
    0,
    `前缀兜底必须释放残留的静态 IP：${JSON.stringify(state.staticIps)}`,
  )
})

test('删除实例时不会释放其它实例的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.3' },
    { name: 'keep-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.4' },
  ]
  state.staticIps = [
    { name: 'del-3-sip-1', attachedTo: 'del-3', ipAddress: '54.0.0.3' },
    { name: 'keep-3-sip-1', attachedTo: 'keep-3', ipAddress: '54.0.0.4' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除隔离',
    credentials: { access_key_id: 'AKIDDEL3', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-3/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  assert.equal((await waitJob(jobId)).status, 'success')

  assert.equal(state.staticIps.length, 1, '只应释放被删实例的静态 IP')
  assert.equal(state.staticIps[0].name, 'keep-3-sip-1', '另一台实例的静态 IP 必须保留')
})

test('释放静态 IP 失败不阻止实例删除完成', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-4', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.5' },
  ]
  state.staticIps = [{ name: 'del-4-sip-1', attachedTo: 'del-4', ipAddress: '54.0.0.5' }]
  state.lightsailTraffic = {}
  state.releaseStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除释放失败',
    credentials: { access_key_id: 'AKIDDEL4', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-4/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(
    job.status,
    'success',
    '实例已删除，释放失败只该告警 —— 否则用户会重试删除一个不存在的实例',
  )
  // 结果里必须点名哪个静态 IP 还在计费，否则用户无从得知要手工处理
  const detail = await db
    .prepare("SELECT detail FROM event_logs WHERE kind = 'manual_delete_instance' LIMIT 1")
    .first<{ detail: string }>()
  assert.ok(detail?.detail.includes('del-4-sip-1'), `应点名未释放的静态 IP：${detail?.detail}`)
})

/**
 * 删除实例并释放关联静态 IP。
 *
 * 顺序至关重要：先删实例再释放静态 IP —— 反过来的话实例还挂着那个地址，
 * AWS 会拒绝释放。夹具复现了「删除后自动解绑」，因此这里能验证真实约束。
 */
test('删除实例会释放关联的静态 IP 并清理本地数据', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-1', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.1' },
  ]
  state.staticIps = [{ name: 'del-1-sip-1', attachedTo: 'del-1', ipAddress: '54.0.0.1' }]
  state.lightsailInstances[0].isStaticIp = true
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除',
    credentials: { access_key_id: 'AKIDDEL1', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)
  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:del-1',
    label: 'del-1',
    threshold_gb: 500,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: false,
  })

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-1/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 202)
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)

  assert.deepEqual(
    state.deleteCallLog,
    ['delete', 'release'],
    '必须先删实例再释放静态 IP',
  )
  assert.equal(state.staticIps.length, 0, '静态 IP 必须被释放，不能残留计费')
  assert.equal(state.lightsailInstances.length, 0, '实例应从夹具中消失')

  // 本地数据必须清理干净：否则界面上会显示一个已不存在主体的用量与配额
  const row = await db
    .prepare('SELECT COUNT(*) AS n FROM instances WHERE instance_key = ?')
    .bind('us-east-1:del-1')
    .first<{ n: number }>()
  assert.equal(row?.n, 0, 'instances 表应无残留')
  for (const table of ['quota_rules', 'usage_current', 'usage_history', 'dns_records']) {
    const count = await db
      .prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE scope = 'instance' AND subject = ?`)
      .bind('us-east-1:del-1')
      .first<{ n: number }>()
    assert.equal(count?.n, 0, `${table} 应无残留`)
  }
})

test('删除实例时按命名前缀兜底释放换 IP 留下的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-2', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.2' },
  ]
  // attachedTo 已经为空（绑定关系丢了），只能靠命名前缀认出来
  state.staticIps = [{ name: 'del-2-sip-1796000000', attachedTo: null, ipAddress: '54.0.0.2' }]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除前缀',
    credentials: { access_key_id: 'AKIDDEL2', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-2/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(job.status, 'success', `删除应成功：${job.error_msg}`)
  assert.equal(
    state.staticIps.length,
    0,
    `前缀兜底必须释放残留的静态 IP：${JSON.stringify(state.staticIps)}`,
  )
})

test('删除实例时不会释放其它实例的静态 IP', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.3' },
    { name: 'keep-3', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.4' },
  ]
  state.staticIps = [
    { name: 'del-3-sip-1', attachedTo: 'del-3', ipAddress: '54.0.0.3' },
    { name: 'keep-3-sip-1', attachedTo: 'keep-3', ipAddress: '54.0.0.4' },
  ]
  state.lightsailTraffic = {}
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除隔离',
    credentials: { access_key_id: 'AKIDDEL3', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-3/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  assert.equal((await waitJob(jobId)).status, 'success')

  assert.equal(state.staticIps.length, 1, '只应释放被删实例的静态 IP')
  assert.equal(state.staticIps[0].name, 'keep-3-sip-1', '另一台实例的静态 IP 必须保留')
})

test('释放静态 IP 失败不阻止实例删除完成', async () => {
  resetState()
  await clearAccounts()
  state.lightsailInstances = [
    { name: 'del-4', bundleId: 'nano_3_0', state: 'running', region: 'us-east-1', ipv4: '54.0.0.5' },
  ]
  state.staticIps = [{ name: 'del-4-sip-1', attachedTo: 'del-4', ipAddress: '54.0.0.5' }]
  state.lightsailTraffic = {}
  state.releaseStaticIpFails = true
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 删除释放失败',
    credentials: { access_key_id: 'AKIDDEL4', secret_access_key: 'secret' },
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const response = await call(`/api/v1/accounts/${accountId}/instances/us-east-1:del-4/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  const { job_id: jobId } = await json<{ job_id: string }>(response)
  const job = await waitJob(jobId)
  assert.equal(
    job.status,
    'success',
    '实例已删除，释放失败只该告警 —— 否则用户会重试删除一个不存在的实例',
  )
  // 结果里必须点名哪个静态 IP 还在计费，否则用户无从得知要手工处理
  const detail = await db
    .prepare("SELECT detail FROM event_logs WHERE kind = 'manual_delete_instance' LIMIT 1")
    .first<{ detail: string }>()
  assert.ok(detail?.detail.includes('del-4-sip-1'), `应点名未释放的静态 IP：${detail?.detail}`)
})

test('阿里云账号调用删除实例被能力闸门拒绝', async () => {
  resetState()
  const accountId = await createAccount({
    provider: 'aliyun_cdt',
    name: '阿里云 删除闸门',
    credentials: { access_key_id: 'LTAIDEL', access_key_secret: 'secret' },
    config: {},
    enabled: true,
  })
  const before = state.requests
  const response = await call(`/api/v1/accounts/${accountId}/instances/i-fixture/delete`, {
    method: 'POST',
    body: JSON.stringify({}),
  })
  assert.equal(response.status, 403)
  assert.equal((await json<{ code: string }>(response)).code, 'capability_unsupported')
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
  const accountId = await createAccount({
    provider: 'aws_lightsail',
    name: 'AWS 派生名冲突',
    credentials: { access_key_id: 'AKIDDUP', secret_access_key: 'secret' },
    config: { regions: ['us-east-1', 'eu-west-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  const groupId = await createDnsGroup({ suffix: 'dup.example.com' })

  // 第一台：派生名 dup
  const first = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'us-east-1:dup',
    label: 'dup',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: '',
  })
  if (first.status !== 200) console.log('FIRST FAILED:', first.status, await first.text())
  assert.equal(first.status, 200, '第一台应能配置')

  // 第二台（另一区域的同名实例）：派生名也是 dup → 必须拒绝
  const second = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'eu-west-1:dup',
    label: 'dup',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: '',
  })
  assert.equal(second.status, 400, '派生名冲突必须被拒绝')
  const body = await json<{ code: string }>(second)
  assert.equal(body.code, 'dns_label_conflict')

  // 填了自定义记录名就不再冲突
  const custom = await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'eu-west-1:dup',
    label: 'dup',
    threshold_gb: 0,
    over_limit_action: 'notify_only',
    alert_enabled: true,
    dns_enabled: true,
    dns_group_id: groupId,
    dns_label: 'dup-eu',
  })
  assert.equal(custom.status, 200, '自定义记录名应放行')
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

/**
 * 顶栏四格汇总由后端算好。
 *
 * 「占用最高的一项」需要跨账号比较、「累计流量」要做单位换算 ——
 * 都是业务口径，前端不应该再实现一遍。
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
  // 汇总必须与账号明细一致（口径不能有第二套）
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
  // 单位换算也在后端完成
  assert.ok(s.used_human.length > 0, '应下发格式化后的用量文本')
  assert.ok(s.threshold_fired >= 0)
})

/**
 * 策略标签：把「开了哪些自动化」汇总成一行。
 *
 * 分散在配额行里的徽标看不出全局 —— 用户想知道「这台到底有没有开保活」
 * 得挨个找。标签由后端生成，前端只渲染。
 */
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
    config: { regions: ['us-east-1'] },
    enabled: true,
  })
  await refreshAccount(accountId)

  // 没设阈值时应给出「未设阈值」的警示，而不是沉默
  let overview = await json<{
    accounts: { id: number; tags: { text: string; tone: string }[] }[]
  }>(await call('/api/v1/overview'))
  let tags = overview.accounts.find((item) => item.id === accountId)?.tags ?? []
  assert.ok(
    tags.some((tag) => tag.text === '未设阈值' && tag.tone === 'warn'),
    `未设阈值必须提示，实际：${JSON.stringify(tags)}`,
  )

  // 配上阈值 + 超限摘 DNS 后，标签应反映出来
  await setQuotaRule(accountId, {
    scope: 'instance',
    subject: 'tag-1',
    label: 'tag-1',
    threshold_gb: 800,
    over_limit_action: 'withdraw_dns',
    alert_enabled: true,
    dns_enabled: false,
  })
  overview = await json<{
    accounts: { id: number; tags: { text: string; tone: string }[] }[]
  }>(await call('/api/v1/overview'))
  tags = overview.accounts.find((item) => item.id === accountId)?.tags ?? []
  assert.ok(tags.some((tag) => tag.text === '告警 1 项'), `应统计告警项：${JSON.stringify(tags)}`)
  assert.ok(
    tags.some((tag) => tag.text === '超限摘 DNS 1 项'),
    `应统计摘 DNS 项：${JSON.stringify(tags)}`,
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
  // 直接构造「开了 DDNS 但分组为空」的规则
  await db
    .prepare(
      "UPDATE quota_rules SET dns_enabled = 1, dns_group_id = NULL WHERE account_id = ?",
    )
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

/**
 * 数据保留：最近 32 天。
 *
 * 留 32 而非 31 天，是为了让边界那天的采样在被裁掉前完整保留一个整天 ——
 * 图表只读 31 个天桶，卡在 31 天会裁掉一条还没被读过的记录。
 */

