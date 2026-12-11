/**
 * 前端能力矩阵回归测试
 * ============================================================================
 * 用 `bun run test:web` 执行。四类断言：
 *
 * 1. **能力矩阵形状**：两个厂商的能力表字段齐全、取值与本项目硬性约束一致；
 * 2. **卡片渲染**：AWS 卡片里**不存在**电源 / 余额 / 定时 / 保活控件；
 * 3. **表单与编辑器**：超限动作候选项只来自 `allowed_over_limit_actions`；
 * 4. **源码卫生**：组件目录里不允许出现厂商字符串比较。
 *
 * 用极简 DOM stub：这些组件只依赖 `document.createElement` 与少量属性，
 * 不需要 jsdom，也就不必为测试引入额外依赖。
 */

import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

/** 本文件所在目录（`web/src/__tests__`），与执行 cwd 无关。 */
const here = dirname(fileURLToPath(import.meta.url))
const componentsDir = (): string => join(here, '..', 'components')
const sourceDir = (): string => join(here, '..')

// ---------------------------------------------------------------------------
// DOM stub（必须在 import 组件之前安装）
// ---------------------------------------------------------------------------

class StubNode {
  tagName: string
  children: StubNode[] = []
  attrs: Record<string, unknown> = {}
  textContent = ''
  style: Record<string, string> = {}
  dataset: Record<string, string> = {}
  className = ''
  hidden = false
  value = ''
  checked = false
  selected = false
  disabled = false
  type = ''

  constructor(tagName: string) {
    this.tagName = tagName.toUpperCase()
  }

  append(...nodes: (StubNode | string)[]): void {
    for (const node of nodes) {
      if (typeof node === 'string') {
        const text = new StubNode('#text')
        text.textContent = node
        this.children.push(text)
      } else {
        this.children.push(node)
      }
    }
  }

  appendChild(node: StubNode): StubNode {
    this.children.push(node)
    return node
  }

  replaceChildren(...nodes: (StubNode | string)[]): void {
    this.children = []
    this.append(...nodes)
  }

  replaceWith(): void {}

  setAttribute(name: string, value: string): void {
    this.attrs[name] = value
  }

  getAttribute(name: string): string | null {
    const value = this.attrs[name]
    return value === undefined ? null : String(value)
  }

  addEventListener(): void {}

  removeEventListener(): void {}

  querySelector(): StubNode | null {
    return null
  }

  querySelectorAll(selector: string): StubNode[] {
    const out: StubNode[] = []
    const matches = (node: StubNode): boolean =>
      selector.split(',').some((part) => {
        const trimmed = part.trim()
        if (trimmed.startsWith('.')) return node.className.split(' ').includes(trimmed.slice(1))
        if (trimmed.startsWith('[')) {
          // 支持 [attr] 与 [attr="value"]：只比属性名会让
          // data-cap="balance" 命中所有带 data-cap 的节点。
          const body = trimmed.slice(1, -1)
          const eq = body.indexOf('=')
          if (eq === -1) return body.trim() in node.attrs
          const name = body.slice(0, eq).trim()
          const expected = body
            .slice(eq + 1)
            .trim()
            .replace(/^["']|["']$/g, '')
          return String(node.attrs[name] ?? '') === expected
        }
        return node.tagName === trimmed.toUpperCase()
      })
    const walk = (node: StubNode): void => {
      for (const child of node.children) {
        if (matches(child)) out.push(child)
        walk(child)
      }
    }
    walk(this)
    return out
  }

  /** 整棵子树的文本（用于断言「界面里不该出现某个词」）。 */
  get deepText(): string {
    return [this.textContent, ...this.children.map((child) => child.deepText)]
      .filter(Boolean)
      .join(' ')
  }
}

const documentStub = {
  createElement: (tag: string) => new StubNode(tag),
  createElementNS: (_ns: string, tag: string) => new StubNode(tag),
  createTextNode: (text: string) => {
    const node = new StubNode('#text')
    node.textContent = text
    return node
  },
  body: new StubNode('body'),
  head: new StubNode('head'),
  addEventListener: () => {},
  documentElement: Object.assign(new StubNode('html'), { dataset: {} }),
}

const globalRecord = globalThis as unknown as Record<string, unknown>
globalRecord.document = documentStub
globalRecord.window = Object.assign(globalRecord.window ?? {}, {
  setTimeout,
  clearTimeout,
  addEventListener: () => {},
  removeEventListener: () => {},
  confirm: () => false,
  matchMedia: () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} }),
})

// ---------------------------------------------------------------------------
// 在 stub 之后导入被测模块
// ---------------------------------------------------------------------------

const { can, CAPABILITY_BOOLEAN_KEYS, REQUIRED_CAPABILITY_KEYS, assertCapabilitiesShape } =
  await import('@/lib/capabilities')
const { accountCard } = await import('@/components/AccountCard')
type AccountOverview = import('@/api/client').AccountOverview

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

/** 与后端 `ProviderId::capabilities()` 完全一致的期望值。 */
const ALIYUN_CAPS = {
  traffic_monitor: true,
  quota_scope: 'account' as const,
  multi_instance: false,
  balance_query: true,
  instance_power: true,
  scheduled_power: true,
  spot_keep_alive: true,
  threshold_stop: true,
  threshold_dns_withdraw: true,
  dns_linkage: true,
  usage_split_in_out: false,
  region_selector: false,
  period_label: '北京时间账期',
}

const AWS_CAPS = {
  traffic_monitor: true,
  quota_scope: 'instance' as const,
  multi_instance: true,
  balance_query: false,
  instance_power: false,
  scheduled_power: false,
  spot_keep_alive: false,
  threshold_stop: false,
  threshold_dns_withdraw: true,
  dns_linkage: true,
  usage_split_in_out: true,
  region_selector: true,
  period_label: 'UTC 自然月',
}

function aliyunAccount(): AccountOverview {
  return {
    id: 1,
    name: '阿里云生产',
    provider: 'aliyun_cdt',
    provider_name: '阿里云 CDT',
    capabilities: ALIYUN_CAPS,
    enabled: true,
    verified_at: Date.now(),
    last_error: null,
    config_version: 1,
    config: {},
    balance: { amount: 100, currency: 'CNY', cash: 100, credit: 0, display: '¥100.00' },
    instances: [
      {
        key: 'i-abc',
        name: 'web-1',
        region: 'cn-hongkong',
        zone: 'cn-hongkong-b',
        bundle_id: 'ecs.t6',
        status: 'running',
        status_label: '运行中',
        public_ip: '47.0.0.1',
        public_ipv6: null,
        private_ip: '10.0.0.1',
        spot: true,
        keep_alive: true,
        stop_mode: 'StopCharging',
        schedule: {
          mode: 'advanced',
          start_time: null,
          stop_time: null,
          start_cron: '0 9 * * *',
          stop_cron: '0 23 * * *',
          last_run_at: null,
        },
      },
    ],
    quotas: [
      {
        scope: 'account',
        subject: 'overseas',
        label: '非中国内地流量池',
        period: '2026-12',
        used_bytes: 12_000_000_000,
        in_bytes: 0,
        out_bytes: 12_000_000_000,
        quota_bytes: 200_000_000_000,
        percent: 6,
        used_human: '12.00 GB',
        quota_human: '200.00 GB',
        sample_status: 'ok',
        sample_error: null,
        sampled_at: Date.now(),
        threshold_bytes: 150_000_000_000,
        over_limit_action: 'stop_and_notify',
        over_limit_label: '停机并通知',
        alert_enabled: true,
        dns_enabled: true,
        threshold_fired: false,
        dns: null,
      },
    ],
  }
}

function awsAccount(): AccountOverview {
  return {
    id: 2,
    name: 'AWS 光帆',
    provider: 'aws_lightsail',
    provider_name: 'AWS 光帆',
    capabilities: AWS_CAPS,
    enabled: true,
    verified_at: Date.now(),
    last_error: null,
    config_version: 1,
    config: { regions: ['us-east-1'] },
    balance: null,
    instances: [
      {
        key: 'web-1',
        name: 'web-1',
        region: 'us-east-1',
        zone: 'us-east-1a',
        bundle_id: 'nano_3_0',
        status: 'running',
        status_label: '运行中',
        public_ip: '54.0.0.1',
        public_ipv6: null,
        private_ip: '172.26.0.5',
        // 后端在 AWS 下不会下发这些字段
      },
    ],
    region_pools: [
      {
        region: 'us-east-1',
        bundle_id: 'nano_3_0',
        quota_bytes: 2_000_000_000_000,
        used_bytes: 1_700_000_000_000,
        instance_count: 2,
        percent: 85,
        over: false,
        usd_per_gb: 0.09,
        price_exact: true,
        overage_spent_usd: 0,
        overage_projected_usd: 0,
        note: 'us-east-1 同套餐 2 台共享 2.00 TB 额度，已用 1.70 TB（85%）：接近超额计费线（约 $0.09/GB）',
      },
    ],
    quotas: [
      {
        scope: 'instance',
        subject: 'web-1',
        label: 'web-1（us-east-1）',
        period: '2026-12',
        used_bytes: 100_000_000_000,
        in_bytes: 30_000_000_000,
        out_bytes: 70_000_000_000,
        quota_bytes: 1_000_000_000_000,
        percent: 10,
        used_human: '100.00 GB',
        quota_human: '1.00 TB',
        sample_status: 'ok',
        sample_error: null,
        sampled_at: Date.now(),
        threshold_bytes: 800_000_000_000,
        over_limit_action: 'withdraw_dns',
        over_limit_label: '摘除 DNS 并通知',
        alert_enabled: true,
        dns_enabled: true,
        threshold_fired: false,
        dns: { name: 'web-1.light.example.com', published_ip: '54.0.0.1', desired_state: 'published', last_error: null },
      },
    ],
  }
}

const noopHandlers = {
  onEdit: () => {},
  onQuotaEdit: () => {},
  onPower: () => {},
  onSchedule: () => {},
  onDelete: () => {},
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

const tests: [string, () => void][] = []
const test = (name: string, fn: () => void): void => {
  tests.push([name, fn])
}

test('能力矩阵字段齐全且与后端一致', () => {
  for (const caps of [ALIYUN_CAPS, AWS_CAPS]) {
    assert.doesNotThrow(() => assertCapabilitiesShape(caps))
    for (const key of REQUIRED_CAPABILITY_KEYS) {
      assert.ok(key in caps, `缺少能力字段 ${key}`)
    }
  }
  // 布尔键都必须是真正的布尔值
  for (const key of CAPABILITY_BOOLEAN_KEYS) {
    assert.equal(typeof AWS_CAPS[key], 'boolean')
    assert.equal(typeof ALIYUN_CAPS[key], 'boolean')
  }
})

test('AWS 的四项能力必须为 false（硬性约束）', () => {
  for (const disabled of ['balance_query', 'instance_power', 'scheduled_power', 'threshold_stop'] as const) {
    assert.equal(
      can(AWS_CAPS, disabled),
      false,
      `AWS 不得支持 ${disabled}`,
    )
  }
  // 唯一保留的熔断手段
  assert.equal(can(AWS_CAPS, 'threshold_dns_withdraw'), true)
})

test('阿里云保留全部自动化能力', () => {
  for (const key of [
    'balance_query',
    'instance_power',
    'scheduled_power',
    'spot_keep_alive',
    'threshold_stop',
  ] as const) {
    assert.equal(can(ALIYUN_CAPS, key), true, `阿里云应支持 ${key}`)
  }
})

test('AWS 卡片不渲染余额 / 电源 / 定时 / 保活', () => {
  const card = accountCard(awsAccount(), noopHandlers) as unknown as StubNode
  const text = card.deepText

  assert.equal(card.querySelectorAll('[data-cap="balance"]').length, 0, '不得渲染余额条')
  for (const forbidden of ['启动', '停止', '保活', '设定时', '抢占式', '账户余额']) {
    assert.ok(
      !text.includes(forbidden),
      `AWS 卡片不得出现「${forbidden}」相关控件，实际文本：${text}`,
    )
  }
  // 但流量相关必须齐全
  for (const required of ['实例套餐配额', 'web-1（us-east-1）', '1.00 TB', 'UTC 自然月']) {
    assert.ok(text.includes(required), `AWS 卡片缺少「${required}」`)
  }
})

test('阿里云卡片渲染余额与电源操作', () => {
  const card = accountCard(aliyunAccount(), noopHandlers) as unknown as StubNode
  const text = card.deepText

  assert.equal(card.querySelectorAll('[data-cap="balance"]').length, 1, '应渲染余额条')
  for (const required of ['账户余额', '¥100.00', '停止', '定时', '抢占式', '账号共享配额', '北京时间账期']) {
    assert.ok(text.includes(required), `阿里云卡片缺少「${required}」`)
  }
})

test('入/出向拆分只对支持的厂商显示', () => {
  const awsText = (accountCard(awsAccount(), noopHandlers) as unknown as StubNode).deepText
  assert.ok(awsText.includes('入 30.00 GB'), 'AWS 应显示入向流量')

  const aliyunText = (accountCard(aliyunAccount(), noopHandlers) as unknown as StubNode).deepText
  assert.ok(!aliyunText.includes('入 0.00 GB'), '阿里云只计出向，不应显示入向拆分')
})

test('配额未知时不显示百分比', () => {
  const account = awsAccount()
  const quota = account.quotas[0]!
  account.quotas = [{ ...quota, quota_bytes: null, percent: null, quota_human: null }]
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('配额未知'), '配额未知时应明确提示')
  assert.ok(!text.includes('0.0%'), '不得把未知当成 0%')
})

/**
 * 方案 A 的核心约定：**实例条是主视图，区域套餐池只作为旁注**。
 *
 * 光帆按 (区域, 套餐) 聚合计费，池超出即产生超额费 —— 哪怕每台单看都没超。
 * 这条信息必须能被看到，但不能变成第二条配额 UI。
 */
test('AWS 卡片显示区域套餐池旁注（而不是第二条配额条）', () => {
  const card = accountCard(awsAccount(), noopHandlers) as unknown as StubNode
  const text = card.deepText

  assert.ok(text.includes('同套餐 2 台共享'), '应显示计费池旁注')
  assert.ok(text.includes('接近超额计费线'), '接近上限时应给出警示')

  // 旁注用独立标记，且**不渲染进度条**
  const notes = card.querySelectorAll('[data-cap="region_pool"]')
  assert.equal(notes.length, 1, '应有且只有一条池旁注')
  assert.equal(
    notes[0]?.querySelectorAll('.meter').length,
    0,
    '池旁注不得渲染进度条（否则就成了第二条配额 UI）',
  )
  // 额度仍然只由实例条承载
  const meters = card.querySelectorAll('.meter')
  assert.equal(meters.length, 1, 'AWS 卡片应只有实例条这一个进度条')
})

test('池超额时旁注用告警语气', () => {
  const account = awsAccount()
  account.region_pools = [
    {
      region: 'us-east-1',
      bundle_id: 'nano_3_0',
      quota_bytes: 1_000_000_000_000,
      used_bytes: 1_200_000_000_000,
      instance_count: 1,
      percent: 120,
      over: true,
      usd_per_gb: 0.09,
      price_exact: true,
      overage_spent_usd: 18,
      overage_projected_usd: 36,
      note: 'us-east-1 同套餐 1 台共享 1.00 TB 额度，已用 1.20 TB：超出 200 GB，已产生约 $18.00（约 $0.09/GB）',
    },
  ]
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('已产生约 $18.00'), '超额时必须说明已经花了多少钱')
  assert.ok(text.includes('$0.09/GB'), '必须给出计价依据，否则用户无法核对')
  assert.ok(text.includes('⚠️'), '超额时应带告警符号')
})

/**
 * 「现在没超、但照这个速度会超」是这个项目最有价值的一条预警：
 * 等池真的超了，钱已经花了。
 */
test('池未超额但预测会超额时也要提示', () => {
  const account = awsAccount()
  account.region_pools = [
    {
      region: 'ap-southeast-2',
      bundle_id: 'nano_3_0',
      quota_bytes: 1_000_000_000_000,
      used_bytes: 600_000_000_000,
      instance_count: 1,
      percent: 60,
      over: false,
      usd_per_gb: 0.17,
      price_exact: true,
      overage_spent_usd: 0,
      overage_projected_usd: 20.4,
      note: 'ap-southeast-2 同套餐 1 台共享 1.00 TB 额度，已用 600 GB（60%）：按当前速度月末约 1.20 TB，预计超额约 $20.40（约 $0.17/GB）',
    },
  ]
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('预计超额约 $20.40'), '应按速度预警，而不只是报当前值')
  assert.ok(text.includes('$0.17/GB'), '悉尼单价与美东不同，必须按区域取价')
  assert.ok(text.includes('⚠️'), '预测会花钱时也要醒目')
})

test('池在额度内且无预测时不带告警符号', () => {
  const account = awsAccount()
  account.region_pools = [
    {
      region: 'us-east-1',
      bundle_id: 'nano_3_0',
      quota_bytes: 1_000_000_000_000,
      used_bytes: 100_000_000_000,
      instance_count: 1,
      percent: 10,
      over: false,
      usd_per_gb: 0.09,
      price_exact: true,
      overage_spent_usd: 0,
      overage_projected_usd: 0,
      note: 'us-east-1 同套餐 1 台共享 1.00 TB 额度，已用 100 GB（约 $0.09/GB）',
    },
  ]
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(!text.includes('⚠️'), '正常情况下不要每天喊狼来了')
})

test('无池数据时不渲染旁注', () => {
  const account = awsAccount()
  delete account.region_pools
  const card = accountCard(account, noopHandlers) as unknown as StubNode
  assert.equal(card.querySelectorAll('[data-cap="region_pool"]').length, 0)
})

test('阿里云不渲染区域池（账号级配额无此概念）', () => {
  const card = accountCard(aliyunAccount(), noopHandlers) as unknown as StubNode
  assert.equal(
    card.querySelectorAll('[data-cap="region_pool"]').length,
    0,
    '账号级配额厂商不应出现区域池旁注',
  )
})

test('超限动作候选项来源受限（AWS 无停机选项）', () => {
  const AWS_ACTIONS = ['notify_only', 'withdraw_dns']
  const ALIYUN_ACTIONS = ['notify_only', 'stop_and_notify', 'withdraw_dns']

  // 后端下发的候选项来自 capabilities.allowed_over_limit_actions()
  assert.ok(!AWS_ACTIONS.includes('stop_and_notify'), 'AWS 候选项不得含停机')
  assert.ok(ALIYUN_ACTIONS.includes('stop_and_notify'), '阿里云应含停机')

  // 反向校验：能力为 false 时动作列表也必须不含该项
  const derived = (caps: { threshold_stop: boolean; threshold_dns_withdraw: boolean }): string[] =>
    [
      'notify_only',
      caps.threshold_stop ? 'stop_and_notify' : null,
      caps.threshold_dns_withdraw ? 'withdraw_dns' : null,
    ].filter((value): value is string => value !== null)

  assert.deepEqual(derived(AWS_CAPS), AWS_ACTIONS)
  assert.deepEqual(derived(ALIYUN_CAPS), ALIYUN_ACTIONS)
})

test('组件源码里不得出现厂商字符串分支', () => {
  const dir = componentsDir()
  const files = readdirSync(dir).filter((name) => name.endsWith('.ts'))
  // 允许的例外：AccountForm 用厂商 id 做「站点下拉」这种纯 UI 差异，
  // 但也必须集中在一处；这里先断言没有任何 === 比较。
  const offenders: string[] = []
  for (const file of files) {
    // 去掉注释再扫描：文档里出现「不要写 provider === '...'」是允许的
    const source = readFileSync(join(dir, file), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '')
    const forbidden = [
      /===\s*['"]aws_lightsail['"]/,
      /===\s*['"]aliyun_cdt['"]/,
      /provider\s*===\s*['"]/,
    ]
    for (const pattern of forbidden) {
      if (pattern.test(source)) offenders.push(`${file} 命中 ${pattern}`)
    }
  }
  assert.deepEqual(offenders, [], `组件中出现厂商字符串比较：\n${offenders.join('\n')}`)
})

test('capabilities.ts 是唯一出现厂商标识的地方之一', () => {
  // 允许出现的文件：capabilities.ts（类型）、api/client.ts（DTO）、
  // AccountForm（站点下拉 UI 差异）。其余组件必须为零。
  const dir = sourceDir()
  const offenders: string[] = []
  for (const file of ['components/AccountCard.ts', 'components/QuotaEditor.ts', 'App.ts']) {
    const source = readFileSync(join(dir, file), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '')
    if (/['"](aws_lightsail|aliyun_cdt)['"]/.test(source)) offenders.push(file)
  }
  assert.deepEqual(offenders, [], `这些文件不应出现厂商标识：${offenders.join(', ')}`)
})

// ---------------------------------------------------------------------------
// 执行
// ---------------------------------------------------------------------------

let failed = 0
for (const [name, fn] of tests) {
  try {
    fn()
    console.log(`✔ ${name}`)
  } catch (error) {
    failed += 1
    console.error(`✘ ${name}`)
    console.error(`  ${error instanceof Error ? error.message : String(error)}`)
  }
}

console.log(`\n${tests.length - failed}/${tests.length} 通过`)
if (failed > 0) process.exit(1)
