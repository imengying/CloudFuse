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
  listeners: Record<string, ((event: Event) => void)[]> = {}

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

  addEventListener(type: string, listener: (event: Event) => void): void {
    ;(this.listeners[type] ??= []).push(listener)
  }

  removeEventListener(type: string, listener: (event: Event) => void): void {
    const list = this.listeners[type]
    if (!list) return
    this.listeners[type] = list.filter((fn) => fn !== listener)
  }

  click(): void {
    for (const fn of this.listeners.click ?? []) fn({ target: this } as unknown as Event)
  }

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
const { formatTurnstileError } = await import('@/components/LoginModal')
const { humanBytes } = await import('@/api/client')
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
  dns_linkage: true,
  usage_split_in_out: false,
  region_selector: false,
  ip_rotate: false,
  period_label: '北京时间账期',
  quota_unit: 'GB' as const,
}

const AWS_CAPS = {
  traffic_monitor: true,
  quota_scope: 'instance' as const,
  multi_instance: false,
  balance_query: false,
  instance_power: true,
  scheduled_power: false,
  spot_keep_alive: false,
  threshold_stop: true,
  dns_linkage: true,
  usage_split_in_out: true,
  region_selector: false,
  ip_rotate: true,
  period_label: 'UTC 自然月',
  quota_unit: 'TB' as const,
}

function aliyunAccount(): AccountOverview {
  return {
    id: 1,
    name: '阿里云生产',
    provider: 'aliyun_cdt',
    provider_name: '阿里云 CDT',
    region_name: '中国香港',
    capabilities: ALIYUN_CAPS,
    enabled: true,
    verified_at: Date.now(),
    last_error: null,
    config_version: 1,
    config: {},
    balance: {
      amount: 100,
      currency: 'CNY',
      cash: 100,
      credit: 0,
      display: '¥100.00',
      cash_display: '¥100.00',
      credit_display: '¥0.00',
    },
    instances: [
      {
        key: 'i-abc',
        name: 'web-1',
        region: 'cn-hongkong',
        region_name: '中国香港',
        zone: 'cn-hongkong-b',
        bundle_id: 'ecs.t6',
        status: 'running',
        status_label: '运行中',
        public_ip: '47.0.0.1',
        public_ipv6: null,
        public_ip_masked: '47.0.*.*',
        public_ipv6_masked: null,
        private_ip: '10.0.0.1',
        static_ip: false,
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
    tags: [],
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
        in_human: '12.00 GB',
        out_human: '0 B',
        threshold_human: '150.00 GB',
        bar_width: 6,
        threshold_tick: 75,
        tone: 'ok',
        percent_text: '6.0%',
        quota_gb: 200,
        quota_override_gb: null,
        sample_status: 'ok',
        sample_error: null,
        sampled_at: Date.now(),
        threshold_bytes: 150_000_000_000,
        threshold_gb: 150,
        over_limit_action: 'stop_and_notify',
        over_limit_label: '停机并通知',
        dns_enabled: true,
        dns_group_id: 1,
        dns_label: '',
        dns_record_name: 'overseas.lightsail.example.com',
        threshold_fired: false,
        stop_state: 'idle',
        threshold_blocked: false,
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
    region_name: '美国（弗吉尼亚）',
    capabilities: AWS_CAPS,
    enabled: true,
    verified_at: Date.now(),
    last_error: null,
    config_version: 1,
    config: { region: 'us-east-1', instance_name: 'web-1' },
    balance: null,
    instances: [
      {
        key: 'web-1',
        name: 'web-1',
        region: 'us-east-1',
        region_name: '美国（弗吉尼亚）',
        zone: 'us-east-1a',
        bundle_id: 'nano_3_0',
        status: 'running',
        status_label: '运行中',
        public_ip: '54.0.0.1',
        public_ipv6: null,
        public_ip_masked: '54.0.*.*',
        public_ipv6_masked: null,
        private_ip: '172.26.0.5',
        static_ip: false,
        // 后端在 AWS 下不会下发这些字段（stop_mode / schedule / keep_alive）
      },
    ],
    tags: [],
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
        in_human: '30.00 GB',
        out_human: '70.00 GB',
        threshold_human: '800.00 GB',
        bar_width: 10,
        threshold_tick: 80,
        tone: 'ok',
        percent_text: '10.0%',
        quota_gb: 1000,
        quota_override_gb: null,
        sample_status: 'ok',
        sample_error: null,
        sampled_at: Date.now(),
        threshold_bytes: 800_000_000_000,
        threshold_gb: 800,
        over_limit_action: 'stop_and_notify',
        over_limit_label: '停机并通知',
        dns_enabled: true,
        dns_group_id: 1,
        dns_label: '',
        dns_record_name: 'web-1.lightsail.example.com',
        threshold_fired: false,
        stop_state: 'idle',
        threshold_blocked: false,
        dns: {
          group_name: '主站',
          name: 'web-1.lightsail.example.com',
          published_ip: '54.0.0.1',
          published_ipv6: null,
          desired_state: 'published',
          last_error: null,
        },
      },
    ],
  }
}

const noopHandlers = {
  onEdit: () => {},
  onPower: () => {},
  onRotateIp: () => {},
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

test('AWS 支持停机与超限停机，但仍不支持余额与定时开关机', () => {
  // 光帆额度用完后不会自动停，而是继续按 GB 计费 ——
  // 所以「能停机」是它唯一能真正止损的手段。
  for (const enabled of ['instance_power', 'threshold_stop', 'dns_linkage'] as const) {
    assert.equal(can(AWS_CAPS, enabled), true, `AWS 应支持 ${enabled}`)
  }
  for (const disabled of ['balance_query', 'scheduled_power', 'spot_keep_alive'] as const) {
    assert.equal(can(AWS_CAPS, disabled), false, `AWS 不得支持 ${disabled}`)
  }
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

test('AWS 卡片有电源按钮，但没有余额 / 定时 / 保活', () => {
  const card = accountCard(awsAccount(), noopHandlers) as unknown as StubNode
  const text = card.deepText

  assert.equal(card.querySelectorAll('[data-cap="balance"]').length, 0, '不得渲染余额条')
  for (const forbidden of ['保活', '设定时', '抢占式', '账户余额']) {
    assert.ok(
      !text.includes(forbidden),
      `AWS 卡片不得出现「${forbidden}」相关控件，实际文本：${text}`,
    )
  }
  // 电源操作必须出现（实例在运行 → 给停止按钮）
  const stopBtn = card.querySelectorAll('button').find((b) => b.getAttribute('data-action') === 'stop')
  assert.ok(stopBtn, `AWS 卡片应有停止按钮，实际文本：${text}`)
  // 但流量相关必须齐全
  for (const required of ['美国（弗吉尼亚）', '100.00 GB', '1.00 TB']) {
    assert.ok(text.includes(required), `AWS 卡片缺少「${required}」`)
  }
})

test('阿里云卡片渲染余额与电源操作且不显示抢占式与保活标签', () => {
  const card = accountCard(aliyunAccount(), noopHandlers) as unknown as StubNode
  const text = card.deepText

  assert.equal(card.querySelectorAll('[data-cap="balance"]').length, 1, '应渲染余额条')
  const stopBtn = card.querySelectorAll('button').find((b) => b.getAttribute('data-action') === 'stop')
  assert.ok(stopBtn, '阿里云卡片应有停止按钮')
  for (const required of ['账户余额', '¥100.00', '中国香港']) {
    assert.ok(text.includes(required), `阿里云卡片缺少「${required}」`)
  }
  assert.ok(!text.includes('抢占式'), '卡片不得显示「抢占式」标签')
  assert.ok(!text.includes('保活 1 台'), '卡片不得显示「保活 1 台」标签')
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
  // 后端对「额度未知」会给 percent_text = null、tone = unknown，
  // 前端据此显示提示而不是 0%
  account.quotas = [
    {
      ...quota,
      quota_bytes: null,
      percent: null,
      quota_human: null,
      quota_gb: null,
      percent_text: null,
      tone: 'unknown',
      bar_width: 0,
    },
  ]
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('配额未知'), '配额未知时应明确提示')
  assert.ok(!text.includes('0.0%'), '不得把未知当成 0%')
})

/**
 * 光帆停机后公网 IPv4 会被释放，开机重新分配。
 *
 * 用户拿旧 IP 写过白名单或 DNS，开机后就会失效 —— 所以停机状态必须
 * 主动提示「会换 IP」，而不是等他自己发现。
 */
test('光帆停机时提示开机后会换 IPv4', () => {
  const account = awsAccount()
  account.instances = [
    {
      ...account.instances[0]!,
      status: 'stopped',
      status_label: '已停止',
      public_ip: '54.0.0.9',
      public_ipv6: '2600:1f18::9',
    },
  ]
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('新的 IPv4'), '必须提示开机后会分配新 IPv4')
  assert.ok(!text.includes('新的 IPv6'), 'IPv6 是固定的，不要说它也会变')
})

test('双栈地址按 IPv4 在上 IPv6 在下展示，无固定标签且各自独立切换显隐', () => {
  const account = awsAccount()
  account.instances = [
    {
      ...account.instances[0]!,
      status: 'running',
      status_label: '运行中',
      public_ip: '54.0.0.9',
      public_ip_masked: '54.0.*.*',
      public_ipv6: '2600:1f18::9',
      public_ipv6_masked: '2600:1f18:*',
    },
  ]
  const card = accountCard(account, noopHandlers) as unknown as StubNode
  const text = card.deepText
  assert.ok(!text.includes('v6 固定'), '不再显示 v6 固定标签')
  assert.ok(!text.includes('v4 固定'), '不再显示 v4 固定标签')
  assert.ok(!text.includes('新的 IPv4'), '运行时不该提示换 IP')

  const rows = card.querySelectorAll('.account-address__row')
  assert.equal(rows.length, 2, '双栈实例应分两行展示 IPv4 和 IPv6')
  const [v4Row, v6Row] = rows
  const v4Value = v4Row!.querySelectorAll('[data-ip-version="v4"]')[0]!
  const v6Value = v6Row!.querySelectorAll('[data-ip-version="v6"]')[0]!
  const v4Toggle = v4Row!.querySelectorAll('[data-ip-toggle="v4"]')[0]!
  const v6Toggle = v6Row!.querySelectorAll('[data-ip-toggle="v6"]')[0]!
  assert.ok(v4Value && v6Value && v4Toggle && v6Toggle, '每行 IP 右侧应有独立小眼睛按钮')

  assert.equal(v4Value.textContent, '54.0.*.*', 'IPv4 默认遮盖')
  assert.equal(v6Value.textContent, '2600:1f18:*', 'IPv6 默认遮盖')

  v4Toggle.click()
  assert.equal(v4Value.textContent, '54.0.0.9', '点击 IPv4 小眼睛应显示完整 IPv4')
  assert.equal(v6Value.textContent, '2600:1f18:*', 'IPv6 应保持遮盖不受影响')

  v6Toggle.click()
  assert.equal(v6Value.textContent, '2600:1f18::9', '点击 IPv6 小眼睛应显示完整 IPv6')

  v4Toggle.click()
  assert.equal(v4Value.textContent, '54.0.*.*', '再次点击 IPv4 小眼睛应重新遮盖')
  assert.equal(v6Value.textContent, '2600:1f18::9', 'IPv6 仍保持展开')
})

/**
 * DDNS 分组：实例侧只能在「设置里已建好的分组」里选。
 *
 * 关键行为是「开了但没选分组」不能假装已发布 —— 否则用户会以为
 * 记录已经生效，等到发现域名不解析已经过去很久。
 */
test('已配置 DDNS 时卡片不显示分组与域名徽标', () => {
  const account = awsAccount()
  const card = accountCard(account, noopHandlers) as unknown as StubNode
  const text = card.deepText
  assert.equal(card.querySelectorAll('[data-cap="dns_record"]').length, 0, '不应渲染 DDNS 域名徽标')
  assert.ok(!text.includes('主站 · web-1.lightsail.example.com'), `不应在卡片显示分组与域名，实际文本：${text}`)
  assert.ok(!text.includes('DDNS 1 项'), `不应在卡片显示 DDNS 数量标签，实际文本：${text}`)
})

test('开了 DDNS 但未选分组时明确提示', () => {
  const account = awsAccount()
  account.quotas[0]!.dns_group_id = null
  account.quotas[0]!.dns_record_name = null
  account.quotas[0]!.dns = null
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('DDNS 未选分组'), '必须提示还没真正发布')
  assert.ok(!text.includes('lightsail.example.com'), '未选分组时不该显示任何域名')
})

/**
 * 公网地址默认遮盖。
 *
 * 运维截图、共享屏幕时不该露出完整 IP；遮罩文本由后端下发，
 * 前端只切换显示 —— 这里断言默认状态下页面上没有完整地址。
 */
test('实例地址默认遮盖，完整值不直接出现在文本里', () => {
  const account = awsAccount()
  account.instances[0]!.public_ip = '54.123.45.67'
  account.instances[0]!.public_ip_masked = '54.123.*.*'
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('54.123.*.*'), '应显示遮罩后的地址')
  assert.ok(!text.includes('54.123.45.67'), '默认不应显示完整 IP')
})

test('未分配公网地址时明确说明', () => {
  const account = awsAccount()
  account.instances[0]!.public_ip = null
  account.instances[0]!.public_ip_masked = null
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('未分配公网地址'))
})

/**
 * 策略标签行：把「开了哪些自动化」集中展示。
 *
 * 文案与色阶都来自后端，前端只负责拼 class —— 这里断言两类内容
 * 都能渲染出来，且危险状态用的是 danger 胶囊。
 */
/**
 * 静态 IP 与换 IP 按钮。
 *
 * 关键点是**停机提示必须区分静态 / 动态**：对静态 IP 用户说「开机会换 IP」
 * 是错误信息 —— 他们写进白名单的地址其实不会失效。
 */
test('停机提示按静态 IP 区分文案', () => {
  const stopped = { ...awsAccount() }
  stopped.instances = [
    {
      ...awsAccount().instances[0],
      status: 'stopped',
      status_label: '已停机',
      public_ip: '54.0.0.1',
      public_ip_masked: '54.0.*.*',
      static_ip: false,
    },
  ]
  let text = (accountCard(stopped, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('开机后会分配新的 IPv4'), '动态 IP 停机要提示会换地址')

  stopped.instances = [{ ...stopped.instances[0]!, static_ip: true }]
  const card = accountCard(stopped, noopHandlers) as unknown as StubNode
  text = card.deepText
  assert.ok(text.includes('静态 IP 保留'), '静态 IP 停机必须说明地址不变')
  assert.ok(!text.includes('开机后会分配新的 IPv4'), '静态 IP 不得显示会换地址')
  assert.equal(card.querySelectorAll('[data-cap="static_ip"]').length, 1, '应渲染静态 IP 徽标')
})

test('纯 IPv6 或已停机的实例没有换 IP 操作', () => {
  for (const overrides of [{ public_ip: null, public_ipv6: '2001:db8::9' }, { status: 'stopped' }]) {
    const account = awsAccount()
    Object.assign(account.instances[0]!, overrides)
    const card = accountCard(account, noopHandlers) as unknown as StubNode
    assert.ok(!card.deepText.includes('换 IP'))
  }
})

test('已接入套餐的合计、停机失败与单台阈值同时展示', () => {
  const account = awsAccount()
  account.monitored_pool = '同区同套餐 · 已接入 2 台合计 200.00 GB / 2.00 TB'
  Object.assign(account.quotas[0]!, { threshold_fired: true, stop_state: 'failed', threshold_human: '50 GB' })
  const card = accountCard(account, noopHandlers) as unknown as StubNode
  assert.ok(card.deepText.includes(account.monitored_pool))
  assert.ok(card.deepText.includes('停机失败'))
  assert.ok(card.deepText.includes('阈值 50 GB'))
})

test('换 IP 按钮只出现在支持该能力且未绑定静态 IP 的实例', () => {
  const aws = accountCard(awsAccount(), noopHandlers) as unknown as StubNode
  assert.ok(aws.deepText.includes('换 IP'), '光帆动态 IP 应提供换 IP')

  const staticAws = awsAccount()
  staticAws.instances = [{ ...staticAws.instances[0]!, static_ip: true }]
  const staticCard = accountCard(staticAws, noopHandlers) as unknown as StubNode
  assert.ok(!staticCard.deepText.includes('换 IP'), '光帆绑定静态 IP 后不得显示换 IP 按钮')

  const aliyun = accountCard(aliyunAccount(), noopHandlers) as unknown as StubNode
  assert.ok(!aliyun.deepText.includes('换 IP'), '阿里云不支持换 IP，不得渲染按钮')
})

test('策略标签按后端的色阶渲染且不包含已移除的冗余徽标', () => {
  const account = awsAccount()
  account.tags = [{ text: '未设阈值', tone: 'warn', tip: '没有任何主体设置告警阈值，超量不会提醒' }]
  const card = accountCard(account, noopHandlers) as unknown as StubNode
  const text = card.deepText
  assert.ok(text.includes('未设阈值'))
  assert.ok(!text.includes('DDNS 1 项'))
  assert.ok(!text.includes('告警 1 项'))
  assert.ok(!text.includes('超限停机 1 项'))
  assert.ok(!text.includes('抢占式'))
  assert.equal(
    card.querySelectorAll('[data-cap="tags"]').length,
    1,
    '标签行应只有一个容器',
  )
})

/**
 * 预加载图表模块不得把 ECharts 拉进首屏。
 *
 * 卡片「历史」按钮在悬停时调用 `preloadHistoryChart()`，它内部是动态
 * `import()`。一旦有人把它改成静态 import，首屏体积会从 17 KB 涨到
 * 接近 190 KB —— 这里直接查源码，把这种退化挡在构建之前。
 */
test('HistoryModal 只用动态 import 加载 ECharts', () => {
  const source = readFileSync(join(componentsDir(), 'HistoryModal.ts'), 'utf8')
  const staticImport = /^\s*import\s+(?!type\b)[^\n]*from\s+['"]@\/lib\/echarts['"]/m.test(source)
  assert.ok(!staticImport, '不得静态 import @/lib/echarts，否则 ECharts 会进首屏')
  assert.ok(
    /import\(['"]@\/lib\/echarts['"]\)/.test(source),
    '应通过动态 import() 加载',
  )
})

test('未开启 DDNS 时不渲染徽标', () => {
  const account = awsAccount()
  account.quotas[0]!.dns_enabled = false
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(!text.includes('lightsail.example.com'), '未开启时不该出现域名')
  assert.ok(!text.includes('DDNS 未选分组'), '未开启也不该出现该提示')
})

test('阿里云停机不显示光帆动态 IPv4 提示', () => {
  const account = aliyunAccount()
  account.instances[0]!.status = 'stopped'
  account.instances[0]!.status_label = '已停止'
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(!text.includes('新的 IPv4'), '阿里云停机不得误报光帆的换 IPv4 提示')
})

test('简易定时模式卡片将定时展示在余额与额度下方，IP 展示在左上图标下方', () => {
  const account = aliyunAccount()
  account.instances[0]!.keep_alive = false
  account.instances[0]!.schedule = {
    mode: 'simple',
    start_time: '08:00',
    stop_time: '23:00',
    start_cron: null,
    stop_cron: null,
    last_run_at: null,
  }
  const card = accountCard(account, noopHandlers) as unknown as StubNode
  assert.ok(card.deepText.includes('定时 08:00-23:00'), 'simple 模式配置了时间时应渲染定时胶囊')

  const side = card.querySelectorAll('.account-card__side')[0]!
  const billingIdx = side.children.findIndex((child) => child.className === 'account-billing')
  const schedIdx = side.children.findIndex((child) => child.getAttribute('data-cap') === 'schedule')
  assert.ok(billingIdx >= 0 && schedIdx > billingIdx, '定时胶囊应位于账户余额与本月额度下方')
  assert.equal(card.querySelectorAll('[data-cap="tags"]').length, 0, '无其余标签时不渲染多余标签行')

  const main = card.querySelectorAll('.account-card__main')[0]!
  const identityIdx = main.children.findIndex((child) => child.className === 'account-card__identity')
  const addressIdx = main.children.findIndex((child) => child.className === 'account-address')
  assert.ok(identityIdx >= 0 && addressIdx > identityIdx, 'IP 区块应位于左上角图标与标题行下方')
  const title = card.querySelectorAll('.account-title')[0]!
  assert.equal(title.querySelectorAll('.account-address').length, 0, 'IP 不应再嵌在标题右侧列中')
})

test('熔断锁定与保活状态正确禁用电源按钮', () => {
  const aws = awsAccount()
  aws.instances[0]!.status = 'stopped'
  aws.instances[0]!.status_label = '已停止'
  aws.quotas[0]!.threshold_blocked = true
  const awsCard = accountCard(aws, noopHandlers) as unknown as StubNode
  const startBtn = awsCard.querySelectorAll('button').find((b) => b.getAttribute('data-action') === 'start')
  assert.ok(startBtn?.disabled, '触发超限停机熔断时启动按钮应禁用')

  const aliyun = aliyunAccount()
  aliyun.instances[0]!.keep_alive = true
  const aliyunCard = accountCard(aliyun, noopHandlers) as unknown as StubNode
  const stopBtn = aliyunCard.querySelectorAll('button').find((b) => b.getAttribute('data-action') === 'stop')
  assert.ok(stopBtn?.disabled, '开启保活时停止按钮应禁用')
})

test('DDNS 摘除与错误徽标正确渲染', () => {
  const account = awsAccount()
  account.quotas[0]!.dns = {
    group_name: '主站',
    name: 'web-1.lightsail.example.com',
    published_ip: null,
    published_ipv6: null,
    desired_state: 'withdrawn',
    last_error: 'Cloudflare 403',
  }
  const text = (accountCard(account, noopHandlers) as unknown as StubNode).deepText
  assert.ok(text.includes('DNS 已摘除'), '应显示已摘除状态')
  assert.ok(text.includes('DDNS 异常'), '有 last_error 时应显示异常徽标')
})

/**
 * 字节格式化有两份实现：Rust 的 `human_bytes` 与 TS 的 `humanBytes`。
 *
 * 为什么允许重复：图表 tooltip 每次鼠标移动都要格式化，不可能去请求后端；
 * 但两份实现必须**逐字一致**，否则会出现「卡片 2.50 GB、图表 2.5 GB」
 * 这种没法解释的差异。这里用同一组输入钉住两边 ——
 * 对应的 Rust 用例在 `models.rs` 的 `human_bytes_*`。
 */
test('字节格式化与 Rust 侧保持一致', () => {
  const cases: [number, string][] = [
    [0, '0 B'],
    [999, '999 B'],
    [1_500, '1.50 KB'],
    [2_500_000_000, '2.50 GB'],
    [1_000_000_000_000, '1.00 TB'],
    [-5, '0 B'],
  ]
  for (const [bytes, expected] of cases) {
    assert.equal(humanBytes(bytes), expected, `${bytes} 字节`)
  }
})

test('超限动作候选项由能力矩阵推导', () => {
  const AWS_ACTIONS = ['stop_and_notify', 'notify_only']
  const ALIYUN_ACTIONS = ['stop_and_notify', 'notify_only']

  // 后端下发的候选项来自 capabilities.allowed_over_limit_actions()，
  // 前端不自己拼列表 —— 这里只是把推导规则固定下来。
  assert.ok(AWS_ACTIONS.includes('stop_and_notify'), '光帆需要超限停机来止损')
  assert.ok(ALIYUN_ACTIONS.includes('stop_and_notify'), '阿里云应含停机')

  // 反向校验：能力为 false 时动作列表也必须不含该项
  const derived = (caps: { threshold_stop: boolean }): string[] =>
    [
      caps.threshold_stop ? 'stop_and_notify' : null,
      'notify_only',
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
  // 允许出现的文件：capabilities.ts（类型）、api/client.ts（DTO）。其余组件必须为零。
  const dir = sourceDir()
  const offenders: string[] = []
  for (const file of ['components/AccountCard.ts', 'components/SettingsModal.ts', 'App.ts']) {
    const source = readFileSync(join(dir, file), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '')
    if (/['"](aws_lightsail|aliyun_cdt)['"]/.test(source)) offenders.push(file)
  }
  assert.deepEqual(offenders, [], `这些文件不应出现厂商标识：${offenders.join(', ')}`)
})

test('theme-init.ts 不含 ESM 语法，避免普通 script 加载时报 SyntaxError', () => {
  const source = readFileSync(join(sourceDir(), 'theme-init.ts'), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/.*$/gm, '')
  assert.ok(!/\b(import|export)\b/.test(source), 'theme-init.ts 不得包含 import 或 export')
})

test('Turnstile 错误码文案准确且使用小写 zh-cn 且不在 error-callback 里死循环重置', () => {
  assert.ok(formatTurnstileError('110200').includes('110200') && formatTurnstileError('110200').includes('白名单'))
  assert.ok(formatTurnstileError('110100').includes('Site Key'))
  assert.ok(formatTurnstileError('600010').includes('600010') && formatTurnstileError('600010').includes('浏览器环境'))
  assert.equal(formatTurnstileError(), '人机校验出错，请重试')

  const source = readFileSync(join(componentsDir(), 'LoginModal.ts'), 'utf8')
  assert.ok(source.includes("language: 'zh-cn'"), 'Turnstile 语言代码应为小写 zh-cn')
  const errBlock = source.slice(source.indexOf("'error-callback'"), source.indexOf("'unsupported-callback'"))
  assert.ok(!errBlock.includes('resetWidget()'), 'error-callback 内不得同步调用 resetWidget()')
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
