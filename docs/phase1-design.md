# CloudFuse 阶段一设计评审

> 目标：在 Cloudflare Workers + D1 上，用 Rust/Wasm 后端 + 无框架原生 TS 前端，
> 统一监控「账号级共享配额」（阿里云 CDT）与「实例级套餐配额」（AWS Lightsail），
> 并在**能力矩阵**约束下只暴露每家云真正支持的操作。
>
> 参考实现：`/home/Code/CDT-Monitor`（下文简称 CDT）。本设计复用其已验证的
> 基础设施骨架（worker-build 构建、D1 访问层、无状态会话、Job 执行器、
> 通知通道、Cloudflare DNS、体积检查），但**重新设计表结构与 Provider 层**。

---

## 0. 与参考实现的关键差异（先看这张表）

| 维度 | CDT-Monitor | CloudFuse | 原因 |
| --- | --- | --- | --- |
| 账号模型 | 一个账号 = 一个地域 = 一台 ECS，字段平铺在 `accounts` | `accounts` 只存凭据/身份/配置；`instances` 存实例（0..N） | AWS 光帆一个区域多实例，必须实例化 |
| 配额模型 | 隐含账号级，靠 `region_id` 推额度池 | 显式 `scope ∈ {account, instance}` + `subject` | 两种配额粒度同一套表 |
| 凭据加密 | XChaCha20Poly1305 | **AES-256-GCM**（12B nonce + 16B tag），AAD 绑定 provider/purpose | 需求指定 |
| 快照表 | `account_snapshots` 一张宽表（余额+流量+实例 JSON+阈值状态） | 拆成 `usage_current`（测量）/ `quota_rules`（配置）/ `event_logs`（审计+去重） | 避免「定时任务 upsert 覆盖用户刚保存的阈值」这类历史 bug |
| 定时开关机 | 字段在 `accounts` | 字段在 `instances`，且受 `capabilities.scheduled_power` 门控 | 实例才是操作对象；AWS 不支持 |
| 迁移 | `init_001..007` 增量 | **单一 `0001_init.sql`** | 全新项目，无需增量包袱 |
| 前端 | 阿里云专用文案与表单 | Provider 目录 + 能力驱动的表单/卡片 | 禁止把不支持的功能渲染给 AWS |

---

## 1. 目录结构规划

```
CloudFuse/
├─ Cargo.toml                     # edition 2024, crate-type=cdylib, release: opt-level=z+lto
├─ rust-toolchain.toml            # stable, wasm32-unknown-unknown, clippy+rustfmt
├─ wrangler.toml                  # D1 + ASSETS + Cron + Queues + observability
├─ package.json                   # bun scripts（build/dev/test/check 与 CDT 对齐）
├─ tsconfig.json                  # tools/tests 严格模式
├─ .node-version / .dev.vars.example / .gitignore
├─ migrations/
│  └─ 0001_init.sql               # 唯一初始结构（见 §2）
├─ scripts/
│  ├─ build-ci.sh                 # 类型检查 → cargo test/clippy → 前端 → wasm → 集成测试 → 体积
│  ├─ build-worker.sh             # worker-build --release --locked
│  ├─ install-worker-build.sh     # 固定版本 worker-build（沿用 CDT）
│  ├─ check-bundle.ts             # 包体积闸门（见 §7.4）
│  ├─ check-config.ts             # wrangler/Cargo/package 一致性自检
│  └─ deploy.ts                   # d1 create → migrations apply → deploy
├─ src/
│  ├─ lib.rs                      # 路由分发 / 登录 / Turnstile / 事件入口（fetch|scheduled|queue）
│  ├─ http.rs                     # 请求体限流解析、query 工具、同源校验
│  ├─ crypto.rs                   # AES-256-GCM 信封 + HMAC-SHA256 会话 Token + 常量时间比较
│  ├─ device.rs                   # UA/IP 归一、Sec-Fetch-Site 校验
│  ├─ logging.rs                  # log_error!/log_info! 宏，级别来自 D1 settings
│  ├─ runtime.rs                  # timeout / join2 / fetch_text（超时即 abort）
│  ├─ models.rs                   # DTO 与枚举、单位换算、时区、账期展示
│  ├─ db.rs                       # 全部 D1 语句（按表分节），参数化查询
│  ├─ provider/
│  │  ├─ mod.rs                   # ProviderId / Capabilities / Provider trait / ProviderClient 枚举 + 能力闸门
│  │  ├─ aliyun.rs                # RPC V1 签名、CDT、ECS、BSS（移植 CDT）
│  │  ├─ lightsail.rs             # SigV4、GetInstances、GetInstanceMetricData
│  │  └─ quota.rs                 # 配额推导（CDT 池 / Lightsail bundle）、账期计算
│  ├─ collector.rs                # 统一采集：discover → read_usage → 幂等落库
│  ├─ scheduler/
│  │  ├─ mod.rs                   # Cron 编排 + 能力门控 + 日报 + 清理
│  │  ├─ schedule.rs              # 定时开关机（仅 aliyun_cdt）
│  │  ├─ threshold.rs             # 阈值判定 + 动作（stop / withdraw_dns / notify）
│  │  └─ dns.rs                   # DNS 期望状态收敛
│  ├─ notifier.rs                 # Telegram / Bark（移植 CDT，含转义与失败归类）
│  ├─ dns.rs                      # Cloudflare API：查/建/改/删 A 记录（TTL 300, 仅 DNS）
│  ├─ jobs.rs                     # Job 状态机（pending→running→success/failed）
│  └─ tasks.rs                    # Queues 消息：Job / Cron / Refresh / Maintenance
├─ tests/
│  ├─ worker.ts                   # Miniflare 端到端：D1 真表 + 全量拦截出站请求
│  ├─ fixtures/lightsail/*.json   # GetInstances / GetInstanceMetricData 真实形状
│  ├─ budget-worker.ts            # 子请求预算包装
│  └─ types.ts / worker-module.d.ts
├─ web/
│  ├─ index.html / vite.config.ts / tsconfig.json / package.json
│  └─ src/
│     ├─ main.ts / App.ts
│     ├─ api/client.ts            # DTO + 202 Job 轮询 + ApiError
│     ├─ lib/  dom.ts icons.ts store.ts actions.ts logs.ts echarts.ts theme.ts
│     ├─ lib/capabilities.ts      # ★ 唯一允许出现 provider 分支的地方
│     ├─ components/ AccountCard.ts QuotaBar.ts InstanceList.ts SettingsModal.ts
│     │              AccountForm.ts HistoryModal.ts CronEditor.ts LoginModal.ts
│     ├─ __tests__/regressions.ts # 能力矩阵渲染回归
│     └─ style.css                # 手写 CSS，无 utility 框架
└─ docs/phase1-design.md
```

延续 CDT 的**关键工程约定**（不重新发明）：

- `worker-build` → `build/worker/shim.mjs`，`wrangler.toml` 不写 `database_id`，靠 `database_name` 自动解析。
- `[assets] run_worker_first = ["/api/*"]`：静态资源不消耗 Worker 请求配额。
- 运行时只有 3 个 Secret：`MASTER_KEY` / `ADMIN_USERNAME` / `ADMIN_PASSWORD`；其余全部存 D1。
- `runtime::timeout` + `AbortController` 保证外部调用不会悬挂到 CPU 上限。
- 单条队列消息 = 一个账号，避免单次 invocation 打满 D1 查询配额。

---

## 2. `0001_init.sql` 数据库设计

### 2.1 核心抽象：**配额主体（quota subject）**

两种配额粒度在表层面用**同一组三列**表达：

```
(account_id, scope, subject)
   scope = 'account' | 'instance'
   subject = ''            账号级：整个账号共享一个池
           = '<实例 ID>'   实例级：一台实例一个套餐额度
```

于是「用量、历史、阈值规则、DNS 记录、告警去重」全部可以只写**一套 SQL**，
图表、熔断、告警不需要知道厂商差异。厂商差异被压缩到两处：

- `scope` 由 `Capabilities.quota_scope` 决定（`account` / `instance`），前端据此渲染；
- `subject` 的具体取值由 Provider 决定（阿里云池名 `domestic|overseas`，AWS 实例名）。

**AWS 的计费真相需要额外说明**：Lightsail 的月度流量额度是按「区域内所有实例套餐额度之和」
聚合计费的（见 §4.5 的官方口径）。因此实例级是**展示粒度**，区域级是**计费粒度**。
设计上不新增表 —— 区域池由 `quota.rs` 对 `instances.monthly_quota_bytes` 与
`usage_current` 做聚合得出，称为「区域计费池」，与实例卡片并列展示，避免用户误以为
单台超限就一定会被收费。

### 2.2 表清单（13 张）

| 表 | 职责 | 一句话 |
| --- | --- | --- |
| `settings` | 全局配置 KV | 时区、通知、Turnstile、Cloudflare DNS 凭据、日志级别 |
| `accounts` | 云账号 | 凭据密文 + 非敏感 provider 配置 + 身份/版本 |
| `instances` | 实例 | 状态、IP、套餐、以及**阿里云专属**的定时开关机字段 |
| `quota_rules` | 配额规则（**配置**） | 配额覆盖值、阈值、超限动作、DNS 开关 |
| `usage_current` | 当前账期用量（**测量**） | 账期、已用、配额快照、采样状态、阈值触发标记 |
| `usage_history` | 图表序列 | 小时/天两种桶的累计用量快照 |
| `usage_ledger` | AWS 日账本 | 每个 UTC 日 `NetworkIn` / `NetworkOut` 的增量 |
| `dns_records` | Cloudflare 记录状态 | 每个 subject 一条 A 记录的收敛状态 |
| `event_logs` | 审计 + 告警去重/冷却 | 可选唯一 `dedupe_key`，原子去重 |
| `jobs` | 任务状态机 | 202 + 轮询的载体 |
| `sessions` | 登录设备 | 支持踢下线 |
| `login_attempts` | 登录限流桶 | 固定窗口计数 |
| `locks` | 跨 isolate 互斥 | 带 TTL 的幂等锁 |

### 2.3 设计要点逐条说明

1. **配置与测量彻底分表**。`quota_rules` 只由用户写入；`usage_current` 只由 Cron/手动刷新写入。
   Cron 永不 `UPDATE` 阈值字段 —— 消除了「巡检覆盖刚保存的设置」这一整类竞态。
   发现新实例时按 `ON CONFLICT DO NOTHING` 自动补一条默认规则（阈值 0 = 关闭）。

2. **配额不入 `usage_current`，但冻结快照**。真实配额由 `quota.rs` 推导：
   `quota_rules.quota_override_bytes` 优先，否则 `instances.monthly_quota_bytes`（AWS bundle）
   或 CDT 池默认值（内地 20 GB / 非内地 200 GB）。采样时把生效值写入
   `usage_current.quota_bytes` 与 `usage_history.quota_bytes`，这样**历史图表不会因为
   中途改套餐/改覆盖值而被追溯篡改**。

3. **`usage_history` 用 `bucket` 列合并小时/天**。CDT 分成 `traffic_hourly` / `traffic_daily`
   两张表（注释里也承认是为了查询简单）；合并成一张后主键 `(account, scope, subject, bucket, recorded_at)`，
   一次查询取两种粒度，索引也只有一条。保留策略不变（小时 25 条 / 天 31 条）。

4. **`usage_ledger` 让 AWS 采集天然幂等、天然跨月安全**。见 §4.4，不再需要「上次采样游标」，
   也就没有「时钟漂移 / 漏采导致窗口断裂」的失败模式。

5. **`event_logs` 一个表干两件事**：审计日志（日志页）+ 告警去重。
   `dedupe_key` 上的**部分唯一索引**让 `INSERT OR IGNORE` 成为原子「恰好一次」语义，
   多 isolate 并发也不会重复推送。冷却则用 `(kind, account_id, created_at)` 索引取最近一条。
   「已触发」与「已送达」分成两个 `kind`，因此发送失败下一轮会自动补发（CDT 靠两个
   `threshold_*_month` 列表达同一件事，字段更多且难扩展）。

6. **`instances` 上的阿里云专属列**（`spot` / `keep_alive` / `stop_mode` / `schedule_*`）
   在 AWS 账号下恒为默认值；写入路径由能力闸门拦截，不是「靠 UI 不显示」。

7. **布尔一律 `INTEGER 0/1`**（与 CDT 相同）：D1 → serde 的反序列化对 bool 不友好。

8. **时间一律 Unix 毫秒 `INTEGER`**；唯一的日期字符串是 `usage_ledger.day`
   （`YYYY-MM-DD`，UTC）与 `usage_current.period`（`YYYY-MM`），因为它们的语义就是「日历边界」，
   存字符串才能用 `LIKE '2026-12%'` 直接求和。

9. **部分唯一索引防重复账号**：`accounts(provider, cloud_account_id) WHERE cloud_account_id IS NOT NULL`，
   同一云账号不会被重复添加两次。

### 2.4 `0001_init.sql` 全文

```sql
-- ============================================================================
-- CloudFuse · D1 初始结构（唯一一份，无增量迁移）
--
-- 约定
--   * 时间戳统一为 Unix 毫秒 INTEGER
--   * 布尔以 INTEGER 0/1 存储（serde 反序列化友好）
--   * 配额主体 = (account_id, scope, subject)
--       scope='account'  subject=''            账号级共享配额（阿里云 CDT）
--       scope='account'  subject='<pool>'      账号级多配额池（domestic/overseas）
--       scope='instance' subject='<实例 ID>'    实例级套餐配额（AWS 光帆）
--   * 配置表(quota_rules) 与测量表(usage_current) 严格分离，Cron 不写配置
-- ============================================================================

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- settings：全局配置 KV
--   schema_version / timezone / daily_report / advanced
--   telegram / bark / turnstile / cloudflare_dns
-- 管理员账号密码不在此表，只来自环境变量。
-- ---------------------------------------------------------------------------
CREATE TABLE settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- accounts：云账号
-- ---------------------------------------------------------------------------
CREATE TABLE accounts (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  -- 厂商标识，与 Rust 的 ProviderId / 前端 ProviderId 一一对应
  provider        TEXT NOT NULL CHECK (provider IN ('aliyun_cdt', 'aws_lightsail')),
  name            TEXT NOT NULL,
  -- Base64(12B nonce ‖ AES-256-GCM 密文 ‖ 16B tag)，明文为 Provider 原生字段的 JSON：
  --   aliyun_cdt    {"access_key_id","access_key_secret"}
  --   aws_lightsail {"access_key_id","secret_access_key","session_token"?}
  credentials_enc TEXT NOT NULL,
  -- 非敏感配置 JSON（可安全下发前端）：
  --   aliyun_cdt    {"site":"china|intl","region_id","instance_id"?,"quota_pool":"auto|domestic|overseas"}
  --   aws_lightsail {"regions":["us-east-1",...],"default_threshold_bytes":0,"instance_quota_overrides":{}}
  provider_config TEXT NOT NULL DEFAULT '{}',
  -- 云侧身份：阿里云主账号 UID / AWS Account ID。用于识别「换号」而非「换密钥」
  cloud_account_id TEXT,
  -- 每次保存凭据或 provider_config +1；排队中的启停任务版本不符即作废
  config_version  INTEGER NOT NULL DEFAULT 1,
  enabled         INTEGER NOT NULL DEFAULT 1,
  verified_at     INTEGER,
  last_error      TEXT,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_accounts_identity
  ON accounts (provider, cloud_account_id) WHERE cloud_account_id IS NOT NULL;
CREATE INDEX idx_accounts_provider ON accounts (provider, enabled);

-- ---------------------------------------------------------------------------
-- instances：实例（阿里云 1 台 ECS / AWS 光帆 N 台）
-- stop_mode / spot / keep_alive / schedule_* 仅对 capabilities.scheduled_power
-- 与 keep_alive 为 true 的 Provider 有意义，写入路径由能力闸门拦截。
-- ---------------------------------------------------------------------------
CREATE TABLE instances (
  account_id        INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  -- Provider 侧主键：阿里云 InstanceId / AWS 光帆 instanceName
  instance_key      TEXT    NOT NULL,
  name              TEXT    NOT NULL DEFAULT '',
  region            TEXT    NOT NULL DEFAULT '',
  zone              TEXT    NOT NULL DEFAULT '',
  -- 套餐：阿里云实例规格（instance_type）/ AWS bundleId（nano_3_0）
  bundle_id         TEXT,
  -- 套餐月度流量额度（字节）。AWS 由 bundle 表推导或用户覆盖；阿里云为 NULL（账号级配额）
  monthly_quota_bytes INTEGER,
  status            TEXT    NOT NULL DEFAULT 'unknown',
  public_ip         TEXT,
  public_ipv6       TEXT,
  private_ip        TEXT,
  spot              INTEGER NOT NULL DEFAULT 0,
  keep_alive        INTEGER NOT NULL DEFAULT 0,
  stop_mode         TEXT    CHECK (stop_mode IS NULL OR stop_mode IN ('StopCharging', 'KeepCharging')),
  schedule_mode     TEXT    CHECK (schedule_mode IS NULL OR schedule_mode IN ('simple', 'advanced')),
  schedule_start_cron TEXT,
  schedule_stop_cron  TEXT,
  last_schedule_at  INTEGER,
  -- 过渡态（启动中/停止中）到期的毫秒时间戳
  transition_until  INTEGER,
  raw_json          TEXT    NOT NULL DEFAULT '{}',
  updated_at        INTEGER NOT NULL,
  PRIMARY KEY (account_id, instance_key)
);
CREATE INDEX idx_instances_region ON instances (account_id, region);

-- ---------------------------------------------------------------------------
-- quota_rules：配额与阈值规则（用户配置；Cron 只读，绝不写）
-- 发现新 subject 时 INSERT ... ON CONFLICT DO NOTHING，不覆盖用户值。
-- over_limit_action 的取值合法性由 Rust 按能力矩阵校验：
--   aliyun_cdt    notify_only | stop_and_notify
--   aws_lightsail notify_only | withdraw_dns
-- ---------------------------------------------------------------------------
CREATE TABLE quota_rules (
  account_id   INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope        TEXT    NOT NULL CHECK (scope IN ('account', 'instance')),
  subject      TEXT    NOT NULL DEFAULT '',
  label        TEXT    NOT NULL DEFAULT '',
  -- NULL = 使用 Provider 推导值（CDT 池额度 / Lightsail bundle 额度）
  quota_override_bytes INTEGER,
  -- 阈值（字节）。0 = 不告警、不动作
  threshold_bytes INTEGER NOT NULL DEFAULT 0,
  over_limit_action TEXT NOT NULL DEFAULT 'notify_only'
    CHECK (over_limit_action IN ('notify_only', 'stop_and_notify', 'withdraw_dns')),
  alert_enabled INTEGER NOT NULL DEFAULT 1,
  dns_enabled   INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (account_id, scope, subject)
);

-- ---------------------------------------------------------------------------
-- usage_current：当前账期用量（测量状态；Cron 写，UI 读）
-- period 语义由 Provider::billing_period 决定：
--   aliyun_cdt    'YYYY-MM'（北京时间账期）
--   aws_lightsail 'YYYY-MM'（UTC 自然月）
-- ---------------------------------------------------------------------------
CREATE TABLE usage_current (
  account_id  INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope       TEXT    NOT NULL CHECK (scope IN ('account', 'instance')),
  subject     TEXT    NOT NULL DEFAULT '',
  period      TEXT    NOT NULL,
  used_bytes  INTEGER NOT NULL DEFAULT 0,
  in_bytes    INTEGER NOT NULL DEFAULT 0,
  out_bytes   INTEGER NOT NULL DEFAULT 0,
  -- 采样时生效的配额快照（NULL = 未知，UI 显示「未识别套餐」而不是 100%）
  quota_bytes INTEGER,
  sampled_at  INTEGER,
  -- ok / stale（沿用上次值）/ error（本轮失败）
  sample_status TEXT NOT NULL DEFAULT 'ok'
    CHECK (sample_status IN ('ok', 'stale', 'error')),
  sample_error  TEXT,
  -- 阈值状态机（按账期去重）
  threshold_fired_period TEXT,
  threshold_action_done  INTEGER NOT NULL DEFAULT 0,
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (account_id, scope, subject)
);

-- ---------------------------------------------------------------------------
-- usage_history：图表序列（小时/天两种桶，存「账期累计值」）
-- ---------------------------------------------------------------------------
CREATE TABLE usage_history (
  account_id  INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope       TEXT    NOT NULL CHECK (scope IN ('account', 'instance')),
  subject     TEXT    NOT NULL DEFAULT '',
  bucket      TEXT    NOT NULL CHECK (bucket IN ('hour', 'day')),
  recorded_at INTEGER NOT NULL,
  period      TEXT    NOT NULL,
  used_bytes  INTEGER NOT NULL,
  quota_bytes INTEGER,
  PRIMARY KEY (account_id, scope, subject, bucket, recorded_at)
);
CREATE INDEX idx_usage_history_time ON usage_history (recorded_at);

-- ---------------------------------------------------------------------------
-- usage_ledger：AWS 日增量账本（UTC 自然日）
-- 只有 aws_lightsail 写入。整日重算 + 覆盖写 ⇒ 幂等；跨月只需按 day 前缀求和。
-- ---------------------------------------------------------------------------
CREATE TABLE usage_ledger (
  account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope      TEXT    NOT NULL,
  subject    TEXT    NOT NULL DEFAULT '',
  day        TEXT    NOT NULL,           -- 'YYYY-MM-DD' (UTC)
  in_bytes   INTEGER NOT NULL DEFAULT 0,
  out_bytes  INTEGER NOT NULL DEFAULT 0,
  synced_at  INTEGER NOT NULL,
  PRIMARY KEY (account_id, scope, subject, day)
);
CREATE INDEX idx_usage_ledger_day ON usage_ledger (account_id, day);

-- ---------------------------------------------------------------------------
-- dns_records：每个 subject 对应一条 Cloudflare A 记录的收敛状态
-- Zone / Token 来自 dns_groups（每个 subject 绑定一个分组）。
-- ---------------------------------------------------------------------------
CREATE TABLE dns_records (
  account_id   INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope        TEXT    NOT NULL CHECK (scope IN ('account', 'instance')),
  subject      TEXT    NOT NULL DEFAULT '',
  group_id     INTEGER,
  zone_id      TEXT    NOT NULL,
  name         TEXT    NOT NULL,
  record_id    TEXT,
  published_ip TEXT,
  -- 期望状态：published（有 A 记录）/ withdrawn（已摘除）/ unknown（未确认）
  desired_state TEXT NOT NULL DEFAULT 'unknown'
    CHECK (desired_state IN ('unknown', 'published', 'withdrawn')),
  pending_ip   TEXT,
  last_error   TEXT,
  updated_at   INTEGER NOT NULL,
  PRIMARY KEY (account_id, scope, subject)
);

-- ---------------------------------------------------------------------------
-- event_logs：审计日志 + 告警去重/冷却
-- dedupe_key 唯一 ⇒ INSERT OR IGNORE 即「恰好一次」
--   threshold_fired:<acct>:<scope>:<subject>:<period>
--   alert_sent:<channel>:<acct>:<scope>:<subject>:<period>
--   collect_failed:<acct>:<day>           （按天冷却）
-- ---------------------------------------------------------------------------
CREATE TABLE event_logs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id  INTEGER REFERENCES accounts (id) ON DELETE CASCADE,
  scope       TEXT    NOT NULL DEFAULT '',
  subject     TEXT    NOT NULL DEFAULT '',
  kind        TEXT    NOT NULL,
  dedupe_key  TEXT,
  period      TEXT    NOT NULL DEFAULT '',
  detail      TEXT    NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_event_logs_dedupe
  ON event_logs (dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX idx_event_logs_cooldown ON event_logs (kind, account_id, created_at DESC);
CREATE INDEX idx_event_logs_recent ON event_logs (created_at DESC);

-- ---------------------------------------------------------------------------
-- jobs：任务状态机（202 + 轮询）
-- ---------------------------------------------------------------------------
CREATE TABLE jobs (
  id           TEXT PRIMARY KEY,
  account_id   INTEGER REFERENCES accounts (id) ON DELETE SET NULL,
  job_type     TEXT    NOT NULL,
  status       TEXT    NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending', 'running', 'success', 'failed')),
  payload_json TEXT,
  result_msg   TEXT,
  error_msg    TEXT,
  created_at   INTEGER NOT NULL,
  started_at   INTEGER,
  finished_at  INTEGER
);
CREATE INDEX idx_jobs_created ON jobs (created_at DESC);
CREATE INDEX idx_jobs_status ON jobs (status, created_at);

-- ---------------------------------------------------------------------------
-- sessions / login_attempts / locks
-- ---------------------------------------------------------------------------
CREATE TABLE sessions (
  sid          TEXT PRIMARY KEY,
  ua           TEXT NOT NULL DEFAULT '',
  ip           TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL
);
CREATE INDEX idx_sessions_expires ON sessions (expires_at);

CREATE TABLE login_attempts (
  bucket     TEXT PRIMARY KEY,
  attempts   INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX idx_login_attempts_expiry ON login_attempts (expires_at);

CREATE TABLE locks (
  name       TEXT PRIMARY KEY,
  owner      TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX idx_locks_expires ON locks (expires_at);

-- ---------------------------------------------------------------------------
-- 预置配置
-- ---------------------------------------------------------------------------
INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES
  ('schema_version',  '1', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('timezone',        'UTC+8', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('daily_report',    '{"enabled":false,"time":"09:00","timezone":"UTC+8"}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('advanced',        '{"log_level":"error","job_lock_ttl_ms":600000,"session_ttl_ms":604800000,"history_hourly_keep":25,"history_daily_keep":31}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('telegram',        '{"enabled":false,"token_enc":null,"chat_id":null}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('bark',            '{"enabled":false,"server_url":"https://api.day.app","device_key_enc":null,"normal_level":"active","alert_level":"critical"}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('turnstile',       '{"enabled":false,"site_key":null,"secret_enc":null}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('cloudflare_dns',  '{"zone_id":"","token_enc":null}', CAST(strftime('%s','now') AS INTEGER) * 1000);
```

### 2.5 典型查询（验证抽象是否真的优雅）

```sql
-- 首页：所有账号 + 所有 subject 的当前用量（一次查询，两种粒度通吃）
SELECT c.account_id, c.scope, c.subject, c.period, c.used_bytes, c.quota_bytes,
       c.sample_status, c.sampled_at,
       r.threshold_bytes, r.over_limit_action, r.dns_enabled
FROM usage_current c
JOIN quota_rules r USING (account_id, scope, subject)
JOIN accounts a ON a.id = c.account_id
WHERE a.enabled = 1;

-- 图表：某实例最近 25 个小时点
SELECT recorded_at, used_bytes, quota_bytes, period
FROM usage_history
WHERE account_id = ?1 AND scope = 'instance' AND subject = ?2 AND bucket = 'hour'
ORDER BY recorded_at DESC LIMIT 25;

-- AWS 当月已用（跨月自动归零，无需任何重置任务）
SELECT SUM(in_bytes + out_bytes) FROM usage_ledger
WHERE account_id = ?1 AND subject = ?2 AND day LIKE ?3 || '%';

-- AWS 区域计费池（实例级配额的「真相」）
SELECT i.region,
       SUM(i.monthly_quota_bytes) AS quota_bytes,
       SUM(c.used_bytes)          AS used_bytes
FROM instances i
JOIN usage_current c
  ON c.account_id = i.account_id AND c.scope = 'instance' AND c.subject = i.instance_key
WHERE i.account_id = ?1
GROUP BY i.region;
```

---

## 3. Provider trait 与能力矩阵

### 3.1 能力矩阵（唯一事实来源：Rust 常量表）

| 能力字段 | `AliyunCdt` | `AwsLightsail` | 说明 |
| --- | :---: | :---: | --- |
| `traffic_monitor` | ✅ | ✅ | |
| `quota_scope` | `account` | `instance` | 决定 UI 的进度条结构与告警粒度 |
| `balance_query` | ✅ | ❌ | 光帆无账户余额概念 |
| `instance_power`（开/关/重启） | ✅ | ❌ | **强制关闭** |
| `scheduled_power`（定时/Cron 开关机） | ✅ | ❌ | **强制关闭**，前端不渲染 CronEditor |
| `threshold_stop`（阈值自动停机） | ✅ | ✅ | 光帆额度用完后继续计费，停机是唯一止损手段 |
| `threshold_dns_withdraw`（阈值摘 DNS） | ✅ | ✅ | AWS 的「熔断」只能落在这里 |
| `spot_keep_alive`（抢占式保活） | ✅ | ❌ | |
| `dns_linkage` | ✅ 跟随运行状态 | ✅ 跟随阈值状态 | 语义不同，见 §5.4 |
| `multi_instance` | ❌（一账号一实例） | ✅ | 决定卡片是否渲染实例列表 |
| `billing_period` | 北京时间账期 | UTC 自然月 | `period_label` 下发前端 |
| `usage_split_in_out` | ❌（仅出向） | ✅（入+出） | 决定图表是否显示堆叠 |

> **禁止**在 UI 或调度器里写 `if provider == "aws_lightsail"`。
> 一律写 `if caps.instance_power { ... }`。provider 字符串只允许出现在
> `capabilities.rs` / `capabilities.ts` 的常量表里。

### 3.2 Rust 侧定义

```rust
// src/provider/mod.rs
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderId { AliyunCdt, AwsLightsail }

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaScope { Account, Instance }

#[derive(Clone, Copy, serde::Serialize)]
pub struct Capabilities {
    pub traffic_monitor: bool,
    pub quota_scope: QuotaScope,
    pub balance_query: bool,
    pub instance_power: bool,
    pub scheduled_power: bool,
    pub threshold_stop: bool,
    pub threshold_dns_withdraw: bool,
    pub spot_keep_alive: bool,
    pub dns_linkage: bool,
    pub multi_instance: bool,
    pub usage_split_in_out: bool,
    pub period_label: &'static str,   // "北京时间账期" / "UTC 自然月"
}

impl ProviderId {
    pub const ALL: [ProviderId; 2] = [ProviderId::AliyunCdt, ProviderId::AwsLightsail];
    pub fn capabilities(self) -> Capabilities { /* match 两张常量，见上表 */ }
    /// 下发前端的 provider 目录（名称、凭据字段、文档链接、能力）
    pub fn catalog(self) -> ProviderMeta { ... }
}

/// Provider 契约。异步方法 ⇒ 不使用 `dyn`，改用 §3.3 的枚举分发。
#[allow(async_fn_in_trait)]
pub trait Provider {
    /// 只读、无 I/O：账期标签与边界（UTC 月 / 北京时间月）
    fn billing_period(&self, at_ms: i64) -> BillingPeriod;

    /// 校验凭据，返回云侧身份
    async fn probe(&self) -> Result<CloudIdentity, ProviderError>;

    /// 发现实例（AWS 需按 provider_config.regions 逐个区域查询）
    async fn discover(&self) -> Result<Vec<InstanceDescriptor>, ProviderError>;

    /// 读取配额主体用量。主体列表由 collector 依据 scope 生成。
    async fn read_usage(&self, subjects: &[Subject]) -> Result<Vec<UsageReading>, ProviderError>;

    /// 余额 —— capabilities.balance_query 为 false 时必须返回 Unsupported
    async fn read_balance(&self) -> Result<Balance, ProviderError>;

    /// 电源操作 —— capabilities.instance_power 为 false 时必须返回 Unsupported
    async fn set_power(&self, key: &str, action: PowerAction) -> Result<(), ProviderError>;
}

pub enum ProviderError {
    Unsupported(&'static str),   // 能力不存在：不得发起任何网络请求
    Auth(String),
    Api { code: String, message: String, http: u16 },
    Network(String),
    Parse(String),
}
```

### 3.3 能力闸门：只在一个地方实现

```rust
pub enum ProviderClient {
    Aliyun(AliyunClient),
    Lightsail(LightsailClient),
}

impl ProviderClient {
    pub fn capabilities(&self) -> Capabilities { self.id().capabilities() }

    pub async fn set_power(&self, key: &str, action: PowerAction) -> Result<(), ProviderError> {
        match self {
            Self::Aliyun(c) => c.set_power(key, action).await,
            Self::Lightsail(_) => Err(ProviderError::Unsupported("Lightsail 不支持启停")),
        }
    }
    // read_balance / schedule / keep_alive 同理
}
```

- **为什么不用 `Box<dyn Provider>`**：`async fn` 不对象安全，需要 `async_trait` 宏 + 每次调用一次
  堆分配，Wasm 体积与 CPU 都变差；只有两个实现，`match` 是零成本的。
- **测试锚点**：`ProviderClient::Lightsail(..).set_power(..)` 必须返回 `Unsupported`，且
  `tests/worker.ts` 用出站请求计数器断言**零次 fetch**。这一条测试把「能力边界」钉死。
- HTTP 层再兜一层：`POST /api/v1/accounts/:id/instances/:key/power` 在解析参数前先查
  `caps.instance_power`，不支持直接 `403 {"code":"capability_unsupported"}`。
- 调度层第三层：`scheduler/schedule.rs` 与 `threshold.rs` 的停机分支以
  `CronReport.skipped_unsupported` 计数跳过，不产生告警噪音。

### 3.4 下发前端的 DTO

```jsonc
// GET /api/v1/providers  → 前端唯一的数据来源
[
  {
    "id": "aws_lightsail",
    "name": "AWS 光帆",
    "quota_scope": "instance",
    "credential_fields": [
      { "key": "access_key_id",      "label": "Access Key ID", "secret": false, "required": true },
      { "key": "secret_access_key",  "label": "Secret Access Key", "secret": true, "required": true },
      { "key": "session_token",      "label": "Session Token（可选）", "secret": true, "required": false }
    ],
    "config_fields": [
      { "key": "regions", "label": "监控区域", "kind": "multi_select", "required": true, "max": 8 }
    ],
    "capabilities": { "balance_query": false, "instance_power": false, "scheduled_power": false, ... },
    "period_label": "UTC 自然月"
  }
]
```

前端 `capabilities.ts` 里只保存 **TS 类型 + `can()` 断言 + provider 图标**；
所有布尔值来自接口。`tests/worker.ts` 断言 `/api/v1/providers` 的字段集合与
`web/src/lib/capabilities.ts` 的 `REQUIRED_CAPABILITY_KEYS` 完全一致，杜绝两边漂移。

---

## 4. AWS Lightsail：SigV4 与 `GetInstanceMetricData`

### 4.1 签名（复用现有 crate，不引入 SDK）

依赖已存在：`hmac` + `sha2`（CDT 用它做会话 HMAC）。新增零依赖。

```rust
HMAC_SHA256(key, msg) = hmac(sha2::Sha256, key, msg)

kDate    = HMAC("AWS4" + secret, yyyymmdd)
kRegion  = HMAC(kDate,   region)
kService = HMAC(kRegion, "lightsail")
kSigning = HMAC(kService,"aws4_request")
signature= hex(HMAC(kSigning, string_to_sign))
```

请求形态（JSON 1.1 协议，POST 到区域端点）：

```
POST https://lightsail.<region>.amazonaws.com/ HTTP/1.1
Host: lightsail.us-east-1.amazonaws.com
Content-Type: application/x-amz-json-1.1
X-Amz-Date: 20261210T125158Z
X-Amz-Target: Lightsail_20161128.GetInstances
Content-Length: 2

{}
```

规范请求（注意最后一行是**空行 + payload hash**，因此中间会出现连续两个 `\n`）：

```
POST\n
/\n
\n                              ← 空 canonical query
content-type:application/x-amz-json-1.1\n
host:lightsail.us-east-1.amazonaws.com\n
x-amz-date:20261210T125158Z\n
x-amz-target:Lightsail_20161128.GetInstances\n
\n                             ← canonical headers 结尾的换行
content-type;host;x-amz-date;x-amz-target\n
<sha256("{}") 的十六进制>
```

`Authorization`：

```
AWS4-HMAC-SHA256 Credential=<AKID>/20261210/us-east-1/lightsail/aws4_request,
SignedHeaders=content-type;host;x-amz-date;x-amz-target,
Signature=<hex>
```

实现要点（每条都对应一个易错点，写成单测）：

1. 只签 4 个 header（有 `session_token` 时加 `x-amz-security-token`，按字母序插到
   `x-amz-date` 之后）。**不签** `user-agent` / `content-length`，减少签名漂移面。
2. header 值需 `trim` 且折叠连续空格；header 名小写；按 ASCII 排序。
3. URI 固定 `/`，**不做二次编码**（Lightsail 无 path 参数）。
4. payload hash 用 `sha2::Sha256` 对**原始 body 字节**计算，不能先 JSON 重排。
5. 时间戳取 `worker::Date::now()`，格式 `%Y%m%dT%H%M%SZ`；签名有效期 ±5 分钟，
   因此**每次重试必须重新签名**（CDT 的 `is_retryable` 重试逻辑同理）。
6. 错误体形态：`{"__type":"AccessDeniedException","message":"..."}`，
   `__type` 可能带 `com.amazonaws.lightsail#` 前缀，解析时截取 `#` 之后。

### 4.2 测试向量

| 用例 | 来源 | 断言 |
| --- | --- | --- |
| `get-vanilla` | AWS 官方 SigV4 测试套件 | canonical request / string-to-sign / signature 逐字节相等 |
| 文档示例 `ListUsers` | AWS SigV4 文档（AKIDEXAMPLE / wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY，`20150830T123600Z`，us-east-1，iam） | `Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7` |
| 签名密钥派生 `kSigning` | 上述示例的中间值 | 十六进制相等 |
| Lightsail POST 固定夹具 | 实现完成后用 `boto3`/`aws cli` 生成一次并固化为常量 | 完整 `Authorization` 字符串相等 |
| 篡改检测 | 改 body 一个字节 | 签名不同 |
| session_token | 带 `x-amz-security-token` | SignedHeaders 含该 header 且顺序正确 |

> 官方套件里 `get-vanilla` 的 secret 是 `wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY`，
> 与我们用的 `AKIDEXAMPLE` 一致，可整组移植，不需要引入 fixture 文件。

### 4.3 两个 API 调用

**`GetInstances`（每区域 1 次）** —— 一次拿到实例清单、状态、IP、套餐：

```json
{"pageToken": null}
```
响应要点（`tests/fixtures/lightsail/get_instances.json` 固化）：
`instances[].name` / `.state.name`（`running|stopped|pending`）/ `.bundleId` /
`.blueprintId` / `.location.regionName` / `.ipv4Address`（可能为 `null`）/
`.ipv6Addresses[]` / `.createdAt` / `.addOns[]`。分页用 `nextPageToken`。

**`GetInstanceMetricData`（每实例每指标 2 次）**：

```json
{
  "instanceName": "wordpress-1",
  "metricName": "NetworkIn",          // 另一次为 "NetworkOut"
  "period": 3600,
  "startTime": 1765324800,            // 秒级 Unix 时间戳（JSON 数字，不是 ISO 字符串）
  "endTime":   1765411200,
  "unit": "Bytes",
  "statistics": ["Sum"]
}
```

- `NetworkIn` / `NetworkOut` 的**发布粒度是 5 分钟**、单位是 **Bytes**、最有意义的统计量是 **Sum**
  （官方 API 参考明确写了「The number reported is the number of bytes received during the period」）。
- 请求 `period=3600` 时返回的是该小时的 Sum，与「5 个 5 分钟 Sum 相加」在数学上等价，
  因此**用小时桶不会损失总量精度**，只损失 1 小时内的曲线分辨率（可接受，见 §4.4）。
- 流量额度按 **`NetworkIn + NetworkOut`** 计（官方 FAQ：进出实例的数据都计入额度）。

### 4.4 时间窗边界与幂等（关键设计）

```
账期 period  = UTC 自然月的 "YYYY-MM"
日账本 day   = 数据点自身时间戳所属的 UTC 日
当月已用     = SUM(in_bytes + out_bytes) WHERE day LIKE '<period>-%'
每次轮询窗口 = [UTC 今天-1 的 00:00, 当前整点]
```

流程（每个实例、每个指标）：

1. `start = floor(now/3600)*3600 - 24h`，`end = floor(now/3600)*3600`；
2. 拉回 ≤ 25 个小时桶；
3. 按数据点时间戳归入 UTC 日，得到「昨天、今天」两个整日的当前值；
4. `INSERT INTO usage_ledger ... ON CONFLICT DO UPDATE SET in_bytes=excluded.in_bytes, out_bytes=excluded.out_bytes`
   —— **覆盖写，不是累加**；
5. `used_bytes = SUM(ledger WHERE day LIKE period||'-%')`，写 `usage_current`。

这个设计带来四个好处：

- **幂等**：同一窗口重复查询结果相同，无需游标，重试/重投/重复 Cron 都不会翻倍计量。
- **跨月零特判**：账期由 `SUM` 的 `day` 前缀天然决定，不存在「月初第一次采集误把上月累计当本月」。
  这正是 CDT 里 `init_006/007` 两个迁移在补救的那类问题。
- **迟到数据容忍**：CloudWatch 可能迟到几分钟回填；重算「今天」整日即可自动修正。
- **实例删除/换套餐**：已发生的账本不删除（AWS 不会退回已用额度），区域汇总自然保留历史。

边界口径（写进代码注释与测试）：

| 场景 | 口径 |
| --- | --- |
| 账期切换 | UTC `YYYY-MM-01T00:00:00Z`，无宽限期 |
| 部分小时 | `endTime` 取整点，未满一小时的桶不计入，最多滞后 1 小时 |
| 实例本月创建 | 创建日之前无账本行，`SUM` 自然从 0 开始 |
| 实例本月删除 | 保留已有账本行，不再新增 |
| 套餐中途变更 | `instances.monthly_quota_bytes` 覆盖写；`usage_current.quota_bytes` 记录本次采样时的值 |

### 4.5 配额推导（`provider/quota.rs`）

- **实例级**：`bundleId` → 月度流量额度，内置一张小常量表（`nano_3_0`=1 TB 等）。
  **亚太（孟买/悉尼/雅加达/马来西亚/香港）与圣保罗的套餐额度是其他区域的一半**，
  因此查表时按 `(bundle_id, region)` 取值。
- **未知 bundle**：`monthly_quota_bytes = NULL`，界面显示「未识别套餐，请手动填写」，
  绝不猜测、绝不按 100% 显示。
- **用户覆盖**：`provider_config.instance_quota_overrides` 优先于内置表。
- **区域计费池**：`SUM(monthly_quota_bytes)` vs `SUM(used_bytes)`，只读派生，不入库。

### 4.6 Workers 子请求数评估

免费版 **50 子请求/调用**，付费版 **默认 10,000**（可配置）；同时最多 6 条并发出站连接。
每账号一条队列消息 ⇒ 额度按账号独立计算。

| 场景 | GetInstances | Metric 调用 | 合计/轮 |
| --- | --- | --- | --- |
| 阿里云 1 账号（1 实例） | — | — | 3（CDT + 余额 + ECS Describe） |
| AWS 1 区域 3 实例 | 1 | 3×2=6 | **7** |
| AWS 2 区域 5 实例 | 2 | 5×2=10 | **12** |
| AWS 3 区域 9 实例 | 3 | 9×2=18 | **21** |
| 免费版上限下的安全边界 | | | ≈ 1 账号 1 区域 7~8 实例 |

按 5 分钟 Cron 计算：3 实例 1 区域 ≈ 7 × 288 = **2016 子请求/天/账号**。
AWS 侧无重试预算放大（仅对 `ServiceException` / 429 重试 1 次，且重试即重签）。

降低子请求的后续手段（不在阶段一实现，先留接口）：

1. 按 `instances` 总数自适应：实例 > 6 时把指标采集降到每 2~3 轮一次（阈值判断用
   `usage_current.used_bytes` + 保守估计，不误判「安全」）。
2. 只在「配额占用 > 80%」的实例上做 5 分钟粒度，其余 15 分钟——`collector` 加一档
   `sampling_tier` 即可，不需要改表。

---

## 5. 前端按 Provider 与能力动态渲染

### 5.1 交互变更清单

| # | 位置 | 现状（CDT） | CloudFuse |
| --- | --- | --- | --- |
| 1 | 新增账号 | 只有「添加阿里云账号」 | 先选厂商卡片（阿里云 / AWS 光帆），表单字段由 `/api/v1/providers` 的 `credential_fields` + `config_fields` 驱动 |
| 2 | 账号表单-阿里云 | 站点、地域、AK、实例 ID、阈值、停机模式、定时、Cron | 保留全部；但「地域/实例」二列改为「绑定实例」选择器 |
| 3 | 账号表单-AWS | — | 区域多选（chips，1~8）、AK/Secret/SessionToken、默认阈值；**不渲染**余额、定时、Cron、保活（停机与超限停机可用） |
| 4 | 账号卡片 | 单实例、账号级进度条 | `quota_scope=account`：单条进度条；`quota_scope=instance`：每个实例一条 + 实例条旁的池旁注（不是第二条进度条） |
| 5 | 卡片操作栏 | 启动/停止/保活/详情 | 按 `caps.instance_power` / `scheduled_power` / `spot_keep_alive` / `balance_query` 逐个渲染，未开启的能力**不生成 DOM** |
| 6 | 顶部指标 | 本月流量 / 余额 / 实例运行数 / 告警 | 本月流量 / 占用最高的额度 / 告警中 / 实例数；余额格仅在**至少一个账号**支持余额时出现 |
| 7 | 历史弹窗 | 单账号曲线 | 增加 subject 选择器（账号 / 实例），配额参考线，`period_label` 注释；`usage_split_in_out` 为真时显示入/出堆叠 |
| 8 | 定时编辑器 | 常驻 | 仅 `caps.scheduled_power` 时挂载（组件代码本身按需 `import()`） |
| 9 | 设置页 | 单页长表单 | 分「全局 / 通知 / DNS / 高级」标签；账号相关配置全部移入账号编辑 |
| 10 | DNS 设置 | 每实例选「负载均衡」 | 账号级填 Zone+域名；`quota_rules.dns_enabled` 逐 subject 开关；AWS 的说明写「超限时摘除记录」而非「停机后摘除」 |
| 11 | 日志页 | 平铺 action_logs | 支持按 `scope/subject/kind` 过滤；`collect_failed` 与 `threshold_fired` 有不同 badge |
| 12 | 空状态 | 「添加实例」 | 按厂商分别引导（AWS：先确认 RAM/IAM 权限 → 再填区域） |

### 5.2 唯一的 provider 分支点

```ts
// web/src/lib/capabilities.ts
export interface Capabilities {
  traffic_monitor: boolean
  quota_scope: 'account' | 'instance'
  balance_query: boolean
  instance_power: boolean
  scheduled_power: boolean
  threshold_stop: boolean
  threshold_dns_withdraw: boolean
  spot_keep_alive: boolean
  dns_linkage: boolean
  multi_instance: boolean
  usage_split_in_out: boolean
  period_label: string
}

/** 组件里只允许这样写；禁止出现 provider 字符串比较。 */
export function can<K extends keyof Capabilities>(caps: Capabilities, key: K): boolean {
  return Boolean(caps[key])
}

export const REQUIRED_CAPABILITY_KEYS = [
  'traffic_monitor', 'quota_scope', 'balance_query', 'instance_power', 'scheduled_power',
  'threshold_stop', 'threshold_dns_withdraw', 'spot_keep_alive', 'dns_linkage',
  'multi_instance', 'usage_split_in_out', 'period_label',
] as const
```

### 5.3 卡片渲染树

```
AccountCard
├ Header        (provider 徽标 · 名称 · 身份 · 最近采样时间 · 采样状态徽标)
├ BalanceStrip  仅 caps.balance_query
├ QuotaSection
│   ├ scope=account  → QuotaBar(used/quota/threshold) + 「共享配额」标签
│   └ scope=instance → RegionPoolBar(汇总) + InstanceList
│                        └ InstanceRow: 状态点 · 名称 · 区域 · QuotaBar · 套餐标签
├ ActionBar
│   ├ 刷新            (always)
│   ├ 启动/停止       仅 caps.instance_power
│   ├ 定时            仅 caps.scheduled_power
│   ├ 保活            仅 caps.spot_keep_alive
│   └ 历史             (always)
└ WarningList     来自 usage_current.sample_error / provider 侧 warnings
```

### 5.4 DDNS 分组模型

一个 `dns_groups` 行 = 一个 Cloudflare Zone + 一个记录名后缀 + 一份加密 Token。

**为什么需要分组**：不同业务线常常落在不同 Zone（甚至不同 Cloudflare 账号），
「实例名 + 全局后缀」的旧模型逼所有人共用一个域名。

**交互**：分组只在设置页创建/编辑；实例侧只有「开启 DDNS + 选分组 + 记录名」，
不逼迫用户在给单台机器开联动时去填 Zone 与 Token。记录名留空即取实例名，
这是「点了开关就能用」的关键。

**边界行为**（都有测试钉住）：
- 开了开关但没选分组 → 保存直接 400（`dns_group_required`），不静默不发布；
- 分组被删除 → 引用它的规则自动解绑并关掉联动，并回答「解绑了几个实例」；
- 换分组或改记录名 → **先在旧 Zone 删掉旧记录**再发布，否则会留下无人回收的 A 记录；
- 「测试连接」只读一次 `GET /zones/{id}`，同时验证 Token 权限与 Zone ID。

### 5.5 DNS 联动的两种语义

| Provider | 触发条件 | 动作 |
| --- | --- | --- |
| `aliyun_cdt` | 实例状态为 running 且有公网 IP | 有则发布 A 记录，停止则摘除（沿用 CDT 的收敛语义） |
| `aws_lightsail` | 阈值触发（本账期首次） | 摘除该实例的 A 记录，使流量从边缘侧断流；用户可在下个账期或手动恢复 |
| 共同 | 连续 2 次确认实例不存在 | 摘除并记 `dns_records.desired_state='withdrawn'` |

`withdraw_dns` 做成 `over_limit_action` 的合法枚举值（而不是塞在 `dns_enabled` 里），
让用户明确知道超限时的后果。光帆现在也支持 `stop_and_notify`，但两者是**独立**策略：
用户可以「只断流不关机」（DNS 摘除）或「直接关机止损」。

### 5.5 前端测试（回归）

- 冻结两个 fixture：`aliyunAccount`（全能力）与 `lightsailAccount`（精简能力）。
- 断言：渲染 `lightsailAccount` 后，`[data-cap="balance"]` 与 `[data-cap="schedule"]` 长度为 0，
  且不存在含「Cron」「余额」的控件；但电源按钮**必须**存在（光帆支持启停）。
- 断言：`AccountForm` 对 `aws_lightsail` 提交的 payload 不含 `stop_mode` 等字段
  （用 `data-testid` 抓提交回调的参数）。
- 断言：`REQUIRED_CAPABILITY_KEYS` 与 `GET /api/v1/providers` 返回的 key 集合一致。

---

## 6. 移植清单（哪些直接复用、哪些重写）

| 模块 | 处理 | 说明 |
| --- | --- | --- |
| `runtime.rs` | 直接移植 | timeout/abort/join2，与业务无关 |
| `http.rs` / `device.rs` / `logging.rs` | 直接移植 | |
| `crypto.rs` | **重写加密部分** | AES-256-GCM；会话 Token 仍用 HMAC-SHA256（无状态 + `sessions` 表吊销） |
| `notifier.rs` | 直接移植 | Telegram/Bark，含 HTML 转义与错误归类 |
| `dns.rs` | 移植并泛化 | 从「每实例」改为「每 subject」 |
| `aliyun.rs` | 移植并裁剪 | RPC V1 签名、CDT、ECS、BSS 原样保留；`AccountRow` 参数改为 `AccountRow + InstanceRow` |
| `db.rs` | 重写 | 按新表设计，注意配置/测量分离 |
| `scheduler/*` | 移植 + 加门控 | 每个自动化分支前加 `caps.*` 判断 |
| `jobs.rs` / `tasks.rs` | 移植 | Job 类型增减 `refresh_instance` / `dns_sync` |
| `models.rs` | 重写 DTO | 引入 `Capabilities` 下发 |
| 前端壳 `App.ts` / `dom.ts` / `store.ts` / `theme.ts` | 直接移植 | 无框架，无需改 |
| 前端 `AccountCard` / `SettingsModal` / `HistoryModal` | 重写 | 能力驱动 + 双粒度 |

---

## 7. 测试与体积验证计划

### 7.1 Rust 单测（`cargo test`）

- `aliyun::tests::signature_matches_official_example`（沿用 CDT 官方样例）。
- `lightsail::tests::*`：§4.2 六条 SigV4 向量。
- `lightsail::tests::metric_bucketing`：给定混杂时间戳的 datapoint，断言按 UTC 日聚合、
  跨月归零、乱序/重复数据幂等。
- `provider::tests::capability_matrix`：逐 provider 断言每个能力布尔值（表驱动，
  新增能力时强制补测试）。
- `provider::tests::unsupported_calls_make_no_request`：用 `Unsupported` 短路，
  断言构造出的请求计数为 0。
- `quota::tests::bundle_lookup`：bundle × region（含半额度区域）、未知 bundle → None。
- `crypto::tests`：AES-GCM 往返、篡改拒绝、AAD 不匹配拒绝、Token 篡改拒绝，以及
  「用固定密钥解密旧密文」的兼容向量（未来依赖升级的保护网）。

### 7.2 Worker 集成测试（Miniflare，`tests/worker.ts`）

沿用 CDT 的「D1 真表 + 全量拦截出站请求」模式，新增：

- 阿里云路径：登录 → 添加账号 → 刷新 → 阈值触发 → 停机 → 通知（一条端到端）。
- AWS 路径：添加账号（多区域）→ 刷新 → `GetInstances` + 4 次 metric → 校验
  `usage_ledger` 与 `usage_current` → 阈值 → 通知 → **断言未发起任何启停请求**。
- 能力边界：`POST /power` 对 AWS 返回 403 `capability_unsupported`，且出站计数不变。
- 幂等：连续两次刷新 AWS，`used_bytes` 不翻倍。
- 跨月：夹具返回跨 UTC 月的数据点，断言只计入本月。
- 告警去重：同一账期连续 3 轮触发，Telegram 只被调用 1 次；渠道失败后下一轮补发 1 次。
- 账号级/实例级同构：同一套 `/api/v1/overview` 断言两种 `quota_scope` 的字段完整性。

### 7.3 前端测试

见 §5.5；命令与 CDT 相同：`bun run test:web`。

### 7.4 体积闸门（`scripts/check-bundle.ts`）

在 CDT「Worker 目录 ≤ 64 MiB」之外增加三项，**控制在 Wasm 层**：

| 指标 | 初值 | 处理 |
| --- | --- | --- |
| `build/index_bg.wasm` 原始大小 | ≤ 4.0 MiB | 超限 fail |
| 同上 gzip 后 | ≤ 1.4 MiB | 超限 fail |
| `web/dist` 首屏 chunk（不含 echarts/icons） | ≤ 180 KiB gzip | 超限 warn |
| Worker 打包目录 | ≤ 64 MiB | 平台硬上限，超限 fail |

> 初值按 CDT 实测（含 `croner` 约 +79 KiB）保守给出；首次构建后把实测值
> 下调 10~15% 锁定，防止后续无感膨胀。`check-config.ts` 同步增加
> 「未引入 aws-sdk / chacha / 其他重依赖」与「`Cargo.toml` 无 `aws-*` 依赖」的断言。

---

## 8. 安全与运维要点

- **凭据**：AES-256-GCM，AAD = `cloudfuse/v1/<provider>/<purpose>`；密文不可跨用途/跨 provider 复用。
  日志与错误信息统一走 `sanitize_error`（沿袭 CDT 的「含 signature/accesskey/URL 即打码」策略）。
- **最小权限**：README 分别给出阿里云 RAM 策略与 AWS IAM 策略（仅
  `lightsail:GetInstances`、`lightsail:GetInstanceMetricData`），
  并明确写出「不授予 `StartInstance`/`StopInstance` 也不会影响监控」。
- **账号身份**：光帆响应里没有账号 ID，因此用 STS `GetCallerIdentity` 取真实 `Account`；
  该接口**无需任何 IAM 权限**（只给 `lightsail:*` 也能调），不会额外扩大授权面。
  身份写入 `accounts.cloud_account_id`，并在 probe 成功后检查唯一性 ——
  因为 ID 要等 probe 才知道，`INSERT` 时的部分唯一索引拦不住，重复接入改为
  「校验任务失败 + 自动停用新账号」，避免同一账号被两处采集、重复告警。
- **出站请求**：`global_fetch_strictly_public` 兼容标志（沿袭 CDT），避免误命中同账号私有来源。
- **光帆停机与换 IP**：套餐额度用完后 AWS 不停机、按 GB 继续计费，因此开启 `instance_power`
  与 `threshold_stop`。停机释放公网 IPv4、开机重新分配，**IPv6 固定不变** ——
  前端在停机状态提示「开机后会分配新的 IPv4」，采集始终以 `GetInstances` 的返回为准，
  不缓存 IP，因此换 IP 会自动反映到卡片与 DNS 收敛。
- **每日历史**：`usage_history` 的 `day` 桶锚点是**当天零点**（不是账期首日），
  存的是账期内累计值，因此每天一个点、曲线单调不减；跨天产生新点而不是覆盖。
- **登录**：Turnstile 可选；固定失败延迟 + 常量时间比较 + IP 桶限流（沿袭 CDT）。
- **观测**：`invocation_logs = false`，只保留应用 error 日志；排障时在设置里临时改级别。

---

## 9. 待确认事项

1. **Queues 是否保留**：CDT 用 Queues 做「一账号一次调用」以避开单次 invocation 的
   D1/子请求配额。Queues 需要 Workers 付费计划。我的建议是**保留**（默认按付费计划设计）；
   若要求免费计划可跑，需要退化为「单次 Cron 按游标轮转 N 个账号」，会牺牲实时性。
2. **Lightsail 配额口径**：官方额度是**区域内套餐额度之和**，因此我设计为
   「实例条（展示）+ 区域池条（计费真相）」并列。若你只想要实例条，我可以去掉区域汇总，
   但用户可能对「单实例 100% 却没被收费」产生误解。
3. **AWS 的阈值动作**：`notify_only` / `stop_and_notify` / `withdraw_dns` 三选一，
   已放开停机能力（光帆额度用完后继续计费，不停机就会一直烧钱）。
4. **阿里云「抢占式保活」是否保留**：CDT 的 `spot_keep_alive` 逻辑复杂度不低，
   与核心「流量监控 + 熔断」关系较弱。建议**保留能力位**但阶段二再实现。
5. **加密算法**：需求写 AES-GCM，参考项目用 XChaCha20Poly1305。我按需求用 AES-256-GCM。
   会话 Token 仍用 HMAC-SHA256（不变）。确认即可。
6. **AWS 凭据形态**：是否需要支持 STS 临时凭据（`session_token`）？已按「可选字段」设计。
7. **区域数量上限**：建议表单限制 8 个区域（子请求预算 + 表单可用性），是否接受？
8. **历史保留**：沿用 CDT 的「小时 25 条 / 天 31 条」，还是改成「小时 7 天 / 天 90 天」？

---

## 10. 参考来源

- AWS Lightsail `GetInstanceMetricData`（单位 Bytes、5 分钟粒度、推荐 Sum）：
  <https://docs.aws.amazon.com/goto/WebAPI/lightsail/GetInstanceMetricData>
- AWS Lightsail 数据传输额度（进出均计入；区域额度按套餐聚合；亚太/圣保罗半额度）：
  <https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-faq-data-transfer-allowance.html>
- AWS Lightsail 定价（各区域半额度说明）：
  <https://aws.amazon.com/lightsail/pricing/>
- AWS SigV4 签名示例（`ListUsers`，`5d672d79...`）：
  <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html>
- Cloudflare Workers 限制（子请求 50/10,000，CPU 时间，Cron 频率）：
  <https://developers.cloudflare.com/workers/platform/limits>
- Workers 子请求上限提升公告（付费默认 10,000，可配置）：
  <https://developers.cloudflare.com/changelog/post/2026-02-11-subrequests-limit/>
