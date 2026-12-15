-- ============================================================================
-- CloudFuse · D1 初始结构（唯一一份，无增量迁移）
--
-- 约定
--   * 时间戳统一为 Unix 毫秒 INTEGER
--   * 布尔以 INTEGER 0/1 存储（D1 返回值经 serde 反序列化，0/1 无法直接
--     映射为 bool，因此 Rust 侧一律用 i64 读取后转换）
--   * 配额主体（quota subject）= (account_id, scope, subject)
--       scope='account'  subject=''            账号级共享配额（阿里云 CDT）
--       scope='account'  subject='<pool>'      账号级多配额池（domestic/overseas）
--       scope='instance' subject='<实例 ID>'    实例级套餐配额（AWS 光帆）
--   * 配置表 quota_rules 与测量表 usage_current 严格分离，Cron 永不写配置
-- ============================================================================

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- settings：全局配置 KV
--   timezone / last_cleanup_at / daily_report / advanced
--   telegram / bark / turnstile
--   （Cloudflare 凭据已迁到 dns_groups，每个分组一份）
-- 登录账号密码不在此表，只来自环境变量（ADMIN_USERNAME / ADMIN_PASSWORD）。
-- ---------------------------------------------------------------------------
CREATE TABLE settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- accounts：云账号
--
-- credentials_enc 的明文是 Provider 原生字段的 JSON：
--   aliyun_cdt    {"access_key_id","access_key_secret"}
--   aws_lightsail {"access_key_id","secret_access_key"}
-- provider_config 是非敏感配置（可安全下发前端）：
--   aliyun_cdt    {"site":"china|intl","region_id":"cn-hongkong","instance_id":"i-xxx"}
--   aws_lightsail {"region":"us-east-1","instance_name":"web-1"}
-- ---------------------------------------------------------------------------
CREATE TABLE accounts (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  -- 合法取值由 Rust 侧 ProviderId::parse 强校验；这里不加 CHECK，
  -- 否则每接入一家新云厂商都要改迁移，而迁移一旦执行过就不能改。
  provider        TEXT NOT NULL,
  name            TEXT NOT NULL,
  -- Base64(12B nonce ‖ AES-256-GCM 密文 ‖ 16B tag)，AAD 绑定 provider 与用途
  credentials_enc TEXT NOT NULL,
  provider_config TEXT NOT NULL DEFAULT '{}',
  -- 云侧身份：阿里云主账号 UID / AWS Account ID。用于识别「换号」而非「换密钥」。
  cloud_account_id TEXT,
  last_cron_at    INTEGER,
  -- 每次保存凭据或 provider_config +1；排队中的启停任务版本不符即作废。
  config_version  INTEGER NOT NULL DEFAULT 1,
  enabled         INTEGER NOT NULL DEFAULT 1,
  verified_at     INTEGER,
  last_error      TEXT,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);
CREATE INDEX idx_accounts_identity
  ON accounts (provider, cloud_account_id) WHERE cloud_account_id IS NOT NULL;
CREATE INDEX idx_accounts_provider ON accounts (provider, enabled);

-- ---------------------------------------------------------------------------
-- instances：实例（每个配置对应 1 台实例）
--
-- spot / keep_alive / stop_mode / schedule_* 只对 capabilities.scheduled_power
-- 与 spot_keep_alive 为 true 的 Provider 有意义；写入路径由能力闸门拦截，
-- 不是「靠 UI 不显示」。
--
-- monthly_quota_bytes：AWS 由 bundleId 推导（可按区域取半额度），
-- 阿里云为 NULL（配额是账号级，不在实例上）。
-- ---------------------------------------------------------------------------
CREATE TABLE instances (
  account_id          INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  -- Provider 侧主键：阿里云 InstanceId / AWS 光帆 instanceName
  instance_key        TEXT    NOT NULL,
  name                TEXT    NOT NULL DEFAULT '',
  region              TEXT    NOT NULL DEFAULT '',
  zone                TEXT    NOT NULL DEFAULT '',
  bundle_id           TEXT,
  monthly_quota_bytes INTEGER,
  status              TEXT    NOT NULL DEFAULT 'unknown',
  public_ip           TEXT,
  public_ipv6         TEXT,
  private_ip          TEXT,
  spot                INTEGER NOT NULL DEFAULT 0,
  -- 公网 IPv4 是否为静态 IP：只有静态 IP 停机再开机后不变。
  static_ip           INTEGER NOT NULL DEFAULT 0,
  keep_alive          INTEGER NOT NULL DEFAULT 0,
  stop_mode           TEXT    CHECK (stop_mode IS NULL OR stop_mode IN ('StopCharging', 'KeepCharging')),
  -- simple = 每日 HH:MM（schedule_*_time），advanced = 五字段 Cron（schedule_*_cron）
  schedule_mode       TEXT    CHECK (schedule_mode IS NULL OR schedule_mode IN ('simple', 'advanced')),
  schedule_start_time TEXT,
  schedule_stop_time  TEXT,
  schedule_start_cron TEXT,
  schedule_stop_cron  TEXT,
  last_schedule_at    INTEGER,
  -- 定时关机的毫秒时间戳。保活只在这之后的避让期内让路，
  -- 与「当天是否已关机」无关：当天稍后被抢占回收仍应重新拉起。
  last_schedule_stop_at INTEGER,
  updated_at          INTEGER NOT NULL,
  PRIMARY KEY (account_id, instance_key)
);
CREATE INDEX idx_instances_region ON instances (account_id, region);

-- ---------------------------------------------------------------------------
-- quota_rules：配额与阈值规则（用户配置；Cron 只读，绝不写）
--
-- 发现新的 quota subject 时用 INSERT ... ON CONFLICT DO NOTHING 补默认行，
-- 不覆盖用户已保存的值。
--
-- over_limit_action 的取值合法性由 Rust 按能力矩阵校验：
--   aliyun_cdt    stop_and_notify | notify_only
--   aws_lightsail stop_and_notify | notify_only
-- ---------------------------------------------------------------------------
CREATE TABLE quota_rules (
  account_id          INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope               TEXT    NOT NULL CHECK (scope IN ('account', 'instance')),
  subject             TEXT    NOT NULL DEFAULT '',
  label               TEXT    NOT NULL DEFAULT '',
  -- NULL = 使用 Provider 推导值（CDT 额度池 / Lightsail bundle）
  quota_override_bytes INTEGER,
  -- 阈值（字节）。0 = 不告警、不动作。
  threshold_bytes     INTEGER NOT NULL DEFAULT 0,
  over_limit_action   TEXT    NOT NULL DEFAULT 'stop_and_notify'
    CHECK (over_limit_action IN ('notify_only', 'stop_and_notify')),
  -- DDNS 联动：dns_enabled 为 1 时自动双栈（有 IPv4 发 A，有 IPv6 发 AAAA）发布到 dns_group_id 指定的分组。
  dns_enabled         INTEGER NOT NULL DEFAULT 0,
  -- 指向 dns_groups.id。NULL = 未绑定分组。
  dns_group_id        INTEGER REFERENCES dns_groups (id) ON DELETE SET NULL,
  -- 记录名（不含分组域名）。空串 = 用实例名派生。
  dns_label           TEXT    NOT NULL DEFAULT '',
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  PRIMARY KEY (account_id, scope, subject)
);

-- ---------------------------------------------------------------------------
-- usage_current：当前账期用量（测量状态；Cron 写，UI 读）
--
-- period 由 Provider::billing_period 决定：
--   aliyun_cdt    'YYYY-MM'（北京时间账期）
--   aws_lightsail 'YYYY-MM'（UTC 自然月）
-- quota_bytes 是采样时生效的配额快照：历史图表不会因中途改套餐/改覆盖值
-- 而被追溯篡改。NULL 表示配额未知，界面显示「未识别套餐」而不是 100%。
-- ---------------------------------------------------------------------------
CREATE TABLE usage_current (
  account_id  INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope       TEXT    NOT NULL CHECK (scope IN ('account', 'instance')),
  subject     TEXT    NOT NULL DEFAULT '',
  period      TEXT    NOT NULL,
  used_bytes  INTEGER NOT NULL DEFAULT 0,
  in_bytes    INTEGER NOT NULL DEFAULT 0,
  out_bytes   INTEGER NOT NULL DEFAULT 0,
  quota_bytes INTEGER,
  sampled_at  INTEGER,
  sample_status TEXT  NOT NULL DEFAULT 'ok'
    CHECK (sample_status IN ('ok', 'stale', 'error')),
  sample_error  TEXT,
  threshold_fired_period TEXT,
  stop_state TEXT NOT NULL DEFAULT 'idle' CHECK (stop_state IN ('idle', 'requested', 'confirmed', 'failed')),
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (account_id, scope, subject)
);

-- ---------------------------------------------------------------------------
-- usage_history：图表序列（小时 / 天两种桶，存「账期累计值」）
--
-- 合并小时与天到一张表（CDT 拆成 traffic_hourly / traffic_daily 两张），
-- 主键含 bucket，一次查询即可按粒度取数，索引也只有一条。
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
-- balances：账户余额快照（仅 capabilities.balance_query 为真的厂商写入）
--
-- 独立成表而不是塞进 usage_current：余额是**账号级**属性，
-- 与配额主体（可能多个）无关，放一起会产生重复行。
-- ---------------------------------------------------------------------------
CREATE TABLE balances (
  account_id INTEGER PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
  amount     REAL NOT NULL DEFAULT 0,
  currency   TEXT,
  cash       REAL,
  credit     REAL,
  sampled_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- usage_ledger：AWS 日增量账本（UTC 自然日）
--
-- 只有 aws_lightsail 写入。日常回溯 7 天，首次或断采后回扫当月，
-- 因此天然幂等；跨月只需按 day 前缀求和，无需任何重置任务。
-- ---------------------------------------------------------------------------
CREATE TABLE usage_ledger (
  account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope      TEXT    NOT NULL CHECK (scope IN ('account', 'instance')),
  subject    TEXT    NOT NULL DEFAULT '',
  day        TEXT    NOT NULL,
  in_bytes   INTEGER NOT NULL DEFAULT 0,
  out_bytes  INTEGER NOT NULL DEFAULT 0,
  hour_mask  INTEGER NOT NULL CHECK (hour_mask BETWEEN 1 AND 16777215),
  synced_at  INTEGER NOT NULL,
  PRIMARY KEY (account_id, scope, subject, day)
);
CREATE INDEX idx_usage_ledger_day ON usage_ledger (account_id, day);

-- ---------------------------------------------------------------------------
-- dns_groups：DDNS 分组。一个分组 = 一个 Cloudflare Zone + 一个默认域名后缀。
--
-- 之所以要分组：不同业务线常常落在不同 Zone（甚至不同 Cloudflare 账号），
-- 而「实例名 + 全局后缀」的旧模型逼所有人共用一个域名。
-- 分组独立存 Token（AES-GCM 加密），互不影响。
-- ---------------------------------------------------------------------------
CREATE TABLE dns_groups (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT    NOT NULL,
  zone_id     TEXT    NOT NULL,
  -- 记录名后缀，例如 `lightsail.example.com`：实例记录会成为 `<label>.lightsail.example.com`
  suffix      TEXT    NOT NULL,
  token_enc   TEXT    NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_dns_groups_name ON dns_groups (name);

-- ---------------------------------------------------------------------------
-- dns_records：每个 quota subject 对应 Cloudflare A / AAAA 记录的收敛状态
-- Zone / Token 来自 dns_groups（每个主体绑定一个分组）。
-- ---------------------------------------------------------------------------
CREATE TABLE dns_records (
  account_id    INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  scope         TEXT    NOT NULL CHECK (scope IN ('account', 'instance')),
  subject       TEXT    NOT NULL DEFAULT '',
  record_type   TEXT    NOT NULL DEFAULT 'A' CHECK (record_type IN ('A', 'AAAA')),
  group_id      INTEGER REFERENCES dns_groups (id) ON DELETE SET NULL,
  zone_id       TEXT    NOT NULL DEFAULT '',
  name          TEXT    NOT NULL DEFAULT '',
  record_id     TEXT,
  published_ip  TEXT,
  desired_state TEXT    NOT NULL DEFAULT 'unknown'
    CHECK (desired_state IN ('unknown', 'published', 'withdrawn')),
  pending_ip    TEXT,
  last_error    TEXT,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (account_id, scope, subject, record_type)
);
CREATE INDEX idx_dns_records_group ON dns_records (group_id,zone_id,record_id) WHERE record_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- event_logs：审计日志（用户可清空，绝不影响去重与冷却状态）
-- ---------------------------------------------------------------------------
CREATE TABLE event_logs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id  INTEGER REFERENCES accounts (id) ON DELETE CASCADE,
  scope       TEXT    NOT NULL DEFAULT '',
  subject     TEXT    NOT NULL DEFAULT '',
  kind        TEXT    NOT NULL,
  period      TEXT    NOT NULL DEFAULT '',
  detail      TEXT    NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL
);
CREATE INDEX idx_event_logs_recent ON event_logs (created_at DESC);
CREATE INDEX idx_event_logs_account ON event_logs (account_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- dedupe_keys：原子去重与冷却表（独立于 event_logs，清空日志不会导致重复告警/熔断）
--   threshold_fired:<acct>:<scope>:<subject>:<period>
--   alert_sent:<channel>:<acct>:<scope>:<subject>:<period>
--   collect_failed:<acct>:<hour_bucket>
--   health_stalled:<hour_bucket>
-- ---------------------------------------------------------------------------
CREATE TABLE dedupe_keys (
  key        TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_dedupe_keys_created ON dedupe_keys (created_at);

-- ---------------------------------------------------------------------------
-- jobs：任务状态机（202 Accepted + 轮询）
-- ---------------------------------------------------------------------------
CREATE TABLE jobs (
  id           TEXT PRIMARY KEY,
  account_id   INTEGER REFERENCES accounts (id) ON DELETE SET NULL,
  job_type     TEXT    NOT NULL,
  parent_id    TEXT REFERENCES jobs(id) ON DELETE CASCADE,
  total        INTEGER NOT NULL DEFAULT 0,
  completed    INTEGER NOT NULL DEFAULT 0,
  failed       INTEGER NOT NULL DEFAULT 0,
  status       TEXT    NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending', 'running', 'success', 'failed', 'unconfirmed')),
  lease_until  INTEGER,
  payload_json TEXT,
  result_msg   TEXT,
  error_msg    TEXT,
  created_at   INTEGER NOT NULL,
  started_at   INTEGER,
  finished_at  INTEGER
);
CREATE INDEX idx_jobs_active_action ON jobs (account_id)
  WHERE job_type IN ('start_instance','stop_instance','rotate_ip') AND status IN ('pending','running');
CREATE INDEX idx_jobs_parent ON jobs (parent_id, status);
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
  ('timezone',        'UTC+8', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('daily_report',    '{"enabled":false,"time":"09:00","timezone":"UTC+8"}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('advanced',        '{"log_level":"error","job_lock_ttl_ms":600000,"session_ttl_ms":604800000}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('telegram',        '{"enabled":false,"token_enc":null,"chat_id":null}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('bark',            '{"enabled":false,"server_url":"https://api.day.app","device_key_enc":null,"normal_level":"active","alert_level":"critical"}', CAST(strftime('%s','now') AS INTEGER) * 1000),
  ('turnstile',       '{"enabled":false,"site_key":null,"secret_enc":null}', CAST(strftime('%s','now') AS INTEGER) * 1000);
