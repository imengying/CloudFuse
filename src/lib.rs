//! # Worker 入口：路由分发、鉴权、异步任务
//!
//! ```text
//! fetch(req, env, ctx)
//!   ├─ 非 /api/*  → 转发给 ASSETS（前端静态资源，SPA 回退）
//!   └─ /api/*     → 路由分发
//!        ├─ 公开：/auth/session、/auth/login、/auth/logout
//!        └─ 受保护：校验 Cookie 里的 HMAC Token + sessions 表
//!             ├─ 读接口：直接 await
//!             └─ 写接口：建 job → 入队 → 202 + job_id
//! ```
//!
//! ## 能力矩阵的三道闸门
//!
//! 1. **DTO 层**：`/api/v1/providers` 把 `Capabilities` 原样下发，前端只按它渲染。
//! 2. **路由层**：写接口在解析参数前先查能力，不支持直接 403。
//! 3. **执行层**：`ProviderClient` 对不支持的调用返回 `Unsupported`，
//!    不会构造任何网络请求。

#[macro_use]
mod logging;

mod accounts;
mod ddns;
use accounts::*;
use ddns::*;

mod collector;
mod crypto;
mod db;
mod device;
mod dns;
mod http;
mod jobs;
mod models;
mod notifier;
mod pools;
mod provider;
mod view;
mod runtime;
mod scheduler;
mod tasks;

use std::collections::HashMap;

use serde::Serialize;
use worker::{
    Context, Env, Headers, Method, Request, Response, ResponseBuilder, ScheduleContext,
    ScheduledEvent, event,
};

use crate::crypto::{
    Crypto, MasterKey, SessionToken, TokenState, constant_time_str_eq, random_hex, random_id,
    session_cookie, session_token_from_cookie,
};
use crate::db::Db;
use crate::device::{client_ip, client_ua, same_origin_ok};
use crate::http::{query_map, query_str, read_json};
use crate::models::{
    AcceptedJob, ApiErrorBody, EventLogFilter, InstanceRow, JobDto, LoginRequest,
    QuotaRuleRow, UsageCurrentRow, now_ms, setting_key,
};
use crate::provider::{
    Capabilities, OverLimitAction, ProviderId, QuotaScope,
};

// ===========================================================================
// 常量
// ===========================================================================

const LOGIN_FAILURE_DELAY_MS: u64 = 350;
const SESSION_TOUCH_INTERVAL_MS: i64 = 300_000;
const MAX_JOBS: u32 = 50;
const MAX_EVENTS: u32 = 200;

// ===========================================================================
// 响应工具
// ===========================================================================

fn base_headers() -> worker::Result<Headers> {
    let headers = Headers::new();
    headers.set("X-Content-Type-Options", "nosniff")?;
    headers.set("X-Frame-Options", "DENY")?;
    headers.set("Referrer-Policy", "same-origin")?;
    headers.set("Cache-Control", "no-store")?;
    Ok(headers)
}

fn json_response<T: Serialize>(
    value: &T,
    status: u16,
    cookie: Option<String>,
) -> worker::Result<Response> {
    let headers = base_headers()?;
    if let Some(cookie) = cookie {
        headers.set("Set-Cookie", &cookie)?;
    }
    ResponseBuilder::new()
        .with_status(status)
        .with_headers(headers)
        .from_json(value)
}

fn ok<T: Serialize>(value: &T) -> worker::Result<Response> {
    json_response(value, 200, None)
}

fn error_response(status: u16, message: impl Into<String>) -> worker::Result<Response> {
    let body = ApiErrorBody::new(message);
    let mut response = json_response(&body, status, None)?;
    if status == 401 {
        let _ = response.headers_mut().set("X-Auth-Required", "1");
    }
    Ok(response)
}

fn error_with_code(status: u16, message: impl Into<String>, code: &str) -> worker::Result<Response> {
    let mut response = json_response(&ApiErrorBody::with_code(message, code), status, None)?;
    if status == 401 {
        let _ = response.headers_mut().set("X-Auth-Required", "1");
    }
    Ok(response)
}

// ===========================================================================
// 应用上下文
// ===========================================================================

enum TurnstileGate {
    Disabled,
    Required(String),
    Broken,
}

struct AppCtx {
    env: Env,
    db: Db,
    crypto: Crypto,
    timezone: String,
    advanced: models::AdvancedConfig,
    settings_map: HashMap<String, String>,
}

impl AppCtx {
    fn from_settings(env: Env, master: MasterKey, settings_map: HashMap<String, String>) -> Self {
        let db = Db::new(&env);
        let timezone = settings_map
            .get(setting_key::TIMEZONE)
            .cloned()
            .filter(|tz| models::is_supported_timezone(tz))
            .unwrap_or_else(|| models::DEFAULT_TIMEZONE.to_string());
        let advanced = models::AdvancedConfig::from_map(&settings_map);
        logging::set_level(logging::Level::parse(&advanced.log_level));

        Self {
            env,
            db,
            crypto: Crypto::new(master),
            timezone,
            advanced,
            settings_map,
        }
    }

    async fn load(env: &Env) -> worker::Result<Self> {
        let master = MasterKey::from_env(env)
            .map_err(|err| worker::Error::RustError(err.to_string()))?;
        let db = Db::new(env);
        let settings_map = db.get_settings_map().await?;
        Ok(Self::from_settings(env.clone(), master, settings_map))
    }

    fn turnstile_gate(&self) -> TurnstileGate {
        let config: models::TurnstileConfig =
            Db::json_from_map(&self.settings_map, setting_key::TURNSTILE);
        if !config.enabled {
            return TurnstileGate::Disabled;
        }
        if !config.is_complete() {
            return TurnstileGate::Broken;
        }
        let enc = config.secret_enc.as_deref().unwrap_or_default();
        match self.crypto.try_decrypt(enc, &crypto::aad("turnstile", "secret")) {
            Some(secret) if !secret.trim().is_empty() => {
                TurnstileGate::Required(secret.trim().to_string())
            }
            _ => TurnstileGate::Broken,
        }
    }

    fn turnstile_site_key(&self) -> String {
        let config: models::TurnstileConfig =
            Db::json_from_map(&self.settings_map, setting_key::TURNSTILE);
        if config.enabled && config.is_complete() {
            config.site_key.unwrap_or_default()
        } else {
            String::new()
        }
    }
}

fn session_claims_with_key(master: &MasterKey, req: &Request, now: i64) -> Option<SessionClaims> {
    let header = req.headers().get("Cookie").ok().flatten();
    let token = session_token_from_cookie(header.as_deref())?;
    match SessionToken::new(master).verify(&token, now) {
        TokenState::Valid { expires_at, sid } => Some(SessionClaims { expires_at, sid }),
        _ => None,
    }
}

/// 仅在距上次活跃超过 5 分钟时通过 `wait_until` 异步刷新 `last_seen_at`，不阻塞响应路径。
fn maybe_touch_session(ctx: &Context, db: &Db, sid: &str, last_seen_at: i64, now: i64) {
    if now.saturating_sub(last_seen_at) < SESSION_TOUCH_INTERVAL_MS {
        return;
    }
    let db = db.clone();
    let sid = sid.to_string();
    ctx.wait_until(async move {
        let _ = db.touch_session(&sid, now).await;
    });
}

struct SessionClaims {
    expires_at: i64,
    sid: String,
}

fn migration_hint(err: &worker::Error) -> String {
    let raw = err.to_string();
    let lowered = raw.to_ascii_lowercase();
    if lowered.contains("no such table") || lowered.contains("no such column") {
        return format!(
            "数据库尚未初始化：请先执行迁移。本地用 `bun run db:migrate:local`，\
             线上用 `bun run db:migrate:remote`。（原始错误：{raw}）"
        );
    }
    raw
}

async fn sleep_ms(ms: u64) {
    worker::Delay::from(std::time::Duration::from_millis(ms)).await;
}

fn env_value(app: &AppCtx, key: &str) -> Option<String> {
    app.env
        .secret(key)
        .ok()
        .map(|v| v.to_string())
        .or_else(|| app.env.var(key).ok().map(|v| v.to_string()))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn verify_credentials(app: &AppCtx, username: &str, password: &str) -> bool {
    let (Some(expected_user), Some(expected_pass)) = (
        env_value(app, "ADMIN_USERNAME"),
        env_value(app, "ADMIN_PASSWORD"),
    ) else {
        return false;
    };
    let user_ok = constant_time_str_eq(username, &expected_user);
    let pass_ok = constant_time_str_eq(password, &expected_pass);
    user_ok & pass_ok
}

// ===========================================================================
// DTO
// ===========================================================================

#[derive(Serialize)]
struct ProviderMetaOut {
    id: &'static str,
    name: &'static str,
    capabilities: Capabilities,
    /// 该厂商允许的超限动作。
    /// 允许的超限动作，连同**服务端给出的展示文案**。
    ///
    /// 早先前端自己维护一张 `{值: 文案}` 表，两边一旦不同步就会出现
    /// 「下拉里叫法变了、通知文案没变」这种割裂。
    allowed_over_limit_actions: Vec<OverLimitActionOut>,
    quota_scope: &'static str,
    period_label: &'static str,
    /// 凭据字段（前端据此渲染表单）。
    credential_fields: Vec<CredentialField>,
    config_fields: Vec<ConfigField>,
}

#[derive(Serialize)]
struct OverLimitActionOut {
    value: &'static str,
    label: &'static str,
}

#[derive(Serialize)]
struct CredentialField {
    key: &'static str,
    label: &'static str,
    secret: bool,
    required: bool,
}

#[derive(Serialize)]
struct ConfigField {
    key: &'static str,
    label: &'static str,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    max: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
    /// `kind = "select"` 时的候选项（前端不再硬编码任何厂商选项）。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    options: Vec<SelectOption>,
}

#[derive(Serialize)]
struct SelectOption {
    value: &'static str,
    label: &'static str,
}

#[derive(Serialize)]
struct OverviewAccount {
    id: i64,
    name: String,
    provider: &'static str,
    provider_name: &'static str,
    region_name: String,
    capabilities: Capabilities,
    enabled: bool,
    verified_at: Option<i64>,
    last_error: Option<String>,
    config_version: i64,
    /// 非敏感配置（原样回传，前端据此填充表单）。
    config: serde_json::Value,
    balance: Option<BalanceOut>,
    instances: Vec<InstanceOut>,
    quotas: Vec<QuotaOut>,
    monitored_pool: Option<String>,
    rules: Vec<QuotaRuleSummaryOut>,
    tags: Vec<TagOut>,
}

#[derive(Serialize)]
struct QuotaRuleSummaryOut {
    scope: String,
    subject: String,
    quota_override_gb: Option<f64>,
    threshold_gb: f64,
    over_limit_action: String,
    dns_enabled: bool,
    dns_group_id: Option<i64>,
    dns_label: String,
}

#[derive(Serialize)]
struct TagOut {
    text: String,
    /// `danger` / `warn` / `info` / `neutral`，前端直接拼成 class。
    tone: &'static str,
    /// 悬浮说明；空串表示不需要提示。
    tip: String,
}

#[derive(Serialize)]
struct BalanceOut {
    amount: f64,
    currency: Option<String>,
    cash: Option<f64>,
    credit: Option<f64>,
    /// 可用余额的展示文本（含币种符号）。
    display: String,
    /// 现金 / 信用分的展示文本；后端未提供时为 `None`。
    ///
    /// 与 `display` 同一套格式化规则，前端不再各写 `.toFixed(2)`。
    cash_display: Option<String>,
    credit_display: Option<String>,
}

#[derive(Serialize)]
struct InstanceOut {
    key: String,
    name: String,
    region: String,
    region_name: String,
    zone: String,
    bundle_id: Option<String>,
    status: String,
    status_label: String,
    public_ip: Option<String>,
    public_ipv6: Option<String>,
    /// 公网地址的遮罩形式（默认展示这个，点眼睛才显示完整值）。
    ///
    /// 遮罩规则在后端实现并单测覆盖：写错会泄露本该隐藏的地址，
    /// 而这类错误在界面上「看起来正常」。
    public_ip_masked: Option<String>,
    public_ipv6_masked: Option<String>,
    private_ip: Option<String>,
    /// 公网 IPv4 是否为静态 IP：只有静态 IP 停机再开机后不变。
    static_ip: bool,
    /// 电源相关字段只在能力允许时下发（前端无需再判断）。
    #[serde(skip_serializing_if = "Option::is_none")]
    spot: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keep_alive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule: Option<ScheduleOut>,
}

#[derive(Serialize)]
struct ScheduleOut {
    mode: String,
    /// simple 模式：每日 `HH:MM`
    start_time: Option<String>,
    stop_time: Option<String>,
    /// advanced 模式：五字段 Cron
    start_cron: Option<String>,
    stop_cron: Option<String>,
    last_run_at: Option<i64>,
}

#[derive(Serialize)]
struct QuotaOut {
    scope: &'static str,
    subject: String,
    label: String,
    period: String,
    used_bytes: i64,
    in_bytes: i64,
    out_bytes: i64,
    quota_bytes: Option<i64>,
    percent: Option<f64>,
    used_human: String,
    quota_human: Option<String>,
    /// 入 / 出向的展示文本（仅能力允许时才有意义，但算好不影响渲染）。
    in_human: String,
    out_human: String,
    /// 阈值展示文本；阈值为 0 时为 `None`（表示「未设置」而非「0 GB」）。
    threshold_human: Option<String>,
    /// 进度条填充宽度（0..=100），前端直接用作 CSS 宽度。
    bar_width: f64,
    /// 阈值在进度条上的刻度位置（%）；`None` = 不画刻度。
    threshold_tick: Option<f64>,
    /// 语义色阶（ok / warn / danger / unknown），前端映射成 CSS 类名。
    tone: &'static str,
    /// 百分比展示文本（一位小数）；额度未知时为 `None`。
    percent_text: Option<String>,
    /// 生效额度（GB，自动识别或手动覆盖）。
    quota_gb: Option<f64>,
    /// 用户显式填写的手动额度覆盖（GB）；未设置时为 `None`，避免表单保存时把自动识别值误写死。
    quota_override_gb: Option<f64>,
    sample_status: String,
    sample_error: Option<String>,
    sampled_at: Option<i64>,
    threshold_bytes: i64,
    /// 阈值在表单里的 GB 数值（直接回填输入框）。
    threshold_gb: f64,
    over_limit_action: &'static str,
    over_limit_label: &'static str,
    dns_enabled: bool,
    /// 绑定的 DDNS 分组 ID（`None` = 未选）。
    dns_group_id: Option<i64>,
    /// 记录名（不含分组后缀）；空串表示按实例名派生。
    dns_label: String,
    /// 实际会发布的完整域名（未选分组时为 `None`）。
    dns_record_name: Option<String>,
    threshold_fired: bool,
    /// 是否处于流量熔断停机锁定态（禁止开机）。
    threshold_blocked: bool,
    stop_state: models::StopState,
    /// DNS 状态。
    dns: Option<DnsOut>,
}

#[derive(Serialize)]
struct DnsOut {
    /// 所属分组名（便于在卡片上一眼看出发布到哪个域名）。
    group_name: String,
    name: String,
    published_ip: Option<String>,
    published_ipv6: Option<String>,
    desired_state: String,
    last_error: Option<String>,
}

#[derive(Serialize)]
struct OverviewOut {
    accounts: Vec<OverviewAccount>,
    /// 顶栏汇总。后端算好，前端只负责渲染。
    summary: SummaryOut,
    timezone: String,
    /// DDNS 分组列表（不含 Token）。实例侧的「开启 DDNS」下拉框直接用它。
    dns_groups: Vec<dns::DnsGroupDto>,
}

/// 生成策略标签。
///
/// 目标是把「这台账号开了哪些自动化」压缩成一眼能扫完的一行。
/// 只展示**实际生效**的项：能力不支持的不显示，光开了开关但没配完整
/// 的也说明清楚（例如 DDNS 未选分组），避免「看起来开了其实没跑」。
fn build_tags(
    caps: &Capabilities,
    rules: &[QuotaRuleRow],
    enabled: bool,
) -> Vec<TagOut> {
    let mut tags = Vec::new();
    let scope = caps.quota_scope.as_str();
    let active_rules: Vec<&QuotaRuleRow> = rules.iter().filter(|r| r.scope == scope).collect();

    if !enabled {
        tags.push(TagOut {
            text: "已停用".into(),
            tone: "neutral",
            tip: "停用的账号不参与定时巡检".into(),
        });
    }

    // 仅在未配置任何阈值时提醒（已设阈值与超限停机动作不在卡片上重复堆叠标签）
    let with_threshold = active_rules.iter().filter(|r| r.threshold_bytes > 0).count();
    if with_threshold == 0 {
        tags.push(TagOut {
            text: "未设阈值".into(),
            tone: "warn",
            tip: "没有任何主体设置告警阈值，超量不会提醒".into(),
        });
    }

    // DDNS：区分「真的在发布」与「开了但没选分组」
    let dns_on = active_rules.iter().filter(|r| r.dns_on()).count();
    if dns_on > 0 {
        let missing_group = active_rules
            .iter()
            .filter(|r| r.dns_on() && r.dns_group_id.is_none())
            .count();
        if missing_group > 0 {
            tags.push(TagOut {
                text: format!("DDNS 未完成 {missing_group} 项"),
                tone: "warn",
                tip: "已开启 DDNS 但未选择分组，这些主体不会发布记录".into(),
            });
        } else {
            tags.push(TagOut {
                text: format!("DDNS {dns_on} 项"),
                tone: "info",
                tip: "自动同步 Cloudflare A / AAAA 记录".into(),
            });
        }
    }

    tags
}

/// 控制台顶部的四格汇总。
///
/// 放在后端算的理由：「最高配额占用」需要跨账号比较并挑出最紧的那一项，
/// 「累计流量」要做单位换算 —— 这些都是业务口径，前端不应该再实现一遍。
#[derive(Serialize)]
struct SummaryOut {
    /// 已启用的账号数 / 账号总数。
    accounts_enabled: usize,
    accounts_total: usize,
    /// 运行中的实例数（按各账号实例状态统计）。
    instances_running: usize,
    /// 实例总数。
    instances_total: usize,
    /// 本账期累计用量（字节）与其展示文本。
    used_bytes: i64,
    used_human: String,
    /// 占用最高的配额主体；没有任何可用采样时为 `None`。
    worst_subject: Option<String>,
    worst_percent: Option<f64>,
    /// 占用百分比的展示文本（一位小数）。
    worst_percent_text: Option<String>,
    /// 本账期已触发阈值的配额主体数量。
    threshold_fired: usize,
}

fn build_summary(accounts: &[OverviewAccount]) -> SummaryOut {
    let mut instances_running = 0usize;
    let mut instances_total = 0usize;
    let mut used_bytes = 0i64;
    let mut threshold_fired = 0usize;
    let mut worst: Option<(&str, f64)> = None;

    for account in accounts {
        for instance in &account.instances {
            instances_total += 1;
            // `status` 是后端下发的字符串键，直接比较避免前端再映射一次
            if instance.status == "running" {
                instances_running += 1;
            }
        }
        for quota in &account.quotas {
            used_bytes = used_bytes.saturating_add(quota.used_bytes.max(0));
            if quota.threshold_fired {
                threshold_fired += 1;
            }
            if let Some(percent) = quota.percent
                && worst.is_none_or(|(_, best)| percent > best)
            {
                worst = Some((quota.label.as_str(), percent));
            }
        }
    }

    SummaryOut {
        accounts_enabled: accounts.iter().filter(|account| account.enabled).count(),
        accounts_total: accounts.len(),
        instances_running,
        instances_total,
        used_bytes,
        used_human: models::human_bytes(used_bytes),
        worst_subject: worst.map(|(label, _)| label.to_string()),
        worst_percent: worst.map(|(_, percent)| percent),
        worst_percent_text: view::percent_text(worst.map(|(_, percent)| percent)),
        threshold_fired,
    }
}

fn provider_meta() -> Vec<ProviderMetaOut> {
    ProviderId::ALL
        .into_iter()
        .map(|id| {
            let caps = id.capabilities();
            ProviderMetaOut {
                id: id.as_str(),
                name: id.display_name(),
                capabilities: caps,
                allowed_over_limit_actions: caps
                    .allowed_over_limit_actions()
                    .into_iter()
                    .map(|action| OverLimitActionOut {
                        value: action.as_str(),
                        label: action.label(),
                    })
                    .collect(),
                quota_scope: caps.quota_scope.as_str(),
                period_label: caps.period_label,
                credential_fields: match id {
                    ProviderId::AliyunCdt => vec![
                        CredentialField {
                            key: "access_key_id",
                            label: "AccessKey ID",
                            secret: false,
                            required: true,
                        },
                        CredentialField {
                            key: "access_key_secret",
                            label: "AccessKey Secret",
                            secret: true,
                            required: true,
                        },
                    ],
                    ProviderId::AwsLightsail => vec![
                        CredentialField {
                            key: "access_key_id",
                            label: "Access Key ID",
                            secret: false,
                            required: true,
                        },
                        CredentialField {
                            key: "secret_access_key",
                            label: "Secret Access Key",
                            secret: true,
                            required: true,
                        },
                    ],
                },
                config_fields: match id {
                    ProviderId::AliyunCdt => vec![
                        ConfigField {
                            key: "site",
                            label: "站点",
                            kind: "select",
                            max: None,
                            hint: None,
                            options: vec![
                                SelectOption { value: "china", label: "中国站（CNY）" },
                                SelectOption { value: "intl", label: "国际站（USD）" },
                            ],
                        },
                        ConfigField {
                            key: "region_id",
                            label: "地域",
                            kind: "select",
                            max: None,
                            hint: None,
                            options: provider::aliyun::KNOWN_REGIONS
                                .iter()
                                .map(|(value, label)| SelectOption { value, label })
                                .collect(),
                        },
                        ConfigField {
                            key: "instance_id",
                            label: "实例 ID",
                            kind: "text",
                            max: None,
                            hint: None,
                            options: Vec::new(),
                        },
                    ],
                    ProviderId::AwsLightsail => vec![
                        ConfigField {
                            key: "region",
                            label: "区域",
                            kind: "select",
                            max: None,
                            hint: None,
                            options: provider::lightsail::KNOWN_REGIONS
                                .iter()
                                .map(|(value, label)| SelectOption { value, label })
                                .collect(),
                        },
                        ConfigField {
                            key: "instance_name",
                            label: "实例名称 / ID",
                            kind: "text",
                            max: None,
                            hint: None,
                            options: Vec::new(),
                        },
                    ],
                },
            }
        })
        .collect()
}

// ===========================================================================
// 概览
// ===========================================================================

async fn build_overview(app: &AppCtx) -> worker::Result<OverviewOut> {
    // 1 次 D1 `batch()` RPC 替代 O(5N+5) N+1 查询，最大化降低延迟与请求开销。
    Ok(assemble_overview(app, app.db.load_overview_snapshot().await?))
}

fn assemble_overview(app: &AppCtx, snapshot: db::OverviewSnapshot) -> OverviewOut {
    let db::OverviewSnapshot {
        accounts,
        dns_groups,
        instances: all_instances,
        rules: all_rules,
        usage: all_usage,
        dns_records: mut dns_records_map,
        balances: mut balances_map,
    } = snapshot;

    let mut instances_map: HashMap<i64, Vec<InstanceRow>> = HashMap::new();
    for row in all_instances {
        instances_map.entry(row.account_id).or_default().push(row);
    }
    let mut rules_map: HashMap<i64, Vec<&QuotaRuleRow>> = HashMap::new();
    for row in &all_rules {
        rules_map.entry(row.account_id).or_default().push(row);
    }
    let mut usage_map: HashMap<i64, Vec<UsageCurrentRow>> = HashMap::new();
    for row in all_usage {
        usage_map.entry(row.account_id).or_default().push(row);
    }

    let mut monitored_pools = pools::monitored_pools(&accounts, &instances_map, &usage_map);
    let mut out = Vec::with_capacity(accounts.len());
    for account in &accounts {
        let Some(provider) = account.provider_id() else {
            continue;
        };
        let caps = provider.capabilities();
        let config: serde_json::Value =
            serde_json::from_str(&account.provider_config).unwrap_or(serde_json::json!({}));

        let parsed_config = provider::ProviderConfig::parse(provider, &account.provider_config).ok();

        let mut instances = instances_map.remove(&account.id).unwrap_or_default();
        // 首次采集成功前（尚未通过凭据核验）按配置补一条占位实例，
        // 让卡片在首轮同步前就能展示地域与换 IP / 电源入口；
        // 已核验过的账号若实例为空（例如云端控制台已删除），不补占位。
        if instances.is_empty()
            && account.verified_at.is_none()
            && account.cloud_account_id.is_none()
            && let Some(parsed) = parsed_config.as_ref()
        {
            let (_, _, instance_key, region) = parsed.primary_target();
            if !instance_key.is_empty() {
                instances.push(InstanceRow {
                    account_id: account.id,
                    instance_key,
                    name: account.name.clone(),
                    region,
                    zone: String::new(),
                    bundle_id: None,
                    monthly_quota_bytes: None,
                    status: "unknown".into(),
                    public_ip: None,
                    public_ipv6: None,
                    private_ip: None,
                    spot: 0,
                    static_ip: 0,
                    keep_alive: 0,
                    stop_mode: None,
                    schedule_mode: None,
                    schedule_start_time: None,
                    schedule_stop_time: None,
                    schedule_start_cron: None,
                    schedule_stop_cron: None,
                    last_schedule_at: None,
                    last_schedule_stop_at: None,
                });
            }
        }
        let rules: Vec<QuotaRuleRow> = rules_map
            .remove(&account.id)
            .unwrap_or_default()
            .into_iter()
            .cloned()
            .collect();
        let usage = usage_map.remove(&account.id).unwrap_or_default();
        let dns_records = dns_records_map.remove(&account.id).unwrap_or_default();
        let balance = if caps.balance_query {
            balances_map.remove(&account.id)
        } else {
            None
        };

        let quotas_out =
            build_quotas(provider, &caps, &instances, &rules, &usage, &dns_groups, &dns_records);
        let tags = build_tags(&caps, &rules, account.is_enabled());
        let raw_region = instances
            .first()
            .map(|inst| inst.region.clone())
            .filter(|r| !r.is_empty())
            .or_else(|| parsed_config.as_ref().map(|parsed| parsed.primary_target().3))
            .unwrap_or_default();
        let region_name = provider.region_display_name(&raw_region).to_string();
        out.push(OverviewAccount {
            monitored_pool: monitored_pools.remove(&account.id),
            id: account.id,
            name: account.name.clone(),
            provider: provider.as_str(),
            provider_name: provider.display_name(),
            region_name,
            capabilities: caps,
            enabled: account.is_enabled(),
            verified_at: account.verified_at,
            last_error: account.last_error.clone(),
            config_version: account.config_version,
            config,
            balance: balance.map(|(balance, _sampled_at)| BalanceOut {
                display: models::human_amount(balance.amount, balance.currency.as_deref()),
                cash_display: balance
                    .cash
                    .map(|value| models::human_amount(value, balance.currency.as_deref())),
                credit_display: balance
                    .credit
                    .map(|value| models::human_amount(value, balance.currency.as_deref())),
                amount: balance.amount,
                currency: balance.currency,
                cash: balance.cash,
                credit: balance.credit,
            }),
            instances: instances
                .iter()
                .map(|instance| instance_out(provider, instance, &caps))
                .collect(),
            rules: rules
                .iter()
                .map(|rule| QuotaRuleSummaryOut {
                    scope: rule.scope.clone(),
                    subject: rule.subject.clone(),
                    quota_override_gb: rule
                        .quota_override_bytes
                        .filter(|b| *b > 0)
                        .map(view::bytes_to_gb),
                    threshold_gb: view::bytes_to_gb(rule.threshold_bytes),
                    over_limit_action: rule.over_limit_action.clone(),
                    dns_enabled: rule.dns_on(),
                    dns_group_id: rule.dns_group_id,
                    dns_label: rule.dns_label.clone(),
                })
                .collect(),
            tags,
            quotas: quotas_out,
        });
    }

    let groups_dto = assemble_dns_group_dtos(&dns_groups, &accounts, &all_rules);
    let summary = build_summary(&out);
    OverviewOut {
        accounts: out,
        summary,
        timezone: app.timezone.clone(),
        dns_groups: groups_dto,
    }
}

/// 实例 DTO。**电源相关字段只在能力允许时出现**，前端无需二次判断。
fn instance_out(provider: ProviderId, instance: &InstanceRow, caps: &Capabilities) -> InstanceOut {
    let status = instance.status_enum();
    InstanceOut {
        key: instance.instance_key.clone(),
        name: instance.name.clone(),
        region_name: provider.region_display_name(&instance.region).to_string(),
        region: instance.region.clone(),
        zone: instance.zone.clone(),
        bundle_id: instance.bundle_id.clone(),
        status: db::status_key(&status).to_string(),
        status_label: status.label(),
        public_ip: instance.public_ip.clone(),
        public_ipv6: instance.public_ipv6.clone(),
        public_ip_masked: instance.public_ip.as_deref().map(view::mask_address),
        public_ipv6_masked: instance.public_ipv6.as_deref().map(view::mask_address),
        private_ip: instance.private_ip.clone(),
        static_ip: instance.static_ip != 0,
        spot: caps.spot_keep_alive.then(|| instance.is_spot()),
        keep_alive: caps.spot_keep_alive.then(|| instance.keep_alive_enabled()),
        stop_mode: caps
            .scheduled_power
            .then(|| instance.stop_mode.clone())
            .flatten(),
        schedule: caps.scheduled_power.then(|| ScheduleOut {
            mode: instance
                .schedule_mode
                .clone()
                .unwrap_or_else(|| "simple".into()),
            start_time: instance.schedule_start_time.clone(),
            stop_time: instance.schedule_stop_time.clone(),
            start_cron: instance.schedule_start_cron.clone(),
            stop_cron: instance.schedule_stop_cron.clone(),
            last_run_at: instance.last_schedule_at,
        }),
    }
}

fn build_quotas(
    provider: ProviderId,
    caps: &Capabilities,
    instances: &[InstanceRow],
    rules: &[QuotaRuleRow],
    usage: &[UsageCurrentRow],
    dns_groups: &[dns::DnsGroup],
    dns_records: &[db::DnsRecordView],
) -> Vec<QuotaOut> {
    let mut out = Vec::new();
    for row in usage {
        let Some(scope) = QuotaScope::parse(&row.scope) else {
            continue;
        };
        // 只展示与当前配额粒度匹配的主体（防止脏数据让前端错乱）
        if scope != caps.quota_scope {
            continue;
        }
        // 实例级配额：若实例已在云控制台被删除并被 prune_instances 清理，卡片上不再残留旧进度条
        // （部分区域查询失败时 prune=false，实例快照仍保留，因此 stale 告警不会丢失）
        if scope == QuotaScope::Instance
            && !instances.iter().any(|instance| instance.instance_key == row.subject)
        {
            continue;
        }
        let rule = rules
            .iter()
            .find(|rule| rule.scope == row.scope && rule.subject == row.subject);
        let label = rule
            .map(|rule| rule.label.clone())
            .filter(|label| !label.is_empty())
            .or_else(|| {
                instances
                    .iter()
                    .find(|instance| instance.instance_key == row.subject)
                    .map(|instance| format!("{}（{}）", instance.name, instance.region))
            })
            .unwrap_or_else(|| row.subject.clone());

        let action = rule
            .and_then(|rule| OverLimitAction::parse(&rule.over_limit_action))
            .unwrap_or(OverLimitAction::StopAndNotify);

        // DDNS 绑定：分组 + 记录名（留空则按主体基名派生）
        let bound_group = rule
            .and_then(|rule| rule.dns_group_id)
            .and_then(|id| dns_groups.iter().find(|group| group.id == id));
        let dns_label = rule.map(|rule| rule.dns_label.clone()).unwrap_or_default();
        let label_for_record = if dns_label.trim().is_empty() {
            dns::instance_label_to_record(provider.dns_subject_base(&row.subject))
        } else {
            dns_label.clone()
        };
        let dns_record_name = bound_group.map(|group| group.record_name(&label_for_record));
        let subject_records: Vec<&db::DnsRecordView> = dns_records
            .iter()
            .filter(|record| record.scope == row.scope && record.subject == row.subject)
            .collect();
        let v4_record = subject_records.iter().find(|r| r.record_type == "A");
        let v6_record = subject_records.iter().find(|r| r.record_type == "AAAA");
        let merged_desired_state = if subject_records.iter().any(|r| r.desired_state == "published") {
            "published".to_string()
        } else if subject_records.iter().any(|r| r.desired_state == "withdrawn") {
            "withdrawn".to_string()
        } else {
            "unknown".to_string()
        };
        let merged_errors: Vec<String> = subject_records
            .iter()
            .filter_map(|r| {
                r.last_error
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|err| format!("{}: {err}", r.record_type))
            })
            .collect();
        let merged_last_error = (!merged_errors.is_empty()).then(|| merged_errors.join("；"));

        let percent = provider::quota::usage_percent(row.used_bytes, row.quota_bytes);
        let fired = row.threshold_fired_this_period();
        out.push(QuotaOut {
            scope: scope.as_str(),
            subject: row.subject.clone(),
            label,
            period: row.period.clone(),
            used_bytes: row.used_bytes,
            in_bytes: row.in_bytes,
            out_bytes: row.out_bytes,
            quota_bytes: row.quota_bytes,
            percent,
            used_human: models::human_bytes_for_unit(row.used_bytes, caps.quota_unit),
            quota_human: row
                .quota_bytes
                .map(|bytes| models::human_bytes_for_unit(bytes, caps.quota_unit)),
            in_human: models::human_bytes_for_unit(row.in_bytes, caps.quota_unit),
            out_human: models::human_bytes_for_unit(row.out_bytes, caps.quota_unit),
            threshold_human: rule
                .map(|rule| rule.threshold_bytes)
                .filter(|bytes| *bytes > 0)
                .map(|bytes| models::human_bytes_for_unit(bytes, caps.quota_unit)),
            bar_width: view::bar_width(percent),
            threshold_tick: view::threshold_tick(
                rule.map(|rule| rule.threshold_bytes).unwrap_or(0),
                row.quota_bytes,
            ),
            tone: view::tone_for_percent(percent).as_str(),
            percent_text: view::percent_text(percent),
            quota_gb: row.quota_bytes.map(view::bytes_to_gb),
            quota_override_gb: rule
                .and_then(|r| r.quota_override_bytes)
                .filter(|b| *b > 0)
                .map(view::bytes_to_gb),
            sample_status: row.sample_status.clone(),
            sample_error: row.sample_error.clone(),
            sampled_at: row.sampled_at,
            threshold_bytes: rule.map(|rule| rule.threshold_bytes).unwrap_or(0),
            threshold_gb: view::bytes_to_gb(rule.map(|rule| rule.threshold_bytes).unwrap_or(0)),
            over_limit_action: action.as_str(),
            over_limit_label: action.label(),
            dns_enabled: rule.is_some_and(|rule| rule.dns_on()),
            dns_group_id: bound_group.map(|group| group.id),
            dns_label,
            dns_record_name: dns_record_name.clone(),
            threshold_fired: fired,
            stop_state: row.stop_state,
            threshold_blocked: fired && action == OverLimitAction::StopAndNotify,
            dns: dns_record_name.map(|name| DnsOut {
                group_name: bound_group.map(|group| group.name.clone()).unwrap_or_default(),
                name,
                published_ip: v4_record.and_then(|r| r.published_ip.clone()),
                published_ipv6: v6_record.and_then(|r| r.published_ip.clone()),
                desired_state: merged_desired_state,
                last_error: merged_last_error,
            }),
        });
    }
    out
}

// ===========================================================================
// 认证
// ===========================================================================

#[derive(Serialize)]
struct SessionOut {
    authenticated: bool,
    turnstile_site_key: String,
    expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    overview: Option<OverviewOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    settings: Option<serde_json::Value>,
}

async fn handle_session(
    env: Env,
    ctx: &Context,
    db: Db,
    master: MasterKey,
    req: &Request,
    now: i64,
) -> worker::Result<Response> {
    let params = query_map(req);
    let want_overview = query_str(&params, "overview") == Some("1");
    let cookie_claims = session_claims_with_key(&master, req, now);

    if want_overview && let Some(claims) = cookie_claims {
        let (settings_map, last_seen, snapshot) =
            db.load_bootstrap_snapshot(&claims.sid, now).await?;
        let app = AppCtx::from_settings(env, master, settings_map);
        return if let Some(last_seen) = last_seen {
            maybe_touch_session(ctx, &app.db, &claims.sid, last_seen, now);
            ok(&SessionOut {
                authenticated: true,
                turnstile_site_key: app.turnstile_site_key(),
                expires_at: Some(claims.expires_at),
                overview: Some(assemble_overview(&app, snapshot)),
                settings: Some(settings_payload(&app)),
            })
        } else {
            ok(&SessionOut {
                authenticated: false,
                turnstile_site_key: app.turnstile_site_key(),
                expires_at: None,
                overview: None,
                settings: None,
            })
        };
    }

    let sid = cookie_claims.as_ref().map(|c| c.sid.as_str());
    let (settings_map, last_seen) = db.load_request_context(sid, now).await?;
    let app = AppCtx::from_settings(env, master, settings_map);
    let active_claims = cookie_claims.filter(|_| last_seen.is_some());
    if let (Some(claims), Some(last_seen)) = (&active_claims, last_seen) {
        maybe_touch_session(ctx, &app.db, &claims.sid, last_seen, now);
    }

    ok(&SessionOut {
        authenticated: active_claims.is_some(),
        turnstile_site_key: app.turnstile_site_key(),
        expires_at: active_claims.as_ref().map(|c| c.expires_at),
        overview: None,
        settings: None,
    })
}

fn request_is_https(req: &Request) -> bool {
    if let Ok(Some(proto)) = req.headers().get("X-Forwarded-Proto") {
        let first = proto.split(',').next().unwrap_or("").trim();
        if first.eq_ignore_ascii_case("https") {
            return true;
        }
        if first.eq_ignore_ascii_case("http") {
            return false;
        }
    }
    req.url()
        .map(|u| u.scheme().eq_ignore_ascii_case("https"))
        .unwrap_or(true)
}

async fn handle_login(
    env: Env,
    db: Db,
    master: MasterKey,
    mut req: Request,
    now: i64,
) -> worker::Result<Response> {
    if !same_origin_ok(&req) {
        return error_with_code(403, "跨站请求被拒绝", "cross_origin");
    }

    let ip = client_ip(&req).unwrap_or_else(|| "unknown".into());
    // 登录限流按 IP 分桶。存哈希而不是明文 IP：这张表只为计数，
    // 留着明文等于额外保存一份用户身份信息。
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, ip.as_bytes());
    let bucket = format!("ip:{}", hex::encode(sha2::Digest::finalize(hasher)));
    let (settings_map, allowed) = db
        .load_login_bootstrap(&bucket, now, 10, 5 * 60_000)
        .await?;
    if !allowed {
        let mut response = error_with_code(429, "登录尝试过于频繁，请 5 分钟后重试", "login_rate_limited")?;
        response.headers_mut().set("Retry-After", "300")?;
        return Ok(response);
    }
    let app = AppCtx::from_settings(env, master, settings_map);

    let payload: LoginRequest = match read_json(&mut req).await {
        Ok(payload) => payload,
        Err(err) => return error_response(400, err),
    };

    match app.turnstile_gate() {
        TurnstileGate::Disabled => {}
        TurnstileGate::Broken => {
            return error_with_code(
                500,
                "人机校验配置异常，请检查私钥与 MASTER_KEY",
                "turnstile_broken",
            );
        }
        TurnstileGate::Required(secret) => {
            let remote_ip = client_ip(&req);
            match runtime::timeout(
                8_000,
                verify_turnstile(&secret, &payload.turnstile_token, remote_ip.as_deref()),
            )
            .await
            .unwrap_or_else(|e| Err(e.into()))
            {
                Ok(true) => {}
                Ok(false) => {
                    sleep_ms(LOGIN_FAILURE_DELAY_MS).await;
                    return error_with_code(403, "人机校验未通过，请刷新页面后重试", "turnstile_failed");
                }
                Err(err) => {
                    log_error!("Turnstile 校验服务异常：{err}");
                    return error_with_code(502, "人机校验服务暂时不可用", "turnstile_unavailable");
                }
            }
        }
    }

    let username = payload.username.trim();
    if username.is_empty() || payload.password.is_empty() {
        return error_response(400, "请填写用户名与密码");
    }
    if env_value(&app, "ADMIN_USERNAME").is_none() || env_value(&app, "ADMIN_PASSWORD").is_none() {
        return error_with_code(
            500,
            "尚未配置登录凭据：请在 Cloudflare 控制台 Settings → Variables and Secrets 中添加 ADMIN_USERNAME 与 ADMIN_PASSWORD（类型为 Secret）",
            "credentials_not_configured",
        );
    }

    if !verify_credentials(&app, username, &payload.password) {
        sleep_ms(LOGIN_FAILURE_DELAY_MS).await;
        return error_with_code(401, "用户名或密码不正确", "invalid_credentials");
    }

    let issued_at = now_ms();
    let sid = random_hex(16)?;
    let expires_at = issued_at + app.advanced.session_ttl_ms;
    let token = SessionToken::new(app.crypto.key()).issue(
        issued_at,
        app.advanced.session_ttl_ms,
        &sid,
    )?;
    let previous = session_claims_with_key(app.crypto.key(), &req, issued_at).map(|c| c.sid);
    let snapshot = app
        .db
        .create_session_with_overview(
            &models::SessionRow {
                sid: sid.clone(),
                ua: client_ua(&req),
                ip,
                created_at: issued_at,
                last_seen_at: issued_at,
                expires_at,
            },
            previous.as_deref(),
        )
        .await?;

    json_response(
        &SessionOut {
            authenticated: true,
            turnstile_site_key: app.turnstile_site_key(),
            expires_at: Some(expires_at),
            overview: Some(assemble_overview(&app, snapshot)),
            settings: Some(settings_payload(&app)),
        },
        200,
        Some(session_cookie(
            &token,
            app.advanced.session_ttl_ms / 1000,
            request_is_https(&req),
        )),
    )
}

async fn verify_turnstile(
    secret: &str,
    token: &str,
    remote_ip: Option<&str>,
) -> Result<bool, String> {
    if token.trim().is_empty() {
        return Ok(false);
    }
    let mut form = format!(
        "secret={}&response={}",
        notifier::urlencode(secret),
        notifier::urlencode(token)
    );
    if let Some(ip) = remote_ip {
        form.push_str("&remoteip=");
        form.push_str(&notifier::urlencode(ip));
    }
    let headers = Headers::new();
    headers
        .set("Content-Type", "application/x-www-form-urlencoded")
        .map_err(|e| format!("设置请求头失败：{e}"))?;
    let mut init = worker::RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(worker::wasm_bindgen::JsValue::from_str(&form)));
    let request = Request::new_with_init(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        &init,
    )
    .map_err(|e| format!("构造 Turnstile 请求失败：{e}"))?;
    let (status, body) = runtime::fetch_text(request, 8_000).await?;
    if !(200..300).contains(&status) {
        return Err(format!("Turnstile 返回 HTTP {status}"));
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("Turnstile 响应不是 JSON：{e}"))?;
    Ok(parsed
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false))
}

async fn handle_logout(db: &Db, master: &MasterKey, req: &Request, now: i64) -> worker::Result<Response> {
    if let Some(claims) = session_claims_with_key(master, req, now) {
        let _ = db.delete_session(&claims.sid).await;
    }
    json_response(
        &serde_json::json!({ "authenticated": false }),
        200,
        Some(session_cookie("", 0, request_is_https(req))),
    )
}

/// 提交一个 job 并返回 202。
async fn submit_job(
    app: &AppCtx,
    task: jobs::JobTask,
    account_id: Option<i64>,
) -> worker::Result<Response> {
    let job_type = task.job_type();
    let job_id = match tasks::submit(&app.env, &app.db, &task, account_id).await {
        Ok(Some(id)) => id,
        Ok(None) => return error_with_code(409, "该实例已有待处理的电源或换 IP 任务", "job_conflict"),
        Err(err) => {
            log_error!("提交任务失败：{err}");
            return error_with_code(503, "任务提交失败，请检查任务状态后再操作", "job_submission_failed");
        }
    };
    json_response(
        &AcceptedJob {
            job_id,
            status: models::JobStatus::Pending,
            job_type,
        },
        202,
        None,
    )
}

// ===========================================================================
// 预览 Cron
// ===========================================================================

async fn handle_cron_preview(req: &Request) -> worker::Result<Response> {
    let params = query_map(req);
    let expression = query_str(&params, "expression").unwrap_or("").to_string();
    let tz = query_str(&params, "timezone").unwrap_or("UTC+8");
    if let Err(err) = scheduler::cron::validate(&expression) {
        return error_with_code(400, err, "invalid_cron");
    }
    let next = scheduler::cron::next_occurrences(&expression, tz, now_ms(), 5);
    let next_formatted: Vec<String> = next
        .iter()
        .map(|&ms| view::format_in_timezone(ms, tz))
        .collect();
    json_response(
        &serde_json::json!({ "next": next, "next_formatted": next_formatted }),
        200,
        None,
    )
}

// ===========================================================================
// 路由
// ===========================================================================

async fn route_request(
    env: Env,
    ctx: Context,
    req: Request,
    path: &str,
) -> worker::Result<Response> {
    let method = req.method();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    // segments[0] = "api", [1] = "v1", [2] = 资源 ...
    if segments.len() < 3 || segments[0] != "api" || segments[1] != "v1" {
        return error_response(404, "接口不存在");
    }
    let resource = segments[2];

    // ---- 零 D1 公开路由 ----
    match (resource, method.clone()) {
        ("providers", Method::Get) => return ok(&provider_meta()),
        ("cron", Method::Get) if segments.get(3) == Some(&"preview") => {
            return handle_cron_preview(&req).await;
        }
        _ => {}
    }

    let master = match MasterKey::from_env(&env) {
        Ok(key) => key,
        Err(err) => {
            let err = worker::Error::RustError(err.to_string());
            log_error!("初始化失败：{err}");
            return error_response(500, migration_hint(&err));
        }
    };
    let db = Db::new(&env);
    let now = now_ms();

    // ---- 认证路由（各自走最小 D1 批次） ----
    match (resource, method.clone()) {
        ("auth", Method::Get) if segments.get(3) == Some(&"session") => {
            return handle_session(env, &ctx, db, master, &req, now).await;
        }
        ("auth", Method::Post) if segments.get(3) == Some(&"login") => {
            return handle_login(env, db, master, req, now).await;
        }
        ("auth", Method::Post) if segments.get(3) == Some(&"logout") => {
            return handle_logout(&db, &master, &req, now).await;
        }
        _ => {}
    }

    // ---- 受保护路由：先验 HMAC Cookie（未登录直接 401，零 D1 往返） ----
    let Some(claims) = session_claims_with_key(&master, &req, now) else {
        return error_with_code(401, "请先登录", "unauthenticated");
    };

    // 高频读路径直连单次 D1 batch：概览页 1 次 RTT，任务轮询免读 settings 1 次 RTT
    if method == Method::Get
        && (resource == "overview" || (resource == "accounts" && segments.len() == 3))
    {
        let (settings_map, last_seen, snapshot) =
            db.load_bootstrap_snapshot(&claims.sid, now).await?;
        let Some(last_seen) = last_seen else {
            return error_with_code(401, "请先登录", "unauthenticated");
        };
        let app = AppCtx::from_settings(env, master, settings_map);
        maybe_touch_session(&ctx, &app.db, &claims.sid, last_seen, now);
        return ok(&assemble_overview(&app, snapshot));
    }

    if method == Method::Get
        && resource == "jobs"
        && segments.len() == 4
        && !segments[3].is_empty()
        && segments[3].len() <= 64
    {
        let (last_seen, job) = db.load_job_with_session(&claims.sid, segments[3], now).await?;
        let Some(last_seen) = last_seen else {
            return error_with_code(401, "请先登录", "unauthenticated");
        };
        maybe_touch_session(&ctx, &db, &claims.sid, last_seen, now);
        return match job {
            Some(row) => ok(&JobDto::from(&row)),
            None => error_response(404, "任务不存在"),
        };
    }

    let (settings_map, last_seen) = db.load_request_context(Some(&claims.sid), now).await?;
    let Some(last_seen) = last_seen else {
        return error_with_code(401, "请先登录", "unauthenticated");
    };
    let app = AppCtx::from_settings(env, master, settings_map);
    maybe_touch_session(&ctx, &app.db, &claims.sid, last_seen, now);

    // 写操作校验同源（纵深防御，SameSite=Strict 之外再挡一层）
    if !matches!(method, Method::Get) && !same_origin_ok(&req) {
        return error_with_code(403, "跨站请求被拒绝", "cross_origin");
    }

    route_protected(&app, &claims, req, method, resource, &segments).await
}

async fn route_protected(
    app: &AppCtx,
    claims: &SessionClaims,
    req: Request,
    method: Method,
    resource: &str,
    segments: &[&str],
) -> worker::Result<Response> {
    match (resource, method.clone()) {
        ("refresh", Method::Post) => {
            let accounts = app.db.enabled_account_ids().await?;
            let job_id = random_id()?;
            let mut children = Vec::with_capacity(accounts.len());
            for account_id in accounts {
                let task = jobs::JobTask::RefreshAccount { account_id };
                let payload = serde_json::to_string(&task).map_err(|e| worker::Error::RustError(e.to_string()))?;
                children.push((random_id()?, account_id, payload));
            }
            app.db.create_refresh_batch(&job_id, &children, now_ms()).await?;
            tasks::dispatch_jobs(&app.env, &children).await;
            return json_response(&AcceptedJob {
                job_id, status: if children.is_empty() { models::JobStatus::Success } else { models::JobStatus::Running },
                job_type: models::JobType::RefreshAll,
            }, 202, None);
        }
        ("history", Method::Get) => return handle_history(app, &req).await,
        // DDNS 分组：设置页的增删改查
        ("dns-groups", Method::Get) if segments.len() == 3 => {
            return handle_list_dns_groups(app).await;
        }
        ("dns-groups", Method::Post) if segments.len() == 3 => {
            return save_dns_group(app, req, None).await;
        }
        ("dns-groups", Method::Put) if segments.len() == 4 => {
            let Some(id) = parse_id(segments[3]) else {
                return error_response(400, "分组 ID 无效");
            };
            return save_dns_group(app, req, Some(id)).await;
        }
        ("dns-groups", Method::Delete) if segments.len() == 4 => {
            let Some(id) = parse_id(segments[3]) else {
                return error_response(400, "分组 ID 无效");
            };
            return handle_delete_dns_group(app, id).await;
        }
        // 测试连接：不落库，直接用提交的凭据打一次 Cloudflare
        ("dns-groups", Method::Post) if segments.get(3) == Some(&"test") => {
            return handle_test_dns_group(app, req).await;
        }
        ("settings", Method::Get) => return handle_get_settings(app),
        ("settings", Method::Put) => return handle_update_settings(app, req).await,
        ("sessions", Method::Get) => {
            let rows = app.db.list_sessions(now_ms()).await?;
            let items: Vec<models::SessionDto> = rows
                .into_iter()
                .map(|row| models::SessionDto {
                    current: row.sid == claims.sid,
                    sid: row.sid,
                    device: crate::device::short_device(&row.ua),
                    ip: crate::device::short_ip(&row.ip),
                    created_at: row.created_at,
                    last_seen_at: row.last_seen_at,
                    expires_at: row.expires_at,
                })
                .collect();
            return ok(&models::SessionsResponse { sessions: items });
        }
        ("sessions", Method::Delete) if segments.len() == 3 => {
            let removed = app.db.delete_other_sessions(&claims.sid).await?;
            return ok(&serde_json::json!({ "removed": removed }));
        }
        ("sessions", Method::Delete) if segments.len() == 4 => {
            let Ok(sid) = percent_decode_segment(segments[3]) else {
                return error_response(400, "会话 ID 无效");
            };
            if sid == claims.sid {
                return error_with_code(
                    400,
                    "不能在这里踢掉当前设备，请使用退出登录",
                    "cannot_kick_self",
                );
            }
            let removed = app.db.delete_session(&sid).await?;
            return ok(&serde_json::json!({ "removed": removed }));
        }
        ("events", Method::Get) => {
            let params = query_map(&req);
            let filter = EventLogFilter {
                account_id: params.get("account_id").and_then(|v| v.parse().ok()),
                kind_prefix: params.get("kind").cloned(),
                keyword: params.get("q").cloned(),
                limit: params
                    .get("limit")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(MAX_EVENTS),
            };
            return ok(&serde_json::json!({ "events": app.db.list_events(&filter).await? }));
        }
        ("events", Method::Delete) => {
            let params = query_map(&req);
            let filter = EventLogFilter {
                account_id: params.get("account_id").and_then(|v| v.parse().ok()),
                kind_prefix: params.get("kind").cloned(),
                keyword: params.get("q").cloned(),
                limit: MAX_EVENTS,
            };
            let removed = app.db.clear_events(&filter).await?;
            return ok(&serde_json::json!({ "removed": removed }));
        }
        ("jobs", Method::Get) if segments.len() == 4 => {
            // 任务 ID 是 UUID，不是数字 ID —— 只校验形状，不做数值解析
            let job_id = segments[3];
            if job_id.is_empty() || job_id.len() > 64 {
                return error_response(400, "任务 ID 无效");
            }
            return match app.db.get_job(job_id).await? {
                Some(row) => ok(&JobDto::from(&row)),
                None => error_response(404, "任务不存在"),
            };
        }
        ("jobs", Method::Get) => {
            let jobs = app.db.list_jobs(None, MAX_JOBS).await?;
            let items: Vec<JobDto> = jobs.iter().map(JobDto::from).collect();
            return ok(&serde_json::json!({ "jobs": items }));
        }
        ("notify", Method::Post) if segments.get(3) == Some(&"test") => {
            return handle_test_notify(app, req).await;
        }
        ("notify", Method::Post) if segments.get(3) == Some(&"report") => {
            return submit_job(app, jobs::JobTask::DailyReport, None).await;
        }
        // 账号集合：只有 /accounts 恰好两段时才是「新建」
        ("accounts", Method::Post) if segments.len() == 3 => {
            return handle_create_account(app, req).await;
        }
        _ => {}
    }

    // 账号下的子资源：/accounts/{id}[/...]
    if resource != "accounts" || segments.len() < 4 {
        return error_response(404, "接口不存在");
    }
    let Some(account_id) = parse_id(segments[3]) else {
        return error_response(400, "账号 ID 无效");
    };
    let tail = segments.get(4).copied();

    match (tail, method.clone()) {
        (None, Method::Put) => handle_update_account(app, account_id, req).await,
        (None, Method::Delete) => handle_delete_account(app, account_id).await,
        (None, Method::Get) => handle_account_detail(app, account_id).await,
        (Some("refresh"), Method::Post) => {
            submit_job(
                app,
                jobs::JobTask::RefreshAccount {
                    account_id,
                },
                Some(account_id),
            )
            .await
        }
        (Some("dns-sync"), Method::Post) => {
            submit_job(
                app,
                jobs::JobTask::DnsSync { account_id },
                Some(account_id),
            )
            .await
        }
        (Some("quota-rules"), Method::Put) => {
            handle_save_quota_rule(app, account_id, req).await
        }
        (Some("instances"), _) => {
            let Some(raw_key) = segments.get(5) else {
                return error_response(400, "缺少实例 ID");
            };
            // 前端会对含冒号的 AWS 主键（如 `us-east-1:web-1`）做 encodeURIComponent → `%3A`
            let Ok(instance_key) = percent_decode_segment(raw_key) else {
                return error_response(400, "实例 ID 编码不合法");
            };
            match (segments.get(6).copied(), method.clone()) {
                (Some("power"), Method::Post) => {
                    handle_power(app, account_id, &instance_key, req).await
                }
                (Some("rotate-ip"), Method::Post) => {
                    handle_rotate_ip(app, account_id, &instance_key).await
                }
                (Some("schedule"), Method::Put) => {
                    handle_schedule(app, account_id, &instance_key, req).await
                }
                _ => error_response(404, "接口不存在"),
            }
        }
        _ => error_response(404, "接口不存在"),
    }
}

/// 解码单个 URL 路径段（如 `us-east-1%3Aweb-1` → `us-east-1:web-1`）。
fn percent_decode_segment(raw: &str) -> Result<String, &'static str> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent encoding");
            }
            let hi = (bytes[i + 1] as char).to_digit(16).ok_or("bad hex")?;
            let lo = (bytes[i + 2] as char).to_digit(16).ok_or("bad hex")?;
            let decoded = ((hi << 4) | lo) as u8;
            if decoded == b'/' || decoded == 0 {
                return Err("forbidden character in path segment");
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid utf-8")
}

/// 单个账号的概览切片。
fn parse_id(raw: &str) -> Option<i64> {
    raw.trim().parse::<i64>().ok().filter(|id| *id > 0)
}

async fn handle_account_detail(app: &AppCtx, account_id: i64) -> worker::Result<Response> {
    let overview = build_overview(app).await?;
    match overview
        .accounts
        .into_iter()
        .find(|account| account.id == account_id)
    {
        Some(account) => ok(&account),
        None => error_response(404, "账号不存在"),
    }
}

async fn handle_history(app: &AppCtx, req: &Request) -> worker::Result<Response> {
    let params = query_map(req);
    let Some(account_id) = params.get("account_id").and_then(|v| v.parse::<i64>().ok()) else {
        return error_response(400, "缺少 account_id");
    };
    let Some(scope) = params.get("scope").and_then(|v| QuotaScope::parse(v)) else {
        return error_response(400, "缺少或非法的 scope");
    };
    let subject = params.get("subject").cloned().unwrap_or_default();

    let db::HistorySnapshot {
        rule,
        usage,
        hourly,
        daily,
        account,
    } = app
        .db
        .load_history_snapshot(account_id, scope, &subject)
        .await?;
    let provider_id = account.and_then(|account| account.provider_id());
    let period_label = provider_id
        .map(|provider| provider.capabilities().period_label)
        .unwrap_or("账期");
    let day_offset_minutes = match provider_id {
        Some(ProviderId::AliyunCdt) => 480,
        _ => 0,
    };
    let panel_offset_minutes = models::utc_offset_minutes(&app.timezone);
    let now = now_ms();
    let hourly_slots = view::build_timeline_slots(&hourly, true, now, panel_offset_minutes);
    let daily_slots = view::build_timeline_slots(&daily, false, now, day_offset_minutes);

    ok(&models::UsageHistoryResponse {
        scope,
        subject: subject.clone(),
        label: rule
            .as_ref()
            .map(|rule| rule.label.clone())
            .filter(|label| !label.is_empty())
            .unwrap_or(subject),
        period: usage.as_ref().map(|u| u.period.clone()).unwrap_or_default(),
        quota_bytes: usage.as_ref().and_then(|u| u.quota_bytes),
        threshold_bytes: rule.as_ref().map(|r| r.threshold_bytes).unwrap_or(0),
        hourly,
        daily,
        hourly_slots,
        daily_slots,
        period_label: period_label.to_string(),
    })
}

fn settings_payload(app: &AppCtx) -> serde_json::Value {
    let telegram: models::TelegramConfig =
        Db::json_from_map(&app.settings_map, setting_key::TELEGRAM);
    let bark: models::BarkConfig = Db::json_from_map(&app.settings_map, setting_key::BARK);
    let turnstile: models::TurnstileConfig =
        Db::json_from_map(&app.settings_map, setting_key::TURNSTILE);
    let daily_report: models::DailyReportConfig =
        Db::json_from_map(&app.settings_map, setting_key::DAILY_REPORT);

    // 只下发「是否已配置」，绝不下发密文
    serde_json::json!({
        "timezone": app.timezone,
        "timezone_options": models::TIMEZONE_OPTIONS,
        "advanced": app.advanced,
        "telegram": {
            "enabled": telegram.enabled,
            "chat_id": telegram.chat_id,
            "configured": telegram.token_enc.is_some(),
        },
        "bark": {
            "enabled": bark.enabled,
            "server_url": bark.server_url,
            "configured": bark.device_key_enc.is_some(),
            "normal_level": bark.normal_level,
            "alert_level": bark.alert_level,
        },
        "turnstile": {
            "enabled": turnstile.enabled,
            "site_key": turnstile.site_key,
            "configured": turnstile.secret_enc.is_some(),
        },
        "daily_report": daily_report,
        "providers": provider_meta(),
    })
}

fn handle_get_settings(app: &AppCtx) -> worker::Result<Response> {
    ok(&settings_payload(app))
}

#[derive(serde::Deserialize, Default)]
struct SettingsInput {
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    telegram: Option<serde_json::Value>,
    #[serde(default)]
    bark: Option<serde_json::Value>,
    #[serde(default)]
    turnstile: Option<serde_json::Value>,
    #[serde(default)]
    daily_report: Option<models::DailyReportConfig>,
    #[serde(default)]
    advanced: Option<models::AdvancedConfig>,
}

async fn handle_update_settings(app: &AppCtx, mut req: Request) -> worker::Result<Response> {
    let input: SettingsInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let now = now_ms();
    let mut writes: Vec<(&'static str, String)> = Vec::new();

    if let Some(timezone) = input.timezone.as_deref() {
        if !models::is_supported_timezone(timezone) {
            return error_response(400, "不支持的时区");
        }
        writes.push((setting_key::TIMEZONE, timezone.to_string()));
    }

    if let Some(advanced) = input.advanced {
        let normalized = advanced.normalized();
        writes.push((
            setting_key::ADVANCED,
            serde_json::to_string(&normalized).unwrap_or_default(),
        ));
    }

    if let Some(value) = input.telegram {
        let mut config: models::TelegramConfig =
            Db::json_from_map(&app.settings_map, setting_key::TELEGRAM);
        config.enabled = value.get("enabled").and_then(|v| v.as_bool()).unwrap_or(config.enabled);
        if let Some(chat_id) = value.get("chat_id").and_then(|v| v.as_str()) {
            let trimmed = chat_id.trim();
            config.chat_id = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(token) = value.get("token").and_then(|v| v.as_str())
            && !token.trim().is_empty()
        {
            config.token_enc = Some(
                app.crypto
                    .encrypt(token.trim(), &crypto::aad("telegram", "token"))
                    .map_err(|e| worker::Error::RustError(e.to_string()))?,
            );
        }
        writes.push((
            setting_key::TELEGRAM,
            serde_json::to_string(&config).unwrap_or_default(),
        ));
    }

    if let Some(value) = input.bark {
        let mut config: models::BarkConfig = Db::json_from_map(&app.settings_map, setting_key::BARK);
        config.enabled = value.get("enabled").and_then(|v| v.as_bool()).unwrap_or(config.enabled);
        if let Some(server_url) = value.get("server_url").and_then(|v| v.as_str()) {
            let trimmed = server_url.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                match parse_bark_server_url(trimmed) {
                    Ok(url) => config.server_url = url,
                    Err(msg) => return error_response(400, msg),
                }
            }
        }
        if let Some(key) = value.get("device_key").and_then(|v| v.as_str())
            && !key.trim().is_empty()
        {
            config.device_key_enc = Some(
                app.crypto
                    .encrypt(key.trim(), &crypto::aad("bark", "device_key"))
                    .map_err(|e| worker::Error::RustError(e.to_string()))?,
            );
        }
        if let Some(level) = value.get("normal_level").and_then(|v| v.as_str()) {
            config.normal_level = models::PushLevel::parse(level);
        }
        if let Some(level) = value.get("alert_level").and_then(|v| v.as_str()) {
            config.alert_level = models::PushLevel::parse(level);
        }
        writes.push((
            setting_key::BARK,
            serde_json::to_string(&config).unwrap_or_default(),
        ));
    }

    if let Some(value) = input.turnstile {
        let mut config: models::TurnstileConfig =
            Db::json_from_map(&app.settings_map, setting_key::TURNSTILE);
        config.enabled = value.get("enabled").and_then(|v| v.as_bool()).unwrap_or(config.enabled);
        if let Some(site_key) = value.get("site_key").and_then(|v| v.as_str()) {
            let trimmed = site_key.trim();
            config.site_key = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(secret) = value.get("secret").and_then(|v| v.as_str())
            && !secret.trim().is_empty()
        {
            config.secret_enc = Some(
                app.crypto
                    .encrypt(secret.trim(), &crypto::aad("turnstile", "secret"))
                    .map_err(|e| worker::Error::RustError(e.to_string()))?,
            );
        }
        if config.enabled && !config.is_complete() {
            return error_response(400, "启用 Turnstile 需要同时填写 Site Key 与 Secret Key");
        }
        writes.push((
            setting_key::TURNSTILE,
            serde_json::to_string(&config).unwrap_or_default(),
        ));
    }

    if let Some(report) = input.daily_report {
        let mut config = report;
        if models::parse_hhmm(&config.time).is_none() {
            return error_response(400, "日报时间格式应为 HH:MM");
        }
        if !config.timezone.is_empty() && !models::is_supported_timezone(&config.timezone) {
            return error_response(400, "日报时区不受支持");
        }
        let previous: models::DailyReportConfig =
            Db::json_from_map(&app.settings_map, setting_key::DAILY_REPORT);
        config.last_sent_date = previous.last_sent_date;
        writes.push((
            setting_key::DAILY_REPORT,
            serde_json::to_string(&config).unwrap_or_default(),
        ));
    }

    app.db.set_settings_batch(&writes, now).await?;

    ok(&serde_json::json!({ "updated": true }))
}

#[derive(serde::Deserialize, Default)]
struct NotifyTestInput {
    #[serde(default)]
    channel: String,
    #[serde(default)]
    chat_id: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    server_url: Option<String>,
    #[serde(default)]
    device_key: Option<String>,
    #[serde(default)]
    normal_level: Option<String>,
    #[serde(default)]
    alert_level: Option<String>,
}

fn parse_bark_server_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = url::Url::parse(trimmed).map_err(|_| "Bark Server URL 格式不合法")?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err("Bark Server URL 必须是 http 或 https 地址");
    }
    Ok(trimmed.to_string())
}

/// 同步测试通知渠道：不落库、不要求先启用，直接用表单当前值发送（密钥留空时回退已存密文）。
async fn handle_test_notify(app: &AppCtx, mut req: Request) -> worker::Result<Response> {
    let input: NotifyTestInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };

    let mut channels = notifier::Channels::default();
    match input.channel.trim() {
        "telegram" => {
            let saved: models::TelegramConfig =
                Db::json_from_map(&app.settings_map, setting_key::TELEGRAM);
            let chat_id = match input.chat_id.as_deref() {
                Some(raw) => {
                    let trimmed = raw.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_string())
                }
                None => saved.chat_id,
            };
            let Some(chat_id) = chat_id else {
                return error_response(400, "请填写 Telegram Chat ID");
            };
            let token = input
                .token
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    saved.token_enc.as_deref().and_then(|enc| {
                        app.crypto.try_decrypt(enc, &crypto::aad("telegram", "token"))
                    })
                });
            let Some(token) = token else {
                return error_response(400, "请填写 Telegram Bot Token");
            };
            channels.telegram = Some(notifier::TelegramChannel { token, chat_id });
        }
        "bark" => {
            let saved: models::BarkConfig = Db::json_from_map(&app.settings_map, setting_key::BARK);
            let server_url = match input
                .server_url
                .as_deref()
                .map(|s| s.trim().trim_end_matches('/'))
                .filter(|v| !v.is_empty())
            {
                Some(raw) => match parse_bark_server_url(raw) {
                    Ok(url) => url,
                    Err(msg) => return error_response(400, msg),
                },
                None => saved.server_url,
            };
            let device_key = input
                .device_key
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    saved.device_key_enc.as_deref().and_then(|enc| {
                        app.crypto
                            .try_decrypt(enc, &crypto::aad("bark", "device_key"))
                    })
                });
            let Some(device_key) = device_key else {
                return error_response(400, "请填写 Bark Device Key");
            };
            let normal_level = input
                .normal_level
                .as_deref()
                .map(models::PushLevel::parse)
                .unwrap_or(saved.normal_level);
            let alert_level = input
                .alert_level
                .as_deref()
                .map(models::PushLevel::parse)
                .unwrap_or(saved.alert_level);
            channels.bark = Some(notifier::BarkChannel {
                server_url,
                device_key,
                normal_level,
                alert_level,
            });
        }
        _ => return error_response(400, "未知的通知渠道"),
    }

    let outcome = notifier::send_test(&channels).await;
    if outcome.any_success() {
        ok(&serde_json::json!({ "ok": true, "message": outcome.summary() }))
    } else {
        error_response(502, outcome.summary())
    }
}

// ===========================================================================
// 入口
// ===========================================================================

#[event(fetch)]
pub async fn fetch(req: Request, env: Env, ctx: Context) -> worker::Result<Response> {
    let path = req.url()?.path().to_string();
    if !path.starts_with("/api/") {
        return env.assets("ASSETS")?.fetch_request(req).await;
    }

    match route_request(env, ctx, req, &path).await {
        Ok(response) => Ok(response),
        Err(err) => {
            let lowered = err.to_string().to_ascii_lowercase();
            if lowered.contains("no such table") || lowered.contains("no such column") {
                log_error!("初始化失败：{err}");
                return error_response(500, migration_hint(&err));
            }
            log_error!("请求处理失败：{err}");
            error_with_code(500, "服务器内部错误", "internal_error")
        }
    }
}

#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    if let Err(err) = tasks::dispatch_cron(&env, event.schedule() as i64).await {
        log_error!(
            "{}",
            serde_json::json!({ "event": "cron_dispatch_failed", "error": err.to_string() })
        );
    }
}

#[event(queue)]
pub async fn queue(
    batch: worker::MessageBatch<tasks::TaskMessage>,
    env: Env,
    _ctx: Context,
) -> worker::Result<()> {
    use worker::MessageExt;
    let app = match AppCtx::load(&env).await {
        Ok(app) => app,
        Err(err) if !tasks::is_retryable(&err.to_string()) => {
            log_error!("队列初始化失败：{err}");
            batch.ack_all();
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let gate = scheduler::NotifyGate::from_settings(&app);
    for message in batch.messages()? {
        match tasks::consume(&app, &gate, message.body()).await {
            Ok(()) => message.ack(),
            Err(err) => {
                let text = err.to_string();
                // 确定性失败（配置缺失、凭据无效、参数非法）重试多少次都一样：
                // 白烧免费版每天 10,000 次的队列操作额度，还多写一条死信。
                // 只有瞬时错误（网络抖动、D1 暂时不可用）才值得重试。
                let retryable = tasks::is_retryable(&text);
                log_error!(
                    "{}",
                    serde_json::json!({
                        "event": "queue_task_failed",
                        "error": text,
                        "retry": retryable,
                    })
                );
                if retryable {
                    message.retry();
                } else {
                    message.ack();
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_id_rejects_zero_and_garbage() {
        assert_eq!(parse_id("12"), Some(12));
        assert_eq!(parse_id(" 7 "), Some(7));
        assert_eq!(parse_id("0"), None);
        assert_eq!(parse_id("-3"), None);
        assert_eq!(parse_id("abc"), None);
        assert_eq!(parse_id(""), None);
    }

    #[test]
    fn credentials_require_matching_fields() {
        let crypto = Crypto::new(
            MasterKey::parse("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
                .unwrap(),
        );
        // 阿里云缺 secret
        let mut input = HashMap::new();
        input.insert("access_key_id".to_string(), "LTAI".to_string());
        assert!(build_credentials(ProviderId::AliyunCdt, &input, &crypto, None).is_err());

        // AWS 缺 secret_access_key
        assert!(build_credentials(ProviderId::AwsLightsail, &input, &crypto, None).is_err());

        input.insert("secret_access_key".to_string(), "secret".to_string());
        let (encrypted, changed) =
            build_credentials(ProviderId::AwsLightsail, &input, &crypto, None).unwrap();
        assert!(changed);
        // 密文必须绑定到 aws_lightsail，不能被阿里云解开
        assert!(
            crypto
                .decrypt(&encrypted, &crypto::aad("aliyun_cdt", "credentials"))
                .is_err()
        );
    }

    #[test]
    fn credentials_support_blank_reuse_and_partial_merge() {
        let crypto = Crypto::new(
            MasterKey::parse("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
                .unwrap(),
        );
        let mut init = HashMap::new();
        init.insert("access_key_id".to_string(), "AKIA_OLD".to_string());
        init.insert("secret_access_key".to_string(), "SECRET_OLD".to_string());
        let (previous, _) =
            build_credentials(ProviderId::AwsLightsail, &init, &crypto, None).unwrap();

        // 全留空 → 沿用旧密文
        let (reused, changed) =
            build_credentials(ProviderId::AwsLightsail, &HashMap::new(), &crypto, Some(&previous))
                .unwrap();
        assert_eq!(reused, previous);
        assert!(!changed);

        // 只改 access_key_id，不改 secret → 合并旧 secret 并重新加密
        let mut partial = HashMap::new();
        partial.insert("access_key_id".to_string(), "AKIA_NEW".to_string());
        let (merged, changed) =
            build_credentials(ProviderId::AwsLightsail, &partial, &crypto, Some(&previous))
                .unwrap();
        assert!(changed);
        let decrypted =
            provider::decrypt_credentials(&crypto, ProviderId::AwsLightsail, &merged).unwrap();
        match decrypted {
            provider::Credentials::Lightsail(c) => {
                assert_eq!(c.access_key_id, "AKIA_NEW");
                assert_eq!(c.secret_access_key, "SECRET_OLD");
            }
            _ => panic!("expected lightsail credentials"),
        }
    }

    #[test]
    fn percent_decode_segment_decodes_colon_and_rejects_slash() {
        assert_eq!(
            percent_decode_segment("us-east-1%3Aweb-1").unwrap(),
            "us-east-1:web-1"
        );
        assert_eq!(percent_decode_segment("i-bp123").unwrap(), "i-bp123");
        assert!(percent_decode_segment("a%2Fb").is_err());
        assert!(percent_decode_segment("bad%2").is_err());
    }

    #[test]
    fn provider_meta_matches_capabilities() {
        let meta = provider_meta();
        assert_eq!(meta.len(), 2);

        let aws = meta.iter().find(|m| m.id == "aws_lightsail").unwrap();
        assert!(!aws.capabilities.balance_query);
        assert!(aws.capabilities.instance_power);
        assert!(aws.capabilities.threshold_stop);
        assert!(!aws.capabilities.scheduled_power);
        assert!(
            aws.allowed_over_limit_actions
                .iter()
                .any(|action| action.value == "stop_and_notify")
        );
        assert!(
            !aws.allowed_over_limit_actions
                .iter()
                .any(|action| action.value == "withdraw_dns")
        );
        // 文案由服务端下发，前端不再维护第二份表
        assert!(
            aws.allowed_over_limit_actions
                .iter()
                .all(|action| !action.label.is_empty())
        );
        assert_eq!(aws.quota_scope, "instance");
        assert!(!aws.credential_fields.iter().any(|f| f.key == "session_token"));

        let aliyun = meta.iter().find(|m| m.id == "aliyun_cdt").unwrap();
        assert!(aliyun.capabilities.instance_power);
        assert!(
            aliyun
                .allowed_over_limit_actions
                .iter()
                .any(|action| action.value == "stop_and_notify")
        );
        assert_eq!(aliyun.quota_scope, "account");
    }

    /// 实例 DTO 在 AWS 下不得出现电源相关字段。
    #[test]
    fn instance_dto_hides_power_fields_for_aws() {
        let row = InstanceRow {
            account_id: 1,
            instance_key: "web-1".into(),
            name: "web-1".into(),
            region: "us-east-1".into(),
            zone: String::new(),
            bundle_id: Some("nano_3_0".into()),
            monthly_quota_bytes: Some(1_000_000_000_000),
            status: "running".into(),
            public_ip: Some("1.2.3.4".into()),
            public_ipv6: None,
            private_ip: None,
            spot: 1,
            static_ip: 0,
            keep_alive: 1,
            stop_mode: Some("StopCharging".into()),
            schedule_mode: Some("advanced".into()),
            schedule_start_time: None,
            schedule_stop_time: None,
            schedule_start_cron: Some("0 9 * * *".into()),
            schedule_stop_cron: None,
            last_schedule_at: None,
            last_schedule_stop_at: None,
        };

        let aws = instance_out(ProviderId::AwsLightsail, &row, &ProviderId::AwsLightsail.capabilities());
        assert!(aws.spot.is_none(), "AWS 不得下发抢占式标记");
        assert!(aws.keep_alive.is_none());
        // 光帆支持停机，但没有「节省停机 / 普通停机」这个计费选项
        assert!(aws.stop_mode.is_none(), "AWS 不得下发阿里云专有的 stop_mode");
        assert!(aws.schedule.is_none(), "AWS 不得下发定时配置");
        let json = serde_json::to_string(&aws).unwrap();
        assert!(!json.contains("schedule"));
        assert!(!json.contains("stop_mode"));
        assert!(!json.contains("keep_alive"));

        let aliyun = instance_out(ProviderId::AliyunCdt, &row, &ProviderId::AliyunCdt.capabilities());
        assert_eq!(aliyun.spot, Some(true));
        assert!(aliyun.schedule.is_some());
    }

    #[test]
    fn quota_dto_percent_is_none_when_quota_unknown() {
        let caps = ProviderId::AwsLightsail.capabilities();
        let instances = vec![InstanceRow {
            account_id: 1,
            instance_key: "web-1".into(),
            name: "web-1".into(),
            region: "us-east-1".into(),
            zone: "us-east-1a".into(),
            bundle_id: None,
            monthly_quota_bytes: None,
            status: "running".into(),
            public_ip: None,
            public_ipv6: None,
            private_ip: None,
            static_ip: 0,
            spot: 0,
            keep_alive: 0,
            stop_mode: None,
            schedule_mode: None,
            schedule_start_time: None,
            schedule_stop_time: None,
            schedule_start_cron: None,
            schedule_stop_cron: None,
            last_schedule_at: None,
            last_schedule_stop_at: None,
        }];
        let usage = vec![
            UsageCurrentRow {
                account_id: 1,
                scope: "instance".into(),
                subject: "web-1".into(),
                period: "2026-12".into(),
                used_bytes: 500,
                in_bytes: 100,
                out_bytes: 400,
                quota_bytes: None,
                sampled_at: Some(1),
                sample_status: "ok".into(),
                sample_error: None,
                threshold_fired_period: None,
                stop_state: models::StopState::Idle,
            },
            UsageCurrentRow {
                account_id: 1,
                scope: "instance".into(),
                subject: "deleted-in-console".into(),
                period: "2026-12".into(),
                used_bytes: 999,
                in_bytes: 0,
                out_bytes: 999,
                quota_bytes: None,
                sampled_at: Some(1),
                sample_status: "ok".into(),
                sample_error: None,
                threshold_fired_period: None,
                stop_state: models::StopState::Idle,
            },
        ];
        let quotas = build_quotas(
            ProviderId::AwsLightsail,
            &caps,
            &instances,
            &[],
            &usage,
            &[],
            &[],
        );
        assert_eq!(quotas.len(), 1, "已消失实例的旧用量不应出现在概览配额列表中");
        assert_eq!(quotas[0].subject, "web-1");
        assert_eq!(quotas[0].percent, None, "配额未知时不能算百分比");
        assert_eq!(quotas[0].used_human, "500 B");
        assert!(quotas[0].dns.is_none(), "未配置 DNS 时不下发 dns 字段");
    }
}
