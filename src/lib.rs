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

mod collector;
mod crypto;
mod db;
mod device;
mod dns;
mod http;
mod jobs;
mod models;
mod notifier;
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
use crate::scheduler::{CronReport, NotifyGate};

// ===========================================================================
// 常量
// ===========================================================================

const LOGIN_FAILURE_DELAY_MS: u64 = 350;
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
    async fn load(env: &Env) -> worker::Result<Self> {
        let master = MasterKey::from_env(env)
            .map_err(|err| worker::Error::RustError(err.to_string()))?;
        let db = Db::new(env);
        let settings_map = match db.get_settings_map().await {
            Ok(map) => map,
            Err(err) => return Err(worker::Error::RustError(migration_hint(&err))),
        };
        let timezone = settings_map
            .get(setting_key::TIMEZONE)
            .cloned()
            .filter(|tz| models::is_supported_timezone(tz))
            .unwrap_or_else(|| models::DEFAULT_TIMEZONE.to_string());
        let advanced: models::AdvancedConfig =
            Db::json_from_map::<models::AdvancedConfig>(&settings_map, setting_key::ADVANCED)
                .normalized();

        Ok(Self {
            env: env.clone(),
            db,
            crypto: Crypto::new(master),
            timezone,
            advanced,
            settings_map,
        })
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

    fn session_claims(&self, req: &Request) -> Option<SessionClaims> {
        let header = req.headers().get("Cookie").ok().flatten();
        let token = session_token_from_cookie(header.as_deref())?;
        match SessionToken::new(self.crypto.key()).verify(&token, now_ms()) {
            TokenState::Valid { expires_at, sid } => Some(SessionClaims { expires_at, sid }),
            _ => None,
        }
    }

    async fn session_from_request(&self, req: &Request) -> Option<SessionClaims> {
        let claims = self.session_claims(req)?;
        match self.db.session_is_active(&claims.sid, now_ms()).await {
            Ok(true) => Some(claims),
            _ => None,
        }
    }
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
    instances: &[InstanceRow],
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

    // 阈值告警：按已配置规则统计，首次采集前也能即时展示
    let with_threshold = active_rules.iter().filter(|r| r.threshold_bytes > 0).count();
    if with_threshold > 0 {
        tags.push(TagOut {
            text: format!("告警 {with_threshold} 项"),
            tone: "info",
            tip: "达到阈值时发送通知".into(),
        });
    } else {
        tags.push(TagOut {
            text: "未设阈值".into(),
            tone: "warn",
            tip: "没有任何主体设置告警阈值，超量不会提醒".into(),
        });
    }

    // 超限自动动作：按实际配置的动作统计
    let stopping = active_rules
        .iter()
        .filter(|r| r.threshold_bytes > 0 && r.over_limit_action == "stop_and_notify")
        .count();
    if caps.threshold_stop && stopping > 0 {
        tags.push(TagOut {
            text: format!("超限停机 {stopping} 项"),
            tone: "danger",
            tip: "达到阈值时自动停止实例".into(),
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

    // 手工重置密码等一次性动作之外的自动化状态
    if caps.spot_keep_alive {
        let keep_alive = instances.iter().filter(|instance| instance.keep_alive_enabled()).count();
        if keep_alive > 0 {
            tags.push(TagOut {
                text: format!("保活 {keep_alive} 台"),
                tone: "info",
                tip: "抢占式实例被回收后自动拉起".into(),
            });
        }
    }

    if caps.scheduled_power {
        let scheduled = instances
            .iter()
            .filter(|instance| {
                instance.schedule_start_cron.is_some()
                    || instance.schedule_stop_cron.is_some()
                    || instance.schedule_start_time.is_some()
                    || instance.schedule_stop_time.is_some()
            })
            .count();
        if scheduled > 0 {
            tags.push(TagOut {
                text: format!("定时 {scheduled} 台"),
                tone: "neutral",
                tip: "按计划自动开关机".into(),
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
    let db::OverviewSnapshot {
        accounts,
        dns_groups,
        instances: all_instances,
        rules: all_rules,
        usage: all_usage,
        dns_records: mut dns_records_map,
        balances: mut balances_map,
    } = app.db.load_overview_snapshot().await?;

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

    let mut out = Vec::with_capacity(accounts.len());
    for account in &accounts {
        let Some(provider) = account.provider_id() else {
            continue;
        };
        let caps = provider.capabilities();
        let config: serde_json::Value =
            serde_json::from_str(&account.provider_config).unwrap_or(serde_json::json!({}));

        let mut instances = instances_map.remove(&account.id).unwrap_or_default();
        // 首次采集成功前（尚未通过凭据核验）按配置补一条占位实例，
        // 让卡片在首轮同步前就能展示地域与换 IP / 电源入口；
        // 已核验过的账号若实例为空（例如云端控制台已删除），不补占位。
        if instances.is_empty()
            && account.verified_at.is_none()
            && account.cloud_account_id.is_none()
            && let Ok(parsed) = provider::ProviderConfig::parse(provider, &account.provider_config)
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
                    transition_until: None,
                    raw_json: "{}".into(),
                    updated_at: account.updated_at,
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
        let tags = build_tags(&caps, &instances, &rules, account.is_enabled());
        let raw_region = instances
            .first()
            .map(|inst| inst.region.clone())
            .filter(|r| !r.is_empty())
            .or_else(|| {
                provider::ProviderConfig::parse(provider, &account.provider_config)
                    .ok()
                    .map(|parsed| parsed.primary_target().3)
            })
            .unwrap_or_default();
        let region_name = provider.region_display_name(&raw_region).to_string();
        out.push(OverviewAccount {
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
    Ok(OverviewOut {
        accounts: out,
        summary,
        timezone: app.timezone.clone(),
        dns_groups: groups_dto,
    })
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

async fn handle_session(app: &AppCtx, req: &Request) -> worker::Result<Response> {
    let params = query_map(req);
    let want_overview = query_str(&params, "overview") == Some("1");
    let claims = app.session_from_request(req).await;
    let mut overview = None;
    if want_overview && let Some(claims) = &claims {
        let _ = app.db.touch_session(&claims.sid, now_ms()).await;
        overview = Some(build_overview(app).await?);
    }

    #[derive(Serialize)]
    struct Out {
        authenticated: bool,
        turnstile_site_key: String,
        expires_at: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        overview: Option<OverviewOut>,
    }
    ok(&Out {
        authenticated: claims.is_some(),
        turnstile_site_key: app.turnstile_site_key(),
        expires_at: claims.as_ref().map(|c| c.expires_at),
        overview,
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

async fn handle_login(app: &AppCtx, mut req: Request) -> worker::Result<Response> {
    if !same_origin_ok(&req) {
        return error_with_code(403, "跨站请求被拒绝", "cross_origin");
    }

    let ip = client_ip(&req).unwrap_or_else(|| "unknown".into());
    // 登录限流按 IP 分桶。存哈希而不是明文 IP：这张表只为计数，
    // 留着明文等于额外保存一份用户身份信息。
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, ip.as_bytes());
    let bucket = format!("ip:{}", hex::encode(sha2::Digest::finalize(hasher)));
    if !app
        .db
        .allow_login(&bucket, now_ms(), 10, 5 * 60_000)
        .await?
    {
        let mut response = error_with_code(429, "登录尝试过于频繁，请 5 分钟后重试", "login_rate_limited")?;
        response.headers_mut().set("Retry-After", "300")?;
        return Ok(response);
    }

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
    if env_value(app, "ADMIN_USERNAME").is_none() || env_value(app, "ADMIN_PASSWORD").is_none() {
        return error_with_code(
            500,
            "服务端未配置 ADMIN_USERNAME / ADMIN_PASSWORD",
            "credentials_not_configured",
        );
    }

    if !verify_credentials(app, username, &payload.password) {
        sleep_ms(LOGIN_FAILURE_DELAY_MS).await;
        return error_with_code(401, "用户名或密码不正确", "invalid_credentials");
    }

    let sid = random_hex(16)?;
    let token = SessionToken::new(app.crypto.key()).issue(
        now_ms(),
        app.advanced.session_ttl_ms,
        &sid,
    )?;
    let previous = app.session_claims(&req).map(|c| c.sid);
    app.db
        .create_session(
            &models::SessionRow {
                sid: sid.clone(),
                ua: client_ua(&req),
                ip,
                created_at: now_ms(),
                last_seen_at: now_ms(),
                expires_at: now_ms() + app.advanced.session_ttl_ms,
            },
            previous.as_deref(),
        )
        .await?;

    json_response(
        &serde_json::json!({ "authenticated": true }),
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

async fn handle_logout(app: &AppCtx, req: &Request) -> worker::Result<Response> {
    if let Some(claims) = app.session_claims(req) {
        let _ = app.db.delete_session(&claims.sid).await;
    }
    json_response(
        &serde_json::json!({ "authenticated": false }),
        200,
        Some(session_cookie("", 0, request_is_https(req))),
    )
}

// ===========================================================================
// 账号写操作
// ===========================================================================

#[derive(serde::Deserialize)]
struct InlineQuotaRuleInput {
    #[serde(default)]
    quota_override_gb: Option<f64>,
    #[serde(default)]
    threshold_gb: f64,
    #[serde(default)]
    over_limit_action: String,
}

#[derive(serde::Deserialize)]
struct ScheduleInput {
    #[serde(default)]
    keep_alive: bool,
    #[serde(default)]
    stop_mode: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    start_time: Option<String>,
    #[serde(default)]
    stop_time: Option<String>,
    #[serde(default)]
    start_cron: Option<String>,
    #[serde(default)]
    stop_cron: Option<String>,
}

#[derive(serde::Deserialize)]
struct AccountInput {
    provider: String,
    name: String,
    #[serde(default)]
    credentials: HashMap<String, String>,
    #[serde(default)]
    config: serde_json::Value,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    quota_rule: Option<InlineQuotaRuleInput>,
    #[serde(default)]
    schedule: Option<ScheduleInput>,
}

fn default_true() -> bool {
    true
}

/// 校验并加密凭据。返回 `(ciphertext, changed)`。
///
/// 修改账号时支持局部更新：若只改了 AccessKey ID 或只改了 Secret，
/// 会解密旧凭据合并未修改的字段后重新加密，不再静默丢弃用户的修改。
fn build_credentials(
    provider: ProviderId,
    input: &HashMap<String, String>,
    crypto: &Crypto,
    previous: Option<&str>,
) -> Result<(String, bool), String> {
    let get = |key: &str| {
        input
            .get(key)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let has_any_update = input.values().any(|v| !v.trim().is_empty());

    // 修改账号且所有凭据字段留空：直接沿用旧密文
    if !has_any_update
        && let Some(prev) = previous
    {
        return Ok((prev.to_string(), false));
    }

    let plaintext = match provider {
        ProviderId::AliyunCdt => {
            let prev = previous
                .and_then(|enc| provider::decrypt_credentials(crypto, provider, enc).ok())
                .and_then(|c| match c {
                    provider::Credentials::Aliyun(a) => Some(a),
                    _ => None,
                });
            let access_key_id = get("access_key_id")
                .or_else(|| prev.as_ref().map(|p| p.access_key_id.clone()))
                .ok_or_else(|| "请填写 AccessKey ID".to_string())?;
            let access_key_secret = get("access_key_secret")
                .or_else(|| prev.as_ref().map(|p| p.access_key_secret.clone()))
                .ok_or_else(|| "请填写 AccessKey Secret".to_string())?;
            serde_json::json!({
                "access_key_id": access_key_id,
                "access_key_secret": access_key_secret,
            })
        }
        ProviderId::AwsLightsail => {
            let prev = previous
                .and_then(|enc| provider::decrypt_credentials(crypto, provider, enc).ok())
                .and_then(|c| match c {
                    provider::Credentials::Lightsail(l) => Some(l),
                    _ => None,
                });
            let access_key_id = get("access_key_id")
                .or_else(|| prev.as_ref().map(|p| p.access_key_id.clone()))
                .ok_or_else(|| "请填写 Access Key ID".to_string())?;
            let secret_access_key = get("secret_access_key")
                .or_else(|| prev.as_ref().map(|p| p.secret_access_key.clone()))
                .ok_or_else(|| "请填写 Secret Access Key".to_string())?;
            serde_json::json!({
                "access_key_id": access_key_id,
                "secret_access_key": secret_access_key,
            })
        }
    };
    let enc = provider::encrypt_credentials(crypto, provider, &plaintext.to_string())
        .map_err(|e| e.short())?;
    Ok((enc, true))
}

/// 校验并归一化 provider 配置。
fn build_config(provider: ProviderId, raw: &serde_json::Value) -> Result<String, String> {
    match provider {
        ProviderId::AliyunCdt => {
            let config: provider::aliyun::AliyunConfig = serde_json::from_value(raw.clone())
                .map_err(|e| format!("阿里云配置格式错误：{e}"))?;
            config.validate()?;
            Ok(serde_json::to_string(&config.normalized()).unwrap_or_else(|_| "{}".into()))
        }
        ProviderId::AwsLightsail => {
            let config: provider::lightsail::LightsailConfig = serde_json::from_value(raw.clone())
                .map_err(|e| format!("AWS 配置格式错误：{e}"))?;
            config.validate()?;
            Ok(serde_json::to_string(&config.normalized()).unwrap_or_else(|_| "{}".into()))
        }
    }
}

async fn handle_create_account(app: &AppCtx, mut req: Request) -> worker::Result<Response> {
    let input: AccountInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let Some(provider) = ProviderId::parse(&input.provider) else {
        return error_with_code(400, "未知的云厂商", "unknown_provider");
    };
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return error_response(400, "账号名称不能为空且不超过 64 字");
    }
    let (credentials, _) = match build_credentials(provider, &input.credentials, &app.crypto, None) {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let config = match build_config(provider, &input.config) {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };

    let now = now_ms();
    let id = app
        .db
        .create_account(provider, name, &credentials, &config, input.enabled, now)
        .await?;

    if let Err(resp) = apply_inline_account_extras(
        app,
        id,
        provider,
        name,
        &config,
        input.quota_rule.as_ref(),
        input.schedule.as_ref(),
        now,
    )
    .await?
    {
        let _ = app.db.delete_account(id).await;
        return Ok(resp);
    }

    // 立即校验凭据（异步）：让用户尽快看到「凭据无效」
    let job_id = random_id()?;
    let task = jobs::JobTask::VerifyAccount { account_id: id };
    let payload = serde_json::to_string(&task).unwrap_or_default();
    app.db
        .create_job(&job_id, Some(id), task.job_type().as_str(), Some(&payload), now)
        .await?;
    if let Err(err) = tasks::enqueue_job(&app.env, &job_id).await {
        let _ = app
            .db
            .finish_job_failed(&job_id, &format!("入队失败：{err}"), now_ms())
            .await;
        return error_response(500, format!("任务入队失败：{err}"));
    }

    json_response(
        &serde_json::json!({ "account_id": id, "job_id": job_id }),
        201,
        None,
    )
}

async fn handle_update_account(
    app: &AppCtx,
    id: i64,
    mut req: Request,
) -> worker::Result<Response> {
    let previous = match app.db.get_account(id).await? {
        Some(account) => account,
        None => return error_response(404, "账号不存在"),
    };
    let Some(provider) = previous.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };
    let input: AccountInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    // 不允许改厂商（换厂商等于换账号，应删除重建）
    if input.provider != provider.as_str() {
        return error_response(400, "不支持修改云厂商，请删除后重新添加");
    }
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return error_response(400, "账号名称不能为空且不超过 64 字");
    }
    let (credentials, creds_changed) = match build_credentials(
        provider,
        &input.credentials,
        &app.crypto,
        Some(&previous.credentials_enc),
    ) {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let config = match build_config(provider, &input.config) {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let config_changed = config != previous.provider_config;
    let now = now_ms();

    if let Err(resp) = apply_inline_account_extras(
        app,
        id,
        provider,
        name,
        &config,
        input.quota_rule.as_ref(),
        input.schedule.as_ref(),
        now,
    )
    .await?
    {
        return Ok(resp);
    }

    app.db
        .update_account(
            id,
            name,
            creds_changed.then_some(credentials.as_str()),
            &config,
            input.enabled,
            now,
        )
        .await?;

    // 凭据或云配置变动时自动重新校验与采集，避免旧错误/旧身份残留
    let job_id = if creds_changed || config_changed {
        if creds_changed {
            let _ = app.db.reset_account_verification(id, now).await;
        }
        let jid = random_id()?;
        let task = jobs::JobTask::VerifyAccount { account_id: id };
        let payload = serde_json::to_string(&task).unwrap_or_default();
        app.db
            .create_job(&jid, Some(id), task.job_type().as_str(), Some(&payload), now)
            .await?;
        if let Err(err) = tasks::enqueue_job(&app.env, &jid).await {
            let _ = app
                .db
                .finish_job_failed(&jid, &format!("入队失败：{err}"), now)
                .await;
            return error_response(500, format!("任务入队失败：{err}"));
        }
        Some(jid)
    } else {
        None
    };

    json_response(
        &serde_json::json!({ "updated": true, "job_id": job_id }),
        200,
        None,
    )
}

async fn handle_delete_account(app: &AppCtx, id: i64) -> worker::Result<Response> {
    if app.db.get_account(id).await?.is_none() {
        return error_response(404, "账号不存在");
    }
    // 对齐 CDT-Monitor：删除账号前先摘除该账号下所有已发布的 Cloudflare A 记录，避免孤儿解析。
    if let Err(err) =
        scheduler::withdraw_all_account_dns_before_delete(&app.db, &app.crypto, id).await
    {
        return error_with_code(
            502,
            format!("清理该账号的 Cloudflare DNS 记录失败，已中止删除：{err}"),
            "dns_cleanup_failed",
        );
    }
    app.db.delete_account(id).await?;
    json_response(&serde_json::json!({ "deleted": true }), 200, None)
}

/// 提交一个 job 并返回 202。
async fn submit_job(
    app: &AppCtx,
    task: jobs::JobTask,
    account_id: Option<i64>,
) -> worker::Result<Response> {
    let job_id = random_id()?;
    let payload = serde_json::to_string(&task).unwrap_or_default();
    let job_type = task.job_type();
    app.db
        .create_job(&job_id, account_id, job_type.as_str(), Some(&payload), now_ms())
        .await?;
    tasks::enqueue_job(&app.env, &job_id).await?;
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
// 配额规则
// ===========================================================================

#[derive(serde::Deserialize)]
struct QuotaRuleInput {
    scope: String,
    subject: String,
    #[serde(default)]
    label: String,
    /// 额度覆盖（GB）。`null` / 0 = 不覆盖，用 Provider 推导值。
    #[serde(default)]
    quota_override_gb: Option<f64>,
    /// 阈值（GB）。0 = 不告警、不动作。
    #[serde(default)]
    threshold_gb: f64,
    #[serde(default)]
    over_limit_action: String,
    #[serde(default)]
    dns_enabled: bool,
    /// 选中的 DDNS 分组；`null` = 不发布。
    #[serde(default)]
    dns_group_id: Option<i64>,
    /// 记录名（不含后缀）。留空 = 用实例名派生。
    #[serde(default)]
    dns_label: String,
}

async fn handle_save_quota_rule(app: &AppCtx, account_id: i64, mut req: Request) -> worker::Result<Response> {
    let Some(account) = app.db.get_account(account_id).await? else {
        return error_response(404, "账号不存在");
    };
    let Some(provider) = account.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };
    let caps = provider.capabilities();
    let input: QuotaRuleInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let Some(scope) = QuotaScope::parse(&input.scope) else {
        return error_response(400, "配额粒度不合法");
    };
    // 粒度必须匹配 Provider 的能力
    if scope != caps.quota_scope {
        return error_with_code(
            400,
            format!("{} 的配额粒度是 {}", provider.display_name(), caps.quota_scope.as_str()),
            "quota_scope_mismatch",
        );
    }
    let subject = input.subject.trim();
    if subject.is_empty() && scope == QuotaScope::Instance {
        return error_response(400, "实例级配额必须指定实例");
    }

    let action = if input.over_limit_action.trim().is_empty() {
        OverLimitAction::StopAndNotify
    } else {
        let Some(action) = OverLimitAction::parse(&input.over_limit_action) else {
            return error_response(400, "超限动作不合法");
        };
        action
    };
    // **能力闸门**：不允许的动作直接拒绝，而不是静默改写
    if !caps.allowed_over_limit_actions().contains(&action) {
        return error_with_code(
            403,
            format!(
                "{} 不支持「{}」",
                provider.display_name(),
                action.label()
            ),
            "capability_unsupported",
        );
    }
    // 单位换算统一在服务端做：接口只接受 GB，「1 GB = 10^9 字节」全项目一处定义。
    let Some(threshold_bytes) = view::gb_to_bytes(input.threshold_gb) else {
        return error_response(400, "阈值必须是大于等于 0 的数字");
    };
    // 0 / 留空都表示「不覆盖」，用 Provider 推导值
    let quota_override_bytes = match input.quota_override_gb {
        None => None,
        Some(gb) => match view::gb_to_bytes(gb) {
            Some(0) => None,
            Some(bytes) => Some(bytes),
            None => return error_response(400, "额度覆盖必须是大于等于 0 的数字"),
        },
    };

    // DDNS 校验：能力闸门 + 分组存在性 + 记录名合法性。
    // 开启联动却没选分组是常见误操作 —— 与其静默不发布，不如直接拒绝。
    let mut dns_enabled = input.dns_enabled;
    if dns_enabled && !caps.dns_linkage {
        return error_with_code(
            403,
            format!("{} 不支持 DNS 联动", provider.display_name()),
            "capability_unsupported",
        );
    }
    if let Some(group_id) = input.dns_group_id {
        let Some(group) = app.db.get_dns_group(group_id).await? else {
            return error_with_code(400, "DDNS 分组不存在", "unknown_dns_group");
        };
        if dns_enabled && !group.configured() {
            return error_response(400, "该分组配置不完整，请先在设置里补全 Zone / Token");
        }
    } else if dns_enabled {
        return error_with_code(
            400,
            "开启 DDNS 需要先选择一个分组",
            "dns_group_required",
        );
    }
    let dns_label = input.dns_label.trim().to_ascii_lowercase();
    if !dns_label.is_empty() {
        // 记录名会拼成 `<label>.<suffix>`，不能自带点或非法字符
        if !dns::valid_domain(&format!("{dns_label}.example.com"))
            || dns_label.contains('.')
            || dns_label.chars().count() > 63
        {
            return error_response(400, "记录名只能包含字母、数字与连字符，且不超过 63 字符");
        }
    }
    if input.dns_group_id.is_none() {
        dns_enabled = false;
    }

    // 记录名冲突校验（覆盖同账号与跨账号、派生名与自定义名）：
    // 同一 DDNS 分组下两个主体若指向同一个记录名，巡检时会互相覆盖 IP。
    if dns_enabled
        && let Some(group_id) = input.dns_group_id
    {
        let my_label = if dns_label.is_empty() {
            dns::instance_label_to_record(provider.dns_subject_base(subject))
        } else {
            dns_label.clone()
        };
        let all_accounts = app.db.list_accounts().await.unwrap_or_default();
        let all_rules = app.db.list_all_quota_rules().await.unwrap_or_default();
        for other in all_rules {
            if other.account_id == account_id
                && other.scope == scope.as_str()
                && other.subject == subject
            {
                continue;
            }
            if !other.dns_on() || other.dns_group_id != Some(group_id) {
                continue;
            }
            let other_provider = all_accounts
                .iter()
                .find(|a| a.id == other.account_id)
                .and_then(|a| a.provider_id())
                .unwrap_or(provider);
            let other_label = if other.dns_label.trim().is_empty() {
                dns::instance_label_to_record(other_provider.dns_subject_base(&other.subject))
            } else {
                other.dns_label.trim().to_ascii_lowercase()
            };
            if other_label == my_label {
                return error_with_code(
                    400,
                    format!(
                        "该分组下已有主体使用记录名「{my_label}」（{}）。\
                         请为本主体填写一个不同的自定义记录名，或换一个分组。",
                        other.subject
                    ),
                    "dns_label_conflict",
                );
            }
        }
    }

    let now = now_ms();
    app.db
        .save_quota_rule(
            account_id,
            scope,
            subject,
            input.label.trim(),
            quota_override_bytes,
            threshold_bytes,
            action.as_str(),
            dns_enabled,
            input.dns_group_id,
            &dns_label,
            now,
        )
        .await?;

    // 同步更新当前快照里的有效额度，让界面立刻反映手动覆盖或恢复自动识别
    let fallback_quota = match scope {
        QuotaScope::Instance => app
            .db
            .get_instance(account_id, subject)
            .await
            .ok()
            .flatten()
            .and_then(|i| i.monthly_quota_bytes),
        QuotaScope::Account => match (provider, subject) {
            (ProviderId::AliyunCdt, "domestic") => Some(20 * view::GB),
            (ProviderId::AliyunCdt, "overseas") => Some(200 * view::GB),
            _ => None,
        },
    };
    let _ = app
        .db
        .sync_usage_quota_override(
            account_id,
            scope,
            subject,
            quota_override_bytes,
            fallback_quota,
            now,
        )
        .await;

    // 调高或关闭阈值后，如果当前已用量已低于新阈值，立即解除熔断标记与去重键，
    // 让前端立刻解锁「启动」按钮而不必等下一轮巡检。
    if let Ok(Some(usage)) = app.db.get_usage_row(account_id, scope, subject).await
        && usage.threshold_fired_period.is_some()
        && (threshold_bytes <= 0 || usage.used_bytes < threshold_bytes)
    {
        let _ = app.db.clear_threshold(account_id, scope, subject, now).await;
    }

    json_response(&serde_json::json!({ "updated": true }), 200, None)
}

// ===========================================================================
// 实例操作（能力闸门）
// ===========================================================================

async fn handle_power(
    app: &AppCtx,
    account_id: i64,
    instance_key: &str,
    mut req: Request,
) -> worker::Result<Response> {
    let Some(account) = app.db.get_account(account_id).await? else {
        return error_response(404, "账号不存在");
    };
    let Some(provider) = account.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };
    let caps = provider.capabilities();

    // 闸门：解析参数前就拒绝，避免任何后续调用
    if !caps.instance_power {
        return error_with_code(
            403,
            format!("{} 不支持实例开机 / 停机", provider.display_name()),
            "capability_unsupported",
        );
    }

    #[derive(serde::Deserialize)]
    struct PowerInput {
        action: String,
    }
    let input: PowerInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let action = match input.action.trim() {
        "start" => jobs::PowerActionDto::Start,
        "stop" => jobs::PowerActionDto::Stop,
        _ => return error_response(400, "动作必须是 start 或 stop"),
    };

    submit_job(
        app,
        jobs::JobTask::Power {
            account_id,
            instance_key: instance_key.to_string(),
            action,
            config_version: account.config_version,
        },
        Some(account_id),
    )
    .await
}

/// 更换实例动态公网 IPv4（通过停机再启动触发 AWS Lightsail 分配新动态 IPv4，IPv6 不变）。
///
/// 走任务队列而不是同步执行：停机 + 启动耗时约几十秒，不能阻塞 HTTP 请求。
async fn handle_rotate_ip(
    app: &AppCtx,
    account_id: i64,
    instance_key: &str,
) -> worker::Result<Response> {
    let Some(account) = app.db.get_account(account_id).await? else {
        return error_response(404, "账号不存在");
    };
    let Some(provider) = account.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };

    // 闸门：能力不满足时一个请求都不发
    if !provider.capabilities().ip_rotate {
        return error_with_code(
            403,
            format!("{} 不支持更换公网 IP", provider.display_name()),
            "capability_unsupported",
        );
    }

    if let Ok(Some(inst)) = app.db.get_instance(account_id, instance_key).await
        && inst.static_ip != 0
    {
        return error_response(400, "实例已绑定静态 IP，不支持通过停机重启更换公网 IP");
    }

    submit_job(
        app,
        jobs::JobTask::RotateIp {
            account_id,
            instance_key: instance_key.to_string(),
            config_version: account.config_version,
        },
        Some(account_id),
    )
    .await
}

async fn handle_schedule(
    app: &AppCtx,
    account_id: i64,
    instance_key: &str,
    mut req: Request,
) -> worker::Result<Response> {
    let Some(account) = app.db.get_account(account_id).await? else {
        return error_response(404, "账号不存在");
    };
    let Some(provider) = account.provider_id() else {
        return error_response(500, "账号的云厂商无效");
    };
    if !provider.capabilities().scheduled_power {
        return error_with_code(
            403,
            format!("{} 不支持定时开关机", provider.display_name()),
            "capability_unsupported",
        );
    }
    if app.db.get_instance(account_id, instance_key).await?.is_none() {
        return error_response(404, "实例不存在");
    }

    let input: ScheduleInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    if let Err(resp) = apply_schedule_input(app, account_id, instance_key, &input, now_ms()).await? {
        return Ok(resp);
    }
    json_response(&serde_json::json!({ "updated": true }), 200, None)
}

async fn apply_schedule_input(
    app: &AppCtx,
    account_id: i64,
    instance_key: &str,
    input: &ScheduleInput,
    now: i64,
) -> worker::Result<Result<(), Response>> {
    let mode = input.mode.as_deref().unwrap_or("simple");
    if mode != "simple" && mode != "advanced" {
        return Ok(Err(error_response(400, "定时模式必须是 simple 或 advanced")?));
    }

    if mode == "advanced" {
        for expression in [input.start_cron.as_deref(), input.stop_cron.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Err(err) = scheduler::cron::validate(expression) {
                return Ok(Err(error_response(400, err)?));
            }
        }
    } else {
        for value in [input.start_time.as_deref(), input.stop_time.as_deref()]
            .into_iter()
            .flatten()
        {
            if models::parse_hhmm(value).is_none() {
                return Ok(Err(error_response(
                    400,
                    format!("时间格式应为 HH:MM，收到「{value}」"),
                )?));
            }
        }
    }

    let (start_time, stop_time, start_cron, stop_cron) = if mode == "advanced" {
        (None, None, input.start_cron.as_deref(), input.stop_cron.as_deref())
    } else {
        (input.start_time.as_deref(), input.stop_time.as_deref(), None, None)
    };

    let stop_mode = input.stop_mode.as_deref().map(|value| {
        provider::aliyun::StopMode::parse(value).as_str().to_string()
    });

    app.db
        .set_instance_power_policy(
            account_id,
            instance_key,
            input.keep_alive,
            stop_mode.as_deref(),
            Some(mode),
            start_time,
            stop_time,
            start_cron,
            stop_cron,
            now,
        )
        .await?;
    Ok(Ok(()))
}

#[allow(clippy::too_many_arguments)]
async fn apply_inline_account_extras(
    app: &AppCtx,
    account_id: i64,
    provider: ProviderId,
    account_name: &str,
    config_json: &str,
    quota_rule: Option<&InlineQuotaRuleInput>,
    schedule: Option<&ScheduleInput>,
    now: i64,
) -> worker::Result<Result<(), Response>> {
    let caps = provider.capabilities();
    let parsed = provider::ProviderConfig::parse(provider, config_json)
        .map_err(|e| worker::Error::RustError(e.short()))?;
    let (scope, subject, instance_key, region) = parsed.primary_target();

    if let Some(rule) = quota_rule {
        let action = if rule.over_limit_action.trim().is_empty() {
            OverLimitAction::StopAndNotify
        } else {
            let Some(action) = OverLimitAction::parse(&rule.over_limit_action) else {
                return Ok(Err(error_response(400, "超限动作不合法")?));
            };
            action
        };
        if !caps.allowed_over_limit_actions().contains(&action) {
            return Ok(Err(error_with_code(
                403,
                format!("{} 不支持「{}」", provider.display_name(), action.label()),
                "capability_unsupported",
            )?));
        }
        let Some(threshold_bytes) = view::gb_to_bytes(rule.threshold_gb) else {
            return Ok(Err(error_response(400, "阈值必须是大于等于 0 的数字")?));
        };
        let quota_override_bytes = match rule.quota_override_gb {
            None => None,
            Some(gb) => match view::gb_to_bytes(gb) {
                Some(0) => None,
                Some(bytes) => Some(bytes),
                None => return Ok(Err(error_response(400, "额度覆盖必须是大于等于 0 的数字")?)),
            },
        };
        // DDNS 归口在 DDNS 分组页管理；编辑实例时保留既有 DDNS 绑定。
        let existing = app
            .db
            .get_quota_rule(account_id, scope, &subject)
            .await
            .ok()
            .flatten();
        let (dns_enabled, dns_group_id, dns_label) = match existing {
            Some(prev) => (prev.dns_on(), prev.dns_group_id, prev.dns_label),
            None => (false, None, String::new()),
        };
        let label = if scope == QuotaScope::Account {
            match (provider, subject.as_str()) {
                (ProviderId::AliyunCdt, "domestic") => "中国内地流量池".to_string(),
                (ProviderId::AliyunCdt, "overseas") => "非中国内地流量池".to_string(),
                _ => account_name.to_string(),
            }
        } else {
            format!("{}（{region}）", provider.dns_subject_base(&subject))
        };
        app.db
            .save_quota_rule(
                account_id,
                scope,
                &subject,
                &label,
                quota_override_bytes,
                threshold_bytes,
                action.as_str(),
                dns_enabled,
                dns_group_id,
                &dns_label,
                now,
            )
            .await?;
        if let Ok(Some(usage)) = app.db.get_usage_row(account_id, scope, &subject).await
            && usage.threshold_fired_period.is_some()
            && (threshold_bytes <= 0 || usage.used_bytes < threshold_bytes)
        {
            let _ = app.db.clear_threshold(account_id, scope, &subject, now).await;
        }
    }

    if !instance_key.is_empty() {
        app.db
            .ensure_instance_placeholder(account_id, &instance_key, account_name, &region, now)
            .await?;
    }

    if let Some(sched) = schedule
        && caps.scheduled_power
        && !instance_key.is_empty()
        && let Err(resp) = apply_schedule_input(app, account_id, &instance_key, sched, now).await?
    {
        return Ok(Err(resp));
    }

    Ok(Ok(()))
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

async fn route_api(app: &AppCtx, mut req: Request) -> worker::Result<Response> {
    let method = req.method();
    let url = req.url()?;
    let path = url.path().to_string();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    // segments[0] = "api", [1] = "v1", [2] = 资源 ...
    if segments.len() < 3 || segments[0] != "api" || segments[1] != "v1" {
        return error_response(404, "接口不存在");
    }
    let resource = segments[2];

    // ---- 公开路由 ----
    match (resource, method.clone()) {
        ("auth", Method::Get) if segments.get(3) == Some(&"session") => {
            return handle_session(app, &req).await;
        }
        ("auth", Method::Post) if segments.get(3) == Some(&"login") => {
            return handle_login(app, req).await;
        }
        ("auth", Method::Post) if segments.get(3) == Some(&"logout") => {
            return handle_logout(app, &req).await;
        }
        ("providers", Method::Get) => {
            return ok(&provider_meta());
        }
        ("cron", Method::Get) if segments.get(3) == Some(&"preview") => {
            return handle_cron_preview(&req).await;
        }
        _ => {}
    }

    // ---- 受保护路由 ----
    let Some(claims) = app.session_from_request(&req).await else {
        return error_with_code(401, "请先登录", "unauthenticated");
    };
    let _ = app.db.touch_session(&claims.sid, now_ms()).await;
    // 写操作校验同源（纵深防御，SameSite=Strict 之外再挡一层）
    if !matches!(method, Method::Get) && !same_origin_ok(&req) {
        return error_with_code(403, "跨站请求被拒绝", "cross_origin");
    }

    match (resource, method.clone()) {
        ("overview", Method::Get) => return ok(&build_overview(app).await?),
        ("refresh", Method::Post) => {
            let accounts = app.db.list_enabled_accounts().await?;
            let remaining: Vec<i64> = accounts.iter().map(|a| a.id).collect();
            return submit_job(app, jobs::JobTask::RefreshAll { remaining }, None).await;
        }
        ("history", Method::Get) => return handle_history(app, &req).await,
        // DDNS 分组：设置页的增删改查
        ("dns-groups", Method::Get) if segments.len() == 3 => {
            return handle_list_dns_groups(app).await;
        }
        ("dns-groups", Method::Post) if segments.len() == 3 => {
            return handle_create_dns_group(app, req).await;
        }
        ("dns-groups", Method::Put) if segments.len() == 4 => {
            let Some(id) = parse_id(segments[3]) else {
                return error_response(400, "分组 ID 无效");
            };
            return handle_update_dns_group(app, id, req).await;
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
        ("settings", Method::Get) => return handle_get_settings(app).await,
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
            #[derive(serde::Deserialize)]
            struct TestInput {
                #[serde(default)]
                channel: Option<String>,
            }
            let input: TestInput = read_json(&mut req)
                .await
                .unwrap_or(TestInput { channel: None });
            let channel = input.channel.as_deref().and_then(models::NotifyChannel::parse);
            return submit_job(app, jobs::JobTask::NotifyTest { channel }, None).await;
        }
        ("notify", Method::Post) if segments.get(3) == Some(&"report") => {
            return submit_job(app, jobs::JobTask::DailyReport, None).await;
        }
        // 账号集合：只有 /accounts 恰好两段时才是「新建」
        ("accounts", Method::Post) if segments.len() == 3 => {
            return handle_create_account(app, req).await;
        }
        ("accounts", Method::Get) if segments.len() == 3 => {
            return ok(&build_overview(app).await?);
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

// ===========================================================================
// DDNS 分组
// ===========================================================================

/// 从已加载的数据在内存中组装 DDNS 分组 DTO（零额外 D1 查询）。
fn assemble_dns_group_dtos(
    groups: &[dns::DnsGroup],
    accounts: &[models::AccountRow],
    rules: &[QuotaRuleRow],
) -> Vec<dns::DnsGroupDto> {
    let mut out = Vec::with_capacity(groups.len());
    for group in groups {
        let mut dto = group.dto();
        for rule in rules {
            if !rule.dns_on() || rule.dns_group_id != Some(group.id) {
                continue;
            }
            let Some(account) = accounts.iter().find(|a| a.id == rule.account_id) else {
                continue;
            };
            let Some(provider) = account.provider_id() else {
                continue;
            };
            let effective_label = if rule.dns_label.trim().is_empty() {
                dns::instance_label_to_record(provider.dns_subject_base(&rule.subject))
            } else {
                rule.dns_label.trim().to_ascii_lowercase()
            };
            dto.members.push(dns::DnsGroupMemberDto {
                account_id: account.id,
                account_name: account.name.clone(),
                scope: rule.scope.clone(),
                subject: rule.subject.clone(),
                dns_label: rule.dns_label.clone(),
                record_name: group.record_name(&effective_label),
            });
        }
        dto.usage = dto.members.len() as i64;
        out.push(dto);
    }
    out
}

/// 组装全量 DDNS 分组 DTO（单次 D1 `batch()` RPC 读取全量上下文）。
async fn build_dns_group_dtos(app: &AppCtx) -> worker::Result<Vec<dns::DnsGroupDto>> {
    let (groups, accounts, rules) = app.db.load_dns_groups_context().await?;
    Ok(assemble_dns_group_dtos(&groups, &accounts, &rules))
}

/// 原子更新一个 DDNS 分组的关联实例列表，并为受影响账号自动下发一次 DNS 收敛。
async fn apply_dns_group_members(
    app: &AppCtx,
    group_id: i64,
    members: &[dns::DnsGroupMemberInput],
    now: i64,
) -> worker::Result<Result<(), Response>> {
    let accounts = app.db.list_accounts().await?;
    let existing_rules = app.db.list_all_quota_rules().await.unwrap_or_default();

    // 1. 校验每个成员与分组内记录名是否冲突
    let mut resolved: Vec<(i64, QuotaScope, String, String, String)> = Vec::new();
    let mut seen_accounts = std::collections::HashSet::new();
    let mut seen_labels = std::collections::HashSet::new();
    for item in members {
        if !seen_accounts.insert(item.account_id) {
            continue;
        }
        let Some(account) = accounts.iter().find(|a| a.id == item.account_id) else {
            return Ok(Err(error_response(400, "所选实例不存在")?));
        };
        let Some(provider) = account.provider_id() else {
            return Ok(Err(error_response(400, "实例对应的云厂商无效")?));
        };
        if !provider.capabilities().dns_linkage {
            return Ok(Err(error_with_code(
                403,
                format!("{} 不支持 DNS 联动", provider.display_name()),
                "capability_unsupported",
            )?));
        }
        let parsed = provider::ProviderConfig::parse(provider, &account.provider_config)
            .map_err(|e| worker::Error::RustError(e.short()))?;
        let (scope, subject, _key, region) = parsed.primary_target();
        let dns_label = item.dns_label.trim().to_ascii_lowercase();
        if !dns_label.is_empty()
            && (!dns::valid_domain(&format!("{dns_label}.example.com"))
                || dns_label.contains('.')
                || dns_label.chars().count() > 63)
        {
            return Ok(Err(error_response(
                400,
                "记录名只能包含字母、数字与连字符，且不超过 63 字符",
            )?));
        }
        let effective = if dns_label.is_empty() {
            dns::instance_label_to_record(provider.dns_subject_base(&subject))
        } else {
            dns_label.clone()
        };
        if !seen_labels.insert(effective.clone()) {
            return Ok(Err(error_with_code(
                400,
                format!("分组内存在重复记录名「{effective}」，请填写不同的自定义记录名"),
                "dns_label_conflict",
            )?));
        }
        let display_label = if scope == QuotaScope::Account {
            match (provider, subject.as_str()) {
                (ProviderId::AliyunCdt, "domestic") => "中国内地流量池".to_string(),
                (ProviderId::AliyunCdt, "overseas") => "非中国内地流量池".to_string(),
                _ => account.name.clone(),
            }
        } else {
            format!("{}（{region}）", provider.dns_subject_base(&subject))
        };
        resolved.push((account.id, scope, subject, display_label, dns_label));
    }

    // 2. 收集受影响账号，解绑已移出该分组的旧规则
    let mut affected_accounts = std::collections::HashSet::new();
    for rule in &existing_rules {
        if rule.dns_group_id == Some(group_id) {
            let still_in = resolved.iter().any(|(aid, sc, subj, _, _)| {
                *aid == rule.account_id && sc.as_str() == rule.scope && subj == &rule.subject
            });
            if !still_in && let Some(scope) = rule.scope_enum() {
                app.db
                    .set_rule_dns_binding(rule.account_id, scope, &rule.subject, false, None, "", now)
                    .await?;
                affected_accounts.insert(rule.account_id);
            }
        }
    }

    // 3. 绑定新成员（先确保规则行存在，再写入 DDNS 绑定）
    for (account_id, scope, subject, display_label, dns_label) in resolved {
        app.db
            .ensure_quota_rule(account_id, scope, &subject, &display_label, 0, now)
            .await?;
        app.db
            .set_rule_dns_binding(
                account_id,
                scope,
                &subject,
                true,
                Some(group_id),
                &dns_label,
                now,
            )
            .await?;
        affected_accounts.insert(account_id);
    }

    // 4. 异步收敛受影响账号的 Cloudflare 记录
    for account_id in affected_accounts {
        let task = jobs::JobTask::DnsSync { account_id };
        if let Ok(job_id) = random_id() {
            let payload = serde_json::to_string(&task).unwrap_or_default();
            if app
                .db
                .create_job(
                    &job_id,
                    Some(account_id),
                    task.job_type().as_str(),
                    Some(&payload),
                    now,
                )
                .await
                .is_ok()
            {
                let _ = tasks::enqueue_job(&app.env, &job_id).await;
            }
        }
    }

    Ok(Ok(()))
}

async fn handle_list_dns_groups(app: &AppCtx) -> worker::Result<Response> {
    let items = build_dns_group_dtos(app).await?;
    ok(&serde_json::json!({ "groups": items }))
}

async fn handle_create_dns_group(app: &AppCtx, mut req: Request) -> worker::Result<Response> {
    let input: dns::DnsGroupInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let normalized = match input.normalize() {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let Some(token) = normalized.token.clone() else {
        return error_response(400, "请填写 Cloudflare API Token");
    };
    let now = now_ms();
    let id = app
        .db
        .create_dns_group(
            &normalized.name,
            &normalized.zone_id,
            &normalized.suffix,
            &encrypt_dns_token(&app.crypto, 0, &token)?,
            now,
        )
        .await;
    let id = match id {
        Ok(id) => id,
        Err(err) => {
            // 名称唯一索引冲突是最常见的失败原因，给一句人能读的话
            let text = err.to_string();
            if text.contains("UNIQUE") {
                return error_with_code(400, "分组名称已存在", "duplicate_group_name");
            }
            return Err(err);
        }
    };
    // AAD 绑定分组 ID，所以创建后要用真实 ID 重新加密一次
    app.db
        .update_dns_group(
            id,
            &normalized.name,
            &normalized.zone_id,
            &normalized.suffix,
            &encrypt_dns_token(&app.crypto, id, &token)?,
            now,
        )
        .await?;
    if let Some(members) = input.members.as_deref()
        && let Err(resp) = apply_dns_group_members(app, id, members, now).await?
    {
        return Ok(resp);
    }
    json_response(&serde_json::json!({ "id": id }), 201, None)
}

async fn handle_update_dns_group(
    app: &AppCtx,
    id: i64,
    mut req: Request,
) -> worker::Result<Response> {
    let Some(existing) = app.db.get_dns_group(id).await? else {
        return error_response(404, "分组不存在");
    };
    let input: dns::DnsGroupInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let normalized = match input.normalize() {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    let token_enc = match normalized.token.as_deref() {
        Some(token) => encrypt_dns_token(&app.crypto, id, token)?,
        None => existing.token_enc.clone(),
    };
    let now = now_ms();
    if let Err(err) = app
        .db
        .update_dns_group(
            id,
            &normalized.name,
            &normalized.zone_id,
            &normalized.suffix,
            &token_enc,
            now,
        )
        .await
    {
        if err.to_string().contains("UNIQUE") {
            return error_response(400, "已存在同名分组");
        }
        return Err(err);
    }
    if let Some(members) = input.members.as_deref()
        && let Err(resp) = apply_dns_group_members(app, id, members, now).await?
    {
        return Ok(resp);
    }
    // 刻意保留 dns_records 里现有的 record_id 与旧 zone_id：
    // 下轮收敛发现 state.matches(...) 为假时，才能去旧 Zone 准确删除旧记录，再在新 Zone 创建。
    ok(&serde_json::json!({ "updated": true }))
}

async fn handle_delete_dns_group(app: &AppCtx, id: i64) -> worker::Result<Response> {
    if app.db.get_dns_group(id).await?.is_none() {
        return error_response(404, "分组不存在");
    }
    let usage = app
        .db
        .dns_group_usage()
        .await
        .unwrap_or_default()
        .get(&id)
        .copied()
        .unwrap_or(0);
    app.db.delete_dns_group(id, now_ms()).await?;
    ok(&serde_json::json!({ "deleted": true, "unbound": usage }))
}

/// 用提交的凭据验证「Zone 可访问」—— 不落库。
///
/// 只做一次 `GET /zones/{id}`：它能同时验证 Token 权限与 Zone ID 正确性，
/// 比让用户等下一轮 Cron 才发现配错要好。
async fn handle_test_dns_group(app: &AppCtx, mut req: Request) -> worker::Result<Response> {
    let input: dns::DnsGroupInput = match read_json(&mut req).await {
        Ok(input) => input,
        Err(err) => return error_response(400, err),
    };
    let normalized = match input.normalize() {
        Ok(value) => value,
        Err(err) => return error_response(400, err),
    };
    // 修改分支：没填新 Token 时用已存的
    let token = match normalized.token {
        Some(token) => token,
        None => {
            let Some(id) = input.id else {
                return error_response(400, "请填写 API Token");
            };
            let Some(group) = app.db.get_dns_group(id).await? else {
                return error_response(404, "分组不存在");
            };
            match crate::scheduler::decrypt_dns_token(&app.crypto, &group) {
                Ok(token) => token,
                Err(err) => return error_response(400, err),
            }
        }
    };
    let client = dns::CloudflareDns {
        zone_id: &normalized.zone_id,
        token: &token,
    };
    match client.check_zone().await {
        Ok(zone_name) => ok(&serde_json::json!({
            "ok": true,
            "zone_name": zone_name,
            "suffix": normalized.suffix,
        })),
        Err(err) => error_with_code(400, err, "dns_check_failed"),
    }
}

fn encrypt_dns_token(
    crypto: &crate::crypto::Crypto,
    group_id: i64,
    token: &str,
) -> worker::Result<String> {
    crypto
        .encrypt(token, &crypto::aad("dns_group", &group_id.to_string()))
        .map_err(|err| worker::Error::RustError(format!("Token 加密失败：{err}")))
}

async fn handle_get_settings(app: &AppCtx) -> worker::Result<Response> {
    let telegram: models::TelegramConfig =
        Db::json_from_map(&app.settings_map, setting_key::TELEGRAM);
    let bark: models::BarkConfig = Db::json_from_map(&app.settings_map, setting_key::BARK);
    let turnstile: models::TurnstileConfig =
        Db::json_from_map(&app.settings_map, setting_key::TURNSTILE);
    let daily_report: models::DailyReportConfig =
        Db::json_from_map(&app.settings_map, setting_key::DAILY_REPORT);
    let dns_groups = build_dns_group_dtos(app).await.unwrap_or_default();

    // 只下发「是否已配置」，绝不下发密文
    ok(&serde_json::json!({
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
        "dns_groups": dns_groups,
        "providers": provider_meta(),
    }))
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
                let Ok(parsed) = url::Url::parse(trimmed) else {
                    return error_response(400, "Bark Server URL 格式不合法");
                };
                if !matches!(parsed.scheme(), "https" | "http") {
                    return error_response(400, "Bark Server URL 必须是 http 或 https 地址");
                }
                config.server_url = trimmed.to_string();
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

// ===========================================================================
// 入口
// ===========================================================================

#[event(fetch)]
pub async fn fetch(req: Request, env: Env, _ctx: Context) -> worker::Result<Response> {
    if !req.url()?.path().starts_with("/api/") {
        return env.assets("ASSETS")?.fetch_request(req).await;
    }
    let app = match AppCtx::load(&env).await {
        Ok(app) => app,
        Err(err) => {
            log_error!("初始化失败：{err}");
            return error_response(500, migration_hint(&err));
        }
    };
    logging::init_from_config(Some(&app.advanced.log_level));

    match route_api(&app, req).await {
        Ok(response) => Ok(response),
        Err(err) => {
            log_error!("请求处理失败：{err}");
            error_with_code(500, "服务器内部错误", "internal_error")
        }
    }
}

fn init_logging_from_settings(settings: &HashMap<String, String>) {
    let config: models::AdvancedConfig = settings
        .get(setting_key::ADVANCED)
        .and_then(|raw| serde_json::from_str::<models::AdvancedConfig>(raw).ok())
        .unwrap_or_default();
    logging::init_from_config(Some(&config.normalized().log_level));
}

#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let settings = Db::new(&env).get_settings_map().await.unwrap_or_default();
    init_logging_from_settings(&settings);
    if let Err(err) = tasks::dispatch_cron(&env, event.schedule() as i64, &settings).await {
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
    let settings = Db::new(&env).get_settings_map().await.unwrap_or_default();
    init_logging_from_settings(&settings);
    for message in batch.messages()? {
        match tasks::consume(&env, message.body(), &settings).await {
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

/// 供测试与外部调用的巡检入口（不经过队列）。
pub async fn run_cron_now(env: &Env) -> worker::Result<CronReport> {
    let db = Db::new(env);
    let crypto = Crypto::new(
        MasterKey::from_env(env).map_err(|e| worker::Error::RustError(e.to_string()))?,
    );
    let gate = NotifyGate::new(scheduler::channels_from_env(env).await?);
    let tz = db
        .get_setting(setting_key::TIMEZONE)
        .await?
        .unwrap_or_else(|| models::DEFAULT_TIMEZONE.into());

    let mut report = CronReport::default();
    for account in db.list_enabled_accounts().await? {
        report.accounts_total += 1;
        let result = scheduler::run_account_cron(&db, &crypto, &account, &gate, &tz).await;
        report.accounts_refreshed += result.accounts_refreshed;
        report.accounts_failed += result.accounts_failed;
        report.thresholds_fired += result.thresholds_fired;
        report.actions_taken += result.actions_taken;
        report.skipped_unsupported += result.skipped_unsupported;
        report.retry_needed |= result.retry_needed;
        report.notes.extend(result.notes);
    }
    Ok(report)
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
            transition_until: None,
            raw_json: "{}".into(),
            updated_at: 0,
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
            transition_until: None,
            raw_json: "{}".into(),
            updated_at: 1,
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
                threshold_action_done: 0,
                updated_at: 1,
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
                threshold_action_done: 0,
                updated_at: 1,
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
