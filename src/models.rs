//! # 领域模型、DTO 与通用工具
//!
//! 本模块包含若干**数据库行结构体**：它们由 D1 查询结果反序列化而来，
//! 因此字段总是「读多写少」——部分列（`created_at` / `updated_at` /
//! `raw_json` 等）只用于排序或排障，当前代码路径并不读取。
//! 保留完整列映射比精挑字段更安全：schema 变化时类型检查会立刻报错。
#![allow(dead_code)]
//!
//! 这里放三样东西：
//! 1. **纯函数工具**：时间、时区、字节换算、百分比 —— 全部可单测，不依赖 Worker 运行时。
//! 2. **数据库行结构**：与 `migrations/0001_init.sql` 的列一一对应。
//! 3. **API DTO**：下发给前端的形状（含能力矩阵）。

use serde::{Deserialize, Serialize};

use crate::provider::{
    Capabilities, InstanceStatus, OverLimitAction, ProviderId, QuotaScope,
};

/// 1 GiB 的字节数。
///
/// 项目对外统一使用十进制 GB（与云厂商账单一致）；GiB 只在少数
/// 「内存 / 磁盘」语境下使用，保留常量避免各处重复写 1024^3。
#[allow(dead_code)]
pub const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

// ===========================================================================
// 时间
// ===========================================================================

/// 当前 Unix 毫秒。Worker 里统一从这里取时间，便于测试替换。
pub fn now_ms() -> i64 {
    worker::Date::now().as_millis() as i64
}

/// 面板支持的固定偏移时区。
pub const TIMEZONE_OPTIONS: &[(&str, &str)] = &[
    ("UTC+8", "北京时间（UTC+8）"),
    ("UTC+9", "日本 / 韩国（UTC+9）"),
    ("UTC+7", "曼谷 / 雅加达（UTC+7）"),
    ("UTC+1", "中欧（UTC+1）"),
    ("UTC+0", "UTC"),
    ("UTC-4", "美东（UTC-4）"),
    ("UTC-5", "美中（UTC-5）"),
    ("UTC-7", "美西（UTC-7）"),
    ("UTC-8", "太平洋（UTC-8）"),
];

pub const DEFAULT_TIMEZONE: &str = "UTC+8";

/// 解析 `UTC+8` / `UTC-5` / `UTC` 形式的偏移（分钟）。
pub fn utc_offset_minutes(tz: &str) -> i32 {
    let trimmed = tz.trim();
    if let Some(rest) = trimmed.strip_prefix("UTC") {
        if rest.is_empty() {
            return 0;
        }
        if let Ok(hours) = rest.parse::<i32>() {
            return hours.clamp(-14, 14) * 60;
        }
        if let Some((hours, minutes)) = rest.split_once(':')
            && let (Ok(h), Ok(m)) = (hours.parse::<i32>(), minutes.parse::<i32>())
        {
            let sign = if hours.starts_with('-') { -1 } else { 1 };
            return (h.abs().clamp(0, 14) * 60 + m.abs().clamp(0, 59)) * sign;
        }
    }
    0
}

/// 时区是否在允许列表内（防止把任意字符串写进数据库）。
pub fn is_supported_timezone(tz: &str) -> bool {
    TIMEZONE_OPTIONS.iter().any(|(value, _)| *value == tz.trim())
}

/// 毫秒时间戳 + 时区偏移 → `chrono` 的固定偏移时间。
pub fn local_datetime(ms: i64, tz: &str) -> chrono::DateTime<chrono::FixedOffset> {
    let offset = chrono::FixedOffset::east_opt(utc_offset_minutes(tz) * 60)
        .unwrap_or_else(|| chrono::FixedOffset::east_opt(0).expect("UTC 偏移合法"));
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(|| chrono::DateTime::<chrono::Utc>::from_timestamp_millis(0).expect("epoch"))
        .with_timezone(&offset)
}

/// 某时刻在指定时区下的本地日期（`YYYY-MM-DD`）。
pub fn local_date(ms: i64, tz: &str) -> String {
    local_datetime(ms, tz).format("%Y-%m-%d").to_string()
}

/// 某时刻在指定时区下的「当天 00:00」。
#[allow(dead_code)]
pub fn local_day_start_ms(ms: i64, tz: &str) -> i64 {
    let offset_ms = utc_offset_minutes(tz) as i64 * 60_000;
    let local = ms + offset_ms;
    (local.div_euclid(86_400_000) * 86_400_000) - offset_ms
}

/// 某时刻在指定时区下的本地小时（0..=23）。
#[allow(dead_code)]
pub fn local_hour(ms: i64, tz: &str) -> i64 {
    let offset_ms = utc_offset_minutes(tz) as i64 * 60_000;
    (ms + offset_ms).rem_euclid(86_400_000) / 3_600_000
}

/// 返回补偿窗口内最近一次 `HH:MM` 的时间戳（按 `tz` 本地时间解释）。
///
/// 用于「每日 HH:MM」这种简单定时：把目标时刻换算成今天/昨天的本地时间，
/// 若落在当前时刻之后则回退一天，再判断是否仍在补偿窗口内。
/// 调用方用「计划发生的时刻」去重，因此窗口比 Cron 间隔宽也不会重复执行。
pub fn daily_occurrence_within(now: i64, tz: &str, target_minutes: u32, window_minutes: u32) -> Option<i64> {
    let mut at = local_day_start_ms(now, tz) + i64::from(target_minutes) * 60_000;
    if at > now {
        at -= 86_400_000;
    }
    let elapsed_minutes = (now - at) / 60_000;
    (0..=i64::from(window_minutes))
        .contains(&elapsed_minutes)
        .then_some(at)
}

/// 解析 `HH:MM` → 当天分钟数。
pub fn parse_hhmm(value: &str) -> Option<u32> {
    let (h, m) = value.trim().split_once(':')?;
    let hours: u32 = h.parse().ok()?;
    let minutes: u32 = m.parse().ok()?;
    (hours < 24 && minutes < 60).then_some(hours * 60 + minutes)
}

/// 当天分钟数 → `HH:MM`。
#[allow(dead_code)]
pub fn minutes_to_hhmm(minutes: u32) -> String {
    format!("{:02}:{:02}", minutes / 60 % 24, minutes % 60)
}

/// 某时刻在指定时区下的当天分钟数。
pub fn local_minutes_of_day(ms: i64, tz: &str) -> u32 {
    let offset_ms = utc_offset_minutes(tz) as i64 * 60_000;
    ((ms + offset_ms).rem_euclid(86_400_000) / 60_000) as u32
}

// ===========================================================================
// 单位换算与展示
// ===========================================================================

/// 字节 → GB（十进制，与云厂商账单口径一致）。
#[allow(dead_code)]
pub fn bytes_to_gb(bytes: i64) -> f64 {
    bytes.max(0) as f64 / 1_000_000_000.0
}

/// 字节 → GiB
#[allow(dead_code)]
pub fn bytes_to_gib(bytes: i64) -> f64 {
    bytes.max(0) as f64 / GIB
}

/// GB → 字节（十进制）。
#[allow(dead_code)]
pub fn gb_to_bytes(gb: f64) -> i64 {
    if !gb.is_finite() || gb <= 0.0 {
        return 0;
    }
    (gb * 1_000_000_000.0) as i64
}

/// 人类可读的流量文案，例如 `3.42 GB`。
pub fn human_bytes(bytes: i64) -> String {
    let value = bytes.max(0) as f64;
    if value < 1_000.0 {
        return format!("{value:.0} B");
    }
    let units = ["KB", "MB", "GB", "TB", "PB"];
    let mut scaled = value / 1_000.0;
    let mut idx = 0usize;
    while scaled >= 1_000.0 && idx + 1 < units.len() {
        scaled /= 1_000.0;
        idx += 1;
    }
    format!("{:.2} {}", scaled, units[idx])
}

/// 金额展示。
#[allow(dead_code)]
pub fn human_amount(amount: f64, currency: Option<&str>) -> String {
    let symbol = match currency.unwrap_or("").to_ascii_uppercase().as_str() {
        "CNY" => "¥",
        "USD" => "$",
        _ => "",
    };
    format!("{symbol}{amount:.2}")
}

// ===========================================================================
// 数据库行
// ===========================================================================

/// `settings` 表里约定的键。
pub mod setting_key {
    pub const SCHEMA_VERSION: &str = "schema_version";
    pub const TIMEZONE: &str = "timezone";
    pub const DAILY_REPORT: &str = "daily_report";
    pub const ADVANCED: &str = "advanced";
    pub const TELEGRAM: &str = "telegram";
    pub const BARK: &str = "bark";
    pub const TURNSTILE: &str = "turnstile";
}

/// `accounts` 行。
#[derive(Debug, Clone, Deserialize)]
pub struct AccountRow {
    pub id: i64,
    pub provider: String,
    pub name: String,
    pub credentials_enc: String,
    pub provider_config: String,
    pub cloud_account_id: Option<String>,
    pub config_version: i64,
    pub enabled: i64,
    pub verified_at: Option<i64>,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl AccountRow {
    pub fn provider_id(&self) -> Option<ProviderId> {
        ProviderId::parse(&self.provider)
    }

    pub fn capabilities(&self) -> Option<Capabilities> {
        self.provider_id().map(|p| p.capabilities())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled != 0
    }
}

/// `instances` 行。
#[derive(Debug, Clone, Deserialize)]
pub struct InstanceRow {
    pub account_id: i64,
    pub instance_key: String,
    pub name: String,
    pub region: String,
    pub zone: String,
    pub bundle_id: Option<String>,
    pub monthly_quota_bytes: Option<i64>,
    pub status: String,
    pub public_ip: Option<String>,
    pub public_ipv6: Option<String>,
    pub private_ip: Option<String>,
    pub spot: i64,
    /// 公网 IPv4 是否为静态 IP（0/1）。
    pub static_ip: i64,
    /// 静态 IP 名称（光帆），换 IP 时用于解绑旧地址。
    pub static_ip_name: Option<String>,
    pub keep_alive: i64,
    pub stop_mode: Option<String>,
    pub schedule_mode: Option<String>,
    /// 每日定时（`simple` 模式）的 `HH:MM`。
    pub schedule_start_time: Option<String>,
    pub schedule_stop_time: Option<String>,
    /// 五字段 Cron（`advanced` 模式）。
    pub schedule_start_cron: Option<String>,
    pub schedule_stop_cron: Option<String>,
    pub last_schedule_at: Option<i64>,
    /// 最近一次**定时关机**的时间戳，供保活避让使用。
    pub last_schedule_stop_at: Option<i64>,
    pub transition_until: Option<i64>,
    pub raw_json: String,
    pub updated_at: i64,
}

impl InstanceRow {
    /// 把存储的状态字符串还原成强类型。未知值原样保留。
    pub fn status_enum(&self) -> InstanceStatus {
        match self.status.as_str() {
            "running" => InstanceStatus::Running,
            "stopped" => InstanceStatus::Stopped,
            "starting" => InstanceStatus::Starting,
            "stopping" => InstanceStatus::Stopping,
            "pending" => InstanceStatus::Pending,
            "" => InstanceStatus::Unknown(String::new()),
            other => InstanceStatus::Unknown(other.to_string()),
        }
    }

    pub fn is_spot(&self) -> bool {
        self.spot != 0
    }

    pub fn keep_alive_enabled(&self) -> bool {
        self.keep_alive != 0
    }

    /// 停机模式（账号配置）。默认「节省停机」——与阿里云控制台默认一致，
    /// 也是按量付费实例最省钱的选择。
    pub fn stop_mode_enum(&self) -> crate::provider::aliyun::StopMode {
        self.stop_mode
            .as_deref()
            .map(crate::provider::aliyun::StopMode::parse)
            .unwrap_or(crate::provider::aliyun::StopMode::StopCharging)
    }

    /// 是否配置了任何定时策略。
    pub fn has_schedule(&self) -> bool {
        self.schedule_start_time.is_some()
            || self.schedule_stop_time.is_some()
            || self.schedule_start_cron.is_some()
            || self.schedule_stop_cron.is_some()
    }

    /// 过渡态是否已过期（超过预计时间就该重新核实状态）。
    pub fn transition_expired(&self, now: i64) -> bool {
        self.transition_until.is_none_or(|until| until <= now)
    }
}

/// `quota_rules` 行。
#[derive(Debug, Clone, Deserialize)]
pub struct QuotaRuleRow {
    pub account_id: i64,
    pub scope: String,
    pub subject: String,
    pub label: String,
    pub quota_override_bytes: Option<i64>,
    pub threshold_bytes: i64,
    pub over_limit_action: String,
    pub alert_enabled: i64,
    pub dns_enabled: i64,
    /// 绑定的 DDNS 分组；`None` = 未选（此时即使 dns_enabled 为真也不发布）。
    pub dns_group_id: Option<i64>,
    /// 记录名（不含分组后缀）。空串 = 用实例名派生。
    pub dns_label: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl QuotaRuleRow {
    pub fn scope_enum(&self) -> Option<QuotaScope> {
        QuotaScope::parse(&self.scope)
    }

    pub fn action(&self) -> OverLimitAction {
        OverLimitAction::parse(&self.over_limit_action).unwrap_or(OverLimitAction::NotifyOnly)
    }

    pub fn alert_on(&self) -> bool {
        self.alert_enabled != 0
    }

    pub fn dns_on(&self) -> bool {
        self.dns_enabled != 0
    }

    /// 阈值是否配置且已达到。
    pub fn threshold_reached(&self, used_bytes: i64) -> bool {
        self.threshold_bytes > 0 && used_bytes >= self.threshold_bytes
    }
}

/// `usage_current` 行。
#[derive(Debug, Clone, Deserialize)]
pub struct UsageCurrentRow {
    pub account_id: i64,
    pub scope: String,
    pub subject: String,
    pub period: String,
    pub used_bytes: i64,
    pub in_bytes: i64,
    pub out_bytes: i64,
    pub quota_bytes: Option<i64>,
    pub sampled_at: Option<i64>,
    pub sample_status: String,
    pub sample_error: Option<String>,
    pub threshold_fired_period: Option<String>,
    pub threshold_action_done: i64,
    pub updated_at: i64,
}

impl UsageCurrentRow {
    pub fn is_stale(&self) -> bool {
        self.sample_status != "ok"
    }

    pub fn threshold_fired_this_period(&self) -> bool {
        self.threshold_fired_period.as_deref() == Some(self.period.as_str())
    }
}

/// 一次采样要写入 `usage_current` 的值（配置与测量分离的落地形态）。
#[derive(Debug, Clone)]
pub struct UsageUpdate {
    pub account_id: i64,
    pub scope: QuotaScope,
    pub subject: String,
    pub period: String,
    pub used_bytes: i64,
    pub in_bytes: i64,
    pub out_bytes: i64,
    pub quota_bytes: Option<i64>,
    pub sampled_at: i64,
    pub sample_status: &'static str,
    pub sample_error: Option<String>,
}

/// `usage_history` 里的一个采样点。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UsageSample {
    pub recorded_at: i64,
    pub used_bytes: i64,
    pub quota_bytes: Option<i64>,
    pub period: String,
}

/// 图表数据。
#[derive(Debug, Clone, Default, Serialize)]
pub struct UsageHistoryResponse {
    pub scope: QuotaScope,
    pub subject: String,
    pub label: String,
    pub hourly: Vec<UsageSample>,
    pub daily: Vec<UsageSample>,
    pub period_label: String,
}

// ---------------------------------------------------------------------------
// 数据保留
// ---------------------------------------------------------------------------
// 保留期是写死的常量，不做成配置项：图表读多少点由前端固定，
// 把它开放成设置只会让人调出一个「界面上永远看不到」的值。
//
// 留 32 天而非 31 天，是为了让边界那天的采样在被裁掉前完整保留一个整天。

/// 历史数据保留天数（小时桶与天桶同此）。
pub const HISTORY_RETENTION_DAYS: i64 = 32;

/// 操作日志保留天数。与流量历史一致。
pub const LOG_RETENTION_DAYS: i64 = 32;

/// 任务记录保留天数。任务只是状态机快照，排障价值随时间衰减得更快。
pub const JOB_RETENTION_DAYS: i64 = 7;

/// 图表读取的小时桶点数（当月逐小时）。
pub const CHART_HOURLY_POINTS: i64 = 25;

/// 图表读取的天桶点数（一个自然月）。
pub const CHART_DAILY_POINTS: i64 = 31;

// ===========================================================================
// 任务
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    Running,
    Success,
    Failed,
    Unknown,
}

impl JobStatus {
    pub fn parse(raw: &str) -> Self {
        match raw {
            "pending" => JobStatus::Pending,
            "running" => JobStatus::Running,
            "success" => JobStatus::Success,
            "failed" => JobStatus::Failed,
            _ => JobStatus::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            JobStatus::Pending => "pending",
            JobStatus::Running => "running",
            JobStatus::Success => "success",
            JobStatus::Failed => "failed",
            JobStatus::Unknown => "unknown",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, JobStatus::Success | JobStatus::Failed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobType {
    RefreshAll,
    RefreshAccount,
    VerifyAccount,
    StartInstance,
    StopInstance,
    RotateIp,
    DeleteInstance,
    DnsSync,
    NotifyTest,
    DailyReport,
    Unknown,
}

impl JobType {
    pub fn parse(raw: &str) -> Self {
        match raw {
            "refresh_all" => JobType::RefreshAll,
            "refresh_account" => JobType::RefreshAccount,
            "verify_account" => JobType::VerifyAccount,
            "start_instance" => JobType::StartInstance,
            "stop_instance" => JobType::StopInstance,
            "rotate_ip" => JobType::RotateIp,
            "delete_instance" => JobType::DeleteInstance,
            "dns_sync" => JobType::DnsSync,
            "notify_test" => JobType::NotifyTest,
            "daily_report" => JobType::DailyReport,
            _ => JobType::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            JobType::RefreshAll => "refresh_all",
            JobType::RefreshAccount => "refresh_account",
            JobType::VerifyAccount => "verify_account",
            JobType::StartInstance => "start_instance",
            JobType::StopInstance => "stop_instance",
            JobType::RotateIp => "rotate_ip",
            JobType::DeleteInstance => "delete_instance",
            JobType::DnsSync => "dns_sync",
            JobType::NotifyTest => "notify_test",
            JobType::DailyReport => "daily_report",
            JobType::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct JobRow {
    pub id: String,
    pub account_id: Option<i64>,
    pub job_type: String,
    pub status: String,
    pub payload_json: Option<String>,
    pub result_msg: Option<String>,
    pub error_msg: Option<String>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

impl JobRow {
    pub fn status_enum(&self) -> JobStatus {
        JobStatus::parse(&self.status)
    }

    pub fn job_type_enum(&self) -> JobType {
        JobType::parse(&self.job_type)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct JobDto {
    pub id: String,
    pub account_id: Option<i64>,
    pub job_type: JobType,
    pub status: JobStatus,
    pub result_msg: Option<String>,
    pub error_msg: Option<String>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

impl From<&JobRow> for JobDto {
    fn from(row: &JobRow) -> Self {
        Self {
            id: row.id.clone(),
            account_id: row.account_id,
            job_type: row.job_type_enum(),
            status: row.status_enum(),
            result_msg: row.result_msg.clone(),
            error_msg: row.error_msg.clone(),
            created_at: row.created_at,
            started_at: row.started_at,
            finished_at: row.finished_at,
        }
    }
}

/// 写接口的 202 响应。
#[derive(Debug, Clone, Serialize)]
pub struct AcceptedJob {
    pub job_id: String,
    pub status: JobStatus,
    pub job_type: JobType,
}

// ===========================================================================
// 通知 / 设置
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushLevel {
    Active,
    TimeSensitive,
    Critical,
}

impl PushLevel {
    pub fn parse(raw: &str) -> Self {
        match raw {
            "timeSensitive" => PushLevel::TimeSensitive,
            "critical" => PushLevel::Critical,
            _ => PushLevel::Active,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PushLevel::Active => "active",
            PushLevel::TimeSensitive => "timeSensitive",
            PushLevel::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyChannel {
    Telegram,
    Bark,
}

impl NotifyChannel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "telegram" => Some(NotifyChannel::Telegram),
            "bark" => Some(NotifyChannel::Bark),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            NotifyChannel::Telegram => "telegram",
            NotifyChannel::Bark => "bark",
        }
    }
}

/// `advanced` 配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AdvancedConfig {
    pub log_level: String,
    pub job_lock_ttl_ms: i64,
    pub session_ttl_ms: i64,
}

impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            log_level: "error".into(),
            job_lock_ttl_ms: 600_000,
            session_ttl_ms: crate::crypto::SESSION_TTL_MS,
        }
    }
}

impl AdvancedConfig {
    /// 收敛到安全区间，避免配置写坏导致锁永不过期 / 保留无限增长。
    pub fn normalized(&self) -> Self {
        Self {
            log_level: match self.log_level.trim().to_ascii_lowercase().as_str() {
                "debug" | "trace" => "debug".into(),
                "info" => "info".into(),
                "warn" | "warning" => "warn".into(),
                _ => "error".into(),
            },
            job_lock_ttl_ms: self.job_lock_ttl_ms.clamp(60_000, 3_600_000),
            session_ttl_ms: self
                .session_ttl_ms
                .clamp(3_600_000, 30 * 24 * 60 * 60 * 1000),
        }
    }

}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnstileConfig {
    pub enabled: bool,
    pub site_key: Option<String>,
    pub secret_enc: Option<String>,
}

impl TurnstileConfig {
    /// 配置是否足以真正启用校验（缺任一项都视为不完整）。
    pub fn is_complete(&self) -> bool {
        self.site_key
            .as_deref()
            .is_some_and(|key| !key.trim().is_empty())
            && self.secret_enc.as_deref().is_some_and(|secret| !secret.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DailyReportConfig {
    pub enabled: bool,
    pub time: String,
    pub timezone: String,
    pub last_sent_date: Option<String>,
}

impl Default for DailyReportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            time: "09:00".into(),
            timezone: DEFAULT_TIMEZONE.into(),
            last_sent_date: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramConfig {
    pub enabled: bool,
    pub token_enc: Option<String>,
    pub chat_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BarkConfig {
    pub enabled: bool,
    pub server_url: String,
    pub device_key_enc: Option<String>,
    pub normal_level: PushLevel,
    pub alert_level: PushLevel,
}

impl Default for BarkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_url: "https://api.day.app".into(),
            device_key_enc: None,
            normal_level: PushLevel::Active,
            alert_level: PushLevel::Critical,
        }
    }
}

// ===========================================================================
// 会话
// ===========================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct SessionRow {
    pub sid: String,
    pub ua: String,
    pub ip: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionDto {
    pub sid: String,
    pub device: String,
    pub ip: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    pub current: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionsResponse {
    pub sessions: Vec<SessionDto>,
}

// ===========================================================================
// 日志
// ===========================================================================

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct EventLogFilter {
    pub account_id: Option<i64>,
    pub kind_prefix: Option<String>,
    pub keyword: Option<String>,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLogRow {
    pub id: i64,
    pub account_id: Option<i64>,
    pub account_name: Option<String>,
    pub scope: String,
    pub subject: String,
    pub kind: String,
    pub period: String,
    pub detail: String,
    pub created_at: i64,
}

// ===========================================================================
// 请求体
// ===========================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub turnstile_token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiErrorBody {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl ApiErrorBody {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            error: message.into(),
            code: None,
        }
    }

    pub fn with_code(message: impl Into<String>, code: &str) -> Self {
        Self {
            error: message.into(),
            code: Some(code.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timezone_offset_parsing() {
        assert_eq!(utc_offset_minutes("UTC+8"), 480);
        assert_eq!(utc_offset_minutes("UTC-5"), -300);
        assert_eq!(utc_offset_minutes("UTC"), 0);
        assert_eq!(utc_offset_minutes("UTC+5:30"), 330);
        assert_eq!(utc_offset_minutes("bogus"), 0);
        // 越界被夹住
        assert_eq!(utc_offset_minutes("UTC+99"), 14 * 60);
    }

    #[test]
    fn supported_timezone_list() {
        assert!(is_supported_timezone("UTC+8"));
        assert!(is_supported_timezone("UTC-7"));
        assert!(!is_supported_timezone("Asia/Shanghai"));
        assert!(!is_supported_timezone(""));
    }

    #[test]
    fn local_date_and_day_start() {
        // 2026-12-10T16:30:00Z == 2026-12-11T00:30+08:00
        let ms = 1_796_920_200_000;
        assert_eq!(local_date(ms, "UTC+8"), "2026-12-11");
        assert_eq!(local_date(ms, "UTC"), "2026-12-10");
        let start = local_day_start_ms(ms, "UTC+8");
        assert_eq!(local_date(start, "UTC+8"), "2026-12-11");
        // 当天起点 00:00
        assert_eq!(local_minutes_of_day(start, "UTC+8"), 0);
        assert_eq!(local_date(start - 1, "UTC+8"), "2026-12-10");
    }

    #[test]
    fn local_hour_wraps_correctly() {
        // 2026-12-10T16:30:00Z → 北京时间次日 00:30
        let ms = 1_796_920_200_000;
        assert_eq!(local_hour(ms, "UTC+8"), 0);
        assert_eq!(local_hour(ms, "UTC"), 16);
    }

    #[test]
    fn hhmm_roundtrip() {
        assert_eq!(parse_hhmm("09:30"), Some(570));
        assert_eq!(parse_hhmm("00:00"), Some(0));
        assert_eq!(parse_hhmm("23:59"), Some(1439));
        assert_eq!(parse_hhmm("24:00"), None);
        assert_eq!(parse_hhmm("09:60"), None);
        assert_eq!(parse_hhmm("bad"), None);
        assert_eq!(minutes_to_hhmm(570), "09:30");
        assert_eq!(minutes_to_hhmm(0), "00:00");
    }

    #[test]
    fn byte_conversions_and_formatting() {
        assert_eq!(gb_to_bytes(1.0), 1_000_000_000);
        assert_eq!(gb_to_bytes(-1.0), 0);
        assert!((bytes_to_gb(1_500_000_000) - 1.5).abs() < 1e-9);
        assert_eq!(human_bytes(999), "999 B");
        assert_eq!(human_bytes(1_500), "1.50 KB");
        assert_eq!(human_bytes(2_500_000_000), "2.50 GB");
        assert_eq!(human_bytes(-5), "0 B");
        assert_eq!(human_amount(12.5, Some("CNY")), "¥12.50");
        assert_eq!(human_amount(12.5, Some("USD")), "$12.50");
        assert_eq!(human_amount(12.5, None), "12.50");
    }

    #[test]
    fn advanced_config_is_clamped() {
        let wild = AdvancedConfig {
            log_level: "VERBOSE".into(),
            job_lock_ttl_ms: 1,
            session_ttl_ms: i64::MAX,
        };
        let normalized = wild.normalized();
        assert_eq!(normalized.log_level, "error");
        assert_eq!(normalized.job_lock_ttl_ms, 60_000);
        assert_eq!(
            normalized.session_ttl_ms,
            30 * 24 * 60 * 60 * 1000
        );
    }

    #[test]
    fn advanced_config_defaults_are_sane() {
        let config = AdvancedConfig::default().normalized();
        assert_eq!(config.log_level, "error");
    }

    #[test]
    fn retention_constants_leave_a_full_boundary_day() {
        // 图表只读 31 个天桶，所以保留 31 天就够 —— 但那样边界那天会在
        // 还没被读过之前被裁掉。32 天保证最后一天完整存在。
        assert_eq!(CHART_DAILY_POINTS, 31);
        assert_eq!(HISTORY_RETENTION_DAYS, CHART_DAILY_POINTS + 1);
        assert_eq!(LOG_RETENTION_DAYS, HISTORY_RETENTION_DAYS);
    }

    #[test]
    fn quota_rule_threshold_semantics() {
        let rule = QuotaRuleRow {
            account_id: 1,
            scope: "instance".into(),
            subject: "web-1".into(),
            label: "web-1".into(),
            quota_override_bytes: None,
            threshold_bytes: 1000,
            over_limit_action: "withdraw_dns".into(),
            alert_enabled: 1,
            dns_enabled: 1,
            dns_group_id: Some(1),
            dns_label: String::new(),
            created_at: 0,
            updated_at: 0,
        };
        assert!(!rule.threshold_reached(999));
        assert!(rule.threshold_reached(1000));
        assert_eq!(rule.action(), OverLimitAction::WithdrawDns);
        assert_eq!(rule.scope_enum(), Some(QuotaScope::Instance));

        // 阈值 0 = 关闭
        let disabled = QuotaRuleRow {
            threshold_bytes: 0,
            ..rule
        };
        assert!(!disabled.threshold_reached(i64::MAX));
    }

    #[test]
    fn usage_current_threshold_state() {
        let row = UsageCurrentRow {
            account_id: 1,
            scope: "account".into(),
            subject: "overseas".into(),
            period: "2026-12".into(),
            used_bytes: 0,
            in_bytes: 0,
            out_bytes: 0,
            quota_bytes: Some(1),
            sampled_at: Some(1),
            sample_status: "ok".into(),
            sample_error: None,
            threshold_fired_period: Some("2026-12".into()),
            threshold_action_done: 1,
            updated_at: 1,
        };
        assert!(row.threshold_fired_this_period());
        assert!(!row.is_stale());

        let next_month = UsageCurrentRow {
            period: "2027-01".into(),
            ..row
        };
        assert!(
            !next_month.threshold_fired_this_period(),
            "换账期后阈值状态必须重置"
        );
    }

    #[test]
    fn job_type_roundtrip() {
        for kind in [
            JobType::RefreshAll,
            JobType::RefreshAccount,
            JobType::VerifyAccount,
            JobType::StartInstance,
            JobType::StopInstance,
            JobType::DnsSync,
            JobType::NotifyTest,
            JobType::DailyReport,
        ] {
            assert_eq!(JobType::parse(kind.as_str()), kind);
        }
        assert_eq!(JobType::parse("nonsense"), JobType::Unknown);
    }

    #[test]
    fn job_status_terminality() {
        assert!(JobStatus::Success.is_terminal());
        assert!(JobStatus::Failed.is_terminal());
        assert!(!JobStatus::Pending.is_terminal());
        assert!(!JobStatus::Running.is_terminal());
    }

    #[test]
    fn turnstile_completeness() {
        let mut config = TurnstileConfig::default();
        assert!(!config.is_complete());
        config.enabled = true;
        assert!(!config.is_complete(), "启用但缺 key 仍不完整");
        config.site_key = Some("  ".into());
        config.secret_enc = Some("cipher".into());
        assert!(!config.is_complete());
        config.site_key = Some("1x000".into());
        assert!(config.is_complete());
    }

    #[test]
    fn instance_row_status_parsing() {
        let row = InstanceRow {
            account_id: 1,
            instance_key: "k".into(),
            name: "n".into(),
            region: "r".into(),
            zone: "z".into(),
            bundle_id: None,
            monthly_quota_bytes: None,
            status: "running".into(),
            public_ip: None,
            public_ipv6: None,
            private_ip: None,
            spot: 0,
            static_ip: 0,
            static_ip_name: None,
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
            updated_at: 0,
        };
        assert_eq!(row.status_enum(), InstanceStatus::Running);
        assert!(!row.is_spot());
        assert!(row.transition_expired(1000), "未设置过渡态视为已过期");

        let transitional = InstanceRow {
            transition_until: Some(2000),
            ..row
        };
        assert!(!transitional.transition_expired(1000));
        assert!(transitional.transition_expired(2000));
    }
}
