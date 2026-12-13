//! # 多云 Provider 抽象
//!
//! 设计目标只有一条：**厂商差异必须收敛到这一层**。
//!
//! 上层的采集器、调度器、HTTP 路由和前端都只认识三样东西：
//! `ProviderId`、`Capabilities`、以及配额主体 `Subject`。
//! 任何 `if provider == "..."` 出现在 `provider/` 之外，都是设计事故。
//!
//! ## 能力矩阵是唯一事实来源
//!
//! [`ProviderId::capabilities`] 返回的 [`Capabilities`] 表既驱动后端校验
//! （不支持的操作直接 `Unsupported`，不发起任何网络请求），也原样下发前端
//! 驱动渲染。新增厂商时只需在一个 `match` 分支里填一张表。
//!
//! ## 为什么用 enum 而不是 `Box<dyn Provider>`
//!
//! `async fn` 在 trait 里不对象安全，需要 `async_trait` 宏，每次调用一次
//! 堆分配 —— 对 Wasm 体积和 CPU 都不划算，而实现只有两个。
//! 因此 [`ProviderClient`] 用 enum + `match` 分发，零成本且编译期可穷举。

// Provider 层对外暴露的契约型 API（`Subject`、`PowerAction::as_str`、
// `ProviderClient::id/capabilities` 等）是「多云扩展接口」的一部分：
// 当前只有部分被路由调用，但删掉会让扩展厂商时必须重新设计。
#![allow(dead_code)]

pub mod aliyun;
pub mod lightsail;
pub mod quota;

use serde::{Deserialize, Serialize};

use crate::crypto::Crypto;

// ===========================================================================
// 标识与配额主体
// ===========================================================================

/// 厂商标识。字符串形式与数据库 `accounts.provider`、前端 DTO 完全一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderId {
    AliyunCdt,
    AwsLightsail,
}

impl ProviderId {
    /// 全部已实现厂商。前端「添加账号」按此顺序渲染。
    pub const ALL: [ProviderId; 2] = [ProviderId::AliyunCdt, ProviderId::AwsLightsail];

    /// 数据库 / API 里的稳定字符串。
    pub const fn as_str(self) -> &'static str {
        match self {
            ProviderId::AliyunCdt => "aliyun_cdt",
            ProviderId::AwsLightsail => "aws_lightsail",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|id| id.as_str() == raw.trim())
    }

    /// 面板展示名。
    pub const fn display_name(self) -> &'static str {
        match self {
            ProviderId::AliyunCdt => "阿里云 CDT",
            ProviderId::AwsLightsail => "AWS 光帆",
        }
    }

    /// 把配额主体或实例键归一化为可读的 DNS 派生基名（不含区域前缀）。
    ///
    /// 厂商主键编码规则必须收敛在 provider 层，禁止上层直接调用某家厂商的 split 函数。
    pub fn dns_subject_base(self, subject: &str) -> &str {
        match self {
            ProviderId::AliyunCdt => subject,
            ProviderId::AwsLightsail => lightsail::split_key(subject).1,
        }
    }

    /// 给定一台实例，返回其对应的配额主体 `(scope, subject)`。
    ///
    /// * 阿里云 CDT（账号级）：按实例地域映射到 `domestic` / `overseas` 流量池；
    /// * AWS 光帆（实例级）：直接以 `instance_key` 为主体。
    pub fn instance_quota_subject(self, instance_key: &str, region: &str) -> (QuotaScope, String) {
        match self {
            ProviderId::AliyunCdt => {
                let r = region.trim().to_ascii_lowercase();
                let pool = if r.starts_with("cn-") && r != "cn-hongkong" {
                    "domestic"
                } else {
                    "overseas"
                };
                (QuotaScope::Account, pool.to_string())
            }
            ProviderId::AwsLightsail => (QuotaScope::Instance, instance_key.to_string()),
        }
    }

    /// 能力矩阵。**新增能力时必须补齐两个分支**，否则编译失败。
    pub const fn capabilities(self) -> Capabilities {
        match self {
            // 阿里云：账号级共享配额，全功能（监控 / 余额 / 启停 / 定时 / 保活）
            ProviderId::AliyunCdt => Capabilities {
                traffic_monitor: true,
                quota_scope: QuotaScope::Account,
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
                ip_rotate: false,
                instance_delete: false,
                period_label: "北京时间账期",
            },
            // AWS 光帆：实例级套餐配额。
            // 支持开机 / 停机与「超限自动停机」—— 光帆额度用完后不会自动停，
            // 而是继续按 GB 计费，所以停机是唯一能真正止损的动作。
            // 不支持：余额查询、定时开关机（光帆没有可靠的定时语义）、抢占式保活。
            ProviderId::AwsLightsail => Capabilities {
                traffic_monitor: true,
                quota_scope: QuotaScope::Instance,
                multi_instance: true,
                balance_query: false,
                instance_power: true,
                scheduled_power: false,
                spot_keep_alive: false,
                threshold_stop: true,
                threshold_dns_withdraw: true,
                dns_linkage: true,
                usage_split_in_out: true,
                region_selector: true,
                ip_rotate: true,
                instance_delete: true,
                period_label: "UTC 自然月",
            },
        }
    }
}

/// 配额粒度。决定前端进度条结构与后端告警粒度。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaScope {
    /// 账号级共享配额（阿里云 CDT）。
    #[default]
    Account,
    /// 实例级独立套餐配额（AWS 光帆）。
    Instance,
}

impl QuotaScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            QuotaScope::Account => "account",
            QuotaScope::Instance => "instance",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "account" => Some(QuotaScope::Account),
            "instance" => Some(QuotaScope::Instance),
            _ => None,
        }
    }
}

/// 能力声明。下发给前端的字段名与 TS 侧 `Capabilities` 一一对应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Capabilities {
    pub traffic_monitor: bool,
    pub quota_scope: QuotaScope,
    pub multi_instance: bool,
    pub balance_query: bool,
    pub instance_power: bool,
    pub scheduled_power: bool,
    pub spot_keep_alive: bool,
    pub threshold_stop: bool,
    pub threshold_dns_withdraw: bool,
    pub dns_linkage: bool,
    pub usage_split_in_out: bool,
    pub region_selector: bool,
    /// 是否支持「一键换公网 IP」。
    ///
    /// 只有光帆有完整的静态 IP 生命周期（分配 / 解绑 / 绑定 / 释放）。
    /// 阿里云的 EIP 换绑语义与计费规则不同，不在这里硬凑。
    pub ip_rotate: bool,
    /// 是否支持删除实例并释放关联的公网 IP。
    pub instance_delete: bool,
    pub period_label: &'static str,
}

impl Capabilities {
    /// 该 Provider 允许的超限动作集合（前后端共用同一判定）。
    pub fn allowed_over_limit_actions(&self) -> Vec<OverLimitAction> {
        let mut out = vec![OverLimitAction::NotifyOnly];
        if self.threshold_stop {
            out.push(OverLimitAction::StopAndNotify);
        }
        if self.threshold_dns_withdraw {
            out.push(OverLimitAction::WithdrawDns);
        }
        out
    }
}

/// 超限动作。取值受能力矩阵约束（`Capabilities::allowed_over_limit_actions`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverLimitAction {
    NotifyOnly,
    StopAndNotify,
    WithdrawDns,
}

impl OverLimitAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            OverLimitAction::NotifyOnly => "notify_only",
            OverLimitAction::StopAndNotify => "stop_and_notify",
            OverLimitAction::WithdrawDns => "withdraw_dns",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "notify_only" => Some(OverLimitAction::NotifyOnly),
            "stop_and_notify" => Some(OverLimitAction::StopAndNotify),
            "withdraw_dns" => Some(OverLimitAction::WithdrawDns),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            OverLimitAction::NotifyOnly => "仅通知",
            OverLimitAction::StopAndNotify => "停机并通知",
            OverLimitAction::WithdrawDns => "摘除 DNS 并通知",
        }
    }
}

/// 电源动作。只有 `Capabilities::instance_power` 为真的厂商可以执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    Start,
    Stop,
}

impl PowerAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            PowerAction::Start => "start",
            PowerAction::Stop => "stop",
        }
    }
}

/// 配额主体：`(scope, subject)`。数据库主键的一部分。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    pub scope: QuotaScope,
    /// 账号级为配额池名，实例级为实例 ID。账号级单池时为空串。
    pub subject: String,
    /// 面板展示名，例如「中国内地流量池」「web-1（新加坡）」。
    pub label: String,
}

impl Subject {
    pub fn account(label: impl Into<String>) -> Self {
        Self {
            scope: QuotaScope::Account,
            subject: String::new(),
            label: label.into(),
        }
    }

    pub fn pool(pool: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            scope: QuotaScope::Account,
            subject: pool.into(),
            label: label.into(),
        }
    }

    pub fn instance(key: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            scope: QuotaScope::Instance,
            subject: key.into(),
            label: label.into(),
        }
    }
}

// ===========================================================================
// 采集结果
// ===========================================================================

/// 实例快照（Provider 中立）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InstanceDescriptor {
    /// Provider 侧主键：阿里云 InstanceId / AWS 光帆 instanceName。
    pub key: String,
    pub name: String,
    pub region: String,
    pub zone: String,
    /// 套餐标识：阿里云实例规格 / AWS bundleId。
    pub bundle_id: Option<String>,
    /// 套餐月度流量额度（字节）。账号级配额的厂商为 `None`。
    pub monthly_quota_bytes: Option<i64>,
    pub status: InstanceStatus,
    pub public_ip: Option<String>,
    pub public_ipv6: Option<String>,
    pub private_ip: Option<String>,
    /// 抢占式实例（仅阿里云有意义）。
    pub spot: bool,
    /// 公网 IPv4 是否为静态 IP。
    ///
    /// 只有静态 IP 在停机再开机后保持不变。
    pub static_ip: bool,
}

/// 实例状态。厂商原始状态字符串在 [`InstanceStatus::raw`] 里保留。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceStatus {
    Running,
    #[default]
    Stopped,
    Starting,
    Stopping,
    Pending,
    Unknown(String),
}

impl InstanceStatus {
    /// 是否「已稳定运行」（DNS 发布的前提）。
    pub fn is_running(&self) -> bool {
        matches!(self, InstanceStatus::Running)
    }

    /// 是否处于过渡态（启动中 / 停止中），此时不应重复下发指令。
    pub fn is_transitional(&self) -> bool {
        matches!(
            self,
            InstanceStatus::Starting | InstanceStatus::Stopping | InstanceStatus::Pending
        )
    }

    pub fn label(&self) -> String {
        match self {
            InstanceStatus::Running => "运行中".into(),
            InstanceStatus::Stopped => "已停止".into(),
            InstanceStatus::Starting => "启动中".into(),
            InstanceStatus::Stopping => "停止中".into(),
            InstanceStatus::Pending => "处理中".into(),
            InstanceStatus::Unknown(raw) if raw.is_empty() => "未知".into(),
            InstanceStatus::Unknown(raw) => raw.clone(),
        }
    }
}

/// 实例发现的结果。
///
/// 允许「部分成功」：AWS 多区域轮询时，某个区域权限不足或限流不应该让
/// 整个账号不可用 —— 其余区域的数据仍然有价值。失败原因放进 `warnings`，
/// 由采集器写进账号的提示里。
#[derive(Debug, Clone, Default)]
pub struct DiscoverOutcome {
    pub instances: Vec<InstanceDescriptor>,
    /// 局部失败说明（区域级 / 分页级）。
    pub warnings: Vec<String>,
    /// 是否所有区域都查询成功。为假时实例列表可能不完整。
    pub complete: bool,
}

impl DiscoverOutcome {
    pub fn new(instances: Vec<InstanceDescriptor>) -> Self {
        Self {
            instances,
            warnings: Vec::new(),
            complete: true,
        }
    }
}

/// 一次用量读数（Provider 中立，单位统一为字节）。
#[derive(Debug, Clone, PartialEq)]
pub struct UsageReading {
    pub scope: QuotaScope,
    pub subject: String,
    /// 账期标签（`YYYY-MM`）。
    pub period: String,
    /// 入向字节（仅 `usage_split_in_out` 为真的厂商提供）。
    pub in_bytes: i64,
    pub out_bytes: i64,
    /// 采样时生效的配额：`None` = 配额未知（不做百分比、不误判为安全）。
    pub quota_bytes: Option<i64>,
    /// 该主体是否来自日账本（AWS）。为真时调用方会写 `usage_ledger`。
    pub ledger: Option<Vec<LedgerEntry>>,
}

impl UsageReading {
    pub fn used_bytes(&self) -> i64 {
        self.in_bytes.max(0) + self.out_bytes.max(0)
    }
}

/// 日账本条目（仅 AWS 使用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub day: String,
    pub in_bytes: i64,
    pub out_bytes: i64,
}

/// 余额。仅 `Capabilities::balance_query` 为真的厂商提供。
#[derive(Debug, Clone, PartialEq)]
pub struct Balance {
    pub amount: f64,
    pub currency: Option<String>,
    pub cash: Option<f64>,
    pub credit: Option<f64>,
}

/// Provider 侧错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// 能力不存在。**必须在发起任何网络请求之前返回。**
    Unsupported(&'static str),
    Auth(String),
    Api {
        code: String,
        message: String,
        http: u16,
    },
    Network(String),
    Parse(String),
    Config(String),
    /// 实例当前状态不允许该操作（例如启动中换 IP）。
    /// 单独一个变体：套用 `Config` 会显示成「账号配置有误」，误导排查方向。
    Busy(String),
}

impl ProviderError {
    /// 是否可重试（网络抖动、限流、服务端 5xx）。
    pub fn is_retryable(&self) -> bool {
        match self {
            ProviderError::Network(message) => !message.contains("DNS 解析失败"),
            ProviderError::Api {
                code,
                message,
                http,
            } => {
                // Cloudflare 1016 是目标域名解析失败，快速重试无益，等下一轮。
                if *http == 530 {
                    return false;
                }
                if *http == 429 || *http >= 500 {
                    return true;
                }
                let code = code.to_ascii_lowercase();
                // 时间戳过期/格式不对：重试会重新生成时间戳并重签，能自行恢复。
                // 本机时钟漂移时这是**唯一**能靠重试救回来的错误。
                let detail = format!("{code} {}", message.to_ascii_lowercase());
                let timestamp_error = (detail.contains("timestamp")
                    && (detail.contains("expired")
                        || detail.contains("notsupplied")
                        || detail.contains("missing")))
                    || code == "requestexpired"
                    || (code == "invalidsignatureexception"
                        && (detail.contains("expired") || detail.contains("not yet current")));
                // CDT 的空明细是接口异步计量导致的瞬态结果，
                // 重试才有意义（`query_cdt_traffic` 的「连续 3 次」依赖它）。
                code == "invalidtrafficdetails"
                    || code.starts_with("throttling")
                    || code.contains("serviceunavailable")
                    || code.contains("internalerror")
                    || code.contains("serviceexception")
                    || code.contains("timeout")
                    || code.contains("busy")
                    || timestamp_error
            }
            _ => false,
        }
    }

    /// 面向用户的短描述。
    pub fn short(&self) -> String {
        match self {
            ProviderError::Unsupported(what) => format!("当前云厂商不支持{what}"),
            ProviderError::Auth(msg) => format!("凭据校验失败：{msg}"),
            ProviderError::Api {
                code,
                message,
                http,
            } => format!("云接口错误 [{code}] {message}（HTTP {http}）"),
            ProviderError::Network(msg) => format!("网络错误：{msg}"),
            ProviderError::Parse(msg) => format!("响应解析失败：{msg}"),
            ProviderError::Config(msg) => format!("账号配置有误：{msg}"),
            ProviderError::Busy(msg) => format!("当前状态不允许：{msg}"),
        }
    }
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.short())
    }
}

impl std::error::Error for ProviderError {}

impl From<ProviderError> for worker::Error {
    fn from(err: ProviderError) -> Self {
        worker::Error::RustError(err.short())
    }
}

impl From<crate::crypto::CryptoError> for ProviderError {
    fn from(err: crate::crypto::CryptoError) -> Self {
        ProviderError::Config(err.to_string())
    }
}

// ===========================================================================
// 凭据
// ===========================================================================

/// 解密后的凭据（仅存活于本次执行，绝不落盘 / 打日志）。
#[derive(Debug, Clone)]
pub enum Credentials {
    Aliyun(aliyun::AliyunCredentials),
    Lightsail(lightsail::LightsailCredentials),
}

/// 账号行中与 Provider 无关的部分。
///
/// 不直接传 `AccountRow`，避免 provider 层依赖 db 层的行结构与 SQL 列顺序。
#[derive(Debug, Clone)]
pub struct AccountContext {
    pub id: i64,
    pub provider: ProviderId,
    /// 解析后的非敏感配置。
    pub config: ProviderConfig,
    pub cloud_account_id: Option<String>,
}

/// 非敏感配置（`accounts.provider_config` 的类型化视图）。
#[derive(Debug, Clone, PartialEq)]
pub enum ProviderConfig {
    Aliyun(aliyun::AliyunConfig),
    Lightsail(lightsail::LightsailConfig),
}

impl ProviderConfig {
    pub fn parse(provider: ProviderId, raw: &str) -> Result<Self, ProviderError> {
        match provider {
            ProviderId::AliyunCdt => Ok(ProviderConfig::Aliyun(
                serde_json::from_str(raw).map_err(|e| {
                    ProviderError::Config(format!("阿里云账号配置不是合法 JSON：{e}"))
                })?,
            )),
            ProviderId::AwsLightsail => Ok(ProviderConfig::Lightsail(
                serde_json::from_str(raw).map_err(|e| {
                    ProviderError::Config(format!("AWS 账号配置不是合法 JSON：{e}"))
                })?,
            )),
        }
    }

    pub fn to_json(&self) -> String {
        match self {
            ProviderConfig::Aliyun(c) => serde_json::to_string(c),
            ProviderConfig::Lightsail(c) => serde_json::to_string(c),
        }
        .unwrap_or_else(|_| "{}".to_string())
    }
}

// ===========================================================================
// 客户端
// ===========================================================================

/// 一次请求 / 一次任务期间使用的 Provider 客户端。
pub enum ProviderClient {
    Aliyun(aliyun::AliyunClient),
    Lightsail(lightsail::LightsailClient),
}

impl std::fmt::Debug for ProviderClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProviderClient(<redacted>)")
    }
}

impl ProviderClient {
    /// 由账号上下文 + 解密后的凭据构造。
    pub fn new(ctx: &AccountContext, credentials: Credentials) -> Result<Self, ProviderError> {
        match (ctx.provider, credentials) {
            (ProviderId::AliyunCdt, Credentials::Aliyun(creds)) => {
                let ProviderConfig::Aliyun(config) = &ctx.config else {
                    return Err(ProviderError::Config("配置类型与厂商不匹配".into()));
                };
                Ok(ProviderClient::Aliyun(aliyun::AliyunClient::new(
                    creds, config.clone(),
                )))
            }
            (ProviderId::AwsLightsail, Credentials::Lightsail(creds)) => {
                let ProviderConfig::Lightsail(config) = &ctx.config else {
                    return Err(ProviderError::Config("配置类型与厂商不匹配".into()));
                };
                Ok(ProviderClient::Lightsail(lightsail::LightsailClient::new(
                    creds, config.clone(),
                )))
            }
            _ => Err(ProviderError::Config(
                "凭据类型与 Provider 不匹配（密文可能来自其它厂商）".into(),
            )),
        }
    }

    pub fn id(&self) -> ProviderId {
        match self {
            ProviderClient::Aliyun(_) => ProviderId::AliyunCdt,
            ProviderClient::Lightsail(_) => ProviderId::AwsLightsail,
        }
    }

    pub fn capabilities(&self) -> Capabilities {
        self.id().capabilities()
    }

    /// 账期标签与边界（纯函数，无 I/O）。
    pub fn billing_period(&self, at_ms: i64) -> BillingPeriod {
        match self {
            ProviderClient::Aliyun(_) => aliyun::billing_period(at_ms),
            ProviderClient::Lightsail(_) => lightsail::billing_period(at_ms),
        }
    }

    /// 校验凭据，返回云侧账号 ID。
    pub async fn probe(&self) -> Result<String, ProviderError> {
        match self {
            ProviderClient::Aliyun(c) => c.caller_account_id().await,
            ProviderClient::Lightsail(c) => c.caller_identity().await,
        }
    }

    /// 发现实例。返回「部分成功」结果而不是整体失败。
    pub async fn discover(&self) -> Result<DiscoverOutcome, ProviderError> {
        match self {
            // 阿里云一账号一实例，失败即整体失败
            ProviderClient::Aliyun(c) => c.discover().await.map(DiscoverOutcome::new),
            ProviderClient::Lightsail(c) => c.discover().await,
        }
    }

    /// 读取用量。
    ///
    /// `period` 由调用方给出，保证同一轮采样的账期一致；
    /// `instances` 是本轮 `discover()` 的结果 —— 传进去而不是让 provider
    /// 再查一次，避免每轮重复消耗一次子请求。
    pub async fn read_usage(
        &self,
        period: &BillingPeriod,
        instances: &[InstanceDescriptor],
        discovery_error: Option<&ProviderError>,
        needs_full_month: &std::collections::HashSet<String>,
    ) -> Result<Vec<UsageReading>, ProviderError> {
        match self {
            // 阿里云是账号级配额，用量与实例列表无关
            ProviderClient::Aliyun(c) => c.read_usage(period).await,
            ProviderClient::Lightsail(c) => {
                c.read_usage(period, instances, discovery_error, needs_full_month)
                    .await
            }
        }
    }

    /// 余额查询 —— 能力为假时必须返回 `Unsupported`，不得发起请求。
    pub async fn read_balance(&self) -> Result<Balance, ProviderError> {
        match self {
            ProviderClient::Aliyun(c) => c.read_balance().await,
            ProviderClient::Lightsail(_) => Err(ProviderError::Unsupported("账户余额查询")),
        }
    }

    /// 更换公网 IP —— 能力为假时必须返回 `Unsupported`，不得发起请求。
    ///
    /// 返回 `(旧 IP, 新 IP, 静态 IP 名称)`。新 IP 可能为空：绑定后实例的
    /// `publicIpAddress` 要过一会儿才刷新，调用方不能假设立即可读。
    pub async fn rotate_ip(
        &self,
        instance_key: &str,
        region: &str,
    ) -> Result<RotatedIp, ProviderError> {
        match self {
            ProviderClient::Aliyun(_) => Err(ProviderError::Unsupported("更换公网 IP")),
            ProviderClient::Lightsail(c) => c.rotate_ip(instance_key, region).await,
        }
    }

    /// 删除实例并释放关联的公网 IP。
    pub async fn delete_instance(
        &self,
        instance_key: &str,
        region: &str,
    ) -> Result<DeleteOutcome, ProviderError> {
        match self {
            ProviderClient::Aliyun(_) => Err(ProviderError::Unsupported("删除实例")),
            ProviderClient::Lightsail(c) => c.delete_instance(instance_key, region).await,
        }
    }

    /// 电源操作 —— 能力为假时必须返回 `Unsupported`，不得发起请求。
    /// `stop_mode` 只在停机时有意义。
    ///
    /// 它是阿里云特有的计费语义（节省停机 / 普通停机），因此作为参数传入而不是
    /// 塞进 `Capabilities`：光帆分支根本不会用到它，也不该伪造一个值。
    pub async fn set_power(
        &self,
        instance_key: &str,
        action: PowerAction,
        // 光帆实例名只在区域内唯一，所以区域必须由调用方（库里那条实例记录）提供；
        // 它同时是阿里云用不到的参数 —— 但比让 provider 去猜区域要诚实。
        region: &str,
        stop_mode: aliyun::StopMode,
    ) -> Result<(), ProviderError> {
        match self {
            ProviderClient::Aliyun(c) => c.set_power(instance_key, action, stop_mode).await,
            ProviderClient::Lightsail(c) => c.set_power(instance_key, action, region).await,
        }
    }
}

/// 一条静态 IP 记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticIp {
    pub name: String,
    pub ip_address: String,
    /// 绑定的实例名；未绑定为 `None`。
    pub attached_to: Option<String>,
}

/// 删除实例的结果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeleteOutcome {
    /// 已释放的静态 IP（含「本来就不存在」的）。
    pub released_static_ips: Vec<String>,
    /// 释放失败的静态 IP —— 它们仍在计费，需要人工处理。
    pub failed_static_ips: Vec<String>,
}

/// 换 IP 的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedIp {
    pub old_ip: Option<String>,
    /// 换完立即读到的 IP；为空表示实例还没刷新，采集器下一轮会拿到。
    pub new_ip: Option<String>,
    pub static_ip_name: String,
    /// 旧静态 IP 释放失败时的告警文案（非空表示该静态 IP 仍在计费）。
    pub release_warning: Option<String>,
}

/// 账期。由 Provider 的计费口径决定，与面板时区无关。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingPeriod {
    /// `YYYY-MM`
    pub key: String,
    /// 账期起点（UTC 毫秒，含）。
    pub start_ms: i64,
    /// 账期终点（UTC 毫秒，不含）。
    pub end_ms: i64,
    /// 展示用名称，例如「2026 年 12 月（北京时间）」。
    pub label: String,
}

impl BillingPeriod {
    pub fn contains(&self, at_ms: i64) -> bool {
        (self.start_ms..self.end_ms).contains(&at_ms)
    }

    /// `at_ms` 所在**计费日**的零点（毫秒）。
    ///
    /// 天桶必须按计费口径切分，而不是一律按 UTC 零点：阿里云 CDT 按北京时间
    /// （UTC+8）零点计费，用 UTC 切分会让北京时间每月 1 日 00:00–08:00 的
    /// 采样落进**上个月**的桶里 —— 图表上那个点既属于错误的账期，
    /// 又会和 12 月 1 日的另一个点互相覆盖。
    pub fn day_start_ms(&self, at_ms: i64) -> i64 {
        // 账期边界本身就是按计费口径算出来的，所以用「从账期起点数整天」
        // 得到的零点天然与计费日对齐，不需要再引入时区换算。
        const DAY_MS: i64 = 86_400_000;
        let offset = at_ms - self.start_ms;
        self.start_ms + offset.div_euclid(DAY_MS) * DAY_MS
    }
}

// ===========================================================================
// 凭据加密 / 解密入口
// ===========================================================================

/// 凭据的用途标识（拼进 AAD）。
pub const PURPOSE_CREDENTIALS: &str = "credentials";

/// 加密结构化凭据配置。
pub fn encrypt_credentials(
    crypto: &Crypto,
    provider: ProviderId,
    plaintext_json: &str,
) -> Result<String, ProviderError> {
    Ok(crypto.encrypt(
        plaintext_json,
        &crate::crypto::aad(provider.as_str(), PURPOSE_CREDENTIALS),
    )?)
}

/// 解密结构化凭据配置，并按 provider 解析成强类型。
pub fn decrypt_credentials(
    crypto: &Crypto,
    provider: ProviderId,
    ciphertext: &str,
) -> Result<Credentials, ProviderError> {
    let json = crypto
        .decrypt(ciphertext, &crate::crypto::aad(provider.as_str(), PURPOSE_CREDENTIALS))
        .map_err(|_| {
            ProviderError::Config(
                "凭据解密失败：MASTER_KEY 已更换，或密文不属于该云厂商".to_string(),
            )
        })?;
    match provider {
        ProviderId::AliyunCdt => serde_json::from_str::<aliyun::AliyunCredentials>(&json)
            .map(Credentials::Aliyun)
            .map_err(|e| ProviderError::Config(format!("阿里云凭据格式错误：{e}"))),
        ProviderId::AwsLightsail => serde_json::from_str::<lightsail::LightsailCredentials>(&json)
            .map(Credentials::Lightsail)
            .map_err(|e| ProviderError::Config(format!("AWS 凭据格式错误：{e}"))),
    }
}


#[cfg(test)]
mod billing_period_tests {
    use super::*;

    /// 北京时间 2026-12-01 00:30 = UTC 2026-11-30 16:30。
    ///
    /// 按 UTC 切天桶会把它算进 11 月 —— 那个点既属于错误的账期，
    /// 又会和 12 月 1 日的另一个点互相覆盖。
    const BEIJING_DEC_1_0030: i64 = 1_796_056_200_000;
    /// 北京时间 2026-12-01 00:00 = UTC 2026-11-30 16:00。
    const BEIJING_DEC_1_0000: i64 = 1_796_054_400_000;

    #[test]
    fn aliyun_day_start_follows_beijing_midnight() {
        let period = aliyun::billing_period(BEIJING_DEC_1_0030);
        assert_eq!(period.key, "2026-12", "北京时间 12 月 1 日 00:30 属于 12 月账期");
        assert_eq!(
            period.day_start_ms(BEIJING_DEC_1_0030),
            BEIJING_DEC_1_0000,
            "天桶必须落在北京时间零点，而不是 UTC 零点"
        );
        // 同一计费日内的其它时刻都落同一个桶
        assert_eq!(
            period.day_start_ms(BEIJING_DEC_1_0000 + 20 * 3_600_000),
            BEIJING_DEC_1_0000,
            "同一天内多次采样只留一个点"
        );
        // 跨计费日必须换桶，否则每日曲线只有一个点
        assert_ne!(
            period.day_start_ms(BEIJING_DEC_1_0000 + 86_400_000),
            BEIJING_DEC_1_0000
        );
    }

    #[test]
    fn aliyun_day_start_never_crosses_into_previous_period() {
        let period = aliyun::billing_period(BEIJING_DEC_1_0030);
        // 账期首日之前一刻仍属上月账期，但它的天桶不能早于本月起点
        let first_instant = period.start_ms;
        assert_eq!(period.day_start_ms(first_instant), period.start_ms);
        assert_eq!(
            period.day_start_ms(first_instant + 86_400_000 - 1),
            period.start_ms,
            "同一天内的采样都落同一个桶"
        );
    }

    #[test]
    fn lightsail_day_start_follows_utc_midnight() {
        // UTC 2026-12-01 00:30
        let at = 1_796_085_000_000;
        let period = lightsail::billing_period(at);
        assert_eq!(period.key, "2026-12");
        assert_eq!(period.day_start_ms(at), 1_796_083_200_000, "UTC 零点");
    }

    #[test]
    fn day_start_advances_by_whole_days() {
        let period = lightsail::billing_period(1_796_083_200_000);
        let d0 = period.day_start_ms(period.start_ms);
        let d1 = period.day_start_ms(period.start_ms + 86_400_000);
        assert_eq!(d1 - d0, 86_400_000, "相邻计费日相差整一天");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 能力矩阵的逐项断言。
    ///
    /// 这张测试是「不要把不支持的功能暴露出去」的编译期之外的保险：
    /// 新增能力字段时，`Capabilities` 的构造会让两个分支都编译失败，
    /// 而这里强制把每一项的期望值钉死。
    #[test]
    fn capability_matrix_is_explicit() {
        let aliyun = ProviderId::AliyunCdt.capabilities();
        assert!(aliyun.traffic_monitor);
        assert_eq!(aliyun.quota_scope, QuotaScope::Account);
        assert!(!aliyun.multi_instance);
        assert!(aliyun.balance_query);
        assert!(aliyun.instance_power);
        assert!(aliyun.scheduled_power);
        assert!(aliyun.spot_keep_alive);
        assert!(aliyun.threshold_stop);
        assert!(aliyun.threshold_dns_withdraw);
        assert!(aliyun.dns_linkage);
        assert!(!aliyun.usage_split_in_out);
        assert!(!aliyun.region_selector);

        let aws = ProviderId::AwsLightsail.capabilities();
        assert!(aws.traffic_monitor);
        assert_eq!(aws.quota_scope, QuotaScope::Instance);
        assert!(aws.multi_instance);
        // 光帆额度用完后不会自动停，而是继续按 GB 计费 ——
        // 所以「能停机」和「超限自动停机」是它唯一能真正止损的手段。
        assert!(aws.instance_power, "AWS 光帆必须支持开机 / 停机");
        assert!(aws.threshold_stop, "AWS 光帆必须支持超限自动停机");

        // 以下仍不支持。
        assert!(!aws.balance_query, "AWS 光帆不提供账户余额");
        assert!(!aws.scheduled_power, "AWS 光帆不提供定时开关机");
        assert!(!aws.spot_keep_alive, "光帆没有抢占式实例");
        assert!(aws.threshold_dns_withdraw);
        assert!(aws.usage_split_in_out);
        assert!(aws.region_selector);
    }

    #[test]
    fn allowed_actions_follow_capabilities() {
        let aliyun = ProviderId::AliyunCdt.capabilities().allowed_over_limit_actions();
        assert!(aliyun.contains(&OverLimitAction::NotifyOnly));
        assert!(aliyun.contains(&OverLimitAction::StopAndNotify));
        assert!(aliyun.contains(&OverLimitAction::WithdrawDns));

        let aws = ProviderId::AwsLightsail.capabilities().allowed_over_limit_actions();
        assert!(aws.contains(&OverLimitAction::NotifyOnly));
        assert!(aws.contains(&OverLimitAction::WithdrawDns));
        assert!(
            aws.contains(&OverLimitAction::StopAndNotify),
            "超限停机是光帆止损的关键动作"
        );
    }

    /// 重试分类决定了「一次抖动能否自愈」。
    ///
    /// 两类容易被漏掉、但重试确实能救回来的错误：
    /// * 时间戳过期（本机时钟漂移）—— 重试会重新签名；
    /// * CDT 空明细（计量异步返回）—— 重试才可能拿到数据。
    #[test]
    fn retryable_errors_cover_timestamp_and_empty_traffic() {
        let api = |code: &str, message: &str, http: u16| ProviderError::Api {
            code: code.into(),
            message: message.into(),
            http,
        };
        assert!(
            api(
                "InvalidTimeStamp.Expired",
                "Specified time stamp or date value is expired.",
                400
            )
            .is_retryable(),
            "时间戳过期重试会重新签名，应可重试"
        );
        assert!(
            api("InvalidTrafficDetails", "空明细", 200).is_retryable(),
            "CDT 空明细是瞬态结果，应可重试"
        );
        assert!(api("Throttling.User", "限流", 400).is_retryable());

        // 不该重试：鉴权失败、缺参、域名解析失败
        assert!(!api("InvalidAccessKeyId.NotFound", "AK 不存在", 400).is_retryable());
        assert!(!api("MissingParameter", "缺参", 400).is_retryable());
        assert!(!api("AnyCode", "x", 530).is_retryable());
        // 普通 4xx 且不在白名单
        assert!(!api("InvalidInstanceId.NotFound", "实例不存在", 404).is_retryable());
        // 5xx 一律可重试
        assert!(api("InternalError", "x", 503).is_retryable());
    }

    #[test]
    fn provider_id_roundtrip() {
        for id in ProviderId::ALL {
            assert_eq!(ProviderId::parse(id.as_str()), Some(id));
        }
        assert_eq!(ProviderId::parse("aws_lightsail"), Some(ProviderId::AwsLightsail));
        assert_eq!(ProviderId::parse("aws"), None);
        assert_eq!(ProviderId::parse(""), None);
    }

    /// 能力闸门的第一层：不支持的调用**必须在构造请求前**返回 Unsupported。
    ///
    /// 这条测试保证即使有人绕过 HTTP 路由直接调用客户端，也发不出请求：
    #[test]
    fn unsupported_balance_never_reaches_network() {
        let client = ProviderClient::Lightsail(lightsail::LightsailClient::for_test());
        let err = block_on_ready(client.read_balance());
        assert!(matches!(err, Err(ProviderError::Unsupported(_))));
    }

    /// 极简 block_on：只用于「不会真的挂起」的 future，
    /// 因此不需要引入 futures 依赖。
    fn block_on_ready<F: std::future::Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let mut cx = Context::from_waker(Waker::noop());
        let mut pinned = std::pin::pin!(future);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("Unsupported 分支必须立即返回，不得发起网络请求"),
        }
    }

    #[test]
    fn subject_constructors() {
        let account = Subject::account("账号共享配额");
        assert_eq!(account.scope, QuotaScope::Account);
        assert_eq!(account.subject, "");

        let pool = Subject::pool("domestic", "中国内地");
        assert_eq!(pool.scope, QuotaScope::Account);
        assert_eq!(pool.subject, "domestic");

        let instance = Subject::instance("web-1", "web-1（新加坡）");
        assert_eq!(instance.scope, QuotaScope::Instance);
        assert_eq!(instance.subject, "web-1");
    }

    #[test]
    fn instance_status_semantics() {
        assert!(InstanceStatus::Running.is_running());
        assert!(!InstanceStatus::Stopped.is_running());
        assert!(InstanceStatus::Starting.is_transitional());
        assert!(InstanceStatus::Pending.is_transitional());
        assert!(!InstanceStatus::Running.is_transitional());
        assert_eq!(InstanceStatus::label(&InstanceStatus::Running), "运行中");
        assert_eq!(
            InstanceStatus::label(&InstanceStatus::Unknown("alive".into())),
            "alive"
        );
    }

    #[test]
    fn usage_reading_sums_in_and_out() {
        let reading = UsageReading {
            scope: QuotaScope::Instance,
            subject: "web-1".into(),
            period: "2026-12".into(),
            in_bytes: 100,
            out_bytes: 250,
            quota_bytes: Some(1000),
            ledger: None,
        };
        assert_eq!(reading.used_bytes(), 350);
    }

    #[test]
    fn over_limit_action_labels() {
        for action in [
            OverLimitAction::NotifyOnly,
            OverLimitAction::StopAndNotify,
            OverLimitAction::WithdrawDns,
        ] {
            assert_eq!(OverLimitAction::parse(action.as_str()), Some(action));
            assert!(!action.label().is_empty());
        }
        assert_eq!(OverLimitAction::parse("reboot"), None);
    }
}
