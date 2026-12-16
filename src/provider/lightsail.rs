//! # AWS 光帆客户端（SigV4 + JSON 1.1，无 SDK）
//!
//! 手写 AWS Signature Version 4，直接对 Lightsail 的 JSON 1.1 端点做 `POST`。
//! 只用项目已有的 `hmac` + `sha2`，**不引入任何 `aws-sdk-*`**。
//!
//! ## 能力边界
//!
//! 本模块实现：查实例、查流量、开机 / 停机、阈值自动停机、更换动态 IPv4，
//! 以及 DNS A / AAAA 联动所需的地址信息。
//!
//! **不实现**：定时开关机（光帆没有可靠的定时语义）、账户余额查询
//! （光帆不提供）、抢占式保活（光帆没有抢占式实例）。这些在
//! [`super::ProviderClient`] 里按能力位返回 `Unsupported`。
//!
//! ## 计费口径
//!
//! * 额度是**实例级套餐**（`bundleId` 决定每月多少 TB），本模块把结果放在
//!   [`InstanceDescriptor::monthly_quota_bytes`]，由 `quota.rs` 按区域修正。
//! * 用量取 `NetworkIn` 与 `NetworkOut` 两个指标，**两者都计入额度**
//!   （AWS 官方 FAQ 明确：进出实例的数据都消耗 allowance）。
//! * 统计窗口按 **UTC 自然月**。
//!
//! ## 幂等性：按天拉整月 + 近 24 小时按需回填
//!
//! * **月度用量与 30 天图**：使用 `period = 86400`（天粒度）拉取本月 UTC 1 日至今
//!   （单月最多 31 个点，不受高分辨率小时保留窗口限制），覆盖写入 `usage_ledger`
//!   并同步回填本月每日累计值到 `usage_history (bucket = 'day')`。
//! * **24 小时折线图**：仅在首次接入、手动刷新或小时历史存在断档时，并行使用
//!   `period = 3600` 拉取近 24 小时（≤25 个点），反推逐小时累计值写入
//!   `usage_history (bucket = 'hour')`。

mod signing;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use signing::{SignedRequest, sign_v4};
#[cfg(test)]
use signing::{hex_sha256, hmac_sha256};
use worker::{Headers, Method, Request, RequestInit};

use super::{
    BillingPeriod, DiscoverOutcome, HourlyEntry, InstanceDescriptor, InstanceStatus, LedgerEntry,
    PowerAction, ProviderError, QuotaScope, RotatedIp, UsageReading,
};

const SERVICE: &str = "lightsail";
/// JSON 1.1 协议的 `X-Amz-Target` 前缀。
const TARGET_PREFIX: &str = "Lightsail_20161128";
const REQUEST_TIMEOUT_MS: u64 = 8_000;
/// 单次调用最多 2 次（1 次重试）。重试必须重新签名。
const MAX_ATTEMPTS: usize = 2;

/// AWS Lightsail 全部可用区域（下拉选择，标注半额度区域）。
pub const KNOWN_REGIONS: &[(&str, &str)] = &[
    ("us-east-1", "美东 · 弗吉尼亚 (us-east-1)"),
    ("us-east-2", "美东 · 俄亥俄 (us-east-2)"),
    ("us-west-2", "美西 · 俄勒冈 (us-west-2)"),
    ("ca-central-1", "加拿大 · 蒙特利尔 (ca-central-1)"),
    ("eu-west-1", "欧洲 · 爱尔兰 (eu-west-1)"),
    ("eu-west-2", "欧洲 · 伦敦 (eu-west-2)"),
    ("eu-west-3", "欧洲 · 巴黎 (eu-west-3)"),
    ("eu-central-1", "欧洲 · 法兰克福 (eu-central-1)"),
    ("eu-south-2", "欧洲 · 西班牙 (eu-south-2)"),
    ("eu-north-1", "欧洲 · 斯德哥尔摩 (eu-north-1)"),
    ("ap-northeast-1", "亚太 · 东京 (ap-northeast-1)"),
    ("ap-northeast-2", "亚太 · 首尔 (ap-northeast-2)"),
    ("ap-southeast-1", "亚太 · 新加坡 (ap-southeast-1)"),
    ("ap-southeast-2", "亚太 · 悉尼 · 半额度 (ap-southeast-2)"),
    ("ap-southeast-3", "亚太 · 雅加达 · 半额度 (ap-southeast-3)"),
    (
        "ap-southeast-5",
        "亚太 · 马来西亚 · 半额度 (ap-southeast-5)",
    ),
    ("ap-south-1", "亚太 · 孟买 · 半额度 (ap-south-1)"),
    ("ap-east-1", "亚太 · 香港 · 半额度 (ap-east-1)"),
    ("sa-east-1", "南美 · 圣保罗 · 半额度 (sa-east-1)"),
];
/// 月度统计使用的天粒度桶（秒）：单月最多 31 个点，避免受小时窗口限制。
pub const DAILY_METRIC_PERIOD_SECS: i64 = 86_400;
/// 24 小时折线图回填使用的小时粒度桶（秒）：只查近 24 小时（≤25 个点）。
pub const HOURLY_METRIC_PERIOD_SECS: i64 = 3_600;
/// 24 小时回填窗口（小时）。
const HOURLY_WINDOW_HOURS: i64 = 24;

// ===========================================================================
// 凭据与配置
// ===========================================================================

/// 解密后的 AWS 凭据。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightsailCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

/// AWS 光帆单实例配置（一个配置对应一台实例）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LightsailConfig {
    /// 实例所属区域（如 `us-east-1`）。
    pub region: String,
    /// 实例名称（Lightsail instanceName）。
    pub instance_name: String,
}

impl Default for LightsailConfig {
    fn default() -> Self {
        Self {
            region: "us-east-1".to_string(),
            instance_name: String::new(),
        }
    }
}

impl LightsailConfig {
    pub fn normalized(&self) -> Self {
        Self {
            region: self.region.trim().to_ascii_lowercase(),
            instance_name: self.instance_name.trim().to_string(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let config = self.normalized();
        if config.region.is_empty() {
            return Err("请选择 AWS 区域".into());
        }
        if !config
            .region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("区域标识不合法：{}", config.region));
        }
        if config.instance_name.is_empty() {
            return Err("请填写实例名称".into());
        }
        if config.instance_name.len() < 2
            || config.instance_name.len() > 255
            || config.instance_name.starts_with('-')
            || config.instance_name.ends_with('-')
            || config
                .instance_name
                .chars()
                .any(|c| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_'))
        {
            return Err("实例名称格式不合法".into());
        }
        Ok(())
    }

    pub fn instance_key(&self) -> String {
        let norm = self.normalized();
        compose_key(&norm.region, &norm.instance_name)
    }
}

/// 从 XML 文本里取第一个同名标签的**文本内容**。
///
/// 只用于读 STS 的 `Account`；刻意不处理属性、CDATA、命名空间等
/// 完整 XML 语义，避免为一行数据拖进一个解析器。
fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(&rest[..end])
}

/// Unix 毫秒 → `YYYYMMDDTHHMMSSZ`。
pub fn amz_date(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(|| {
            chrono::DateTime::<chrono::Utc>::from_timestamp_millis(0).expect("epoch")
        })
        .format("%Y%m%dT%H%M%SZ")
        .to_string()
}

// ===========================================================================
// 账期：UTC 自然月
// ===========================================================================

/// Lightsail 的额度按 **UTC 自然月**重置。
pub fn billing_period(at_ms: i64) -> BillingPeriod {
    let days = at_ms.div_euclid(86_400_000);
    let (year, month, _) = civil_from_days(days);
    let start = days_from_civil(year, month, 1) * 86_400_000;
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let end = days_from_civil(next_year, next_month, 1) * 86_400_000;
    BillingPeriod {
        key: format!("{year:04}-{month:02}"),
        start_ms: start,
        end_ms: end,
        label: format!("{year} 年 {month} 月（UTC）"),
    }
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((y + i64::from(m <= 2)) as i32, m, d)
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year } as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// 计算近 24 小时小时图的拉取起点（对齐 UTC 整点，不早于当前账期首日）。
pub fn hourly_window_start(now_secs: i64, period_start_secs: i64) -> i64 {
    let current_hour = now_secs.div_euclid(HOURLY_METRIC_PERIOD_SECS) * HOURLY_METRIC_PERIOD_SECS;
    (current_hour - HOURLY_WINDOW_HOURS * HOURLY_METRIC_PERIOD_SECS).max(period_start_secs)
}

/// Unix 毫秒 → UTC 日字符串 `YYYY-MM-DD`。
pub fn utc_day(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// UTC 日字符串 `YYYY-MM-DD` → 当日 UTC 00:00:00 毫秒时间戳。
pub fn utc_day_to_ms(day: &str) -> Option<i64> {
    let mut parts = day.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day_num: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day_num) {
        return None;
    }
    Some(days_from_civil(year, month, day_num) * 86_400_000)
}

// ===========================================================================
// 客户端
// ===========================================================================

/// 一个 AWS 账号的调用客户端（Secret 已解密，仅存活于本次执行）。
pub struct LightsailClient {
    access_key_id: String,
    secret_access_key: String,
    config: LightsailConfig,
}

impl std::fmt::Debug for LightsailClient {
    /// 永不输出 Secret。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LightsailClient")
            .field("access_key_id", &self.access_key_id)
            .field("region", &self.config.region)
            .field("instance_name", &self.config.instance_name)
            .finish_non_exhaustive()
    }
}

impl LightsailClient {
    pub fn new(credentials: LightsailCredentials, config: LightsailConfig) -> Self {
        Self {
            access_key_id: credentials.access_key_id,
            secret_access_key: credentials.secret_access_key,
            config: config.normalized(),
        }
    }

    /// 仅供「能力闸门」单测使用：不持有真实凭据。
    #[cfg(test)]
    pub fn for_test() -> Self {
        Self::new(
            LightsailCredentials {
                access_key_id: "AKIDEXAMPLE".into(),
                secret_access_key: "secret".into(),
            },
            LightsailConfig {
                region: "us-east-1".into(),
                instance_name: "web-1".into(),
            },
        )
    }

    fn now(&self) -> i64 {
        crate::models::now_ms()
    }

    // -----------------------------------------------------------------------
    // 请求构造
    // -----------------------------------------------------------------------

    /// 构造一个签好名的 `POST` 请求（纯函数部分可单测）。
    pub fn build_request(
        &self,
        region: &str,
        action: &str,
        body: &str,
        at_ms: i64,
    ) -> SignedRequest {
        let host = format!("lightsail.{region}.amazonaws.com");
        let target = format!("{TARGET_PREFIX}.{action}");
        let amz_date = amz_date(at_ms);

        let headers: Vec<(String, String)> = vec![
            ("content-type".into(), "application/x-amz-json-1.1".into()),
            ("host".into(), host.clone()),
            ("x-amz-date".into(), amz_date.clone()),
            ("x-amz-target".into(), target.clone()),
        ];

        let parts = sign_v4(
            "POST",
            "/",
            "",
            &headers,
            body.as_bytes(),
            &self.access_key_id,
            &self.secret_access_key,
            region,
            SERVICE,
            &amz_date,
        );

        let mut out_headers = headers;
        out_headers.push(("authorization".into(), parts.authorization));
        SignedRequest {
            url: format!("https://{host}/"),
            headers: out_headers,
            body: body.to_string(),
        }
    }

    fn credential_secrets(&self) -> Vec<&str> {
        vec![self.access_key_id.as_str(), self.secret_access_key.as_str()]
    }

    /// 仅对读取请求退避重试。启停响应超时时，云端可能已经受理。
    async fn call(&self, region: &str, action: &str, body: &str) -> Result<Value, ProviderError> {
        let mut last_error: Option<ProviderError> = None;
        let secrets = self.credential_secrets();

        for attempt in 0..MAX_ATTEMPTS {
            // 每次尝试都重新取时间并重签：SigV4 的有效期只有 ±5 分钟。
            let signed = self.build_request(region, action, body, self.now());

            let headers = Headers::new();
            let mut header_ok = true;
            for (name, value) in &signed.headers {
                if headers.set(name, value).is_err() {
                    header_ok = false;
                }
            }
            if !header_ok {
                last_error = Some(ProviderError::Network("设置请求头失败".into()));
                break;
            }

            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(headers)
                .with_body(Some(worker::wasm_bindgen::JsValue::from_str(&signed.body)));
            let request = Request::new_with_init(&signed.url, &init)
                .map_err(|e| ProviderError::Network(format!("构造请求失败：{e}")))?;

            let err = match crate::runtime::fetch_text(request, REQUEST_TIMEOUT_MS).await {
                Ok((status, text)) => match parse_response(status, &text, action) {
                    Ok(value) => return Ok(value),
                    Err(err) => sanitize_error(err, &secrets),
                },
                Err(message) => sanitize_error(map_network_error(message), &secrets),
            };
            let retryable = action.starts_with("Get") && err.is_retryable();
            last_error = Some(err);
            if !retryable || attempt + 1 >= MAX_ATTEMPTS {
                break;
            }
            worker::Delay::from(std::time::Duration::from_millis(250 * (attempt as u64 + 1))).await;
        }

        let error = last_error.unwrap_or(ProviderError::Network("未知调用失败".into()));
        log_error!(
            "{}",
            serde_json::json!({
                "event": "provider_call_failed",
                "provider": "aws_lightsail",
                "action": action,
                "region": region,
                "error": error.short(),
            })
        );
        Err(error)
    }

    // -----------------------------------------------------------------------
    // 身份
    // -----------------------------------------------------------------------

    /// 取真实 AWS 账号 ID。
    ///
    /// Lightsail 的任何响应里都没有账号 ID，只能问 STS。
    /// `GetCallerIdentity` 是 AWS 明确**不需要任何 IAM 权限**就能调用的接口
    /// （策略里只给 `lightsail:*` 也能用），因此不会额外要求用户授权。
    pub async fn caller_identity(&self) -> Result<String, ProviderError> {
        const STS_REGION: &str = "us-east-1";
        const STS_HOST: &str = "sts.amazonaws.com";
        const STS_VERSION: &str = "2011-06-15";

        let body = format!("Action=GetCallerIdentity&Version={STS_VERSION}");
        let secrets = self.credential_secrets();
        let mut last_error: Option<ProviderError> = None;

        for attempt in 0..MAX_ATTEMPTS {
            let amz_date = amz_date(self.now());
            let mut headers: Vec<(String, String)> = vec![
                (
                    "content-type".into(),
                    "application/x-www-form-urlencoded; charset=utf-8".into(),
                ),
                ("host".into(), STS_HOST.into()),
                ("x-amz-date".into(), amz_date.clone()),
            ];

            let parts = sign_v4(
                "POST",
                "/",
                "",
                &headers,
                body.as_bytes(),
                &self.access_key_id,
                &self.secret_access_key,
                STS_REGION,
                "sts",
                &amz_date,
            );
            headers.push(("authorization".into(), parts.authorization));

            let out_headers = Headers::new();
            for (name, value) in &headers {
                out_headers
                    .set(name, value)
                    .map_err(|_| ProviderError::Network(format!("请求头 {name} 非法")))?;
            }

            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(out_headers)
                .with_body(Some(worker::wasm_bindgen::JsValue::from_str(&body)));
            let request = Request::new_with_init(&format!("https://{STS_HOST}/"), &init)
                .map_err(|e| ProviderError::Network(format!("构造 STS 请求失败：{e}")))?;

            match crate::runtime::fetch_text(request, REQUEST_TIMEOUT_MS).await {
                Ok((200, text)) => {
                    // STS 默认返回 XML（query 协议）。只取 Account 一个字段就够，
                    // 为它引入完整 XML 解析器不值得。
                    let account = extract_xml_tag(&text, "Account")
                        .ok_or_else(|| ProviderError::Parse("STS 响应缺少 Account 字段".into()))?;
                    let account = account.trim();
                    if account.is_empty() || !account.chars().all(|c| c.is_ascii_digit()) {
                        return Err(ProviderError::Parse(format!(
                            "STS Account 字段非法：{account}"
                        )));
                    }
                    return Ok(format!("aws:{account}"));
                }
                Ok((status, text)) => {
                    let snippet: String = text.chars().take(200).collect();
                    let raw_err = if status == 429 || status >= 500 {
                        ProviderError::Api {
                            code: format!("HTTP{status}"),
                            message: format!("STS GetCallerIdentity 暂时不可用：{snippet}"),
                            http: status,
                        }
                    } else {
                        ProviderError::Auth(format!(
                            "STS GetCallerIdentity 返回 {status}：{snippet}"
                        ))
                    };
                    let err = sanitize_error(raw_err, &secrets);
                    let retryable = err.is_retryable();
                    last_error = Some(err);
                    if !retryable || attempt + 1 >= MAX_ATTEMPTS {
                        break;
                    }
                }
                Err(message) => {
                    let err = sanitize_error(map_network_error(message), &secrets);
                    let retryable = err.is_retryable();
                    last_error = Some(err);
                    if !retryable || attempt + 1 >= MAX_ATTEMPTS {
                        break;
                    }
                }
            }
            worker::Delay::from(std::time::Duration::from_millis(250 * (attempt as u64 + 1))).await;
        }

        Err(last_error.unwrap_or_else(|| ProviderError::Network("STS 调用失败".into())))
    }

    // -----------------------------------------------------------------------
    // 实例
    // -----------------------------------------------------------------------

    /// 查询配置的单个光帆实例（直接 `GetInstance`，不遍历区域）。
    pub async fn discover(&self) -> Result<DiscoverOutcome, ProviderError> {
        let body = json!({ "instanceName": self.config.instance_name }).to_string();
        match self.call(&self.config.region, "GetInstance", &body).await {
            Ok(value) => {
                let instance = value
                    .get("instance")
                    .and_then(|item| parse_instance(item, &self.config.region))
                    .ok_or_else(|| {
                        ProviderError::Parse("GetInstance 响应缺少 instance 字段".into())
                    })?;
                Ok(DiscoverOutcome::new(vec![instance]))
            }
            // 实例已在 AWS 控制台删除 → 返回空列表，由采集器与调度器自动清理卡片及残留 DNS
            Err(ProviderError::Api { code, .. })
                if code.eq_ignore_ascii_case("NotFoundException") =>
            {
                Ok(DiscoverOutcome::new(Vec::new()))
            }
            Err(err) => Err(err),
        }
    }

    /// 换 IP 前重新查询网络模式，避免按旧快照停掉纯 IPv6 或静态 IP 实例。
    pub async fn rotate_ip(
        &self,
        instance_key: &str,
        region: &str,
    ) -> Result<RotatedIp, ProviderError> {
        let name = instance_name(instance_key, region)?;
        let body = json!({ "instanceName": name }).to_string();
        let current = self.call(region, "GetInstance", &body).await?;
        let old_ip = dynamic_ipv4(&current["instance"])?;
        self.change_power(region, &body, PowerAction::Stop, true)
            .await?;
        let started = self
            .change_power(region, &body, PowerAction::Start, true)
            .await?;
        let new_ip = dynamic_ipv4(&started)?;
        if new_ip == old_ip {
            return Err(ProviderError::Busy("实例已重启，但公网 IPv4 未变化".into()));
        }
        Ok(RotatedIp {
            old_ip,
            new_ip,
        })
    }

    pub async fn set_power(
        &self,
        instance_key: &str,
        action: PowerAction,
        region: &str,
    ) -> Result<(), ProviderError> {
        let name = instance_name(instance_key, region)?;
        let body = json!({ "instanceName": name }).to_string();
        self.change_power(region, &body, action, false).await?;
        Ok(())
    }

    /// 仅对非终态或需要读取新地址的操作轮询。沿用 GetInstance 权限。
    async fn change_power(
        &self,
        region: &str,
        body: &str,
        action: PowerAction,
        verify_instance: bool,
    ) -> Result<Value, ProviderError> {
        let (api, expected) = match action {
            PowerAction::Start => ("StartInstance", "running"),
            PowerAction::Stop => ("StopInstance", "stopped"),
        };
        let reply = self.call(region, api, body).await?;
        let state = operation_state(&reply, api)?;
        if state == OperationState::Completed && !verify_instance {
            return Ok(Value::Null);
        }
        for delay in [
            100, 1_000, 2_000, 3_000, 5_000, 5_000, 5_000, 5_000, 5_000, 5_000,
        ] {
            crate::runtime::sleep(delay).await;
            let mut reply = self.call(region, "GetInstance", body).await?;
            let item = &mut reply["instance"];
            if item["state"]["name"] == expected
                && (!verify_instance
                    || expected == "stopped"
                    || item["publicIpAddress"]
                        .as_str()
                        .is_some_and(|ip| !ip.is_empty()))
            {
                return Ok(item.take());
            }
        }
        Err(ProviderError::Busy(format!(
            "{api} 尚未确认实例进入 {expected}，请刷新检查实例状态"
        )))
    }

    // -----------------------------------------------------------------------
    // 用量
    // -----------------------------------------------------------------------

    /// 读取每个实例本账期的用量。
    ///
    /// `instances` 由调用方传入（采集流程刚刚 `discover()` 过）——
    /// 早先这里自己又查了一次 `GetInstances`，等于每轮巡检把它调用两次，
    /// 白白多消耗一倍 Workers 子请求配额。
    ///
    /// 实现要点见模块文档：日账本（覆盖写）保证幂等与跨月安全。
    pub async fn read_usage(
        &self,
        period: &BillingPeriod,
        instances: &[InstanceDescriptor],
        discovery_error: Option<&ProviderError>,
        needs_hourly: &std::collections::HashSet<String>,
    ) -> Result<Vec<UsageReading>, ProviderError> {
        // 实例发现整体失败时，「零个实例」不代表「零用量」。
        // 这里必须把上游错误抛出去，否则采集器会把这一轮当作成功，
        // 账号的 last_error 永远是空的，界面看起来一切正常。
        if instances.is_empty()
            && let Some(err) = discovery_error
        {
            return Err(err.clone());
        }
        let mut out = Vec::with_capacity(instances.len());
        let mut first_error: Option<ProviderError> = None;
        let mut failures: Vec<String> = Vec::new();

        for instance in instances {
            let fetch_hourly = needs_hourly.contains(&instance.key);
            match self.instance_usage(instance, period, fetch_hourly).await {
                Ok(reading) => out.push(reading),
                Err(err) => {
                    // 单个实例失败（例如 pending 状态下还没有指标）不拖垮整轮：
                    // 其余实例照常返回，失败的由采集器标记为 stale。
                    failures.push(format!("{}：{}", instance.key, err.short()));
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }

        if out.is_empty()
            && let Some(err) = first_error
        {
            return Err(err);
        }
        for failure in failures {
            log_warn!(
                "{}",
                serde_json::json!({
                    "event": "lightsail_instance_metric_failed",
                    "error": failure,
                })
            );
        }
        Ok(out)
    }

    /// 单个实例的用量：天粒度（`period=86400`）拉本月 UTC 1 日至今；
    /// 当 `fetch_hourly` 为真时并行拉近 24 小时（`period=3600`）用于回填小时折线图。
    async fn instance_usage(
        &self,
        instance: &InstanceDescriptor,
        period: &BillingPeriod,
        fetch_hourly: bool,
    ) -> Result<UsageReading, ProviderError> {
        let now = self.now();
        let now_secs = now / 1000;
        let instance_name = instance_name(&instance.key, &instance.region)?;

        let start = period.start_ms / 1000;
        let end = now_secs;
        // UTC 每月 1 日 00:00:00 整点时 end == start，AWS 要求 startTime < endTime
        if end <= start {
            return Ok(UsageReading {
                scope: QuotaScope::Instance,
                subject: instance.key.clone(),
                period: period.key.clone(),
                in_bytes: 0,
                out_bytes: 0,
                quota_bytes: instance.monthly_quota_bytes,
                ledger: Some(Vec::new()),
                hourly: None,
            });
        }

        let hourly_start = hourly_window_start(now_secs, start);
        let daily_fut = self.metric_pair(
            &instance.region,
            instance_name,
            DAILY_METRIC_PERIOD_SECS,
            start,
            end,
        );
        let hourly_fut = async {
            if !fetch_hourly || end <= hourly_start {
                return None;
            }
            Some(
                self.metric_pair(
                    &instance.region,
                    instance_name,
                    HOURLY_METRIC_PERIOD_SECS,
                    hourly_start,
                    end,
                )
                .await,
            )
        };

        let ((in_result, out_result), hourly_result) =
            crate::runtime::join2(daily_fut, hourly_fut).await;

        // 任一方向月度指标失败就整体失败：只统计一半会让用量偏低，
        // 进而把超限误判成安全（与 CDT 侧「不得写成 0」同一原则）。
        let in_points = in_result?;
        let out_points = out_result?;
        let ledger = paired_daily_days(in_points, out_points, start, end)?;

        // 近 24 小时小时图回填属于展示增强：失败只打告警，不阻断月度计量与熔断。
        let hourly = match hourly_result {
            Some((Ok(hi), Ok(ho))) => match paired_hours(hi, ho, hourly_start, end) {
                Ok(entries) => Some(entries),
                Err(err) => {
                    log_warn!(
                        "{}",
                        serde_json::json!({
                            "event": "lightsail_hourly_backfill_skipped",
                            "instance": instance.key,
                            "error": err.short(),
                        })
                    );
                    None
                }
            },
            Some((Err(err), _)) | Some((_, Err(err))) => {
                log_warn!(
                    "{}",
                    serde_json::json!({
                        "event": "lightsail_hourly_backfill_skipped",
                        "instance": instance.key,
                        "error": err.short(),
                    })
                );
                None
            }
            None => None,
        };

        let in_bytes: i64 = ledger.iter().map(|e| e.in_bytes).sum();
        let out_bytes: i64 = ledger.iter().map(|e| e.out_bytes).sum();

        Ok(UsageReading {
            scope: QuotaScope::Instance,
            subject: instance.key.clone(),
            period: period.key.clone(),
            in_bytes,
            out_bytes,
            quota_bytes: instance.monthly_quota_bytes,
            ledger: Some(ledger),
            hourly,
        })
    }

    /// 并发拉取一对 `NetworkIn` / `NetworkOut` 指标序列。
    async fn metric_pair(
        &self,
        region: &str,
        instance_name: &str,
        period_secs: i64,
        start: i64,
        end: i64,
    ) -> (
        Result<Vec<MetricPoint>, ProviderError>,
        Result<Vec<MetricPoint>, ProviderError>,
    ) {
        crate::runtime::join2(
            self.metric_series(region, instance_name, "NetworkIn", period_secs, start, end),
            self.metric_series(region, instance_name, "NetworkOut", period_secs, start, end),
        )
        .await
    }

    /// 拉取一个指标在 `[start, end)` 的指定粒度（天 / 小时）序列。
    async fn metric_series(
        &self,
        region: &str,
        instance_name: &str,
        metric: &str,
        period_secs: i64,
        start: i64,
        end: i64,
    ) -> Result<Vec<MetricPoint>, ProviderError> {
        let body = json!({
            "instanceName": instance_name,
            "metricName": metric,
            "period": period_secs,
            "startTime": start,
            "endTime": end,
            "unit": "Bytes",
            "statistics": ["Sum"],
        })
        .to_string();
        let value = self.call(region, "GetInstanceMetricData", &body).await?;
        if value["metricName"] != metric {
            return Err(ProviderError::Parse(format!("{metric} 返回的指标名不匹配")));
        }
        parse_metric_points(&value)
    }
}

#[derive(Debug, PartialEq)]
enum OperationState {
    Pending,
    Completed,
}

fn operation_state(reply: &Value, api: &str) -> Result<OperationState, ProviderError> {
    let ops = reply["operations"]
        .as_array()
        .filter(|ops| !ops.is_empty())
        .ok_or_else(|| ProviderError::Parse(format!("{api} 未返回操作结果")))?;
    let mut state = OperationState::Completed;
    for op in ops {
        match op["status"].as_str() {
            Some("Failed") => {
                return Err(ProviderError::Api {
                    code: "OperationFailed".into(),
                    message: format!("{api} 执行失败"),
                    http: 200,
                });
            }
            Some("Succeeded" | "Completed") if op["isTerminal"] != false => {}
            Some("NotStarted" | "Started" | "Succeeded" | "Completed") => {
                state = OperationState::Pending
            }
            _ => return Err(ProviderError::Parse(format!("{api} 返回未知操作状态"))),
        }
    }
    Ok(state)
}

fn dynamic_ipv4(item: &Value) -> Result<String, ProviderError> {
    if item["state"]["name"] != "running"
        || item["isStaticIp"] == true
        || item["ipAddressType"] == "ipv6"
    {
        return Err(ProviderError::Busy(
            "仅运行中且有动态公网 IPv4 的实例可换 IP".into(),
        ));
    }
    item["publicIpAddress"]
        .as_str()
        .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .map(str::to_owned)
        .ok_or_else(|| ProviderError::Busy("未检测到动态公网 IPv4".into()))
}

/// 一个指标数据点。
#[derive(Debug, Clone, PartialEq)]
pub struct MetricPoint {
    /// 数据点时间戳（Unix 秒）。
    pub timestamp: i64,
    pub sum: f64,
}

/// 一天只有进出两个统计值都到齐才可落账。显式零是有效数据。
fn paired_daily_days(
    incoming: Vec<MetricPoint>,
    outgoing: Vec<MetricPoint>,
    start: i64,
    end: i64,
) -> Result<Vec<LedgerEntry>, ProviderError> {
    use std::collections::BTreeMap;
    let incomplete = || ProviderError::Parse("进出流量指标不完整，保留上次数据".into());
    let mut by_ts = BTreeMap::new();
    for point in incoming {
        if (start..end).contains(&point.timestamp)
            && by_ts.insert(point.timestamp, point.sum).is_some()
        {
            return Err(incomplete());
        }
    }
    let mut days = BTreeMap::<i64, (f64, f64)>::new();
    for point in outgoing {
        if (start..end).contains(&point.timestamp) {
            let input = by_ts.remove(&point.timestamp).ok_or_else(incomplete)?;
            let totals = days.entry(point.timestamp.div_euclid(86_400)).or_default();
            totals.0 += input;
            totals.1 += point.sum;
        }
    }
    if !by_ts.is_empty() {
        return Err(incomplete());
    }
    Ok(days
        .into_iter()
        .map(|(day, (input, output))| LedgerEntry {
            hour_mask: 1,
            day: utc_day(day * 86_400_000),
            in_bytes: input.round() as i64,
            out_bytes: output.round() as i64,
        })
        .collect())
}

/// 近 24 小时每小时桶配对（入/出向按时间戳严格 1:1 匹配）。
fn paired_hours(
    incoming: Vec<MetricPoint>,
    outgoing: Vec<MetricPoint>,
    start: i64,
    end: i64,
) -> Result<Vec<HourlyEntry>, ProviderError> {
    use std::collections::BTreeMap;
    let incomplete = || ProviderError::Parse("小时流量指标不完整".into());
    let mut by_ts = BTreeMap::new();
    for point in incoming {
        if (start..end).contains(&point.timestamp)
            && by_ts.insert(point.timestamp, point.sum).is_some()
        {
            return Err(incomplete());
        }
    }
    let mut hours = BTreeMap::<i64, f64>::new();
    for point in outgoing {
        if (start..end).contains(&point.timestamp) {
            let input = by_ts.remove(&point.timestamp).ok_or_else(incomplete)?;
            let bucket = point.timestamp.div_euclid(3_600) * 3_600;
            *hours.entry(bucket).or_default() += input + point.sum;
        }
    }
    if !by_ts.is_empty() {
        return Err(incomplete());
    }
    Ok(hours
        .into_iter()
        .map(|(hour_secs, total)| HourlyEntry {
            hour_ms: hour_secs * 1000,
            bytes: total.round() as i64,
        })
        .collect())
}

fn parse_metric_points(value: &Value) -> Result<Vec<MetricPoint>, ProviderError> {
    let invalid = || ProviderError::Parse("流量指标缺失或格式无效".into());
    let items = value["metricData"].as_array().ok_or_else(invalid)?;
    items
        .iter()
        .map(|item| {
            let timestamp = parse_timestamp(&item["timestamp"]).ok_or_else(invalid)?;
            let sum = value_as_f64(&item["sum"])
                .filter(|v| v.is_finite() && *v >= 0.0)
                .ok_or_else(invalid)?;
            if item.get("unit").is_some_and(|unit| unit != "Bytes") {
                return Err(invalid());
            }
            Ok(MetricPoint { timestamp, sum })
        })
        .collect()
}

/// 时间戳既可能是 Unix 秒（JSON 数字），也可能是 ISO8601 字符串。
fn parse_timestamp(value: &Value) -> Option<i64> {
    if let Some(number) = value_as_f64(value) {
        // 兼容毫秒（>1e12 视为毫秒）
        let seconds = if number > 1e12 {
            number / 1000.0
        } else {
            number
        };
        return Some(seconds as i64);
    }
    let text = value.as_str()?.trim();
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|dt| dt.timestamp())
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%SZ")
                .ok()
                .map(|naive| naive.and_utc().timestamp())
        })
}

fn value_as_f64(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
}

/// 解析单个 `GetInstances` 条目。
fn parse_instance(item: &Value, fallback_region: &str) -> Option<InstanceDescriptor> {
    let key = item.get("name").and_then(Value::as_str)?.trim().to_string();
    if key.is_empty() {
        return None;
    }
    let state = item
        .get("state")
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let region = item
        .get("location")
        .and_then(|l| l.get("regionName"))
        .and_then(Value::as_str)
        .unwrap_or(fallback_region)
        .to_string();
    let bundle_id = item
        .get("bundleId")
        .and_then(Value::as_str)
        .map(str::to_string);

    // 配额来源的优先级：
    //   1. `networking.monthlyTransfer.gbPerMonthAllocated` —— API 直接给出的权威值；
    //   2. 本地 bundle 表（按区域减半）作为兜底；
    //   3. 都没有 → None（界面显示「未识别套餐」，绝不猜）。
    let monthly_quota_bytes = parse_allocated_gb(item).or_else(|| {
        bundle_id
            .as_deref()
            .and_then(|bundle| super::quota::lightsail_bundle_monthly_bytes(bundle, &region))
    });

    let ipv6 = item
        .get("ipv6Addresses")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(Value::as_str)
        .map(str::to_string)
        // Lightsail 的 IPv6 地址不带前缀长度，个别响应会带 `/128`
        .map(|ip| ip.split('/').next().unwrap_or(&ip).to_string());

    Some(InstanceDescriptor {
        // 主键带区域前缀，name 保留原始 instanceName 供面板展示
        key: compose_key(&region, &key),
        name: item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&key)
            .to_string(),
        region,
        zone: item
            .get("location")
            .and_then(|l| l.get("availabilityZone"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        bundle_id,
        monthly_quota_bytes,
        status: parse_status(state),
        public_ip: item
            .get("publicIpAddress")
            .and_then(Value::as_str)
            .filter(|ip| !ip.is_empty())
            .map(str::to_string),
        public_ipv6: ipv6,
        private_ip: item
            .get("privateIpAddress")
            .and_then(Value::as_str)
            .filter(|ip| !ip.is_empty())
            .map(str::to_string),
        // 光帆没有抢占式实例
        spot: false,
        static_ip: item
            .get("isStaticIp")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

/// 组合实例主键：`"{region}:{name}"`。
///
/// 光帆的实例名只在**区域内**唯一 —— 不同区域可以存在同名实例，而
/// `instances` / `usage_current` / `quota_rules` 都是按 `(account_id, key)`
/// 建的主键。用裸名字做 key 会让两个区域的同名实例互相覆盖：后发现的
/// 把先发现的地址、状态、用量全部改掉，界面上只剩一台。
pub fn compose_key(region: &str, name: &str) -> String {
    format!("{region}:{name}")
}

pub fn split_key(key: &str) -> Option<(&str, &str)> {
    key.split_once(':').filter(|(region, name)| {
        !region.is_empty() && !name.is_empty() && !name.contains(':')
    })
}

fn instance_name<'a>(key: &'a str, region: &str) -> Result<&'a str, ProviderError> {
    split_key(key)
        .filter(|(expected, _)| *expected == region)
        .map(|(_, name)| name)
        .ok_or_else(|| ProviderError::Config("实例键格式错误或区域不一致".into()))
}

/// 读取 `networking.monthlyTransfer.gbPerMonthAllocated`（GB）并换算成字节。
///
/// 这是 Lightsail API 直接返回的套餐额度，比本地 bundle 表更权威：
/// 套餐调整、新区域上线时无需改代码。字段缺失时返回 `None`，
/// 由调用方回退到 bundle 表。
fn parse_allocated_gb(item: &Value) -> Option<i64> {
    let raw = item
        .get("networking")
        .and_then(|n| n.get("monthlyTransfer"))
        .and_then(|m| m.get("gbPerMonthAllocated"))?;
    let gb = raw
        .as_f64()
        .or_else(|| raw.as_str().and_then(|s| s.trim().parse::<f64>().ok()))?;
    if !gb.is_finite() || gb <= 0.0 {
        return None;
    }
    // 与全项目口径一致：十进制 GB
    Some((gb * 1_000_000_000.0) as i64)
}

/// Lightsail 实例状态 → Provider 中立状态。
fn parse_status(raw: &str) -> InstanceStatus {
    match raw.trim().to_ascii_lowercase().as_str() {
        "running" => InstanceStatus::Running,
        "stopped" => InstanceStatus::Stopped,
        "starting" => InstanceStatus::Starting,
        "stopping" => InstanceStatus::Stopping,
        "pending" => InstanceStatus::Pending,
        other => InstanceStatus::Unknown(other.to_string()),
    }
}

/// 解析 JSON 1.1 响应：错误体形如
/// `{"__type":"AccessDeniedException","message":"..."}`，
/// `__type` 可能带 `com.amazonaws.lightsail#` 前缀。
fn parse_response(status: u16, body: &str, action: &str) -> Result<Value, ProviderError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return if (200..300).contains(&status) {
            Ok(Value::Object(Default::default()))
        } else {
            Err(ProviderError::Api {
                code: format!("HTTP{status}"),
                message: format!("{action} 返回空响应"),
                http: status,
            })
        };
    }

    let value: Value = serde_json::from_str(trimmed)
        .map_err(|e| ProviderError::Parse(format!("{action} 响应不是 JSON：{e}")))?;

    let error_type = value
        .get("__type")
        .or_else(|| value.get("code"))
        .and_then(Value::as_str);
    if !(200..300).contains(&status) || error_type.is_some() {
        let raw_code = error_type.unwrap_or("UnknownError");
        let code = raw_code.rsplit('#').next().unwrap_or(raw_code).to_string();
        let message = value
            .get("message")
            .or_else(|| value.get("Message"))
            .and_then(Value::as_str)
            .unwrap_or("AWS 未返回错误说明")
            .to_string();
        return Err(ProviderError::Api {
            code,
            message,
            http: status,
        });
    }
    Ok(value)
}

fn map_network_error(message: String) -> ProviderError {
    if message == crate::runtime::TIMEOUT_MESSAGE {
        return ProviderError::Network(message);
    }
    let lower = message.to_ascii_lowercase();
    let safe = if lower.contains("dns")
        || lower.contains("nxdomain")
        || lower.contains("enotfound")
        || lower.contains("resolve")
    {
        "DNS 解析失败"
    } else if lower.contains("tls") || lower.contains("certificate") {
        "TLS 连接失败"
    } else {
        "网络连接失败"
    };
    ProviderError::Network(safe.to_string())
}

/// 上游错误可能回显签名与凭据，日志与界面不能直接信任。
fn sanitize_error(mut error: ProviderError, credentials: &[&str]) -> ProviderError {
    fn clean(value: &mut String, credentials: &[&str]) {
        let lower = value.to_ascii_lowercase();
        if [
            "http://",
            "https://",
            "signature",
            "accesskey",
            "credential",
            "securitytoken",
        ]
        .iter()
        .any(|key| lower.contains(key))
            || credentials
                .iter()
                .any(|key| !key.is_empty() && value.contains(key))
        {
            *value = "上游错误详情包含请求或凭据信息，已隐藏".into();
        } else {
            let flattened = value.replace(['\r', '\n', '\t'], " ");
            *value = if flattened.chars().count() > 300 {
                flattened.chars().take(300).collect::<String>() + "…"
            } else {
                flattened
            };
        }
    }
    if let ProviderError::Api { code, message, .. } = &mut error {
        clean(message, credentials);
        if credentials
            .iter()
            .any(|key| !key.is_empty() && code.contains(key))
            || code.len() > 128
            || !code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        {
            *code = "unavailable".into();
        }
    }
    if let ProviderError::Parse(message)
    | ProviderError::Network(message)
    | ProviderError::Auth(message) = &mut error
    {
        clean(message, credentials);
    }
    error
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AWS 官方 SigV4 文档示例（IAM `ListUsers`）。
    ///
    /// 来源：AWS 文档「创建已签名的 AWS API 请求」中的示例：
    ///   AccessKeyId = AKIDEXAMPLE
    ///   SecretKey   = wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
    ///   region      = us-east-1
    ///   service     = iam
    ///   datetime    = 20150830T123600Z
    #[test]
    fn sigv4_matches_official_documentation_example() {
        // 该示例的 service 是 iam，因此这里直接调用 derive + sign 的底层步骤，
        // 而不是经过 Lightsail 的 build_request（那会把 service 固定为 lightsail）。
        let credential_scope = "20150830/us-east-1/iam/aws4_request";
        let canonical_request = "GET\n\
             /\n\
             Action=ListUsers&Version=2010-05-08\n\
             content-type:application/x-www-form-urlencoded; charset=utf-8\n\
             host:iam.amazonaws.com\n\
             x-amz-date:20150830T123600Z\n\
             \n\
             content-type;host;x-amz-date\n\
             e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n20150830T123600Z\n{credential_scope}\n{}",
            hex_sha256(canonical_request.as_bytes())
        );

        let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
        let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), b"20150830");
        let k_region = hmac_sha256(&k_date, b"us-east-1");
        let k_service = hmac_sha256(&k_region, b"iam");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        assert_eq!(
            signature,
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    /// 用同一组官方凭据断言打出的完整 `Authorization` 行，
    /// 锁定 Credential / SignedHeaders / Signature 的拼接格式。
    #[test]
    fn sigv4_authorization_header_shape() {
        let parts = sign_v4(
            "POST",
            "/",
            "",
            &[
                ("content-type".into(), "application/x-amz-json-1.1".into()),
                ("host".into(), "lightsail.us-east-1.amazonaws.com".into()),
                ("x-amz-date".into(), "20261210T125158Z".into()),
                (
                    "x-amz-target".into(),
                    "Lightsail_20161128.GetInstances".into(),
                ),
            ],
            b"{}",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            SERVICE,
            "20261210T125158Z",
        );

        assert_eq!(
            parts.signed_headers,
            "content-type;host;x-amz-date;x-amz-target"
        );
        assert_eq!(
            parts.credential_scope,
            "20261210/us-east-1/lightsail/aws4_request"
        );
        assert!(parts.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261210/us-east-1/lightsail/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="
        ));
        assert_eq!(parts.signature.len(), 64);
        assert!(parts.signature.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// 规范请求的空白结构：canonical headers 与 signed headers 之间是**空行**，
    /// 而 payload hash 前面还有一次换行。这是最容易写错的地方。
    #[test]
    fn canonical_request_layout() {
        let parts = sign_v4(
            "POST",
            "/",
            "",
            &[
                ("content-type".into(), "application/x-amz-json-1.1".into()),
                ("host".into(), "lightsail.eu-west-1.amazonaws.com".into()),
                ("x-amz-date".into(), "20261210T125158Z".into()),
                (
                    "x-amz-target".into(),
                    "Lightsail_20161128.GetInstances".into(),
                ),
            ],
            b"{}",
            "AKIDEXAMPLE",
            "secret",
            "eu-west-1",
            SERVICE,
            "20261210T125158Z",
        );

        let expected_payload_hash = hex_sha256(b"{}");
        let expected = format!(
            "POST\n/\n\n\
             content-type:application/x-amz-json-1.1\n\
             host:lightsail.eu-west-1.amazonaws.com\n\
             x-amz-date:20261210T125158Z\n\
             x-amz-target:Lightsail_20161128.GetInstances\n\
             \n\
             content-type;host;x-amz-date;x-amz-target\n\
             {expected_payload_hash}"
        );
        assert_eq!(parts.canonical_request, expected);
    }

    #[test]
    fn tampering_payload_changes_signature() {
        let make = |body: &[u8]| {
            sign_v4(
                "POST",
                "/",
                "",
                &[
                    ("content-type".into(), "application/x-amz-json-1.1".into()),
                    ("host".into(), "lightsail.us-east-1.amazonaws.com".into()),
                    ("x-amz-date".into(), "20261210T125158Z".into()),
                    (
                        "x-amz-target".into(),
                        "Lightsail_20161128.GetInstances".into(),
                    ),
                ],
                body,
                "AKIDEXAMPLE",
                "secret",
                "us-east-1",
                SERVICE,
                "20261210T125158Z",
            )
            .signature
        };
        assert_ne!(make(b"{}"), make(b"{\"pageToken\":\"x\"}"));
    }

    /// STS 的 Account 提取：真实响应形状（带 xmlns 与缩进）。
    #[test]
    fn sts_account_extraction() {
        let xml = r#"<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::123456789012:user/cloudfuse</Arn>
    <UserId>AIDACKCEVSQ6C2EXAMPLE</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>"#;
        assert_eq!(extract_xml_tag(xml, "Account"), Some("123456789012"));
        // 不能误取 UserId / Arn
        assert_eq!(
            extract_xml_tag(xml, "UserId"),
            Some("AIDACKCEVSQ6C2EXAMPLE")
        );
        assert_eq!(
            extract_xml_tag(xml, "Arn"),
            Some("arn:aws:iam::123456789012:user/cloudfuse")
        );
    }

    #[test]
    fn sts_account_extraction_survives_missing_tag() {
        assert_eq!(extract_xml_tag("<Response/>", "Account"), None);
        assert_eq!(
            extract_xml_tag("<Account>", "Account"),
            None,
            "未闭合不应 panic"
        );
        assert_eq!(extract_xml_tag("", "Account"), None);
    }

    /// 账号 ID 是纯数字，任何可疑内容都必须拒绝：
    /// 它会被写进 `cloud_account_id` 并参与唯一索引。
    #[test]
    fn sts_account_must_be_numeric() {
        for bad in ["123456789012abc", " 12 34", "<script>", "abc", ""] {
            assert!(
                !(!bad.trim().is_empty() && bad.trim().chars().all(|c| c.is_ascii_digit())),
                "{bad} 不应被接受"
            );
        }
        assert!("123456789012".chars().all(|c| c.is_ascii_digit()));
    }

    /// STS 与 Lightsail 必须签出不同的 credential scope —— 这是
    /// 换 service 名字最核心的验证点（签错 service 会 403）。
    #[test]
    fn sts_and_lightsail_sign_different_scopes() {
        let headers = vec![
            ("host".to_string(), "sts.amazonaws.com".to_string()),
            ("x-amz-date".to_string(), "20261210T125158Z".to_string()),
        ];
        let sts = sign_v4(
            "POST",
            "/",
            "",
            &headers,
            &b"Action=GetCallerIdentity&Version=2011-06-15"[..],
            "AKIDEXAMPLE",
            "secret",
            "us-east-1",
            "sts",
            "20261210T125158Z",
        );
        let lightsail = sign_v4(
            "POST",
            "/",
            "",
            &headers,
            &b"Action=GetCallerIdentity&Version=2011-06-15"[..],
            "AKIDEXAMPLE",
            "secret",
            "us-east-1",
            SERVICE,
            "20261210T125158Z",
        );
        assert_eq!(sts.credential_scope, "20261210/us-east-1/sts/aws4_request");
        assert_ne!(sts.signature, lightsail.signature);
    }

    /// 停机 / 开机请求必须打到**实例所在区域**，且 body 用 `instanceName`。
    ///
    /// 光帆实例名只在区域内唯一：区域发错会得到一个「实例不存在」，
    /// 用户看到的就是「按钮没反应」。
    #[test]
    fn power_requests_target_the_instance_region() {
        let client = LightsailClient::for_test();
        for (action, api) in [
            (PowerAction::Stop, "Lightsail_20161128.StopInstance"),
            (PowerAction::Start, "Lightsail_20161128.StartInstance"),
        ] {
            let name = match action {
                PowerAction::Start => "StartInstance",
                PowerAction::Stop => "StopInstance",
            };
            let body = json!({ "instanceName": "web-1" }).to_string();
            let signed = client.build_request("ap-southeast-2", name, &body, 1_796_083_200_000);
            assert_eq!(
                signed.url,
                "https://lightsail.ap-southeast-2.amazonaws.com/"
            );
            assert!(
                signed
                    .headers
                    .iter()
                    .any(|(k, v)| k == "x-amz-target" && v == api),
                "应调用 {api}"
            );
            assert_eq!(signed.body, r#"{"instanceName":"web-1"}"#);
        }
    }

    #[test]
    fn amz_date_format() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_797_000_000_000), "20261211T144000Z");
    }

    // -----------------------------------------------------------------------
    // 账期与日界
    // -----------------------------------------------------------------------

    #[test]
    fn billing_period_is_utc_month() {
        // 2026-12-01T00:00:00Z == 1796083200000
        let start = 1_796_083_200_000;
        let period = billing_period(start);
        assert_eq!(period.key, "2026-12");
        assert_eq!(period.start_ms, start);
        assert!(period.contains(start));
        assert!(!period.contains(start - 1));
        assert_eq!(billing_period(start - 1).key, "2026-11");
        assert!(period.label.contains("UTC"));
    }

    #[test]
    fn utc_day_boundaries() {
        // 2026-12-10T00:00:00Z
        assert_eq!(utc_day(1_796_860_800_000), "2026-12-10");
        assert_eq!(utc_day(1_796_860_799_999), "2026-12-09");
        assert_eq!(utc_day(0), "1970-01-01");
    }

    // -----------------------------------------------------------------------
    // 指标解析与归集
    // -----------------------------------------------------------------------

    #[test]
    /// 主用例对齐 AWS Lightsail JSON 1.1 的**真实**响应：统计值平铺在数据点上。
    fn parse_metric_points_reads_flat_sum_from_real_response() {
        let value = json!({
            "metricName": "NetworkOut",
            "metricData": [
                { "timestamp": 1_796_860_800i64, "unit": "Bytes", "sum": 1024.0,
                  "average": 1.0, "maximum": 2.0, "minimum": 0.0 },
                { "timestamp": "2026-12-10T01:00:00Z", "unit": "Bytes", "sum": 2048 },
                { "timestamp": "2026-12-10T02:00:00Z", "unit": "Bytes", "sum": 0 }
            ]
        });
        let points = parse_metric_points(&value).unwrap();
        assert_eq!(points.len(), 3);
        assert_eq!(points[0].sum, 1024.0, "平铺的 sum 必须被读到");
        assert_eq!(points[1].sum, 2048.0);
        assert_eq!(points[1].timestamp, 1_796_864_400, "ISO 时间戳也要能解析");
        assert_eq!(points[2].sum, 0.0, "显式 sum=0 有效");
    }

    #[test]
    fn parse_metric_points_handles_empty_and_garbage() {
        assert!(parse_metric_points(&json!({})).is_err());
        assert!(
            parse_metric_points(&json!({"metricData":[]}))
                .unwrap()
                .is_empty()
        );
        for bad in [
            json!({"timestamp":1}),
            json!({"timestamp":"x","sum":5}),
            json!({"timestamp":1,"sum":-1}),
        ] {
            assert!(parse_metric_points(&json!({"metricData":[bad]})).is_err());
        }
    }

    #[test]
    fn paired_daily_and_hourly_buckets_reject_missing_metrics() {
        let daily_in = vec![
            MetricPoint { timestamp: 0, sum: 100.0 },
            MetricPoint { timestamp: 86_400, sum: 200.0 },
        ];
        let daily_out = vec![
            MetricPoint { timestamp: 86_400, sum: 300.0 },
            MetricPoint { timestamp: 0, sum: 50.0 },
        ];
        let days = paired_daily_days(daily_in.clone(), daily_out, 0, 172_800).unwrap();
        assert_eq!(days.len(), 2);
        assert_eq!(days[0].day, "1970-01-01");
        assert_eq!((days[0].in_bytes, days[0].out_bytes, days[0].hour_mask), (100, 50, 1));
        assert_eq!(days[1].day, "1970-01-02");
        assert_eq!((days[1].in_bytes, days[1].out_bytes), (200, 300));
        assert!(paired_daily_days(daily_in.clone(), vec![], 0, 172_800).is_err());
        assert!(paired_daily_days(daily_in[1..].to_vec(), daily_in.clone(), 0, 172_800).is_err());

        let hours_in = vec![
            MetricPoint { timestamp: 3_600, sum: 10.0 },
            MetricPoint { timestamp: 7_200, sum: 25.0 },
        ];
        let hours_out = vec![
            MetricPoint { timestamp: 7_200, sum: 15.0 },
            MetricPoint { timestamp: 3_600, sum: 20.0 },
        ];
        let hours = paired_hours(hours_in.clone(), hours_out, 0, 10_800).unwrap();
        assert_eq!(hours.len(), 2);
        assert_eq!((hours[0].hour_ms, hours[0].bytes), (3_600_000, 30));
        assert_eq!((hours[1].hour_ms, hours[1].bytes), (7_200_000, 40));
        assert!(paired_hours(hours_in, vec![], 0, 10_800).is_err());
    }

    #[test]
    fn operation_requires_known_status_and_rejects_failure() {
        for reply in [
            json!({}),
            json!({"operations":[]}),
            json!({"operations":[{"status":"Failed"}]}),
        ] {
            assert!(operation_state(&reply, "StopInstance").is_err());
        }
        for status in ["Started", "NotStarted"] {
            assert_eq!(
                operation_state(&json!({"operations":[{"status":status}]}), "StopInstance")
                    .unwrap(),
                OperationState::Pending
            );
        }
        assert!(dynamic_ipv4(&json!({"state":{"name":"running"},"ipAddressType":"ipv6"})).is_err());
    }

    #[test]
    fn hourly_window_stays_within_24h_and_current_period() {
        assert_eq!(DAILY_METRIC_PERIOD_SECS, 86_400);
        assert_eq!(HOURLY_METRIC_PERIOD_SECS, 3_600);

        // 2026-12-17T10:35:00Z → 24h 前为 2026-12-16T10:00:00Z
        let now_secs = 1_797_503_700; // 2026-12-17T10:35:00Z
        let period = billing_period(now_secs * 1000);
        let period_start_secs = period.start_ms / 1000;
        let start = hourly_window_start(now_secs, period_start_secs);
        assert_eq!(start % 3_600, 0, "小时拉取起点必须对齐 UTC 整点");
        assert_eq!(now_secs.div_euclid(3_600) * 3_600 - start, 24 * 3_600);

        // 账期首日 05:20 UTC → 不得越过本月 1 日 00:00 UTC
        let early_secs = period_start_secs + 5 * 3_600 + 1_200;
        assert_eq!(hourly_window_start(early_secs, period_start_secs), period_start_secs);
    }

    // -----------------------------------------------------------------------
    // 实例解析
    // -----------------------------------------------------------------------

    /// API 返回的 `gbPerMonthAllocated` 是权威配额，必须优先于本地 bundle 表。
    #[test]
    fn allocated_gb_from_api_wins_over_bundle_table() {
        let item = json!({
            "name": "web-1",
            "bundleId": "nano_3_0",           // 本地表认为是 1 TB
            "state": { "name": "running" },
            "location": { "regionName": "us-east-1" },
            "networking": { "monthlyTransfer": { "gbPerMonthAllocated": 2000 } }
        });
        let instance = parse_instance(&item, "us-east-1").unwrap();
        assert_eq!(
            instance.monthly_quota_bytes,
            Some(2_000_000_000_000),
            "应以 API 的 gbPerMonthAllocated 为准（2 TB），而不是 bundle 表的 1 TB"
        );
    }

    #[test]
    fn allocated_gb_accepts_string_and_rejects_garbage() {
        let with_string = json!({
            "name": "a", "state": { "name": "running" },
            "location": { "regionName": "us-east-1" },
            "networking": { "monthlyTransfer": { "gbPerMonthAllocated": "500" } }
        });
        assert_eq!(
            parse_instance(&with_string, "us-east-1")
                .unwrap()
                .monthly_quota_bytes,
            Some(500_000_000_000)
        );

        for bad in [json!(0), json!(-1), json!("abc"), json!(null)] {
            let item = json!({
                "name": "a", "state": { "name": "running" },
                "location": { "regionName": "us-east-1" },
                "networking": { "monthlyTransfer": { "gbPerMonthAllocated": bad } }
            });
            // 非法值应回退到 bundle 表，而不是产生 0 或负额度
            assert_eq!(
                parse_instance(&item, "us-east-1")
                    .unwrap()
                    .monthly_quota_bytes,
                None,
                "非法 gbPerMonthAllocated 应触发 bundle 兜底（此处 bundle 也未知）"
            );
        }
    }

    #[test]
    fn parse_instance_real_shape() {
        let item = json!({
            "name": "web-1",
            "bundleId": "nano_3_0",
            "blueprintId": "amazon_linux_2023",
            "state": { "name": "running", "code": 16 },
            "location": { "regionName": "us-east-1", "availabilityZone": "us-east-1a" },
            "publicIpAddress": "54.0.0.1",
            "ipv6Addresses": ["2600:1f18::1/128"],
            "privateIpAddress": "172.26.0.5"
        });
        let instance = parse_instance(&item, "us-west-2").unwrap();
        // 主键带区域前缀，name 保留原始实例名供展示
        assert_eq!(instance.key, "us-east-1:web-1");
        assert_eq!(instance.name, "web-1");
        assert_eq!(instance.region, "us-east-1");
        assert_eq!(instance.zone, "us-east-1a");
        assert_eq!(instance.bundle_id.as_deref(), Some("nano_3_0"));
        assert_eq!(instance.status, InstanceStatus::Running);
        assert_eq!(instance.public_ip.as_deref(), Some("54.0.0.1"));
        // IPv6 前缀长度被剥掉
        assert_eq!(instance.public_ipv6.as_deref(), Some("2600:1f18::1"));
        assert_eq!(instance.private_ip.as_deref(), Some("172.26.0.5"));
        assert!(!instance.spot);
        // 内置 bundle 表推导出额度
        assert_eq!(
            instance.monthly_quota_bytes,
            Some(1_024_000_000_000),
            "nano 套餐 1 TB = 1024 GB"
        );
    }

    #[test]
    fn parse_instance_reads_static_ip_flag_from_instances_response() {
        let with_flag = json!({
            "name": "web-1", "state": { "name": "running" }, "isStaticIp": true
        });
        let instance = parse_instance(&with_flag, "us-east-1").unwrap();
        assert!(instance.static_ip, "isStaticIp=true 应被识别");

        let without = json!({ "name": "web-2", "state": { "name": "running" } });
        let instance = parse_instance(&without, "us-east-1").unwrap();
        assert!(!instance.static_ip, "缺字段时按动态 IP 处理");
    }

    #[test]
    fn parse_instance_handles_missing_fields() {
        // 停止的实例没有 IPv4
        let item = json!({ "name": "idle", "state": { "name": "stopped" } });
        let instance = parse_instance(&item, "eu-west-1").unwrap();
        assert_eq!(instance.status, InstanceStatus::Stopped);
        assert!(instance.public_ip.is_none());
        assert_eq!(instance.region, "eu-west-1", "缺失时回落到查询区域");

        assert!(parse_instance(&json!({}), "us-east-1").is_none());
        assert!(parse_instance(&json!({ "name": "  " }), "us-east-1").is_none());
    }

    #[test]
    fn unknown_bundle_has_no_quota() {
        let item =
            json!({ "name": "x", "bundleId": "mystery_9_9", "state": { "name": "running" } });
        let instance = parse_instance(&item, "us-east-1").unwrap();
        assert!(
            instance.monthly_quota_bytes.is_none(),
            "未知套餐不得猜测额度"
        );
    }

    /// 亚太与圣保罗的套餐额度是其他区域的一半，解析时必须按区域区别对待。
    #[test]
    fn bundle_quota_respects_region_halving() {
        let normal = json!({ "name": "a", "bundleId": "medium_3_0", "state": { "name": "running" },
                             "location": { "regionName": "us-east-1" } });
        let halved = json!({ "name": "b", "bundleId": "medium_3_0", "state": { "name": "running" },
                             "location": { "regionName": "ap-south-1" } });
        let normal = parse_instance(&normal, "us-east-1").unwrap();
        let halved = parse_instance(&halved, "ap-south-1").unwrap();
        assert_eq!(
            normal.monthly_quota_bytes,
            halved.monthly_quota_bytes.map(|v| v * 2),
            "亚太区域额度应为标准区域的一半"
        );
    }

    // -----------------------------------------------------------------------
    // 响应解析
    // -----------------------------------------------------------------------

    #[test]
    fn parse_response_extracts_error_type_with_prefix() {
        let err = parse_response(
            400,
            r#"{"__type":"com.amazonaws.lightsail#InvalidInputException","message":"bad name"}"#,
            "GetInstanceMetricData",
        )
        .unwrap_err();
        match err {
            ProviderError::Api {
                code,
                message,
                http,
            } => {
                assert_eq!(code, "InvalidInputException");
                assert_eq!(message, "bad name");
                assert_eq!(http, 400);
            }
            other => panic!("expected api error, got {other:?}"),
        }
    }

    #[test]
    fn parse_response_detects_error_on_http_200() {
        let err = parse_response(
            200,
            r#"{"__type":"AccessDeniedException","message":"denied"}"#,
            "GetInstances",
        )
        .unwrap_err();
        assert!(matches!(err, ProviderError::Api { http: 200, .. }));
    }

    #[test]
    fn parse_response_accepts_empty_success_body() {
        assert!(parse_response(200, "", "GetInstances").unwrap().is_object());
        assert!(parse_response(204, "  ", "GetInstances").is_ok());
    }

    #[test]
    fn retryable_detection() {
        assert!(
            ProviderError::Api {
                code: "ServiceException".into(),
                message: String::new(),
                http: 500
            }
            .is_retryable()
        );
        assert!(
            ProviderError::Api {
                code: "Throttling".into(),
                message: String::new(),
                http: 429
            }
            .is_retryable()
        );
        assert!(
            !ProviderError::Api {
                code: "InvalidInputException".into(),
                message: String::new(),
                http: 400
            }
            .is_retryable()
        );
        // 鉴权错误重试无意义
        assert!(
            !ProviderError::Api {
                code: "AccessDeniedException".into(),
                message: String::new(),
                http: 403
            }
            .is_retryable()
        );
    }

    #[test]
    fn config_validation() {
        let empty = LightsailConfig::default();
        assert!(empty.validate().is_err(), "必须填写实例名称");

        let bad_region = LightsailConfig {
            region: "US EAST".into(),
            instance_name: "web-1".into(),
        };
        assert!(bad_region.validate().is_err());

        let bad_name = LightsailConfig {
            region: "us-east-1".into(),
            instance_name: "web 1".into(),
        };
        assert!(bad_name.validate().is_err());

        let ok = LightsailConfig {
            region: " US-EAST-1 ".into(),
            instance_name: " web-1 ".into(),
        };
        let normalized = ok.normalized();
        assert_eq!(normalized.region, "us-east-1");
        assert_eq!(normalized.instance_name, "web-1");
        assert_eq!(normalized.instance_key(), "us-east-1:web-1");
        assert!(normalized.validate().is_ok());
    }

    #[test]
    fn instance_key_requires_matching_region() {
        let key = compose_key("us-east-1", "web-1");
        assert_eq!(instance_name(&key, "us-east-1").unwrap(), "web-1");
        assert!(instance_name(&key, "us-west-2").is_err());
        for invalid in ["web-1", ":web-1", "us-east-1:", "us-east-1:web:1"] {
            assert!(split_key(invalid).is_none());
        }
    }

    #[test]
    fn same_name_in_two_regions_yields_distinct_keys() {
        // 主键冲突的回归：两个区域同名实例必须能共存
        let a = parse_instance(
            &json!({ "name": "web", "state": { "name": "running" },
                     "location": { "regionName": "us-east-1" } }),
            "us-east-1",
        )
        .unwrap();
        let b = parse_instance(
            &json!({ "name": "web", "state": { "name": "running" },
                     "location": { "regionName": "ap-southeast-1" } }),
            "ap-southeast-1",
        )
        .unwrap();
        assert_ne!(a.key, b.key, "跨区域同名实例的主键必须不同");
        assert_eq!(a.name, b.name, "展示名保持原始实例名");
    }
}
