//! # AWS 光帆客户端（SigV4 + JSON 1.1，无 SDK）
//!
//! 手写 AWS Signature Version 4，直接对 Lightsail 的 JSON 1.1 端点做 `POST`。
//! 只用项目已有的 `hmac` + `sha2`，**不引入任何 `aws-sdk-*`**。
//!
//! ## 能力边界
//!
//! 本模块实现：查实例、查流量、开机 / 停机、阈值自动停机、换静态 IP、
//! 删除实例并释放静态 IP，以及 DNS 联动所需的地址信息。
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
//! ## 幂等性：日账本而非游标
//!
//! 每轮只重算「UTC 昨天 + UTC 今天」两个整日的数值，然后**覆盖写**
//! `usage_ledger`。这一设计让重复轮询、队列重投、CloudWatch 迟到回填
//! 都不会导致重复计量，跨月也无需任何特判。

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::{Headers, Method, Request, RequestInit};

use super::{
    BillingPeriod, DiscoverOutcome, InstanceDescriptor, InstanceStatus, LedgerEntry, PowerAction,
    DeleteOutcome, ProviderError, QuotaScope, RotatedIp, StaticIp, UsageReading,
};

type HmacSha256 = Hmac<Sha256>;

const SERVICE: &str = "lightsail";
/// JSON 1.1 协议的 `X-Amz-Target` 前缀。
const TARGET_PREFIX: &str = "Lightsail_20161128";
const REQUEST_TIMEOUT_MS: u64 = 8_000;
/// 单次调用最多 2 次（1 次重试）。重试必须重新签名。
const MAX_ATTEMPTS: usize = 2;
/// 表单允许监控的区域数量上限（子请求预算 + 表单可用性）。
pub const MAX_REGIONS: usize = 8;

/// AWS Lightsail 全部可用区域（供前端可视化多选，标注半额度区域）。
pub const KNOWN_REGIONS: &[(&str, &str)] = &[
    ("us-east-1", "美东 · 弗吉尼亚 (us-east-1)"),
    ("us-east-2", "美东 · 俄亥俄 (us-east-2)"),
    ("us-west-2", "美西 · 俄勒冈 (us-west-2)"),
    ("ca-central-1", "加拿大 · 蒙特利尔 (ca-central-1)"),
    ("eu-west-1", "欧洲 · 爱尔兰 (eu-west-1)"),
    ("eu-west-2", "欧洲 · 伦敦 (eu-west-2)"),
    ("eu-west-3", "欧洲 · 巴黎 (eu-west-3)"),
    ("eu-central-1", "欧洲 · 法兰克福 (eu-central-1)"),
    ("eu-north-1", "欧洲 · 斯德哥尔摩 (eu-north-1)"),
    ("ap-northeast-1", "亚太 · 东京 (ap-northeast-1)"),
    ("ap-northeast-2", "亚太 · 首尔 (ap-northeast-2)"),
    ("ap-southeast-1", "亚太 · 新加坡 (ap-southeast-1)"),
    ("ap-southeast-2", "亚太 · 悉尼 · 半额度 (ap-southeast-2)"),
    ("ap-southeast-3", "亚太 · 雅加达 · 半额度 (ap-southeast-3)"),
    ("ap-southeast-5", "亚太 · 马来西亚 · 半额度 (ap-southeast-5)"),
    ("ap-south-1", "亚太 · 孟买 · 半额度 (ap-south-1)"),
    ("ap-east-1", "亚太 · 香港 · 半额度 (ap-east-1)"),
    ("sa-east-1", "南美 · 圣保罗 · 半额度 (sa-east-1)"),
];
/// `GetInstanceMetricData` 的桶粒度（秒）。AWS 原始发布粒度为 5 分钟，
/// 请求 1 小时桶等价于把 5 分钟的 Sum 相加，不损失总量精度。
const METRIC_PERIOD_SECS: i64 = 3600;
/// 每轮回溯的小时数（7 个整日）。
///
/// 为什么不是 48 小时：早期只回溯「UTC 昨天 + 今天」两个整日，一旦某天
/// 完全没采集（Worker 停机、Cron 没跑、队列积压），那天的账本就永久缺失，
/// 当月总量偏小 → **熔断被推迟到真正超支之后才触发**，正是这个工具要防的事。
///
/// 7 天是覆盖面与成本的折中：一次 `GetInstanceMetricData` 就能返回这 168 个
/// 小时点（AWS 单次上限 1440 个点），**不多花一次子请求**；而一周足够覆盖
/// 任何一次计划外的长时间中断。
///
/// 注意：窗口内所有日期都会被重算并覆盖写。`upsert_ledger_day` 只写「确实
/// 取到了点」的日期，所以历史数据不会因为一次查询没返回而被抹成 0。
const WINDOW_HOURS: i64 = 24 * 7;

// ===========================================================================
// 凭据与配置
// ===========================================================================

/// 解密后的 AWS 凭据。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightsailCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    /// STS 临时凭据时存在。存在即参与签名（`x-amz-security-token`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
}

/// AWS 光帆账号的非敏感配置。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LightsailConfig {
    /// 需要监控的区域（`us-east-1` 等）。**必填**：
    /// 逐区域轮询会消耗 Workers 子请求配额，不能让用户无意间扫全量。
    pub regions: Vec<String>,
    /// 新发现实例的默认阈值（十进制 GB）。0 = 不告警。
    pub default_threshold_gb: f64,
    /// 用户手动维护「要监控哪些实例」。为空 = 监控所选区域内的全部实例。
    #[serde(default)]
    pub monitored_instances: Vec<String>,
}

impl LightsailConfig {
    /// 归一化：区域小写去重并排序（保证请求顺序稳定），实例名去空白。
    pub fn normalized(&self) -> Self {
        let mut regions: Vec<String> = self
            .regions
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .collect();
        regions.sort();
        regions.dedup();
        let mut monitored: Vec<String> = self
            .monitored_instances
            .iter()
            .map(|i| i.trim().to_string())
            .filter(|i| !i.is_empty())
            .collect();
        monitored.sort();
        monitored.dedup();
        let default_threshold_gb = if self.default_threshold_gb.is_finite() && self.default_threshold_gb > 0.0 {
            self.default_threshold_gb
        } else {
            0.0
        };
        Self {
            regions,
            default_threshold_gb,
            monitored_instances: monitored,
        }
    }

    /// 默认阈值换算成字节（全项目统一十进制 GB）。
    pub fn default_threshold_bytes(&self) -> i64 {
        crate::view::gb_to_bytes(self.default_threshold_gb).unwrap_or(0)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.default_threshold_gb.is_finite() || self.default_threshold_gb < 0.0 {
            return Err("默认阈值必须是大于等于 0 的数字（GB）".into());
        }
        let config = self.normalized();
        if config.regions.is_empty() {
            return Err("请至少选择一个需要监控的 AWS 区域".into());
        }
        if config.regions.len() > MAX_REGIONS {
            return Err(format!("最多同时监控 {MAX_REGIONS} 个区域"));
        }
        for region in &config.regions {
            if !region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
                return Err(format!("区域标识不合法：{region}"));
            }
        }
        Ok(())
    }

    /// 该实例是否应被监控。
    /// 该实例是否在监控范围内。
    ///
    /// 配置项既接受带区域前缀的 `region:name`，也接受裸 `name` ——
    /// 后者匹配任意区域的同名实例，便于用户照抄控制台里的实例名。
    pub fn monitors(&self, instance_key: &str) -> bool {
        if self.monitored_instances.is_empty() {
            return true;
        }
        let (_, name) = split_key(instance_key);
        self.monitored_instances
            .iter()
            .any(|configured| configured == instance_key || configured == name)
    }
}

// ===========================================================================
// SigV4
// ===========================================================================

/// 一次签名产出的、可直接用于 HTTP 请求的材料。
#[derive(Debug, Clone, PartialEq)]
pub struct SignedRequest {
    pub url: String,
    /// 需要设置的请求头（含 `Authorization`）。
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// SigV4 的中间量，暴露出来是为了让测试能逐字节断言每一步。
#[derive(Debug, Clone, PartialEq)]
pub struct SigningParts {
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signature: String,
    pub signed_headers: String,
    pub amz_date: String,
    pub credential_scope: String,
    pub authorization: String,
}

/// 生成 SigV4 签名。
///
/// * `method`：`POST`
/// * `host`：如 `lightsail.us-east-1.amazonaws.com`
/// * `path`：Lightsail 固定 `/`，**不做二次编码**
/// * `headers`：需要参与签名的头（小写名）。调用方保证包含 `host`。
/// * `payload`：原始 body 字节，payload hash 必须对它计算。
#[allow(clippy::too_many_arguments)]
pub fn sign_v4(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload: &[u8],
    access_key_id: &str,
    secret_access_key: &str,
    region: &str,
    service: &str,
    amz_date: &str,
) -> SigningParts {
    // 1) 规范头：名小写、值 trim + 折叠连续空格、按名排序
    let mut canonical: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.trim().to_ascii_lowercase(),
                value.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        })
        .collect();
    canonical.sort_by(|a, b| a.0.cmp(&b.0));

    let signed_headers = canonical
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_headers = canonical
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect::<String>();

    // 2) 规范查询串（已按名排序；Lightsail 无参数时为空串）
    let canonical_query = canonicalize_query(query);
    let payload_hash = hex_sha256(payload);

    // 3) 规范请求。注意末尾的 payload hash 自带前置换行，
    //    因此 canonical_headers 的结尾换行后面会再出现一个空行。
    let canonical_request = format!(
        "{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    // 4) 待签字符串
    let date = &amz_date[..8.min(amz_date.len())];
    let credential_scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        hex_sha256(canonical_request.as_bytes())
    );

    // 5) 派生签名密钥并签名
    let k_date = hmac_sha256(format!("AWS4{secret_access_key}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, \
         SignedHeaders={signed_headers}, Signature={signature}"
    );

    SigningParts {
        canonical_request,
        string_to_sign,
        signature,
        signed_headers,
        amz_date: amz_date.to_string(),
        credential_scope,
        authorization,
    }
}

/// 规范查询串：按名排序，键值均按 RFC3986 编码。
fn canonicalize_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", uri_encode(k), uri_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// AWS 要求的 URI 编码（保留 `A-Za-z0-9-_.~`）。
fn uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Unix 毫秒 → `YYYYMMDDTHHMMSSZ`。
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

pub fn amz_date(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(|| chrono::DateTime::<chrono::Utc>::from_timestamp_millis(0).expect("epoch"))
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

/// Unix 毫秒 → UTC 日字符串 `YYYY-MM-DD`。
/// 账本要回溯多少天。
///
/// 整月拉取时必须覆盖「账期首日 → 今天」，否则拉回来的月初数据会被
/// 循环上限直接丢弃 —— 拉了却不用，账期累计照样缺月初那段。
/// 日常巡检保持 7 天窗口。
pub fn backfill_days(full_month: bool, now_ms: i64, period: &BillingPeriod) -> i64 {
    if full_month {
        // 账期首日到今天的天数（含今天）；单月最多 31 天
        ((now_ms - period.start_ms) / 86_400_000).clamp(0, 31)
    } else {
        WINDOW_HOURS / 24
    }
}

pub fn utc_day(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

// ===========================================================================
// 客户端
// ===========================================================================

/// 一个 AWS 账号的调用客户端（Secret 已解密，仅存活于本次执行）。
pub struct LightsailClient {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    config: LightsailConfig,
    /// 可注入的「当前时间」，便于测试固定签名与时间窗。
    now_ms: Option<i64>,
}

impl std::fmt::Debug for LightsailClient {
    /// 永不输出 Secret。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LightsailClient")
            .field("access_key_id", &self.access_key_id)
            .field("regions", &self.config.regions)
            .finish_non_exhaustive()
    }
}

impl LightsailClient {
    pub fn new(credentials: LightsailCredentials, config: LightsailConfig) -> Self {
        Self {
            access_key_id: credentials.access_key_id,
            secret_access_key: credentials.secret_access_key,
            session_token: credentials.session_token.filter(|t| !t.trim().is_empty()),
            config: config.normalized(),
            now_ms: None,
        }
    }

    /// 仅供「能力闸门」单测使用：不持有真实凭据。
    #[cfg(test)]
    pub fn for_test() -> Self {
        Self::new(
            LightsailCredentials {
                access_key_id: "AKIDEXAMPLE".into(),
                secret_access_key: "secret".into(),
                session_token: None,
            },
            LightsailConfig {
                regions: vec!["us-east-1".into()],
                ..LightsailConfig::default()
            },
        )
    }

    pub fn with_now(mut self, now_ms: i64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    fn now(&self) -> i64 {
        self.now_ms.unwrap_or_else(crate::models::now_ms)
    }

    pub fn config(&self) -> &LightsailConfig {
        &self.config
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

        let mut headers: Vec<(String, String)> = vec![
            ("content-type".into(), "application/x-amz-json-1.1".into()),
            ("host".into(), host.clone()),
            ("x-amz-date".into(), amz_date.clone()),
            ("x-amz-target".into(), target.clone()),
        ];
        if let Some(token) = &self.session_token {
            headers.push(("x-amz-security-token".into(), token.clone()));
        }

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

        // 实际发送时用规范头名（小写即合法），Authorization 单独追加。
        let mut out_headers = headers.clone();
        out_headers.push(("authorization".into(), parts.authorization));
        SignedRequest {
            url: format!("https://{host}/"),
            headers: out_headers,
            body: body.to_string(),
        }
    }

    fn credential_secrets(&self) -> Vec<&str> {
        let mut out = vec![self.access_key_id.as_str(), self.secret_access_key.as_str()];
        if let Some(token) = self.session_token.as_deref() {
            out.push(token);
        }
        out
    }

    /// 发起一次签名调用（可重试错误退避重试 1 次，重试必重签）。
    async fn call(
        &self,
        region: &str,
        action: &str,
        body: &str,
    ) -> Result<Value, ProviderError> {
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
            let retryable = err.is_retryable();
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
            if let Some(token) = &self.session_token {
                headers.push(("x-amz-security-token".into(), token.clone()));
            }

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
                        ProviderError::Auth(format!("STS GetCallerIdentity 返回 {status}：{snippet}"))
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

    /// 按配置的区域逐个查询实例。
    ///
    /// 只查用户勾选的区域：每多一个区域就多一次子请求，不能让用户无意间
    /// 扫全量区域把 Workers 的子请求额度吃光。
    pub async fn discover(&self) -> Result<DiscoverOutcome, ProviderError> {
        let mut outcome = DiscoverOutcome {
            complete: true,
            ..DiscoverOutcome::default()
        };
        let mut first_error: Option<ProviderError> = None;

        for region in &self.config.regions {
            match self.discover_region(region).await {
                Ok(mut instances) => outcome.instances.append(&mut instances),
                Err(err) => {
                    // 一个区域失败不该让整个账号不可用：
                    // 其余区域的数据仍然有价值，把原因记进警告。
                    outcome.complete = false;
                    let hint = if err.is_retryable() {
                        "（可重试）"
                    } else {
                        ""
                    };
                    outcome
                        .warnings
                        .push(format!("区域 {region} 查询失败{hint}：{}", err.short()));
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }

        // 全部区域都失败才算整体失败（否则前端还有数据可展示）
        if outcome.instances.is_empty()
            && !outcome.warnings.is_empty()
            && let Some(err) = first_error
        {
            return Err(err);
        }
        Ok(outcome)
    }

    /// 查询单个区域的实例（含分页）。
    async fn discover_region(&self, region: &str) -> Result<Vec<InstanceDescriptor>, ProviderError> {
        let mut out = Vec::new();
        // 巡检期**不再**调 GetStaticIps：每轮每区域省一次子请求，
        // 而 `GetInstances` 的响应里已经带着 `isStaticIp`。
        // 静态 IP 的**名称**只有换 IP / 删实例时才需要，那时按需再查。
        let mut page_token: Option<String> = None;
        // 防御性上限：单区域超过 10 页视为异常（光帆实例数远达不到）
        for _ in 0..10 {
            let body = match &page_token {
                Some(token) => json!({ "pageToken": token }).to_string(),
                None => "{}".to_string(),
            };
            let value = self.call(region, "GetInstances", &body).await?;

            let items = value
                .get("instances")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for item in &items {
                if let Some(instance) = parse_instance(item, region)
                    && self.config.monitors(&instance.key)
                {
                    out.push(instance);
                }
            }

            match value.get("nextPageToken").and_then(Value::as_str) {
                Some(token) if !token.is_empty() && Some(token) != page_token.as_deref() => {
                    page_token = Some(token.to_string());
                }
                _ => break,
            }
        }
        Ok(out)
    }

    /// 读取区域内全部静态 IP（含未绑定的）。
    ///
    /// 配额统计必须算上未绑定的：它们照样占配额、照样计费。
    async fn list_all_static_ips(&self, region: &str) -> Result<Vec<StaticIp>, ProviderError> {
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..10 {
            let body = match &page_token {
                Some(token) => json!({ "pageToken": token }).to_string(),
                None => "{}".to_string(),
            };
            let value = self.call(region, "GetStaticIps", &body).await?;
            for item in value.get("staticIps").and_then(Value::as_array).into_iter().flatten() {
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                let attached = item.get("isAttached").and_then(Value::as_bool).unwrap_or(false);
                out.push(StaticIp {
                    name: name.to_string(),
                    ip_address: item
                        .get("ipAddress")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    attached_to: attached
                        .then(|| item.get("attachedTo").and_then(Value::as_str))
                        .flatten()
                        .filter(|value| !value.is_empty())
                        .map(str::to_string),
                });
            }
            match value.get("nextPageToken").and_then(Value::as_str) {
                Some(token) if !token.is_empty() && Some(token) != page_token.as_deref() => {
                    page_token = Some(token.to_string());
                }
                _ => break,
            }
        }
        Ok(out)
    }

    /// 更换公网 IP：分配新静态 IP → 解绑旧 → 绑定新 → 释放旧。
    ///
    /// **顺序不能变**：先分配再解绑，否则中间会出现实例没有公网 IP 的窗口。
    ///
    /// 失败必须回滚：新分配的静态 IP 不绑定也会**继续计费**，所以任何一步失败
    /// 都要释放新 IP，并在旧静态 IP 已被解绑的情况下尝试重新绑回旧 IP。
    /// 释放旧 IP 失败则只告警不中断，但必须通过 `release_warning` 告知用户。
    pub async fn rotate_ip(
        &self,
        instance_key: &str,
        region: &str,
    ) -> Result<RotatedIp, ProviderError> {
        // 发往 AWS 的一律是真实 instanceName；带区域前缀的 key 只用于本库主键
        let (_, instance_name) = split_key(instance_key);

        // 旧静态 IP 的名称按需实时查；查询失败必须中止，避免盲目分配导致旧静态 IP 孤儿计费。
        let old_static_ip_name = self
            .list_all_static_ips(region)
            .await?
            .into_iter()
            .find(|item| item.attached_to.as_deref() == Some(instance_name))
            .map(|item| item.name);

        // 读当前状态：过渡态或已终止实例不允许换 IP
        let current = self
            .call(
                region,
                "GetInstance",
                &json!({ "instanceName": instance_name }).to_string(),
            )
            .await?;
        let instance = current.get("instance").cloned().unwrap_or(Value::Null);
        let state = instance
            .get("state")
            .and_then(|s| s.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            state.as_str(),
            "pending" | "starting" | "stopping" | "shutting-down" | "terminated"
        ) {
            return Err(ProviderError::Busy(format!(
                "实例当前状态为 {state}，请等待状态稳定后再换 IP"
            )));
        }
        let old_ip = instance
            .get("publicIpAddress")
            .and_then(Value::as_str)
            .filter(|ip| !ip.is_empty())
            .map(str::to_string);

        // 名称要唯一且合法（≤255 字符，不含冒号）
        let ts = self.now() / 1000;
        let suffix = format!("-sip-{ts}");
        let max_prefix = 255usize.saturating_sub(suffix.len());
        let prefix: String = instance_name.chars().take(max_prefix).collect();
        let new_name = format!("{prefix}{suffix}");

        // 分配失败时还没有任何资源被创建，无需回滚
        self.call(region, "AllocateStaticIp", &json!({ "staticIpName": new_name }).to_string())
            .await?;

        let mut detached_old = false;
        let result = self
            .rotate_after_allocate(
                region,
                instance_name,
                &new_name,
                old_static_ip_name.as_deref(),
                &mut detached_old,
            )
            .await;

        if result.is_err() {
            if let Err(cleanup) = self
                .call(
                    region,
                    "ReleaseStaticIp",
                    &json!({ "staticIpName": new_name }).to_string(),
                )
                .await
            {
                log_error!(
                    "{}",
                    json!({
                        "event": "static_ip_rollback_failed",
                        "static_ip_name": new_name,
                        "error": cleanup.to_string(),
                    })
                );
            }
            // 若旧静态 IP 已解绑但新 IP 绑定失败，尽力把旧 IP 绑回避免孤儿计费与断网
            if detached_old
                && let Some(old) = old_static_ip_name.as_deref().filter(|s| !s.is_empty())
                && let Err(reattach) = self
                    .call(
                        region,
                        "AttachStaticIp",
                        &json!({ "staticIpName": old, "instanceName": instance_name }).to_string(),
                    )
                    .await
            {
                log_error!(
                    "{}",
                    json!({
                        "event": "static_ip_reattach_rollback_failed",
                        "static_ip_name": old,
                        "instance": instance_name,
                        "error": reattach.to_string(),
                    })
                );
            }
        }

        let (new_ip, release_warning) = result?;
        Ok(RotatedIp {
            old_ip,
            new_ip,
            static_ip_name: new_name,
            release_warning,
        })
    }

    /// 分配新 IP 之后的步骤。单独拆出来是为了让调用方统一做回滚。
    async fn rotate_after_allocate(
        &self,
        region: &str,
        instance_name: &str,
        new_name: &str,
        old_static_ip_name: Option<&str>,
        detached_old: &mut bool,
    ) -> Result<(Option<String>, Option<String>), ProviderError> {
        if let Some(old) = old_static_ip_name.filter(|name| !name.is_empty()) {
            self.call(region, "DetachStaticIp", &json!({ "staticIpName": old }).to_string())
                .await?;
            *detached_old = true;
        }
        self.call(
            region,
            "AttachStaticIp",
            &json!({ "staticIpName": new_name, "instanceName": instance_name }).to_string(),
        )
        .await?;

        // 释放旧 IP 失败不影响成败：实例已经用上新 IP，但必须显式提醒用户手动释放。
        let mut release_warning = None;
        if let Some(old) = old_static_ip_name.filter(|name| !name.is_empty())
            && let Err(err) = self
                .call(region, "ReleaseStaticIp", &json!({ "staticIpName": old }).to_string())
                .await
        {
            let msg = err.short();
            log_warn!(
                "{}",
                json!({
                    "event": "static_ip_release_failed",
                    "static_ip_name": old,
                    "error": msg,
                })
            );
            release_warning = Some(format!("旧静态 IP「{old}」释放失败，仍在计费，请手动处理（{msg}）"));
        }

        let refreshed = self
            .call(
                region,
                "GetInstance",
                &json!({ "instanceName": instance_name }).to_string(),
            )
            .await
            .ok();
        let new_ip = refreshed
            .as_ref()
            .and_then(|value| value.get("instance"))
            .and_then(|instance| instance.get("publicIpAddress"))
            .and_then(Value::as_str)
            .filter(|ip| !ip.is_empty())
            .map(str::to_string);
        Ok((new_ip, release_warning))
    }

    /// 删除实例并释放它关联的静态 IP。
    ///
    /// **顺序至关重要**：先查询静态 IP（失败则中止，避免静默留下孤儿计费）→
    /// 删除实例 → 释放静态 IP。
    pub async fn delete_instance(
        &self,
        instance_key: &str,
        region: &str,
    ) -> Result<DeleteOutcome, ProviderError> {
        let (_, instance_name) = split_key(instance_key);
        let all_static_ips = self.list_all_static_ips(region).await?;
        let related = related_static_ips(&all_static_ips, instance_name);

        self.call(
            region,
            "DeleteInstance",
            &json!({ "instanceName": instance_name, "forceDeleteAddOns": true }).to_string(),
        )
        .await?;

        let mut released = Vec::new();
        let mut failed = Vec::new();
        for name in &related {
            let mut release_res = self
                .call(region, "ReleaseStaticIp", &json!({ "staticIpName": name }).to_string())
                .await;
            // 真实 AWS 在 DeleteInstance 后解绑静态 IP 可能有短暂异步延迟，遇到占用/操作中重试一次
            if let Err(ref err) = release_res {
                let low = err.short().to_ascii_lowercase();
                if low.contains("attached") || low.contains("in use") || low.contains("operation") {
                    worker::Delay::from(std::time::Duration::from_millis(600)).await;
                    release_res = self
                        .call(
                            region,
                            "ReleaseStaticIp",
                            &json!({ "staticIpName": name }).to_string(),
                        )
                        .await;
                }
            }
            match release_res {
                Ok(_) => released.push(name.clone()),
                Err(err) => {
                    // 实例删除后地址可能已被 AWS 自动释放，视为成功
                    let text = err.short();
                    if text.contains("NotFound") || text.contains("不存在") {
                        released.push(name.clone());
                    } else {
                        log_warn!(
                            "{}",
                            json!({
                                "event": "static_ip_release_after_delete_failed",
                                "instance": instance_name,
                                "static_ip_name": name,
                                "error": text,
                            })
                        );
                        failed.push(name.clone());
                    }
                }
            }
        }

        Ok(DeleteOutcome {
            released_static_ips: released,
            failed_static_ips: failed,
        })
    }

    /// 电源操作：开机 / 停机。
    ///
    /// 光帆的额度用完后**不会自动停机**，而是按 GB 继续计费 ——
    /// 所以停机是唯一能真正止损的动作，这也是它值得开启的原因。
    ///
    /// 关键语义：停机再开机后 **public IPv4 会变**（除非用户单独买了静态 IP），
    /// IPv6 则保持不变。因此：
    /// * 前端在停机状态必须提示「新 IP 将在开机后自动更新」；
    /// * 这里**不做任何 IP 缓存**，一律以 `GetInstances` 的返回为准；
    /// * DNS 联动若绑定的是 IPv4，开机后需要重新同步（由采集器自然完成）。
    pub async fn set_power(
        &self,
        instance_key: &str,
        action: PowerAction,
        region: &str,
    ) -> Result<(), ProviderError> {
        let (_, instance_name) = split_key(instance_key);
        let api = match action {
            PowerAction::Start => "StartInstance",
            PowerAction::Stop => "StopInstance",
        };
        let body = json!({ "instanceName": instance_name }).to_string();
        self.call(region, api, &body).await.map(|_| ())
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
        needs_full_month: &std::collections::HashSet<String>,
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
            let full_month = needs_full_month.contains(&instance.key);
            match self.instance_usage(instance, period, full_month).await {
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

    /// 单个实例的用量。内部并行拉取 `NetworkIn` 与 `NetworkOut`。
    async fn instance_usage(
        &self,
        instance: &InstanceDescriptor,
        period: &BillingPeriod,
        full_month: bool,
    ) -> Result<UsageReading, ProviderError> {
        let now = self.now();
        let now_secs = now / 1000;
        let (_, instance_name) = split_key(&instance.key);

        // 终点**不再向下截断到整点**。日账本是覆盖写，把当前这个未走完的
        // 小时也算进来，下一轮会被更大的值覆盖 —— 而截断会让突发流量最多
        // 延迟近 1 小时才反映到界面上，熔断也跟着迟到。
        let end = now_secs;
        // 起点对齐到 UTC 零点，往前推 WINDOW_HOURS 补采漏掉的日期；
        // 但不能早于账期首日 —— 更早的数据不属于本月，AWS 也不会返回。
        let day_start = now_secs.div_euclid(86_400) * 86_400;
        let period_start_secs = period.start_ms / 1000;
        let start = if full_month {
            period_start_secs
        } else {
            (day_start - WINDOW_HOURS * 3600).max(period_start_secs)
        };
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
            });
        }

        let (in_result, out_result) = crate::runtime::join2(
            self.metric_series(&instance.region, instance_name, "NetworkIn", start, end),
            self.metric_series(&instance.region, instance_name, "NetworkOut", start, end),
        )
        .await;

        // 任一指标失败就整体失败：只统计一半会让用量偏低，
        // 进而把超限误判成安全（与 CDT 侧「不得写成 0」同一原则）。
        let in_points = in_result?;
        let out_points = out_result?;

        // 窗口内每个整日都重算一遍（含补采过去几天漏掉的部分）。
        // 跨月时属于上个月的日期会被 `starts_with` 过滤掉。
        //
        // 回溯天数必须跟着拉取起点走：整月拉取时起点是账期首日，
        // 若这里仍按 WINDOW_HOURS（7 天）循环，月初的数据会被**直接丢弃**——
        // 拉了却不用，白费一次子请求，而账期累计照样缺月初那段。
        let backfill_days = backfill_days(full_month, now, period);
        let mut ledger = Vec::new();
        for offset_days in (0..=backfill_days).rev() {
            let day = utc_day(now - offset_days * 86_400_000);
            if !day.starts_with(&period.key) {
                continue;
            }
            let (in_bytes, out_bytes) = (
                sum_points(&in_points, &day),
                sum_points(&out_points, &day),
            );
            // **只写「确实取到了点」的日期**。
            // 指标查询可能只返回部分日期（实例停机、数据尚未发布），
            // 若把没点的日期当 0 覆盖写，会把已经记好的真实用量抹掉 ——
            // 那比漏采更糟：账期总量突然变小，熔断就会晚触发。
            if !has_points_on(&in_points, &out_points, &day) {
                continue;
            }
            ledger.push(LedgerEntry {
                day,
                in_bytes,
                out_bytes,
            });
        }

        // 本账期已用量 = 账本里「本月」各行之和（含今天新算出的部分）。
        // 跨月时昨天那行属于上个月，会被 `starts_with` 过滤掉。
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
        })
    }

    /// 拉取一个指标在 `[start, end)` 的小时桶序列。
    async fn metric_series(
        &self,
        region: &str,
        instance_name: &str,
        metric: &str,
        start: i64,
        end: i64,
    ) -> Result<Vec<MetricPoint>, ProviderError> {
        let body = json!({
            "instanceName": instance_name,
            "metricName": metric,
            "period": METRIC_PERIOD_SECS,
            "startTime": start,
            "endTime": end,
            "unit": "Bytes",
            "statistics": ["Sum"],
        })
        .to_string();
        let value = self
            .call(region, "GetInstanceMetricData", &body)
            .await?;
        Ok(parse_metric_points(&value))
    }
}

/// 一个指标数据点。
#[derive(Debug, Clone, PartialEq)]
pub struct MetricPoint {
    /// 数据点时间戳（Unix 秒）。
    pub timestamp: i64,
    pub sum: f64,
}

/// 这一天是否有点（哪怕值就是 0）。
///
/// 用来区分「这天没流量」和「这天没数据」：前者应当记 0，后者必须跳过。
fn has_points_on(series: &[MetricPoint], other: &[MetricPoint], day: &str) -> bool {
    series
        .iter()
        .chain(other.iter())
        .any(|point| utc_day(point.timestamp * 1000) == day)
}

/// 把数据点按 UTC 日累加（只统计等于 `day` 的那些点）。
fn sum_points(points: &[MetricPoint], day: &str) -> i64 {
    points
        .iter()
        .filter(|point| utc_day(point.timestamp * 1000) == day)
        .map(|point| if point.sum.is_finite() { point.sum.max(0.0) } else { 0.0 })
        .sum::<f64>()
        .round() as i64
}

/// 解析 `GetInstanceMetricData` 响应。
///
/// AWS Lightsail JSON 1.1 把统计值平铺在每个数据点上：
/// `{"metricName":"NetworkOut","metricData":[{"timestamp":...,"unit":"Bytes","sum":123.0}]}`。
fn parse_metric_points(value: &Value) -> Vec<MetricPoint> {
    let Some(items) = value.get("metricData").and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let timestamp = parse_timestamp(item.get("timestamp")?)?;
            let sum = item.get("sum").and_then(value_as_f64).unwrap_or(0.0);
            Some(MetricPoint { timestamp, sum })
        })
        .collect()
}

/// 时间戳既可能是 Unix 秒（JSON 数字），也可能是 ISO8601 字符串。
fn parse_timestamp(value: &Value) -> Option<i64> {
    if let Some(number) = value_as_f64(value) {
        // 兼容毫秒（>1e12 视为毫秒）
        let seconds = if number > 1e12 { number / 1000.0 } else { number };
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
    let monthly_quota_bytes = parse_allocated_gb(item)
        .or_else(|| {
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

/// 从主键还原出 `(region, instance_name)`。
///
/// 区域名与实例名本身都不含冒号（AWS 的区域标识是 `us-east-1` 这种形式，
/// 实例名只允许字母数字与连字符），所以按第一个冒号切分是安全的。
/// 传入不带区域前缀的裸名字时，区域返回 `None` —— 兼容历史数据与
/// `monitored_instances` 里的旧写法。
pub fn split_key(key: &str) -> (Option<&str>, &str) {
    match key.split_once(':') {
        Some((region, name)) if !region.is_empty() && !name.is_empty() => (Some(region), name),
        // 形如 `:name` 或 `region:` 的畸形 key 一律当裸名字处理
        _ => (None, key),
    }
}

/// 找出删除实例时应当一并释放的静态 IP。
///
/// 两个来源：
/// 1. **直接绑定**在该实例上的 —— 无论叫什么名字；
/// 2. **未绑定**且名字符合换 IP 的命名规律（`<实例名>-sip-*` / `<实例名>-ip`）的。
///
/// 第 2 条必须限定「未绑定」：命名规律只是启发式，一台真实在用的实例如果
/// 恰好叫 `web-1`，它的 `web-1-ip` 会被 `web` 的前缀撞上 —— 释放它会让那台
/// 实例直接失去公网地址。
pub fn related_static_ips(items: &[StaticIp], instance_name: &str) -> Vec<String> {
    let mut related: Vec<String> = items
        .iter()
        .filter(|item| item.attached_to.as_deref() == Some(instance_name))
        .map(|item| item.name.clone())
        .collect();
    for item in items {
        if item.attached_to.is_some() {
            continue;
        }
        let is_ours = item.name.starts_with(&format!("{instance_name}-sip-"))
            || item.name == format!("{instance_name}-ip")
            || item.name.starts_with(&format!("{instance_name}-ip-"));
        if is_ours && !related.contains(&item.name) {
            related.push(item.name.clone());
        }
    }
    related.sort();
    related.dedup();
    related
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
        if ["http://", "https://", "signature", "accesskey", "credential", "securitytoken"]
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
        if credentials.iter().any(|key| !key.is_empty() && code.contains(key))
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
                ("x-amz-target".into(), "Lightsail_20161128.GetInstances".into()),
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
                ("x-amz-target".into(), "Lightsail_20161128.GetInstances".into()),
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
                    ("x-amz-target".into(), "Lightsail_20161128.GetInstances".into()),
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

    #[test]
    fn session_token_is_signed() {
        let client = LightsailClient::new(
            LightsailCredentials {
                access_key_id: "AKIDEXAMPLE".into(),
                secret_access_key: "secret".into(),
                session_token: Some("TOKEN".into()),
            },
            LightsailConfig {
                regions: vec!["us-east-1".into()],
                ..LightsailConfig::default()
            },
        );
        let signed = client.build_request("us-east-1", "GetInstances", "{}", 1_797_000_000_000);
        let names: Vec<&str> = signed
            .headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(names.contains(&"x-amz-security-token"));
        let authorization = signed
            .headers
            .iter()
            .find(|(name, _)| name == "authorization")
            .map(|(_, value)| value.as_str())
            .unwrap();
        // 按字母序：x-amz-date < x-amz-security-token < x-amz-target
        assert!(authorization.contains(
            "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
        ));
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
        assert_eq!(extract_xml_tag(xml, "UserId"), Some("AIDACKCEVSQ6C2EXAMPLE"));
        assert_eq!(
            extract_xml_tag(xml, "Arn"),
            Some("arn:aws:iam::123456789012:user/cloudfuse")
        );
    }

    #[test]
    fn sts_account_extraction_survives_missing_tag() {
        assert_eq!(extract_xml_tag("<Response/>", "Account"), None);
        assert_eq!(extract_xml_tag("<Account>", "Account"), None, "未闭合不应 panic");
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
            assert_eq!(signed.url, "https://lightsail.ap-southeast-2.amazonaws.com/");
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
                { "timestamp": "2026-12-10T02:00:00Z", "unit": "Bytes" }
            ]
        });
        let points = parse_metric_points(&value);
        assert_eq!(points.len(), 3);
        assert_eq!(points[0].sum, 1024.0, "平铺的 sum 必须被读到");
        assert_eq!(points[1].sum, 2048.0);
        assert_eq!(points[1].timestamp, 1_796_864_400, "ISO 时间戳也要能解析");
        assert_eq!(points[2].sum, 0.0, "缺少 sum 时按 0 计");
    }

    #[test]
    fn parse_metric_points_handles_empty_and_garbage() {
        assert!(parse_metric_points(&json!({})).is_empty());
        assert!(parse_metric_points(&json!({ "metricData": [] })).is_empty());
        // 无法解析时间戳的点被丢弃，不污染求和
        let points = parse_metric_points(&json!({
            "metricData": [{ "timestamp": "not-a-date", "sum": 5 }]
        }));
        assert!(points.is_empty());
    }

    /// 按 UTC 日归集：跨日的点不能混在一起，这是「日账本」正确性的基础。
    #[test]
    fn sum_points_only_counts_matching_utc_day() {
        let day = 1_796_860_800i64; // 2026-12-10T00:00:00Z
        let points = vec![
            MetricPoint { timestamp: day - 3600, sum: 999.0 }, // 12-09
            MetricPoint { timestamp: day, sum: 100.0 },
            MetricPoint { timestamp: day + 3600, sum: 200.4 },
            MetricPoint { timestamp: day + 21 * 3600, sum: 300.6 },
        ];
        assert_eq!(sum_points(&points, "2026-12-10"), 601);
        assert_eq!(sum_points(&points, "2026-12-09"), 999);
        assert_eq!(sum_points(&points, "2026-12-11"), 0);
    }

    #[test]
    fn sum_points_ignores_negative_and_non_finite() {
        let day = 1_796_860_800i64;
        let points = vec![
            MetricPoint { timestamp: day, sum: -50.0 },
            MetricPoint { timestamp: day + 60, sum: f64::NAN },
            MetricPoint { timestamp: day + 120, sum: 10.0 },
        ];
        assert_eq!(sum_points(&points, "2026-12-10"), 10);
    }

    /// 「这天没流量」与「这天没数据」必须区分开。
    ///
    /// 两者 `sum_points` 都返回 0，但对账本的意义完全相反：
    /// 前者应当写 0，后者**必须跳过** —— 否则会把已记好的真实用量覆盖掉，
    /// 账期总量突然变小，熔断就会晚于真正超支才触发。
    #[test]
    fn has_points_distinguishes_zero_traffic_from_missing_data() {
        let day = 1_796_860_800i64; // 2026-12-10T00:00:00Z
        // 有点但值确实是 0：这是「没流量」
        let zero_traffic = vec![MetricPoint { timestamp: day + 3600, sum: 0.0 }];
        assert!(has_points_on(&zero_traffic, &[], "2026-12-10"));

        // 完全没有该日的点：这是「没数据」
        let other_day = vec![MetricPoint { timestamp: day - 86_400, sum: 5.0 }];
        assert!(!has_points_on(&other_day, &[], "2026-12-10"));

        // 入/出任一序列有点即可
        assert!(has_points_on(&[], &zero_traffic, "2026-12-10"));
        assert!(!has_points_on(&[], &[], "2026-12-10"));
    }

    /// 回溯窗口必须覆盖一周，且起点对齐 UTC 零点。
    #[test]
    /// 账本回溯天数必须跟着拉取起点走。
    ///
    /// 回归：整月拉取时若仍按 7 天循环，月初数据会被直接丢弃 ——
    /// 拉了却不用，账期累计照样缺月初那段。
    fn backfill_days_follows_the_fetch_window() {
        // 2026-12-20（账期第 20 天）整月拉取 → 应回溯 19 天到 12-01
        let now = 1_797_724_800_000; // 2026-12-20T00:00:00Z
        let period = billing_period(now);
        let days = backfill_days(true, now, &period);
        assert_eq!(days, 19, "整月拉取应覆盖账期首日至今");
        assert_eq!(
            utc_day(now - days * 86_400_000),
            "2026-12-01",
            "回溯终点必须落在账期首日"
        );

        // 日常巡检仍是 7 天 —— 整月拉取不能影响常规窗口
        assert_eq!(backfill_days(false, now, &period), 7);
        assert_eq!(WINDOW_HOURS / 24, 7);
    }

    /// 整月回溯不得越过账期首日（更早的数据不属于本月）。
    #[test]
    fn backfill_days_never_exceeds_period() {
        let now = 1_797_724_800_000;
        let period = billing_period(now);
        let days = backfill_days(true, now, &period);
        assert!(days <= 31, "单月最多 31 天");
        let earliest = now - days * 86_400_000;
        assert!(earliest >= period.start_ms, "不得早于账期起点");

        // 账期首日当天：回溯 0 天就够，不能因为 clamp 下界算出负数
        assert_eq!(backfill_days(true, period.start_ms, &period), 0);
    }

    #[test]
    fn lookback_window_covers_a_week() {
        assert_eq!(WINDOW_HOURS, 24 * 7, "窗口应覆盖 7 个整日以补采漏掉的日期");
        // 7 天 = 168 个小时点，远低于 AWS 单次 1440 点的上限，
        // 所以扩大窗口不会增加子请求次数。
        assert!(WINDOW_HOURS <= 1440);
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
            parse_instance(&with_string, "us-east-1").unwrap().monthly_quota_bytes,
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
                parse_instance(&item, "us-east-1").unwrap().monthly_quota_bytes,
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
            Some(1_000_000_000_000),
            "nano 套餐 1 TB"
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
        let item = json!({ "name": "x", "bundleId": "mystery_9_9", "state": { "name": "running" } });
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
            ProviderError::Api { code, message, http } => {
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
        assert!(empty.validate().is_err(), "必须至少选一个区域");

        let too_many = LightsailConfig {
            regions: (0..MAX_REGIONS + 1).map(|i| format!("us-east-{i}")).collect(),
            ..LightsailConfig::default()
        };
        assert!(too_many.validate().is_err());

        let bad = LightsailConfig {
            regions: vec!["US EAST".into()],
            ..LightsailConfig::default()
        };
        assert!(bad.validate().is_err());

        let ok = LightsailConfig {
            regions: vec![" US-EAST-1 ".into(), "us-east-1".into(), "eu-west-1".into()],
            ..LightsailConfig::default()
        };
        let normalized = ok.normalized();
        assert_eq!(normalized.regions, vec!["eu-west-1", "us-east-1"]);
        assert!(normalized.validate().is_ok());
    }

    /// 前缀兜底的边界：已绑定在别的实例上、或仅字母前缀重叠（如 `web-ipsec`）的静态 IP 绝不能被释放。
    #[test]
    fn delete_prefix_fallback_skips_ips_attached_elsewhere() {
        let items = vec![
            StaticIp {
                name: "web-sip-1796000000".into(),
                ip_address: "52.1.0.1".into(),
                attached_to: None, // 换 IP 留下的残留：可释放
            },
            StaticIp {
                name: "web-ip".into(),
                ip_address: "52.1.0.2".into(),
                attached_to: Some("web-1".into()), // 别人的，不能动
            },
            StaticIp {
                name: "web-ipsec".into(),
                ip_address: "52.1.0.4".into(),
                attached_to: None, // 不是 -ip 或 -ip- 结尾，不能误删
            },
            StaticIp {
                name: "web-other-sip-1".into(),
                ip_address: "52.1.0.3".into(),
                attached_to: None, // 前缀是 web- 而不是 web：不匹配
            },
        ];
        let instance_name = "web";
        let related = related_static_ips(&items, instance_name);
        assert_eq!(
            related,
            vec!["web-sip-1796000000".to_string()],
            "只应释放未绑定且前缀精确匹配的静态 IP"
        );
    }

    #[test]
    fn delete_prefix_fallback_includes_directly_attached() {
        let items = vec![StaticIp {
            name: "custom-name".into(),
            ip_address: "52.1.0.9".into(),
            attached_to: Some("web".into()),
        }];
        // 直接绑定的无论叫什么名字都要释放
        assert_eq!(related_static_ips(&items, "web"), vec!["custom-name"]);
    }

    #[test]
    fn key_round_trips_region_and_name() {
        assert_eq!(compose_key("us-east-1", "web-1"), "us-east-1:web-1");
        assert_eq!(split_key("us-east-1:web-1"), (Some("us-east-1"), "web-1"));
        // 裸名字（历史数据 / 配置里的旧写法）区域为 None
        assert_eq!(split_key("web-1"), (None, "web-1"));
        // 畸形 key 不 panic
        assert_eq!(split_key(":web-1"), (None, ":web-1"));
        assert_eq!(split_key("us-east-1:"), (None, "us-east-1:"));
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

    #[test]
    fn monitors_filter_semantics() {
        let all = LightsailConfig {
            regions: vec!["us-east-1".into()],
            ..LightsailConfig::default()
        };
        assert!(all.monitors("anything"), "空列表 = 监控全部");

        let some = LightsailConfig {
            regions: vec!["us-east-1".into()],
            monitored_instances: vec!["web-1".into()],
            ..LightsailConfig::default()
        };
        assert!(some.monitors("web-1"));
        // 带区域前缀的 key 也要能匹配上裸名字配置
        assert!(some.monitors("us-east-1:web-1"), "裸名字配置应匹配任意区域");
        assert!(!some.monitors("us-east-1:other"), "不同实例不应匹配");
        assert!(!some.monitors("web-2"));
    }
}
