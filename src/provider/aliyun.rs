//! # 阿里云 RPC 客户端（纯 Rust，无 SDK）
//!
//! Workers 里不能链接任何 C/C++ 系统调用型 SDK，因此这里直接实现阿里云
//! **RPC 风格 API 的 V1 签名**，并用 `worker::Fetch` 发起 HTTPS 请求。
//!
//! ## 签名算法（RPC V1）
//!
//! ```text
//! 1. 所有参数（含公共参数、不含 Signature）按参数名做字典序排序
//! 2. 拼成 key1=value1&key2=value2 …（key / value 均做 RFC3986 百分号编码）
//! 3. StringToSign = "GET" + "&" + percentEncode("/") + "&" + percentEncode(规范化查询串)
//! 4. Signature   = Base64(HMAC-SHA1(Secret + "&", StringToSign))
//! ```
//!
//! `tests::signature_matches_official_example` 用阿里云官方文档的
//! `testid` / `testsecret` 样例做断言，锁定编码细节（空格 `%20`、`*` → `%2A`、
//! `~` 不编码、十六进制大写）。
//!
//! ## 覆盖的接口
//!
//! | 用途 | 域名 | Version | Action |
//! |---|---|---|---|
//! | CDT 流量 | `cdt.aliyuncs.com` | 2021-08-13 | `ListCdtInternetTraffic` |
//! | ECS 查询/控制 | `ecs.aliyuncs.com` | 2014-05-26 | `DescribeInstances` / `StartInstance` / `StopInstance` |
//! | 账户余额 | `business.aliyuncs.com` | 2017-12-14 | `QueryAccountBalance` |
//! | 身份 | `sts.*.aliyuncs.com` | 2015-04-01 | `GetCallerIdentity` |
//!
//! ## 配额粒度为「账号级共享」
//!
//! CDT 的免费额度按地域分两池：中国内地 20 GB/月，其余（含中国香港）200 GB/月。
//! 每个阿里云账号配置绑定一个地域，本 Provider 按该地域只产出所属流量池
//! （`domestic` 或 `overseas`）的配额主体，避免把无关流量池一并显示到当前卡片上。

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Sha1;
use worker::{Delay, Headers, Method, Request, RequestInit};

use super::{
    BillingPeriod, InstanceDescriptor, InstanceStatus, PowerAction, ProviderError, QuotaScope,
    UsageReading,
};
use crate::crypto::random_hex;

type HmacSha1 = Hmac<Sha1>;

// ===========================================================================
// 常量
// ===========================================================================

/// 中国内地地域的 CDT 免费额度（GB）。
pub const DOMESTIC_QUOTA_GB: f64 = 20.0;
/// 非中国内地（含中国香港）的 CDT 免费额度（GB）。
pub const OVERSEAS_QUOTA_GB: f64 = 200.0;

/// 判断地域是否属于中国内地流量池（`cn-hongkong` 归入非中国内地 200 GB 池）。
pub fn is_domestic_region(region_id: &str) -> bool {
    let region = region_id.trim().to_ascii_lowercase();
    region.starts_with("cn-") && region != "cn-hongkong"
}

/// 返回地域对应的 CDT 配额主体名（`domestic` / `overseas`）。
pub fn pool_for_region(region_id: &str) -> &'static str {
    if is_domestic_region(region_id) {
        "domestic"
    } else {
        "overseas"
    }
}

/// 阿里云常用地域列表（与 CDT-Monitor 对齐）。
pub const KNOWN_REGIONS: &[(&str, &str)] = &[
    ("cn-hongkong", "中国香港 (cn-hongkong)"),
    ("ap-southeast-1", "新加坡 (ap-southeast-1)"),
    ("ap-northeast-1", "日本 · 东京 (ap-northeast-1)"),
    ("ap-northeast-2", "韩国 · 首尔 (ap-northeast-2)"),
    ("us-west-1", "美国 · 硅谷 (us-west-1)"),
    ("us-east-1", "美国 · 弗吉尼亚 (us-east-1)"),
    ("cn-hangzhou", "华东 1 · 杭州 (cn-hangzhou)"),
    ("cn-shanghai", "华东 2 · 上海 (cn-shanghai)"),
    ("cn-qingdao", "华北 1 · 青岛 (cn-qingdao)"),
    ("cn-beijing", "华北 2 · 北京 (cn-beijing)"),
    ("cn-zhangjiakou", "华北 3 · 张家口 (cn-zhangjiakou)"),
    ("cn-huhehaote", "华北 5 · 呼和浩特 (cn-huhehaote)"),
    ("cn-wulanchabu", "华北 6 · 乌兰察布 (cn-wulanchabu)"),
    ("cn-shenzhen", "华南 1 · 深圳 (cn-shenzhen)"),
    ("cn-heyuan", "华南 2 · 河源 (cn-heyuan)"),
    ("cn-guangzhou", "华南 3 · 广州 (cn-guangzhou)"),
    ("cn-chengdu", "西南 1 · 成都 (cn-chengdu)"),
];

const MAX_ATTEMPTS: usize = 3;
const REQUEST_TIMEOUT_MS: u64 = 4_000;

// ===========================================================================
// 配置与凭据
// ===========================================================================

/// 账号站点：中国站 / 国际站。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteType {
    China,
    Intl,
}

/// 停机模式：节省停机（不收计算资源费）/ 普通停机（保留资源继续计费）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum StopMode {
    StopCharging,
    KeepCharging,
}

impl StopMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            StopMode::StopCharging => "StopCharging",
            StopMode::KeepCharging => "KeepCharging",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "KeepCharging" => StopMode::KeepCharging,
            _ => StopMode::StopCharging,
        }
    }
}

/// 阿里云账号的非敏感配置（`accounts.provider_config`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AliyunConfig {
    pub site: SiteType,
    /// 实例所属地域。CDT 是全局接口，但 ECS 查询需要地域。
    pub region_id: String,
    /// 绑定的实例 ID。留空表示只做流量监控、不管理实例。
    pub instance_id: String,
}

impl Default for AliyunConfig {
    fn default() -> Self {
        Self {
            site: SiteType::China,
            region_id: "cn-hongkong".to_string(),
            instance_id: String::new(),
        }
    }
}

impl AliyunConfig {
    /// 归一化：地域统一小写，实例 ID 去空白。
    pub fn normalized(&self) -> Self {
        Self {
            site: self.site,
            region_id: self.region_id.trim().to_ascii_lowercase(),
            instance_id: self.instance_id.trim().to_string(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let normalized = self.normalized();
        if normalized.region_id.is_empty() {
            return Err("请填写地域 ID（例如 cn-hongkong）".into());
        }
        if !normalized
            .region_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("地域 ID 只能包含字母、数字和连字符".into());
        }
        if !normalized.instance_id.is_empty()
            && !normalized
                .instance_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("实例 ID 格式不合法".into());
        }
        Ok(())
    }
}

/// 解密后的阿里云凭据。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliyunCredentials {
    pub access_key_id: String,
    pub access_key_secret: String,
}

// ===========================================================================
// 端点
// ===========================================================================

/// 三种服务端点。
#[derive(Debug, Clone)]
pub struct Endpoints {
    pub cdt: String,
    pub ecs: String,
    pub bss: String,
    pub sts: String,
}

impl Endpoints {
    /// CDT / BSS / STS 使用全局或站点级端点；ECS 使用实例所属地域的端点。
    pub fn for_region(site: SiteType, region_id: &str) -> Self {
        match site {
            SiteType::China => Self {
                cdt: "https://cdt.aliyuncs.com".to_string(),
                ecs: "https://ecs.aliyuncs.com".to_string(),
                bss: "https://business.aliyuncs.com".to_string(),
                sts: "https://sts.cn-hangzhou.aliyuncs.com".to_string(),
            },
            SiteType::Intl => Self {
                cdt: "https://cdt.aliyuncs.com".to_string(),
                ecs: format!(
                    "https://ecs.{}.aliyuncs.com",
                    region_id.trim().to_ascii_lowercase()
                ),
                bss: "https://business.ap-southeast-1.aliyuncs.com".to_string(),
                sts: "https://sts.ap-southeast-1.aliyuncs.com".to_string(),
            },
        }
    }

    fn host_of(endpoint: &str) -> String {
        url::Url::parse(endpoint)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default()
    }
}

// ===========================================================================
// 签名
// ===========================================================================

/// RFC3986 百分号编码（阿里云要求的变体）。
///
/// 保留字符集只含 `A-Z a-z 0-9 - _ . ~`；其余全部编码为大写十六进制。
/// 空格编码为 `%20`（不是 `+`），`*` 编码为 `%2A`。
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            other => {
                out.push('%');
                out.push_str(&format!("{other:02X}"));
            }
        }
    }
    out
}

/// 规范化查询串（键按字典序，键值均已编码）。
pub fn canonicalized_query(params: &BTreeMap<String, String>) -> String {
    params
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// 待签名字符串。
pub fn string_to_sign(method: &str, canonical_query: &str) -> String {
    format!(
        "{}&{}&{}",
        method,
        percent_encode("/"),
        percent_encode(canonical_query)
    )
}

/// 用 `HMAC-SHA1(secret + "&")` 计算签名并 Base64 编码。
pub fn sign(secret: &str, string_to_sign: &str) -> String {
    let key = format!("{secret}&");
    let mut mac =
        <HmacSha1 as KeyInit>::new_from_slice(key.as_bytes()).expect("HMAC-SHA1 接受任意长度密钥");
    mac.update(string_to_sign.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

/// Unix 毫秒 → 阿里云要求的 UTC ISO8601（`2025-01-01T00:00:00Z`）。
pub fn iso8601_utc(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(|| {
            chrono::DateTime::<chrono::Utc>::from_timestamp_millis(0).expect("epoch")
        })
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

// ===========================================================================
// 账期：北京时间自然月
// ===========================================================================

/// CDT 的累计用量按**北京时间**（UTC+8）自然月切换账期。
pub fn billing_period(at_ms: i64) -> BillingPeriod {
    const OFFSET_MS: i64 = 8 * 60 * 60 * 1000;
    let local = at_ms + OFFSET_MS;
    let days_since_epoch = local.div_euclid(86_400_000);
    // 由「本地日期」反推当月 1 日的本地 00:00，再换回 UTC。
    let (year, month, _) = civil_from_days(days_since_epoch);
    let start_local = days_from_civil(year, month, 1) * 86_400_000;
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let end_local = days_from_civil(next_year, next_month, 1) * 86_400_000;
    BillingPeriod {
        key: format!("{year:04}-{month:02}"),
        start_ms: start_local - OFFSET_MS,
        end_ms: end_local - OFFSET_MS,
        label: format!("{year} 年 {month} 月（北京时间）"),
    }
}

/// Howard Hinnant 的 civil_from_days 算法（1970-01-01 起的天数 → 年月日）。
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

/// 公历日期 → 1970-01-01 起的天数。
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year } as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

// ===========================================================================
// 客户端
// ===========================================================================

/// 一个阿里云账号的调用客户端（Secret 已解密，仅存活于本次执行）。
#[derive(Clone)]
pub struct AliyunClient {
    access_key_id: String,
    access_key_secret: String,
    config: AliyunConfig,
    endpoints: Endpoints,
}

impl std::fmt::Debug for AliyunClient {
    /// 永不输出 Secret。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AliyunClient")
            .field("access_key_id", &self.access_key_id)
            .field("site", &self.config.site)
            .field("region_id", &self.config.region_id)
            .finish_non_exhaustive()
    }
}

impl AliyunClient {
    pub fn new(credentials: AliyunCredentials, config: AliyunConfig) -> Self {
        let config = config.normalized();
        let endpoints = Endpoints::for_region(config.site, &config.region_id);
        Self {
            access_key_id: credentials.access_key_id,
            access_key_secret: credentials.access_key_secret,
            config,
            endpoints,
        }
    }

    // -----------------------------------------------------------------------
    // 底层 RPC
    // -----------------------------------------------------------------------

    /// 发起一次 RPC GET 请求（含最多 2 次退避重试）。
    async fn call(
        &self,
        endpoint: &str,
        version: &str,
        action: &str,
        extra: Vec<(&str, String)>,
    ) -> Result<Value, ProviderError> {
        self.call_parsed(endpoint, version, action, extra, |_, value| Ok(value))
            .await
    }

    async fn call_parsed<T>(
        &self,
        endpoint: &str,
        version: &str,
        action: &str,
        extra: Vec<(&str, String)>,
        parse: impl Fn(u16, Value) -> Result<T, ProviderError>,
    ) -> Result<T, ProviderError> {
        let mut last_error: Option<ProviderError> = None;

        for attempt in 0..MAX_ATTEMPTS {
            match self
                .call_once(endpoint, version, action, &extra)
                .await
                .and_then(|(status, value)| parse(status, value))
            {
                Ok(value) => return Ok(value),
                Err(err) => {
                    let retryable = err.is_retryable();
                    last_error = Some(sanitize_error(
                        err,
                        &[&self.access_key_id, &self.access_key_secret],
                    ));
                    if !retryable || attempt + 1 >= MAX_ATTEMPTS {
                        break;
                    }
                    // 200ms -> 600ms。重试会重新生成时间戳与签名。
                    Delay::from(Duration::from_millis(200 * 3u64.pow(attempt as u32))).await;
                }
            }
        }

        let error = last_error.unwrap_or(ProviderError::Network("未知调用失败".into()));
        log_error!(
            "{}",
            serde_json::json!({
                "event": "provider_call_failed",
                "provider": "aliyun_cdt",
                "action": action,
                "host": Endpoints::host_of(endpoint),
                "error": error.short(),
            })
        );
        Err(error)
    }

    /// 单次 RPC 调用（签名 + fetch + 解析）。
    async fn call_once(
        &self,
        endpoint: &str,
        version: &str,
        action: &str,
        extra: &[(&str, String)],
    ) -> Result<(u16, Value), ProviderError> {
        let mut params: BTreeMap<String, String> = BTreeMap::new();
        params.insert("AccessKeyId".to_string(), self.access_key_id.clone());
        params.insert("Action".to_string(), action.to_string());
        params.insert("Format".to_string(), "JSON".to_string());
        params.insert("SignatureMethod".to_string(), "HMAC-SHA1".to_string());
        params.insert(
            "SignatureNonce".to_string(),
            random_hex(16).map_err(ProviderError::from)?,
        );
        params.insert("SignatureVersion".to_string(), "1.0".to_string());
        params.insert("Timestamp".to_string(), iso8601_utc(crate::models::now_ms()));
        params.insert("Version".to_string(), version.to_string());
        for (key, value) in extra {
            params.insert((*key).to_string(), value.clone());
        }

        let canonical = canonicalized_query(&params);
        let to_sign = string_to_sign("GET", &canonical);
        let signature = sign(&self.access_key_secret, &to_sign);

        let url = format!("{endpoint}/?{canonical}&Signature={}", percent_encode(&signature));

        let headers = Headers::new();
        headers
            .set("Accept", "application/json")
            .map_err(|e| ProviderError::Network(format!("设置请求头失败：{e}")))?;
        headers
            .set("User-Agent", "cloudfuse/0.1 (+workers-rs)")
            .map_err(|e| ProviderError::Network(format!("设置请求头失败：{e}")))?;
        headers
            .set("x-acs-action", action)
            .map_err(|e| ProviderError::Network(format!("设置请求头失败：{e}")))?;

        let mut init = RequestInit::new();
        init.with_method(Method::Get).with_headers(headers);
        let request = Request::new_with_init(&url, &init)
            .map_err(|e| ProviderError::Network(format!("构造请求失败：{e}")))?;

        let (status, body) = crate::runtime::fetch_text(request, REQUEST_TIMEOUT_MS)
            .await
            .map_err(map_network_error)?;

        Ok((status, parse_rpc_response(status, &body, action)?))
    }

    // -----------------------------------------------------------------------
    // 身份
    // -----------------------------------------------------------------------

    /// 使用主账号 ID 识别身份：RAM 用户与 AccessKey 轮换都不会改变它。
    pub async fn caller_account_id(&self) -> Result<String, ProviderError> {
        let value = self
            .call(&self.endpoints.sts, "2015-04-01", "GetCallerIdentity", vec![])
            .await?;
        value
            .get("AccountId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_owned)
            .ok_or_else(|| ProviderError::Parse("STS 未返回有效的 AccountId".into()))
    }

    // -----------------------------------------------------------------------
    // 实例
    // -----------------------------------------------------------------------

    /// 按实例 ID 精确查询一台实例。
    ///
    /// 一个阿里云账号在此项目中固定绑定一台 ECS，用 `InstanceIds` 精确查询
    /// 比列出整个地域更省调用、返回字段也更全。
    pub async fn describe_instance(
        &self,
        instance_id: &str,
    ) -> Result<Option<InstanceDescriptor>, ProviderError> {
        let instance_id = instance_id.trim();
        if instance_id.is_empty() {
            return Ok(None);
        }
        // 阿里云要求 `InstanceIds` 是 JSON 数组字符串，形如 `["i-xxx"]`
        let ids = serde_json::to_string(&[instance_id])
            .map_err(|e| ProviderError::Parse(format!("实例 ID 序列化失败：{e}")))?;

        let value = self
            .call(
                &self.endpoints.ecs,
                "2014-05-26",
                "DescribeInstances",
                vec![
                    ("RegionId", self.config.region_id.clone()),
                    ("InstanceIds", ids),
                    // 仅在请求此扩展属性时返回网卡 Ipv6Sets
                    ("AdditionalAttributes.1", "NETWORK_PRIMARY_ENI_IP".into()),
                ],
            )
            .await?;

        let instances = value
            .get("Instances")
            .and_then(|instances| instances.get("Instance"))
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ProviderError::Parse(format!(
                    "DescribeInstances 缺少有效的 Instances.Instance 数组（RequestId {}）",
                    value.get("RequestId").and_then(Value::as_str).unwrap_or("-")
                ))
            })?;

        let Some(item) = instances
            .iter()
            .find(|item| item.get("InstanceId").and_then(Value::as_str) == Some(instance_id))
        else {
            // 只有确认为「结构正确的空数组」才能当作实例已释放的证据
            return if instances.is_empty() {
                Ok(None)
            } else {
                Err(ProviderError::Parse(
                    "DescribeInstances 按 ID 查询返回了不匹配的实例列表".into(),
                ))
            };
        };
        Ok(Some(parse_instance(item, &self.config.region_id)))
    }

    /// 从弹性网卡列表补取 IPv6。失败由调用方降级（IPv6 只用于展示）。
    async fn describe_network_ipv6(&self, instance_id: &str) -> Result<Option<String>, ProviderError> {
        let mut next_token = String::new();
        loop {
            let mut params = vec![
                ("RegionId", self.config.region_id.clone()),
                ("InstanceId", instance_id.to_string()),
                ("MaxResults", "100".to_string()),
            ];
            if !next_token.is_empty() {
                params.push(("NextToken", next_token.clone()));
            }
            let value = self
                .call(&self.endpoints.ecs, "2014-05-26", "DescribeNetworkInterfaces", params)
                .await?;
            let interfaces = value
                .get("NetworkInterfaceSets")
                .and_then(|sets| sets.get("NetworkInterfaceSet"))
                .ok_or_else(|| {
                    ProviderError::Parse(
                        "DescribeNetworkInterfaces 缺少 NetworkInterfaceSets".into(),
                    )
                })?;
            let mut interfaces = object_list(Some(interfaces));
            interfaces.retain(|nic| {
                nic.get("InstanceId")
                    .and_then(Value::as_str)
                    .is_none_or(|id| id == instance_id)
            });
            if let Some(ipv6) = first_interface_ipv6(interfaces) {
                return Ok(Some(ipv6));
            }
            let token = value.get("NextToken").and_then(Value::as_str).unwrap_or("");
            if token.is_empty() {
                return Ok(None);
            }
            if token == next_token {
                return Err(ProviderError::Parse(
                    "DescribeNetworkInterfaces 返回重复的分页凭证".into(),
                ));
            }
            next_token = token.to_string();
        }
    }

    /// 电源操作（仅 `Capabilities::instance_power` 为真的厂商支持）。
    ///
    /// 调用方已由能力闸门保证支持；这里仍然在内部断言一次，避免将来
    /// 误把 AWS 客户端接进来时静默发出启停指令。
    /// `stop_mode` 只在停机时生效。按量付费 / 抢占式实例必须传 `StoppedMode`
    /// （包年包月会忽略该参数）；**节省停机与普通停机在计费上是真金白银的差别**，
    /// 因此绝不能在这里写死，必须透传用户的选择。
    pub async fn set_power(
        &self,
        instance_id: &str,
        action: PowerAction,
        stop_mode: StopMode,
    ) -> Result<(), ProviderError> {
        let (api, extra) = match action {
            PowerAction::Start => (
                "StartInstance",
                vec![
                    ("InstanceId", instance_id.to_string()),
                    ("RegionId", self.config.region_id.clone()),
                ],
            ),
            PowerAction::Stop => (
                "StopInstance",
                vec![
                    ("InstanceId", instance_id.to_string()),
                    ("RegionId", self.config.region_id.clone()),
                    ("StoppedMode", stop_mode.as_str().to_string()),
                    ("ForceStop", "false".to_string()),
                ],
            ),
        };
        self.call(&self.endpoints.ecs, "2014-05-26", api, extra)
            .await
            .map(|_| ())
    }

    // -----------------------------------------------------------------------
    // 流量
    // -----------------------------------------------------------------------

    /// 查询当月 CDT 公网流量（国内 / 海外分开汇总）。
    ///
    /// 空明细会重试；重试耗尽后返回错误，**绝不把「尚未返回的计量数据」
    /// 当作零流量覆盖已有快照**。
    pub async fn query_cdt_traffic(&self) -> Result<CdtTraffic, ProviderError> {
        self.call_parsed(
            &self.endpoints.cdt,
            "2021-08-13",
            "ListCdtInternetTraffic",
            // 该全局接口要求 RegionId，与官方示例一致
            vec![("RegionId", "cn-hongkong".into())],
            |status, value| {
                CdtTraffic::parse(&value, self.config.site).ok_or_else(|| ProviderError::Api {
                    code: "InvalidTrafficDetails".into(),
                    message: "ListCdtInternetTraffic 连续 3 次未取得有效流量明细".into(),
                    http: status,
                })
            },
        )
        .await
    }

    // -----------------------------------------------------------------------
    // 余额
    // -----------------------------------------------------------------------

    /// 查询账户可用余额。
    pub async fn read_balance(&self) -> Result<super::Balance, ProviderError> {
        let value = self
            .call(&self.endpoints.bss, "2017-12-14", "QueryAccountBalance", vec![])
            .await?;

        let data = value.get("Data").cloned().unwrap_or(Value::Null);
        // 金额统一以字符串返回（避免浮点精度问题），两种形态都接受。
        let amount_of = |key: &str| -> Option<f64> {
            data.get(key)
                .and_then(|v| {
                    v.as_str()
                        .map(|s| s.trim().to_string())
                        .or_else(|| v.as_f64().map(|f| f.to_string()))
                })
                .and_then(|s| s.parse::<f64>().ok())
        };

        let Some(amount) = amount_of("AvailableAmount") else {
            return Err(ProviderError::Parse(
                "QueryAccountBalance 响应缺少 Data.AvailableAmount".into(),
            ));
        };
        Ok(super::Balance {
            amount,
            currency: data
                .get("Currency")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_uppercase()),
            cash: amount_of("AvailableCashAmount"),
            credit: amount_of("CreditAmount"),
        })
    }

    // -----------------------------------------------------------------------
    // Provider 契约实现
    // -----------------------------------------------------------------------

    /// 实例发现：账号只绑定一台 ECS，未配置实例 ID 时返回空列表。
    pub async fn discover(&self) -> Result<Vec<InstanceDescriptor>, ProviderError> {
        let instance_id = self.config.instance_id.trim();
        if instance_id.is_empty() {
            return Ok(Vec::new());
        }
        let Some(mut instance) = self.describe_instance(instance_id).await? else {
            return Ok(Vec::new());
        };
        if instance.public_ipv6.is_none() {
            // IPv6 只用于展示：单独限时补查，失败不影响主流程。
            match crate::runtime::timeout(3_000, self.describe_network_ipv6(instance_id)).await {
                Ok(Ok(address)) => instance.public_ipv6 = address,
                Ok(Err(err)) => log_warn!(
                    "{}",
                    serde_json::json!({
                        "event": "ipv6_lookup_failed",
                        "provider": "aliyun_cdt",
                        "error": err.short(),
                    })
                ),
                Err(_) => {}
            }
        }
        Ok(vec![instance])
    }

    /// 用量：按当前配置地域产出所属 CDT 流量池的配额主体（内地 20 GB 或非内地 200 GB）。
    ///
    /// 附带单位合理性检查：流量不该小到「有明细却不足 1 KiB」。
    /// 那种情况几乎只可能是上游改了单位，必须报出来而不是静默算错。
    pub async fn read_usage(
        &self,
        period: &BillingPeriod,
    ) -> Result<Vec<UsageReading>, ProviderError> {
        let traffic = self.query_cdt_traffic().await?;
        self.unit_warning(&traffic);
        Ok(usage_readings(&traffic, period, &self.config.region_id))
    }

    /// 检查流量量级是否合理；不合理时记一条告警日志（不阻断采集）。
    fn unit_warning(&self, traffic: &CdtTraffic) {
        let total = traffic.total_bytes();
        if (1..MIN_PLAUSIBLE_TRAFFIC_BYTES).contains(&total) {
            log_error!(
                "{}",
                serde_json::json!({
                    "event": "cdt_unit_suspicious",
                    "provider": "aliyun_cdt",
                    "total_bytes": total,
                    "hint": "CDT 流量合计小到不可能是字节量级，疑似上游改用 GB 返回",
                })
            );
        }
    }
}

/// 把 CDT 流量转成两个配额主体的读数。
///
/// 流量合计低于此值时告警。
///
/// 单位已由官方口径确认是 Byte（见 [`CdtTraffic`]），这里只是兜底：
/// 万一接口哪天改成返回 GB，按字节解释会低估 1024³ 倍、熔断永不触发，
/// 而真实账号只要跑过流量就不会低到 1 KiB 以下，因此这个下限能把它抓出来。
pub const MIN_PLAUSIBLE_TRAFFIC_BYTES: i64 = 1024;

/// 按当前配置地域把 CDT 流量转成对应配额主体的读数。
///
/// 额度是常数，因此 `quota_bytes` 总是已知；`in_bytes` 恒为 0
/// （CDT 只计公网**出**流量，`usage_split_in_out` 为 false）。
pub fn usage_readings(
    traffic: &CdtTraffic,
    period: &BillingPeriod,
    region_id: &str,
) -> Vec<UsageReading> {
    // 全项目统一用云厂商账单的十进制口径（1 GB = 10^9 字节）。
    // 混用 GiB 会让「20 GB 额度」变成 21.47 GB，阈值提前 ~7% 触发。
    let gb = 1_000_000_000.0;
    let (subject, out_bytes, quota_gb) = if is_domestic_region(region_id) {
        ("domestic", traffic.domestic_bytes.max(0), DOMESTIC_QUOTA_GB)
    } else {
        ("overseas", traffic.overseas_bytes.max(0), OVERSEAS_QUOTA_GB)
    };
    vec![UsageReading {
        scope: QuotaScope::Account,
        subject: subject.to_string(),
        period: period.key.clone(),
        in_bytes: 0,
        out_bytes,
        quota_bytes: Some((quota_gb * gb) as i64),
        ledger: None,
        hourly: None,
    }]
}

/// CDT 流量汇总（字节）。
///
/// `Traffic` 的单位是 **Byte**，不是 GB。依据：阿里云 CDT 计费项 Code 统一以
/// `_Bytes` 结尾（`ECS_Out_Bytes` / `Eip_Out_Bytes` / `CDTIR_Out_Bytes`），
/// 底层计量与接口返回同一口径；实际响应数值也是字节量级（整 GiB 倍数）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CdtTraffic {
    /// 中国内地地域累计流量。
    pub domestic_bytes: i64,
    /// 非中国内地（中国香港及海外）累计流量。
    pub overseas_bytes: i64,
}

impl CdtTraffic {
    pub fn total_bytes(&self) -> i64 {
        self.domestic_bytes.saturating_add(self.overseas_bytes)
    }

    /// 解析 `ListCdtInternetTraffic` 的响应。
    ///
    /// `TrafficDetails` 既可能是数组，也可能是 `{"Item": [...]}`；
    /// 部分响应把数据包在 `Data` 里。地域字段缺失的条目按站点归入对应池
    /// （国内站算内地、国际站算海外），这是接口偶发缺字段时的兜底。
    pub fn parse(value: &Value, site: SiteType) -> Option<Self> {
        let mut out = CdtTraffic::default();
        let items = value
            .get("TrafficDetails")
            .and_then(traffic_items)
            .or_else(|| {
                value
                    .get("Data")
                    .and_then(|data| data.get("TrafficDetails"))
                    .and_then(traffic_items)
            })?;

        for item in items {
            let region = item
                .get("BusinessRegionId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let traffic = item
                .get("Traffic")
                .and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_f64().map(|f| f as i64))
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                })
                .unwrap_or(0)
                .max(0);

            let is_domestic = if region.is_empty() {
                site == SiteType::China
            } else {
                is_domestic_region(&region)
            };
            if is_domestic {
                out.domestic_bytes = out.domestic_bytes.saturating_add(traffic);
            } else {
                out.overseas_bytes = out.overseas_bytes.saturating_add(traffic);
            }
        }
        Some(out)
    }
}

// ===========================================================================
// 解析辅助
// ===========================================================================

fn traffic_items(value: &Value) -> Option<&[Value]> {
    match value.get("Item").unwrap_or(value) {
        Value::Array(items) if !items.is_empty() => Some(items),
        item @ Value::Object(_) if value.get("Item").is_some() => Some(std::slice::from_ref(item)),
        _ => None,
    }
}

fn object_list(value: Option<&Value>) -> Vec<&Value> {
    match value {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => Vec::new(),
    }
}

/// 从上到下取出第一个非空地址。
///
/// 阿里云同一字段在不同返回里形态不同（字符串 / 数组 / 带 `IpAddress`
/// 包装的对象），逐层递归比假定某一层是数组更稳。
fn first_address(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => {
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Array(items) => items.iter().find_map(|item| first_address(Some(item))),
        Value::Object(map) => ["IpAddress", "Ipv6Address", "Address"]
            .iter()
            .find_map(|key| first_address(map.get(*key))),
        _ => None,
    }
}

fn first_network_ipv6(item: &Value) -> Option<String> {
    let interfaces = [
        item.get("NetworkInterfaces")
            .map(|value| value.get("NetworkInterface").unwrap_or(value)),
        item.get("NetworkInterface"),
    ]
    .into_iter()
    .flat_map(object_list)
    .collect();
    first_interface_ipv6(interfaces)
}

fn first_interface_ipv6(mut interfaces: Vec<&Value>) -> Option<String> {
    // 优先主网卡；IPv6 只分配给辅助网卡时仍能显示。
    interfaces.sort_by_key(|nic| nic.get("Type").and_then(Value::as_str) != Some("Primary"));
    interfaces.into_iter().find_map(first_ipv6_sets)
}

fn first_ipv6_sets(nic: &Value) -> Option<String> {
    let sets = nic
        .get("Ipv6Sets")
        .and_then(|v| v.get("Ipv6Set"))
        .or_else(|| nic.get("Ipv6Sets"));
    let mut entries = object_list(sets);
    entries.sort_by_key(|entry| entry.get("Primary").and_then(Value::as_bool) != Some(true));
    entries
        .into_iter()
        .find_map(|entry| first_address(entry.get("Ipv6Address")))
        .or_else(|| first_address(nic.get("Ipv6Address")))
}

/// 解析单个 ECS 实例对象。
fn parse_instance(item: &Value, fallback_region: &str) -> InstanceDescriptor {
    let string_of = |key: &str| -> Option<String> {
        item.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let public_ip = first_address(item.get("EipAddress"))
        .or_else(|| first_address(item.get("PublicIpAddress")));
    let private_ip = first_address(item.get("InnerIpAddress")).or_else(|| {
        item.get("VpcAttributes")
            .and_then(|vpc| first_address(vpc.get("PrivateIpAddress")))
    });
    let public_ipv6 = first_address(item.get("Ipv6Address"))
        .or_else(|| first_address(item.get("Ipv6Addresses")))
        .or_else(|| first_network_ipv6(item));

    let spot_strategy = string_of("SpotStrategy");
    let spot = spot_strategy
        .as_deref()
        .map(|s| !s.eq_ignore_ascii_case("NoSpot"))
        .unwrap_or(false)
        || item.get("Spot").and_then(|v| v.as_bool()).unwrap_or(false);

    let region = string_of("RegionId").unwrap_or_else(|| fallback_region.to_string());
    InstanceDescriptor {
        key: string_of("InstanceId").unwrap_or_default(),
        name: string_of("InstanceName").unwrap_or_default(),
        region,
        zone: string_of("ZoneId").unwrap_or_default(),
        bundle_id: string_of("InstanceType"),
        // 阿里云配额是账号级：实例上没有月度额度
        monthly_quota_bytes: None,
        status: parse_status(item.get("Status").and_then(Value::as_str).unwrap_or("")),
        public_ip,
        public_ipv6,
        private_ip,
        spot,
        // 阿里云 CDT 不使用光帆静态 IP 生命周期，此处固定 false。
        static_ip: false,
    }
}

/// 阿里云 ECS 状态 → Provider 中立状态。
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

/// 解析 RPC 响应：非 2xx 或含 `Code` 的对象视为错误。
fn parse_rpc_response(
    status: u16,
    body: &str,
    action: &str,
) -> Result<Value, ProviderError> {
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

    let value: Value = serde_json::from_str(trimmed).map_err(|e| ProviderError::Parse(format!("{action} 响应不是 JSON：{e}")))?;

    // 阿里云错误响应：{ "Code": "...", "Message": "...", "RequestId": "..." }
    // BSS 等接口成功时也会返回 "Code": "200" / "OK" / "Success"，不可误判为错误。
    let is_error = !(200..300).contains(&status) || is_error_payload(&value);
    if is_error {
        let code = value
            .get("Code")
            .and_then(Value::as_str)
            .unwrap_or("UnknownError")
            .to_string();
        let message = value
            .get("Message")
            .or_else(|| value.get("ErrorMessage"))
            .and_then(Value::as_str)
            .or_else(|| value.get("Recommend").and_then(Value::as_str))
            .unwrap_or("阿里云未返回错误说明")
            .to_string();
        return Err(ProviderError::Api {
            code,
            message,
            http: status,
        });
    }
    Ok(value)
}

/// 判断 RPC 响应体是否为业务错误。
///
/// 个别接口（例如 BSS `QueryAccountBalance`）成功时也会带 `"Code": "200"`，
/// 只把非成功语义且含错误描述（或明确异常 Code）的对象判为错误。
fn is_error_payload(value: &Value) -> bool {
    let Some(code_str) = value.get("Code").and_then(Value::as_str) else {
        return false;
    };
    if matches!(code_str, "200" | "OK" | "Success" | "success") {
        return false;
    }
    value.get("Message").is_some()
        || value.get("ErrorMessage").is_some()
        || value.get("Recommend").is_some()
        || !code_str.is_empty()
}

/// 把网络层错误归一到有限几种可读文本，避免把 URL / 凭据带进日志。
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

/// 上游错误可能回显签名 URL、AK 或 Secret，日志与界面不能直接信任。
fn sanitize_error(mut error: ProviderError, credentials: &[&str]) -> ProviderError {
    fn clean(value: &mut String, credentials: &[&str]) {
        let lower = value.to_ascii_lowercase();
        if ["http://", "https://", "signature", "accesskey", "securitytoken"]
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

    /// 阿里云官方文档的分组签名示例（ECS DescribeRegions）。
    /// AccessKeyId=testid / AccessKeySecret=testsecret / GET / Version=2014-05-26
    #[test]
    fn signature_matches_official_example() {
        let mut params = BTreeMap::new();
        params.insert("AccessKeyId".to_string(), "testid".to_string());
        params.insert("Action".to_string(), "DescribeRegions".to_string());
        params.insert("Format".to_string(), "XML".to_string());
        params.insert("SignatureMethod".to_string(), "HMAC-SHA1".to_string());
        params.insert(
            "SignatureNonce".to_string(),
            "3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf".to_string(),
        );
        params.insert("SignatureVersion".to_string(), "1.0".to_string());
        params.insert("Timestamp".to_string(), "2016-02-23T12:46:24Z".to_string());
        params.insert("Version".to_string(), "2014-05-26".to_string());

        let canonical = canonicalized_query(&params);
        assert_eq!(
            canonical,
            "AccessKeyId=testid&Action=DescribeRegions&Format=XML&SignatureMethod=HMAC-SHA1&SignatureNonce=3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf&SignatureVersion=1.0&Timestamp=2016-02-23T12%3A46%3A24Z&Version=2014-05-26"
        );

        let to_sign = string_to_sign("GET", &canonical);
        let signature = sign("testsecret", &to_sign);
        assert_eq!(signature, "OLeaidS1JvxuMvnyHOwuJ+uX5qY=");
    }

    #[test]
    fn percent_encoding_rules() {
        assert_eq!(percent_encode("a b"), "a%20b");
        assert_eq!(percent_encode("a*b"), "a%2Ab");
        assert_eq!(percent_encode("a~b"), "a~b");
        assert_eq!(percent_encode("a+b"), "a%2Bb");
        assert_eq!(percent_encode("/"), "%2F");
        assert_eq!(percent_encode("中文"), "%E4%B8%AD%E6%96%87");
        assert_eq!(percent_encode("A-Z_a.z"), "A-Z_a.z");
    }

    #[test]
    fn iso_time_format() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_735_689_600_000), "2025-01-01T00:00:00Z");
    }

    // -----------------------------------------------------------------------
    // 账期：北京时间自然月
    // -----------------------------------------------------------------------

    #[test]
    fn billing_period_uses_beijing_month_boundaries() {
        // 2026-12-31T16:00:00Z == 2027-01-01T00:00:00+08:00 → 已经进入 1 月账期
        let boundary = 1_798_732_800_000;
        let period = billing_period(boundary);
        assert_eq!(period.key, "2027-01");
        assert_eq!(period.start_ms, boundary);
        assert!(period.contains(boundary));
        assert!(!period.contains(boundary - 1));

        // 边界前 1 毫秒（北京时间 2026-12-31T23:59:59.999）仍属 12 月
        let previous = billing_period(boundary - 1);
        assert_eq!(previous.key, "2026-12");
        assert_eq!(previous.end_ms, boundary);
    }

    #[test]
    fn billing_period_covers_whole_month() {
        // 2026-12-15T00:00:00Z
        let period = billing_period(1_797_427_200_000);
        assert_eq!(period.key, "2026-12");
        assert_eq!(period.end_ms - period.start_ms, 31 * 86_400_000);
        assert!(period.label.contains("北京时间"));
    }

    #[test]
    fn civil_day_helpers_roundtrip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2026, 12, 10), 20_797);
        assert_eq!(civil_from_days(20_797), (2026, 12, 10));
        // 闰年 2 月 29 日
        assert_eq!(days_from_civil(2024, 2, 29), days_from_civil(2024, 3, 1) - 1);
    }

    // -----------------------------------------------------------------------
    // CDT 流量解析
    // -----------------------------------------------------------------------

    #[test]
    fn cdt_parse_real_response() {
        let value = serde_json::json!({
            "RequestId": "x",
            "TrafficDetails": [
                { "BusinessRegionId": "cn-hangzhou", "Traffic": 1073741824i64 },
                { "BusinessRegionId": "cn-beijing", "Traffic": 2147483648i64 },
                { "BusinessRegionId": "cn-hongkong", "Traffic": 4294967296i64 },
                { "BusinessRegionId": "ap-southeast-1", "Traffic": 1073741824i64 }
            ]
        });
        let traffic = CdtTraffic::parse(&value, SiteType::China).unwrap();
        assert_eq!(traffic.domestic_bytes, 3 * 1073741824, "内地合计 3 GiB");
        assert_eq!(traffic.overseas_bytes, 5 * 1073741824, "非内地合计 5 GiB");
        assert_eq!(traffic.total_bytes(), 8 * 1073741824);
    }

    /// `Traffic` 单位是 Byte 不是 GB：把 20 GiB 写成 20 会让熔断永不触发。
    #[test]
    fn cdt_traffic_unit_is_bytes() {
        let value = serde_json::json!({
            "TrafficDetails": [
                { "BusinessRegionId": "cn-hongkong", "Traffic": 21_474_836_480i64 }
            ]
        });
        let traffic = CdtTraffic::parse(&value, SiteType::China).unwrap();
        assert_eq!(traffic.overseas_bytes, 20 * 1024 * 1024 * 1024);
        assert_eq!(traffic.domestic_bytes, 0);
    }

    #[test]
    fn cdt_parse_item_and_data_wrappers() {
        let item_wrapped = serde_json::json!({
            "TrafficDetails": { "Item": [{ "BusinessRegionId": "cn-shanghai", "Traffic": 1024 }] }
        });
        assert_eq!(
            CdtTraffic::parse(&item_wrapped, SiteType::China).unwrap().domestic_bytes,
            1024
        );

        let data_wrapped = serde_json::json!({
            "Data": { "TrafficDetails": [{ "BusinessRegionId": "cn-hongkong", "Traffic": 2048 }] }
        });
        assert_eq!(
            CdtTraffic::parse(&data_wrapped, SiteType::China).unwrap().overseas_bytes,
            2048
        );
    }

    #[test]
    fn cdt_parse_traffic_as_string_and_missing_region() {
        let value = serde_json::json!({
            "TrafficDetails": [
                { "BusinessRegionId": "cn-hangzhou", "Traffic": "1024" },
                { "Traffic": 42 }
            ]
        });
        let cn = CdtTraffic::parse(&value, SiteType::China).unwrap();
        assert_eq!(cn.domestic_bytes, 1024 + 42);

        let intl = CdtTraffic::parse(&value, SiteType::Intl).unwrap();
        assert_eq!(intl.domestic_bytes, 1024);
        assert_eq!(intl.overseas_bytes, 42);
    }

    #[test]
    fn cdt_parse_rejects_empty_details() {
        let value = serde_json::json!({ "TrafficDetails": [] });
        assert!(CdtTraffic::parse(&value, SiteType::China).is_none());
    }

    /// 按配置地域只产出所属流量池的读数：内地地域返回 20 GB 池，香港/海外返回 200 GB 池。
    #[test]
    fn usage_readings_match_configured_region_pool() {
        let period = billing_period(1_797_292_800_000);
        let traffic = CdtTraffic {
            domestic_bytes: 1024,
            overseas_bytes: 2048,
        };

        let domestic_readings = usage_readings(&traffic, &period, "cn-hangzhou");
        assert_eq!(domestic_readings.len(), 1);
        let domestic = &domestic_readings[0];
        assert_eq!(domestic.scope, QuotaScope::Account);
        assert_eq!(domestic.subject, "domestic");
        assert_eq!(domestic.out_bytes, 1024);
        assert_eq!(domestic.in_bytes, 0);
        assert_eq!(
            domestic.quota_bytes,
            Some(20 * 1_000_000_000),
            "额度必须用十进制 GB（与账单一致）"
        );
        assert_eq!(domestic.period, period.key);

        for region in ["cn-hongkong", "ap-southeast-1"] {
            let overseas_readings = usage_readings(&traffic, &period, region);
            assert_eq!(overseas_readings.len(), 1);
            let overseas = &overseas_readings[0];
            assert_eq!(overseas.scope, QuotaScope::Account);
            assert_eq!(overseas.subject, "overseas");
            assert_eq!(overseas.out_bytes, 2048);
            assert_eq!(overseas.in_bytes, 0);
            assert_eq!(overseas.quota_bytes, Some(200 * 1_000_000_000));
        }
    }

    // -----------------------------------------------------------------------
    // 实例解析
    // -----------------------------------------------------------------------

    #[test]
    fn parse_instance_extracts_addresses_and_spot_flag() {
        let item = serde_json::json!({
            "InstanceId": "i-abc123",
            "InstanceName": "web",
            "InstanceType": "ecs.t6-c1m1.large",
            "RegionId": "cn-hongkong",
            "ZoneId": "cn-hongkong-b",
            "Status": "Running",
            "EipAddress": { "IpAddress": "47.0.0.1" },
            "VpcAttributes": { "PrivateIpAddress": ["10.0.0.2"] },
            "SpotStrategy": "SpotAsPriceGo"
        });
        let instance = parse_instance(&item, "cn-hongkong");
        assert_eq!(instance.key, "i-abc123");
        assert_eq!(instance.name, "web");
        assert_eq!(instance.bundle_id.as_deref(), Some("ecs.t6-c1m1.large"));
        assert_eq!(instance.public_ip.as_deref(), Some("47.0.0.1"));
        assert_eq!(instance.private_ip.as_deref(), Some("10.0.0.2"));
        assert_eq!(instance.status, InstanceStatus::Running);
        assert!(instance.spot);
        // 阿里云没有实例级月度额度
        assert!(instance.monthly_quota_bytes.is_none());
    }

    #[test]
    fn parse_instance_reads_ipv6_from_network_interfaces() {
        let item = serde_json::json!({
            "InstanceId": "i-1",
            "Status": "Stopped",
            "NetworkInterfaces": {
                "NetworkInterface": [{
                    "Type": "Primary",
                    "Ipv6Sets": { "Ipv6Set": [{ "Ipv6Address": "2408:4000::1", "Primary": true }] }
                }]
            }
        });
        let instance = parse_instance(&item, "cn-hangzhou");
        assert_eq!(instance.public_ipv6.as_deref(), Some("2408:4000::1"));
        assert_eq!(instance.status, InstanceStatus::Stopped);
        assert!(!instance.spot, "NoSpot 缺失时不算抢占式");
    }

    #[test]
    fn parse_status_maps_known_values() {
        assert_eq!(parse_status("Running"), InstanceStatus::Running);
        assert_eq!(parse_status("Stopped"), InstanceStatus::Stopped);
        assert_eq!(parse_status("Starting"), InstanceStatus::Starting);
        assert_eq!(parse_status("Stopping"), InstanceStatus::Stopping);
        assert_eq!(
            parse_status("Weird"),
            InstanceStatus::Unknown("weird".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // 错误处理
    // -----------------------------------------------------------------------

    #[test]
    fn rpc_error_payload_is_detected_on_http_200() {
        // 阿里云偶尔用 HTTP 200 返回错误对象
        let err = parse_rpc_response(
            200,
            r#"{"Code":"InvalidAccessKeyId.NotFound","Message":"Specified access key is not found.","RequestId":"r1"}"#,
            "DescribeInstances",
        )
        .unwrap_err();
        match err {
            ProviderError::Api { code, http, .. } => {
                assert_eq!(code, "InvalidAccessKeyId.NotFound");
                assert_eq!(http, 200);
            }
            other => panic!("expected api error, got {other:?}"),
        }
    }

    #[test]
    fn empty_body_on_error_status_is_api_error() {
        let err = parse_rpc_response(503, "  ", "ListCdtInternetTraffic").unwrap_err();
        assert!(matches!(err, ProviderError::Api { http: 503, .. }));
    }

    #[test]
    fn sanitize_hides_credentials_and_urls() {
        let err = ProviderError::Api {
            code: "Forbidden".into(),
            message: "signature mismatch: https://a.b/?Signature=x".into(),
            http: 403,
        };
        let cleaned = sanitize_error(err, &["LTAI-secret"]);
        match cleaned {
            ProviderError::Api { message, .. } => {
                assert!(!message.contains("https://"));
                assert!(message.contains("已隐藏"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn sanitize_hides_credential_substring() {
        let err = ProviderError::Api {
            code: "Forbidden".into(),
            message: "bad key LTAI-secret here".into(),
            http: 403,
        };
        match sanitize_error(err, &["LTAI-secret"]) {
            ProviderError::Api { message, .. } => assert!(message.contains("已隐藏")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn network_error_mapping_is_lossy_but_safe() {
        assert_eq!(
            map_network_error(crate::runtime::TIMEOUT_MESSAGE.to_string()).short(),
            format!("网络错误：{}", crate::runtime::TIMEOUT_MESSAGE)
        );
        assert_eq!(
            map_network_error("getaddrinfo ENOTFOUND cdt.aliyuncs.com".into()).short(),
            "网络错误：DNS 解析失败"
        );
    }

    #[test]
    fn config_normalization_and_validation() {
        let config = AliyunConfig {
            site: SiteType::Intl,
            region_id: " CN-HONGKONG ".into(),
            instance_id: " i-abc ".into(),
        };
        let normalized = config.normalized();
        assert_eq!(normalized.region_id, "cn-hongkong");
        assert_eq!(normalized.instance_id, "i-abc");
        assert!(normalized.validate().is_ok());

        let invalid = AliyunConfig {
            region_id: "cn hongkong".into(),
            ..AliyunConfig::default()
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn intl_endpoints_follow_region() {
        let endpoints = Endpoints::for_region(SiteType::Intl, "ap-southeast-1");
        assert_eq!(endpoints.ecs, "https://ecs.ap-southeast-1.aliyuncs.com");
        assert_eq!(endpoints.bss, "https://business.ap-southeast-1.aliyuncs.com");
        assert_eq!(endpoints.cdt, "https://cdt.aliyuncs.com");

        let china = Endpoints::for_region(SiteType::China, "cn-hangzhou");
        assert_eq!(china.ecs, "https://ecs.aliyuncs.com");
    }
}
