//! # Cloudflare DNS 联动
//!
//! 每个配额主体（`(account_id, scope, subject)`）对应**一条** A 记录，
//! 记录状态收敛在 `dns_records` 表里。
//!
//! ## 两种语义，同一套收敛逻辑
//!
//! | Provider | 想让它「有记录」的条件 |
//! |---|---|
//! | `aliyun_cdt` | 实例运行中且有公网 IP |
//! | `aws_lightsail` | 本账期未超限（超限即摘除，因为光帆不能停机） |
//!
//! 调度器只计算一个「期望状态」（`published` / `withdrawn`），
//! 本模块负责把 Cloudflare 侧拉齐到该状态。这样两家云共用一份实现，
//! 也天然获得幂等性：重复执行同一期望状态不会产生多余调用。
//!
//! ## 安全
//!
//! * Zone ID 与 API Token 存在 `settings.cloudflare_dns`，Token 用 AES-GCM 加密。
//! * 错误信息**绝不包含响应原文**（代理/异常响应可能回显凭据），只保留
//!   HTTP 状态码与 Cloudflare 错误码。
//! * 记录固定 `proxied = false`（仅 DNS）与 `ttl = 300`。

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::{Headers, Method, Request, RequestInit, wasm_bindgen::JsValue};

/// 记录 TTL（秒）。Cloudflare 反代模式会忽略此值，因此固定走「仅 DNS」。
pub const TTL: u32 = 300;

// ===========================================================================
// 配置
// ===========================================================================

/// 跨账号共享的 Cloudflare 凭据（存 `settings.cloudflare_dns`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudflareDnsConfig {
    /// Zone ID（32 位十六进制）。
    pub zone_id: String,
    /// 子域后缀，例如 `lightsail`：主体的记录名会成为 `light.example.com`。
    ///
    /// 账号级主体（阿里云流量池）不参与 DNS 联动，因此这里只给实例级主体用。
    pub name_suffix: String,
    /// API Token 密文。
    pub token_enc: Option<String>,
}

impl CloudflareDnsConfig {
    /// 配置是否完整可用。
    pub fn configured(&self) -> bool {
        let zone = self.zone_id.trim();
        zone.len() == 32
            && zone.bytes().all(|b| b.is_ascii_hexdigit())
            && valid_domain(&self.name_suffix)
            && self.token_enc.as_deref().is_some_and(|v| !v.is_empty())
    }

    /// 下发给前端的形状（不含密文）。
    pub fn dto(&self) -> CloudflareDnsDto {
        CloudflareDnsDto {
            zone_id: self.zone_id.clone(),
            name_suffix: self.name_suffix.clone(),
            token_configured: self.token_enc.is_some(),
            configured: self.configured(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudflareDnsDto {
    pub zone_id: String,
    pub name_suffix: String,
    pub token_configured: bool,
    pub configured: bool,
}

/// 前端提交的 DNS 配置。
#[derive(Debug, Clone, Deserialize)]
pub struct CloudflareDnsInput {
    pub zone_id: String,
    pub name_suffix: String,
    /// 留空表示沿用已存 Token。
    #[serde(default)]
    pub api_token: Option<String>,
}

impl CloudflareDnsInput {
    pub fn apply(
        &self,
        previous: &CloudflareDnsConfig,
        encrypt: impl Fn(&str) -> Result<String, String>,
    ) -> Result<CloudflareDnsConfig, String> {
        let zone_id = self.zone_id.trim().to_ascii_lowercase();
        let name_suffix = self
            .name_suffix
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let supplied = self
            .api_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if zone_id.len() != 32 || !zone_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Cloudflare Zone ID 应为 32 位十六进制字符".into());
        }
        if !valid_domain(&name_suffix) {
            return Err("请填写完整域名，例如 light.example.com".into());
        }
        if supplied.is_none() && previous.token_enc.is_none() {
            return Err("请填写 Cloudflare API Token".into());
        }
        if supplied.is_some_and(|s| s.len() > 512 || s.contains(['\r', '\n'])) {
            return Err("Cloudflare API Token 格式不合法".into());
        }
        Ok(CloudflareDnsConfig {
            zone_id,
            name_suffix,
            token_enc: match supplied {
                Some(token) => Some(encrypt(token)?),
                None => previous.token_enc.clone(),
            },
        })
    }
}

/// 域名合法性：至少两段，每段字母数字与连字符。
pub fn valid_domain(name: &str) -> bool {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// 把实例名规范成合法的 DNS 标签（小写、只保留字母数字与连字符）。
pub fn instance_label_to_record(instance_key: &str) -> String {
    let mut out = String::with_capacity(instance_key.len());
    for ch in instance_key.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "instance".to_string()
    } else if trimmed.len() > 63 {
        trimmed.chars().take(63).collect()
    } else {
        trimmed
    }
}

// ===========================================================================
// 记录状态
// ===========================================================================

/// 期望状态。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesiredState {
    /// 尚未确认。
    #[default]
    Unknown,
    /// 应有 A 记录。
    Published,
    /// 记录应被摘除。
    Withdrawn,
}

impl DesiredState {
    pub fn as_str(self) -> &'static str {
        match self {
            DesiredState::Unknown => "unknown",
            DesiredState::Published => "published",
            DesiredState::Withdrawn => "withdrawn",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "published" => DesiredState::Published,
            "withdrawn" => DesiredState::Withdrawn,
            _ => DesiredState::Unknown,
        }
    }
}

/// `dns_records` 表一行（收敛状态）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DnsRecordState {
    pub zone_id: String,
    pub name: String,
    pub record_id: Option<String>,
    pub published_ip: Option<String>,
    pub desired_state: DesiredState,
    /// 创建结果未知时记录目标 IP，下轮先核实，避免重复创建。
    pub pending_ip: Option<String>,
    /// 已连续一次查询不到实例（两次才摘除，防抖）。
    pub missing_once: bool,
    pub last_error: Option<String>,
    pub updated_at: i64,
}

impl DnsRecordState {
    pub fn new(zone_id: &str, name: &str) -> Self {
        Self {
            zone_id: zone_id.to_string(),
            name: name.to_string(),
            ..Self::default()
        }
    }

    /// 当前是否已经处于期望状态（无需任何调用）。
    ///
    /// 收敛判断保留为纯函数：调度器当前用「已发布且 IP 一致」的快捷路径，
    /// 这个更完整的形式留给将来的状态机重写与单测使用。
    #[allow(dead_code)]
    pub fn converged(&self) -> bool {
        match self.desired_state {
            DesiredState::Published => self.record_id.is_some() && self.pending_ip.is_none(),
            DesiredState::Withdrawn => self.record_id.is_none(),
            DesiredState::Unknown => false,
        }
    }
}

// ===========================================================================
// Cloudflare API
// ===========================================================================

/// 一次查询到的记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub id: String,
    /// 记录存在但 TTL / 代理模式与期望不符，需要修正。
    pub needs_update: bool,
}

/// Cloudflare DNS 客户端。
pub struct CloudflareDns<'a> {
    pub zone_id: &'a str,
    pub token: &'a str,
}

impl CloudflareDns<'_> {
    async fn call(&self, method: Method, suffix: &str, body: Option<Value>) -> Result<Value, String> {
        let headers = Headers::new();
        headers
            .set("Authorization", &format!("Bearer {}", self.token))
            .map_err(|_| "DNS 认证头构造失败")?;
        headers
            .set("Content-Type", "application/json")
            .map_err(|_| "DNS 请求头构造失败")?;
        let mut init = RequestInit::new();
        init.with_method(method.clone()).with_headers(headers);
        if let Some(body) = body {
            init.with_body(Some(JsValue::from_str(&body.to_string())));
        }
        let request = Request::new_with_init(
            &format!(
                "https://api.cloudflare.com/client/v4/zones/{}/dns_records{suffix}",
                self.zone_id
            ),
            &init,
        )
        .map_err(|_| "DNS 请求构造失败")?;

        let (status, text) = crate::runtime::fetch_text(request, 4_000)
            .await
            .map_err(|_| "Cloudflare DNS 请求失败或超时，结果尚未确认")?;

        // 删除已不存在的记录视为成功
        if status == 404 && method == Method::Delete {
            return Ok(Value::Null);
        }

        let value: Value =
            serde_json::from_str(&text).map_err(|_| "Cloudflare DNS 返回了无效响应")?;
        if value.get("success").and_then(Value::as_bool) != Some(true)
            || !(200..300).contains(&status)
        {
            // 不记录响应原文：防止代理或异常响应回显凭据。
            let code = value
                .pointer("/errors/0/code")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if method == Method::Delete && code == 81_044 {
                return Ok(Value::Null);
            }
            return Err(format!("Cloudflare DNS 操作失败（HTTP {status}，错误码 {code}）"));
        }
        Ok(value.get("result").cloned().unwrap_or(Value::Null))
    }

    /// 查找指定域名 + IP 的 A 记录。
    pub async fn find(&self, name: &str, ip: &str) -> Result<Option<DnsRecord>, String> {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("type", "A")
            .append_pair("name", name)
            .append_pair("content", ip)
            .append_pair("per_page", "100")
            .finish();
        let result = self.call(Method::Get, &format!("?{query}"), None).await?;
        let Some(records) = result.as_array() else {
            return Err("Cloudflare DNS 记录列表格式错误".into());
        };
        let matches: Vec<&Value> = records
            .iter()
            .filter(|record| {
                record["type"] == "A"
                    && record["name"].as_str().is_some_and(|value| {
                        value
                            .trim_end_matches('.')
                            .eq_ignore_ascii_case(name.trim_end_matches('.'))
                    })
                    && record["content"] == ip
            })
            .collect();
        if matches.len() > 1 {
            return Err("同一域名和 IP 存在多条 A 记录，请先在 Cloudflare 清理重复记录".into());
        }
        matches
            .first()
            .map(|record| {
                record["id"]
                    .as_str()
                    .map(|id| DnsRecord {
                        id: id.to_owned(),
                        needs_update: record["ttl"].as_u64() != Some(u64::from(TTL))
                            || record["proxied"].as_bool() != Some(false),
                    })
                    .ok_or_else(|| "Cloudflare DNS 记录缺少 ID".to_string())
            })
            .transpose()
    }

    pub async fn delete(&self, id: &str) -> Result<(), String> {
        self.call(Method::Delete, &format!("/{id}"), None)
            .await
            .map(|_| ())
    }

    /// 创建或更新记录，返回记录 ID。
    pub async fn publish(&self, id: Option<&str>, name: &str, ip: &str) -> Result<String, String> {
        let body = json!({
            "type": "A",
            "name": name,
            "content": ip,
            "ttl": TTL,
            "proxied": false,
        });
        let result = self
            .call(
                if id.is_some() { Method::Patch } else { Method::Post },
                &id.map(|id| format!("/{id}")).unwrap_or_default(),
                Some(body),
            )
            .await?;
        result["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "Cloudflare DNS 写入响应缺少记录 ID".to_string())
    }

    /// 修正已存在记录的 TTL / 代理设置（内容一致时）。
    pub async fn normalize(&self, id: &str, name: &str, ip: &str) -> Result<(), String> {
        self.publish(Some(id), name, ip).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_domains() {
        assert!(valid_domain("app.example.com"));
        assert!(valid_domain("a.b.co"));
        assert!(valid_domain("light.example.com."));
        for name in [
            "",
            "https://example.com",
            "example.com/path",
            "foo..com",
            "-foo.com",
            "foo-.com",
            "foo",
            "*.example.com",
            "中文.com",
        ] {
            assert!(!valid_domain(name), "{name} 应被拒绝");
        }
    }

    #[test]
    fn instance_names_become_dns_labels() {
        assert_eq!(instance_label_to_record("web-1"), "web-1");
        assert_eq!(instance_label_to_record("Web_Server 01"), "web-server-01");
        assert_eq!(instance_label_to_record("__weird__"), "weird");
        // 非法字符折叠成单个连字符，不产生 `--`
        assert_eq!(instance_label_to_record("a___b"), "a-b");
        assert_eq!(instance_label_to_record("!!!"), "instance");
        assert_eq!(instance_label_to_record(&"a".repeat(80)).len(), 63);
    }

    #[test]
    fn desired_state_roundtrip() {
        for state in [
            DesiredState::Unknown,
            DesiredState::Published,
            DesiredState::Withdrawn,
        ] {
            assert_eq!(DesiredState::parse(state.as_str()), state);
        }
        assert_eq!(DesiredState::parse("bogus"), DesiredState::Unknown);
        assert_eq!(DesiredState::default(), DesiredState::Unknown);
    }

    #[test]
    fn convergence_semantics() {
        // 期望发布但没有记录 → 未收敛
        let mut state = DnsRecordState::new("z", "a.example.com");
        state.desired_state = DesiredState::Published;
        assert!(!state.converged());

        // 有记录且无待核实 IP → 已收敛
        state.record_id = Some("r1".into());
        assert!(state.converged());

        // 待核实 IP → 仍需核实
        state.pending_ip = Some("1.2.3.4".into());
        assert!(!state.converged());

        // 期望摘除且已无记录 → 已收敛
        state.desired_state = DesiredState::Withdrawn;
        state.record_id = None;
        assert!(state.converged());
    }

    #[test]
    fn dns_config_requires_complete_fields() {
        let mut config = CloudflareDnsConfig::default();
        assert!(!config.configured());

        config.zone_id = "a".repeat(32);
        assert!(!config.configured(), "缺 token");

        config.token_enc = Some("cipher".into());
        assert!(!config.configured(), "缺域名");

        config.name_suffix = "light.example.com".into();
        assert!(config.configured());

        config.zone_id = "zzz".into();
        assert!(!config.configured(), "Zone ID 必须是十六进制");
    }

    #[test]
    fn dto_never_leaks_token() {
        let config = CloudflareDnsConfig {
            zone_id: "a".repeat(32),
            name_suffix: "light.example.com".into(),
            token_enc: Some("super-secret-ciphertext".into()),
        };
        let json = serde_json::to_string(&config.dto()).unwrap();
        assert!(!json.contains("super-secret-ciphertext"));
        assert!(json.contains("\"token_configured\":true"));
        assert!(json.contains("\"configured\":true"));
    }

    #[test]
    fn input_keeps_token_when_blank() {
        let error_free = |value: &str| Ok::<String, String>(value.to_string());
        let previous = CloudflareDnsConfig {
            zone_id: "b".repeat(32),
            name_suffix: "light.example.com".into(),
            token_enc: Some("existing".into()),
        };
        let input = CloudflareDnsInput {
            zone_id: "B".repeat(32),
            name_suffix: " LIGHT.Example.com. ".into(),
            api_token: Some("   ".into()),
        };
        let next = input.apply(&previous, error_free).unwrap();
        assert_eq!(next.zone_id, "b".repeat(32));
        assert_eq!(next.name_suffix, "light.example.com");
        assert_eq!(next.token_enc.as_deref(), Some("existing"));
    }

    #[test]
    fn input_rejects_bad_values() {
        let encrypt = |value: &str| Ok::<String, String>(value.to_string());
        let previous = CloudflareDnsConfig::default();

        let bad_zone = CloudflareDnsInput {
            zone_id: "not-a-zone".into(),
            name_suffix: "light.example.com".into(),
            api_token: Some("t".into()),
        };
        assert!(bad_zone.apply(&previous, encrypt).is_err());

        let bad_name = CloudflareDnsInput {
            zone_id: "c".repeat(32),
            name_suffix: "light".into(),
            api_token: Some("t".into()),
        };
        assert!(bad_name.apply(&previous, encrypt).is_err());

        let no_token = CloudflareDnsInput {
            zone_id: "c".repeat(32),
            name_suffix: "light.example.com".into(),
            api_token: None,
        };
        assert!(no_token.apply(&previous, encrypt).is_err());

        let newline = CloudflareDnsInput {
            zone_id: "c".repeat(32),
            name_suffix: "light.example.com".into(),
            api_token: Some("bad\ntoken".into()),
        };
        assert!(newline.apply(&previous, encrypt).is_err());
    }
}
