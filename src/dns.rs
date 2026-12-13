//! # Cloudflare DNS 联动
//!
//! 每个配额主体（`(account_id, scope, subject)`）对应**一条** A 记录，
//! 记录状态收敛在 `dns_records` 表里。
//!
//! ## 两种语义，同一套收敛逻辑
//!
//! | Provider | 想让它「有记录」的条件 |
//! |---|---|
//! | `aliyun_cdt` | 实例运行中、有公网 IPv4 且本账期未超限 |
//! | `aws_lightsail` | 实例运行中、有公网 IPv4 且本账期未超限 |
//!
//! 调度器只计算一个「期望状态」（`published` / `withdrawn`），
//! 本模块负责把 Cloudflare 侧拉齐到该状态。这样两家云共用一份实现，
//! 也天然获得幂等性：重复执行同一期望状态不会产生多余调用。
//!
//! ## 分组
//!
//! 每个主体属于**一个** DNS 分组（`dns_groups` 一行 = 一个 Zone + 一个后缀）。
//! 分组各自持有 Token（AES-GCM 加密），互不影响 —— 不同业务线可以落在
//! 不同 Cloudflare 账号下。主体在实例界面点「开启 DDNS」并选中分组后，
//! 才会被发布；未选分组时既不发布也不报错。
//!
//! ## 安全
//!
//! * 每个分组的 Zone ID 与 API Token 存在 `dns_groups`，Token 用 AES-GCM 加密。
//! * 错误信息**绝不包含响应原文**（代理/异常响应可能回显凭据），只保留
//!   HTTP 状态码与 Cloudflare 错误码。
//! * 记录固定 `proxied = false`（仅 DNS）与 `ttl = 300`。

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::{Headers, Method, Request, RequestInit, wasm_bindgen::JsValue};

/// 记录 TTL（秒）。Cloudflare 反代模式会忽略此值，因此固定走「仅 DNS」。
pub const TTL: u32 = 300;

/// Cloudflare DNS 记录类型（IPv4 `A` 或 IPv6 `AAAA`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecordType {
    A,
    Aaaa,
}

impl RecordType {
    pub const ALL: [RecordType; 2] = [RecordType::A, RecordType::Aaaa];

    pub const fn as_str(self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "A" => Some(RecordType::A),
            "AAAA" => Some(RecordType::Aaaa),
            _ => None,
        }
    }
}

/// 规则级别的 DDNS 记录类型策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRecordMode {
    /// 自动双栈：实例有 IPv4 发布 A，有 IPv6 发布 AAAA。
    #[default]
    Auto,
    /// 仅发布 IPv4 A 记录。
    A,
    /// 仅发布 IPv6 AAAA 记录。
    Aaaa,
}

impl DnsRecordMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            DnsRecordMode::Auto => "auto",
            DnsRecordMode::A => "a",
            DnsRecordMode::Aaaa => "aaaa",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Some(DnsRecordMode::Auto),
            "a" | "v4" | "ipv4" => Some(DnsRecordMode::A),
            "aaaa" | "v6" | "ipv6" => Some(DnsRecordMode::Aaaa),
            _ => None,
        }
    }

    pub const fn includes(self, rt: RecordType) -> bool {
        matches!(
            (self, rt),
            (DnsRecordMode::Auto, _)
                | (DnsRecordMode::A, RecordType::A)
                | (DnsRecordMode::Aaaa, RecordType::Aaaa)
        )
    }
}

// ===========================================================================
// 分组
// ===========================================================================

/// 一个 DDNS 分组：一个 Cloudflare Zone + 一个记录名后缀。
///
/// 分组的价值在于「实例名 + 全局后缀」没法表达多业务线：不同 Zone、
/// 不同 Cloudflare 账号必须能共存。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DnsGroup {
    pub id: i64,
    pub name: String,
    pub zone_id: String,
    /// 记录名后缀，例如 `lightsail.example.com`。
    pub suffix: String,
    /// API Token 密文。
    pub token_enc: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl DnsGroup {
    /// 配置是否完整可用。
    pub fn configured(&self) -> bool {
        valid_zone_id(&self.zone_id) && valid_domain(&self.suffix) && !self.token_enc.is_empty()
    }

    /// 完整记录名：`<label>.<suffix>`。
    pub fn record_name(&self, label: &str) -> String {
        format!("{}.{}", instance_label_to_record(label), self.suffix)
    }

    /// 下发给前端的形状（不含密文）。
    pub fn dto(&self) -> DnsGroupDto {
        DnsGroupDto {
            id: self.id,
            name: self.name.clone(),
            zone_id: self.zone_id.clone(),
            suffix: self.suffix.clone(),
            token_configured: !self.token_enc.is_empty(),
            configured: self.configured(),
            usage: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsGroupDto {
    pub id: i64,
    pub name: String,
    pub zone_id: String,
    pub suffix: String,
    pub token_configured: bool,
    pub configured: bool,
    /// 有多少个主体在用这个分组（删除前提示用）。
    #[serde(skip_serializing_if = "is_zero")]
    pub usage: i64,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// 前端提交的分组配置（新建或修改）。
#[derive(Debug, Clone, Deserialize)]
pub struct DnsGroupInput {
    /// 修改时由前端带上，用于「留空 Token 则沿用已存值」。
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub zone_id: String,
    #[serde(default)]
    pub suffix: String,
    /// 留空表示沿用已存 Token（仅修改时有意义）。
    #[serde(default)]
    pub api_token: Option<String>,
}

impl DnsGroupInput {
    /// 校验并规范化。`previous` 为 `None` 表示新建。
    pub fn normalize(&self) -> Result<NormalizedGroup, String> {
        let name = self.name.trim().to_string();
        if name.is_empty() || name.chars().count() > 32 {
            return Err("分组名称不能为空且不超过 32 字".into());
        }
        let zone_id = self.zone_id.trim().to_ascii_lowercase();
        if !valid_zone_id(&zone_id) {
            return Err("Cloudflare Zone ID 应为 32 位十六进制字符".into());
        }
        let suffix = self
            .suffix
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !valid_domain(&suffix) {
            return Err("请填写完整域名，例如 lightsail.example.com".into());
        }
        let token = self
            .api_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if token.as_deref().is_some_and(|s| s.len() > 512 || s.contains(['\r', '\n'])) {
            return Err("Cloudflare API Token 格式不合法".into());
        }
        Ok(NormalizedGroup {
            name,
            zone_id,
            suffix,
            token,
        })
    }
}

/// 校验通过、尚未加密的分组字段。
#[derive(Debug, Clone)]
pub struct NormalizedGroup {
    pub name: String,
    pub zone_id: String,
    pub suffix: String,
    /// `None` = 沿用旧 Token。
    pub token: Option<String>,
}

pub fn valid_zone_id(zone_id: &str) -> bool {
    let zone = zone_id.trim();
    zone.len() == 32 && zone.bytes().all(|b| b.is_ascii_hexdigit())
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
    /// 绑定的分组（`dns_groups.id`）。分组换了要重新发布。
    pub group_id: Option<i64>,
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
    pub fn new(group_id: i64, zone_id: &str, name: &str) -> Self {
        Self {
            group_id: Some(group_id),
            zone_id: zone_id.to_string(),
            name: name.to_string(),
            ..Self::default()
        }
    }

    /// 当前状态是否还对应这个分组、Zone 与记录名。
    ///
    /// 换了分组、改了分组 Zone/后缀或改了记录名，旧记录必须先在**旧 Zone** 里删掉，
    /// 否则会留下一条永远没人回收的 A 记录。
    pub fn matches(&self, group_id: i64, zone_id: &str, name: &str) -> bool {
        self.group_id == Some(group_id)
            && self.zone_id.eq_ignore_ascii_case(zone_id)
            && self.name.eq_ignore_ascii_case(name)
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
    pub content: String,
    /// 记录存在但 TTL / 代理模式与期望不符，需要修正。
    pub needs_update: bool,
}

/// Cloudflare DNS 客户端。
pub struct CloudflareDns<'a> {
    pub zone_id: &'a str,
    pub token: &'a str,
}

impl CloudflareDns<'_> {
    /// 校验 Zone 可访问，返回 Zone 名。
    ///
    /// 只读一次 `GET /zones/{id}`：同时验证 Token 权限与 Zone ID 正确性。
    pub async fn check_zone(&self) -> Result<String, String> {
        let headers = Headers::new();
        headers
            .set("Authorization", &format!("Bearer {}", self.token))
            .map_err(|_| "认证头构造失败")?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get).with_headers(headers);
        let request = Request::new_with_init(
            &format!(
                "https://api.cloudflare.com/client/v4/zones/{}",
                self.zone_id
            ),
            &init,
        )
        .map_err(|_| "请求构造失败")?;

        let (status, text) = crate::runtime::fetch_text(request, 4_000)
            .await
            .map_err(|_| "Cloudflare 请求失败或超时")?;
        let value: Value = serde_json::from_str(&text).map_err(|_| "Cloudflare 返回了无效响应")?;
        if status == 401 || status == 403 {
            return Err("API Token 无效或没有该 Zone 的读取权限".into());
        }
        if status == 404 {
            return Err("Zone ID 不存在，或 Token 无权访问".into());
        }
        if value.get("success").and_then(Value::as_bool) != Some(true) {
            // 不回显响应原文（可能含凭据）
            let code = value
                .pointer("/errors/0/code")
                .and_then(Value::as_i64)
                .map(|code| format!("（错误码 {code}）"))
                .unwrap_or_default();
            return Err(format!("Cloudflare 拒绝了请求{code}"));
        }
        Ok(value
            .pointer("/result/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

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

    /// 查找指定域名的全部 A 或 AAAA 记录（不过滤 content，避免已有旧 IP 记录时重复 POST）。
    pub async fn find_by_name(
        &self,
        record_type: RecordType,
        name: &str,
    ) -> Result<Vec<DnsRecord>, String> {
        let rtype = record_type.as_str();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("type", rtype)
            .append_pair("name", name)
            .append_pair("per_page", "100")
            .finish();
        let result = self.call(Method::Get, &format!("?{query}"), None).await?;
        let Some(records) = result.as_array() else {
            return Err("Cloudflare DNS 记录列表格式错误".into());
        };
        let mut out = Vec::new();
        for record in records {
            if record["type"] != rtype {
                continue;
            }
            let same_name = record["name"].as_str().is_some_and(|value| {
                value
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(name.trim_end_matches('.'))
            });
            if !same_name {
                continue;
            }
            let id = record["id"]
                .as_str()
                .ok_or_else(|| "Cloudflare DNS 记录缺少 ID".to_string())?;
            let content = record["content"].as_str().unwrap_or_default().to_string();
            out.push(DnsRecord {
                id: id.to_owned(),
                content,
                needs_update: record["ttl"].as_u64() != Some(u64::from(TTL))
                    || record["proxied"].as_bool() != Some(false),
            });
        }
        Ok(out)
    }

    pub async fn delete(&self, id: &str) -> Result<(), String> {
        self.call(Method::Delete, &format!("/{id}"), None)
            .await
            .map(|_| ())
    }

    /// 创建或更新 A / AAAA 记录，返回记录 ID。
    ///
    /// 若指定了 `id` 但 Cloudflare 返回 404 / 81044（记录已在外部被手工删除），
    /// 自动回退为 `POST` 重建，避免卡死在 404 循环里。
    pub async fn publish(
        &self,
        record_type: RecordType,
        id: Option<&str>,
        name: &str,
        ip: &str,
    ) -> Result<String, String> {
        let body = json!({
            "type": record_type.as_str(),
            "name": name,
            "content": ip,
            "ttl": TTL,
            "proxied": false,
        });
        let result = if let Some(record_id) = id {
            match self
                .call(Method::Patch, &format!("/{record_id}"), Some(body.clone()))
                .await
            {
                Ok(value) => value,
                Err(err) if err.contains("HTTP 404") || err.contains("错误码 81044") => {
                    self.call(Method::Post, "", Some(body)).await?
                }
                Err(err) => return Err(err),
            }
        } else {
            self.call(Method::Post, "", Some(body)).await?
        };
        result["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "Cloudflare DNS 写入响应缺少记录 ID".to_string())
    }

    /// 修正已存在记录的 TTL / 代理设置（内容一致时）。
    pub async fn normalize(
        &self,
        record_type: RecordType,
        id: &str,
        name: &str,
        ip: &str,
    ) -> Result<(), String> {
        self.publish(record_type, Some(id), name, ip)
            .await
            .map(|_| ())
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
        let mut state = DnsRecordState::new(1, "z", "a.example.com");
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
    fn group_requires_complete_fields() {
        let mut group = DnsGroup::default();
        assert!(!group.configured());

        group.zone_id = "a".repeat(32);
        assert!(!group.configured(), "缺 token");

        group.token_enc = "cipher".into();
        assert!(!group.configured(), "缺后缀");

        group.suffix = "lightsail.example.com".into();
        assert!(group.configured());

        group.zone_id = "zzz".into();
        assert!(!group.configured(), "Zone ID 必须是十六进制");
    }

    /// 记录名 = 实例名规范化 + 分组后缀。
    /// 这是「实例界面开 DDNS 就能用」的核心：用户不需要自己拼域名。
    #[test]
    fn record_name_combines_label_and_group_suffix() {
        let group = DnsGroup {
            id: 1,
            name: "主站".into(),
            zone_id: "a".repeat(32),
            suffix: "lightsail.example.com".into(),
            token_enc: "cipher".into(),
            created_at: 0,
            updated_at: 0,
        };
        assert_eq!(group.record_name("web-1"), "web-1.lightsail.example.com");
        // 实例名里的大写与下划线会被规范化
        assert_eq!(
            group.record_name("Web_Server 01"),
            "web-server-01.lightsail.example.com"
        );
        // 自定义记录名走同一条规范化
        assert_eq!(group.record_name("API"), "api.lightsail.example.com");
    }

    #[test]
    fn group_dto_never_leaks_token() {
        let group = DnsGroup {
            id: 7,
            name: "主站".into(),
            zone_id: "a".repeat(32),
            suffix: "light.example.com".into(),
            token_enc: "super-secret-ciphertext".into(),
            created_at: 0,
            updated_at: 0,
        };
        let json = serde_json::to_string(&group.dto()).unwrap();
        assert!(!json.contains("super-secret-ciphertext"));
        assert!(json.contains("\"token_configured\":true"));
        assert!(json.contains("\"configured\":true"));
    }

    #[test]
    fn group_input_normalizes_and_keeps_blank_token() {
        let input = DnsGroupInput {
            id: None,
            name: "  主站  ".into(),
            zone_id: "B".repeat(32),
            suffix: " LIGHT.Example.com. ".into(),
            api_token: Some("   ".into()),
        };
        let normalized = input.normalize().unwrap();
        assert_eq!(normalized.name, "主站");
        assert_eq!(normalized.zone_id, "b".repeat(32));
        assert_eq!(normalized.suffix, "light.example.com");
        assert!(normalized.token.is_none(), "空白 Token 表示沿用旧值");
    }

    #[test]
    fn group_input_rejects_bad_fields() {
        let base = |name: &str, zone: &str, suffix: &str| DnsGroupInput {
            id: None,
            name: name.into(),
            zone_id: zone.into(),
            suffix: suffix.into(),
            api_token: Some("token".into()),
        };
        assert!(base("", &"a".repeat(32), "a.com").normalize().is_err(), "空名称");
        assert!(base("x", "short", "a.com").normalize().is_err(), "Zone ID");
        assert!(base("x", &"a".repeat(32), "nodot").normalize().is_err(), "后缀");
        assert!(
            base("x", &"a".repeat(32), "a.com")
                .normalize()
                .is_ok()
        );
    }

    #[test]
    fn record_type_and_mode_semantics() {
        assert_eq!(RecordType::parse("a"), Some(RecordType::A));
        assert_eq!(RecordType::parse("AAAA"), Some(RecordType::Aaaa));
        assert_eq!(RecordType::parse("CNAME"), None);

        assert_eq!(DnsRecordMode::parse(""), Some(DnsRecordMode::Auto));
        assert_eq!(DnsRecordMode::parse("auto"), Some(DnsRecordMode::Auto));
        assert_eq!(DnsRecordMode::parse("a"), Some(DnsRecordMode::A));
        assert_eq!(DnsRecordMode::parse("aaaa"), Some(DnsRecordMode::Aaaa));
        assert_eq!(DnsRecordMode::parse("mx"), None);

        assert!(DnsRecordMode::Auto.includes(RecordType::A));
        assert!(DnsRecordMode::Auto.includes(RecordType::Aaaa));
        assert!(DnsRecordMode::A.includes(RecordType::A));
        assert!(!DnsRecordMode::A.includes(RecordType::Aaaa));
        assert!(!DnsRecordMode::Aaaa.includes(RecordType::A));
        assert!(DnsRecordMode::Aaaa.includes(RecordType::Aaaa));
    }

}
