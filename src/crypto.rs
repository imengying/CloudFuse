//! # 密码学与鉴权
//!
//! 三件事，全部在 Worker 内部完成，不依赖任何原生扩展：
//!
//! 1. **凭据加密**：`AES-256-GCM`（12 字节随机 Nonce + 16 字节认证标签）。
//!    密文格式固定为 `Base64(12B Nonce ‖ 密文 ‖ 16B Tag)`，直接作为 TEXT 存进 D1。
//!    每次加解密都传 **AAD**（`cloudfuse/v1/<provider>/<purpose>`），
//!    于是密文无法被搬到别的 provider 或别的用途下复用（比如把 AWS 的密钥
//!    拷进阿里云账号的字段，解密会直接失败）。
//! 2. **登录凭证校验**：用户名与密码只来自 Worker 环境变量
//!    （`ADMIN_USERNAME` / `ADMIN_PASSWORD`），**不支持**在后台改，也不写进 D1。
//!    用常量时间比较，避免通过响应时间差推断密码。
//! 3. **会话 Token**：`v1.<payload_b64url>.<sig_b64url>`，`HMAC-SHA256`，
//!    密钥直接用 `MASTER_KEY`。Token 本身无需查库即可验签；载荷里的 `sid`
//!    用于回查 `sessions` 表判断是否已被吊销（踢下线）。配合
//!    `HttpOnly; Secure; SameSite=Strict` Cookie 使用。
//!
//! `MASTER_KEY` 的解析容错：64 字符 Hex、Base64、或恰好 32 字节的原始字符串；
//! 其它长度经 HMAC-SHA256 确定性拉伸成 32 字节，避免部署时因长度
//! 不对直接 500，但**强烈建议**使用 Hex/Base64。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 会话 Cookie 名称。
pub const SESSION_COOKIE: &str = "cloudfuse_session";
/// 会话有效期固定为 7 天。
pub const SESSION_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// AES-GCM Nonce 长度（96 位）。
pub const NONCE_LEN: usize = 12;
/// 认证标签长度。
pub const TAG_LEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

// ===========================================================================
// 错误
// ===========================================================================

/// 加解密 / 密码 / Token 相关的错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// `MASTER_KEY` 缺失或格式非法。
    InvalidMasterKey(String),
    /// 密文不是合法 Base64 / 长度不足 / 认证失败。
    DecryptFailed(String),
    /// 明文无法构造密文。
    EncryptFailed(String),
    /// 随机数生成失败。
    RngFailed(String),
    /// Token 结构错误。
    MalformedToken,
    /// 签名不匹配。
    BadSignature,
    /// 已过期。
    Expired { expires_at: i64 },
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::InvalidMasterKey(msg) => write!(f, "MASTER_KEY 配置错误：{msg}"),
            CryptoError::DecryptFailed(msg) => write!(f, "解密失败：{msg}"),
            CryptoError::EncryptFailed(msg) => write!(f, "加密失败：{msg}"),
            CryptoError::RngFailed(msg) => write!(f, "随机数生成失败：{msg}"),
            CryptoError::MalformedToken => write!(f, "会话 Token 格式非法"),
            CryptoError::BadSignature => write!(f, "会话 Token 签名不匹配"),
            CryptoError::Expired { expires_at } => write!(f, "会话已过期（{expires_at}）"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<CryptoError> for worker::Error {
    fn from(err: CryptoError) -> Self {
        worker::Error::RustError(err.to_string())
    }
}

// ===========================================================================
// 主密钥
// ===========================================================================

/// 32 字节主密钥包装。构造即校验，之后的操作不会再失败于密钥格式。
#[derive(Clone)]
pub struct MasterKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for MasterKey {
    /// 永不打印密钥内容。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl MasterKey {
    /// 从环境变量文本解析主密钥。
    ///
    /// 支持（按顺序尝试）：64 字符 Hex、Base64（标准/无填充/URL-safe）、
    /// 恰好 32 字节的原始文本。其它长度用 HMAC-SHA256 拉伸。
    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CryptoError::InvalidMasterKey(
                "环境变量 MASTER_KEY 为空；请在 Cloudflare 控制台 Settings → Variables and Secrets 中添加 Secret（或执行 `wrangler secret put MASTER_KEY`）".to_string(),
            ));
        }

        // 1) 64 字符 Hex
        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            let decoded = hex::decode(trimmed)
                .map_err(|e| CryptoError::InvalidMasterKey(format!("Hex 解码失败：{e}")))?;
            if decoded.len() == 32 {
                return Ok(Self {
                    bytes: to_array(decoded),
                });
            }
        }

        // 2) Base64（三种变体）
        for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
            if let Ok(decoded) = engine.decode(trimmed)
                && decoded.len() == 32
            {
                return Ok(Self {
                    bytes: to_array(decoded),
                });
            }
        }

        // 3) 恰好 32 字节的原始文本
        let raw_bytes = trimmed.as_bytes();
        if raw_bytes.len() == 32 {
            return Ok(Self {
                bytes: to_array(raw_bytes.to_vec()),
            });
        }

        // 4) 其它长度：确定性拉伸（避免部署时因为长度不对直接 500）
        if raw_bytes.len() < 16 {
            return Err(CryptoError::InvalidMasterKey(
                "长度不足 16 字节；请提供 64 字符 Hex 或 32 字节 Base64".to_string(),
            ));
        }
        // 用 HMAC-SHA256 做确定性拉伸：域分离标签作 key、原始字节作消息。
        // 与专用 KDF 同样满足「不同用途互不串扰」，但不需要为摘要算法
        // 多带一个依赖。
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(b"cloudfuse/master-key/v1")
            .expect("HMAC 接受任意长度密钥");
        mac.update(raw_bytes);
        Ok(Self {
            bytes: mac.finalize().into_bytes().into(),
        })
    }

    pub fn from_optional(raw: Option<String>) -> Result<Self, CryptoError> {
        match raw {
            Some(value) => Self::parse(&value),
            None => Err(CryptoError::InvalidMasterKey(
                "尚未配置 MASTER_KEY；请前往 Cloudflare 控制台 Settings → Variables and Secrets 添加 MASTER_KEY / ADMIN_USERNAME / ADMIN_PASSWORD（类型为 Secret）".to_string(),
            )),
        }
    }

    /// 从 Worker 绑定读取（secret 优先，其次 var）。
    pub fn from_env(env: &worker::Env) -> Result<Self, CryptoError> {
        let raw = env
            .secret("MASTER_KEY")
            .ok()
            .map(|s| s.to_string())
            .or_else(|| env.var("MASTER_KEY").ok().map(|v| v.to_string()));
        Self::from_optional(raw)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

fn to_array(bytes: Vec<u8>) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[..32]);
    out
}

// ===========================================================================
// 随机数
// ===========================================================================

/// 使用 Workers 运行时的 CSPRNG（`getrandom` 的 `wasm_js` 后端）填充缓冲区。
pub fn random_bytes(len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).map_err(|e| CryptoError::RngFailed(format!("{e}")))?;
    Ok(buf)
}

/// 随机 UUIDv4 文本（用于 job_id 等非机密标识）。
pub fn random_id() -> Result<String, CryptoError> {
    let bytes = random_bytes(16)?;
    let mut b = [0u8; 16];
    b.copy_from_slice(&bytes);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]),
        hex::encode(&b[4..6]),
        hex::encode(&b[6..8]),
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16])
    ))
}

/// 随机 Hex 短 ID：给锁 owner、Token jti、SignatureNonce 用。
pub fn random_hex(len_bytes: usize) -> Result<String, CryptoError> {
    Ok(hex::encode(random_bytes(len_bytes)?))
}

// ===========================================================================
// 凭据加解密
// ===========================================================================

/// 凭据加解密器。内部持有一份 `Aes256Gcm` 实例（构造代价极低）。
pub struct Crypto {
    key: MasterKey,
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for Crypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Crypto(<redacted>)")
    }
}

impl Crypto {
    pub fn new(key: MasterKey) -> Self {
        let cipher = Aes256Gcm::new(key.as_bytes().into());
        Self { key, cipher }
    }

    pub fn key(&self) -> &MasterKey {
        &self.key
    }

    /// 加密任意文本 → `Base64(Nonce ‖ Ciphertext ‖ Tag)`。
    ///
    /// `aad` 是「附加认证数据」：不参与加密，但参与认证。用
    /// `cloudfuse/v1/<provider>/<purpose>` 把密文绑定到具体用途，
    /// 防止把 A 字段的密文粘到 B 字段后仍能解密。
    pub fn encrypt(&self, plaintext: &str, aad: &str) -> Result<String, CryptoError> {
        let nonce_bytes = random_bytes(NONCE_LEN)?;
        let nonce = Nonce::try_from(nonce_bytes.as_slice())
            .map_err(|e| CryptoError::EncryptFailed(e.to_string()))?;
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| CryptoError::EncryptFailed(format!("{e}")))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(STANDARD.encode(out))
    }

    /// 解密 `Base64(Nonce ‖ Ciphertext ‖ Tag)`，`aad` 必须与加密时一致。
    pub fn decrypt(&self, payload: &str, aad: &str) -> Result<String, CryptoError> {
        let raw = STANDARD
            .decode(payload.trim())
            .map_err(|e| CryptoError::DecryptFailed(format!("Base64 解码失败：{e}")))?;
        if raw.len() < NONCE_LEN + TAG_LEN {
            return Err(CryptoError::DecryptFailed(format!(
                "密文长度不足（{} 字节，至少 {} 字节）",
                raw.len(),
                NONCE_LEN + TAG_LEN
            )));
        }
        let (nonce_bytes, ciphertext) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(nonce_bytes)
            .map_err(|e| CryptoError::DecryptFailed(e.to_string()))?;
        let plaintext = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                CryptoError::DecryptFailed(
                    "认证标签校验失败（MASTER_KEY 已更换或密文被移动到了其它用途）".to_string(),
                )
            })?;
        String::from_utf8(plaintext)
            .map_err(|e| CryptoError::DecryptFailed(format!("明文非 UTF-8：{e}")))
    }

    /// 解密失败时返回 `None`，用于「密钥轮换后旧密文」的平滑降级。
    pub fn try_decrypt(&self, payload: &str, aad: &str) -> Option<String> {
        self.decrypt(payload, aad).ok()
    }
}

/// 生成某用途的 AAD 字符串。所有加解密必须经由它，避免手写字符串不一致。
pub fn aad(provider: &str, purpose: &str) -> String {
    format!("cloudfuse/v1/{provider}/{purpose}")
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 先哈希为固定 32 字节再做常量时间比较，避免因字符串长度不等提前返回而暴露凭据长度。
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let digest = |value: &str| -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(value.as_bytes());
        hasher.finalize().into()
    };
    constant_time_eq(&digest(a), &digest(b))
}

// ===========================================================================
// 无状态会话 Token
// ===========================================================================

/// Token 载荷（紧凑 JSON 后再 Base64URL，便于将来扩展字段）。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenPayload {
    /// 版本号，当前固定为 1。
    v: u8,
    /// 签发时间（Unix 毫秒）。
    iat: i64,
    /// 过期时间（Unix 毫秒）。
    exp: i64,
    /// 随机 ID，避免同一毫秒内签发的 Token 完全相同。
    jti: String,
    /// 会话 ID，对应 `sessions` 表主键；服务端据此吊销会话。
    sid: String,
}

/// 验签结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenState {
    Valid { expires_at: i64, sid: String },
    Expired { expires_at: i64 },
    Invalid,
}

/// 会话 Token 签发 / 校验器。无状态：只依赖 `MASTER_KEY`。
pub struct SessionToken<'a> {
    key: &'a MasterKey,
}

impl<'a> SessionToken<'a> {
    pub fn new(key: &'a MasterKey) -> Self {
        Self { key }
    }

    /// 计算 HMAC-SHA256 签名。
    fn sign(&self, message: &[u8]) -> [u8; 32] {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(self.key.as_bytes())
            .expect("HMAC 接受任意长度密钥");
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    /// 签发 Token，`ttl_ms` 为有效期，`sid` 为会话 ID。
    pub fn issue(&self, now_ms: i64, ttl_ms: i64, sid: &str) -> Result<String, CryptoError> {
        let ttl = ttl_ms.clamp(60_000, 30 * 24 * 60 * 60 * 1000);
        let payload = TokenPayload {
            v: 1,
            iat: now_ms,
            exp: now_ms.saturating_add(ttl),
            jti: random_hex(8)?,
            sid: sid.to_string(),
        };
        let json = serde_json::to_vec(&payload)
            .map_err(|e| CryptoError::EncryptFailed(format!("Token 载荷序列化失败：{e}")))?;
        let body = URL_SAFE_NO_PAD.encode(json);
        let signature = URL_SAFE_NO_PAD.encode(self.sign(body.as_bytes()));
        Ok(format!("v1.{body}.{signature}"))
    }

    /// 验签 + 检查过期时间。仅当签名合法时才判断过期。
    pub fn verify(&self, token: &str, now_ms: i64) -> TokenState {
        let mut parts = token.trim().split('.');
        let (version, body, signature) = match (parts.next(), parts.next(), parts.next()) {
            (Some(v), Some(b), Some(s)) if parts.next().is_none() => (v, b, s),
            _ => return TokenState::Invalid,
        };
        if version != "v1" {
            return TokenState::Invalid;
        }
        let provided = match URL_SAFE_NO_PAD.decode(signature) {
            Ok(raw) if raw.len() == 32 => raw,
            _ => return TokenState::Invalid,
        };
        let expected = self.sign(body.as_bytes());
        if !constant_time_eq(&provided, &expected) {
            return TokenState::Invalid;
        }
        let json = match URL_SAFE_NO_PAD.decode(body) {
            Ok(raw) => raw,
            Err(_) => return TokenState::Invalid,
        };
        let payload: TokenPayload = match serde_json::from_slice(&json) {
            Ok(p) => p,
            Err(_) => return TokenState::Invalid,
        };
        if payload.v != 1 {
            return TokenState::Invalid;
        }
        if payload.exp <= now_ms {
            return TokenState::Expired {
                expires_at: payload.exp,
            };
        }
        TokenState::Valid {
            expires_at: payload.exp,
            sid: payload.sid,
        }
    }
}

// ===========================================================================
// Cookie 工具
// ===========================================================================

/// 构造 `Set-Cookie` 值。`max_age_seconds <= 0` 表示立即删除。
/// 仅在 HTTPS 请求下附加 `Secure`，避免本地纯 HTTP 局域网/IP 访问时浏览器静默拒收 Cookie。
pub fn session_cookie(value: &str, max_age_seconds: i64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    if max_age_seconds <= 0 {
        format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly{secure_attr}; SameSite=Strict")
    } else {
        format!(
            "{SESSION_COOKIE}={value}; Path=/; Max-Age={max_age_seconds}; HttpOnly{secure_attr}; SameSite=Strict"
        )
    }
}

/// 从 `Cookie` 请求头里提取会话 Token。
pub fn session_token_from_cookie(header: Option<&str>) -> Option<String> {
    let header = header?;
    for part in header.split(';') {
        let mut kv = part.splitn(2, '=');
        let name = kv.next()?.trim();
        if name != SESSION_COOKIE {
            continue;
        }
        let value = kv.next().unwrap_or("").trim();
        if value.is_empty() {
            return None;
        }
        return Some(value.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> MasterKey {
        MasterKey::parse("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
            .expect("测试密钥合法")
    }

    const PROVIDER_AAD: &str = "cloudfuse/v1/aliyun_cdt/credentials";

    #[test]
    fn master_key_formats() {
        let hex_key = test_key();
        assert_eq!(hex_key.as_bytes()[0], 0x00);
        assert_eq!(hex_key.as_bytes()[31], 0xff);

        let b64 = STANDARD.encode(hex_key.as_bytes());
        let from_b64 = MasterKey::parse(&b64).expect("Base64 可用");
        assert_eq!(from_b64.as_bytes(), hex_key.as_bytes());

        let raw = "0123456789abcdef0123456789abcdef";
        let from_raw = MasterKey::parse(raw).expect("32 字节原文可用");
        assert_eq!(from_raw.as_bytes(), raw.as_bytes());

        assert!(MasterKey::parse("short").is_err());
        assert!(MasterKey::parse("").is_err());
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let crypto = Crypto::new(test_key());
        let secret = "LTAI-secret-中文-🔐";
        let ciphertext = crypto.encrypt(secret, PROVIDER_AAD).expect("加密成功");
        assert_ne!(ciphertext, secret);
        let raw = STANDARD.decode(&ciphertext).expect("Base64");
        assert_eq!(raw.len(), NONCE_LEN + secret.len() + TAG_LEN);
        assert_eq!(
            crypto.decrypt(&ciphertext, PROVIDER_AAD).expect("解密成功"),
            secret
        );
    }

    #[test]
    fn nonce_is_random_per_encryption() {
        let crypto = Crypto::new(test_key());
        let a = crypto.encrypt("same", PROVIDER_AAD).expect("加密成功");
        let b = crypto.encrypt("same", PROVIDER_AAD).expect("加密成功");
        assert_ne!(a, b, "同一明文两次加密必须产生不同密文（随机 Nonce）");
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let crypto = Crypto::new(test_key());
        let ciphertext = crypto.encrypt("token", PROVIDER_AAD).expect("加密成功");
        let mut raw = STANDARD.decode(&ciphertext).expect("Base64");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = STANDARD.encode(raw);
        assert!(crypto.decrypt(&tampered, PROVIDER_AAD).is_err());
        assert!(crypto.decrypt("not-base64!!", PROVIDER_AAD).is_err());
    }

    /// AAD 把密文绑定到具体用途：同一把主密钥、同一段密文，换个用途就解不开。
    /// 这条测试保护「把 AWS 密钥粘进阿里云账号字段」这类误操作。
    #[test]
    fn ciphertext_is_bound_to_its_aad() {
        let crypto = Crypto::new(test_key());
        let ciphertext = crypto.encrypt("secret", &aad("aws_lightsail", "credentials")).unwrap();
        assert!(crypto.decrypt(&ciphertext, &aad("aws_lightsail", "credentials")).is_ok());
        assert!(crypto.decrypt(&ciphertext, &aad("aliyun_cdt", "credentials")).is_err());
        assert!(crypto.decrypt(&ciphertext, &aad("aws_lightsail", "telegram")).is_err());
    }

    #[test]
    fn aad_helper_format() {
        assert_eq!(
            aad("aws_lightsail", "credentials"),
            "cloudfuse/v1/aws_lightsail/credentials"
        );
    }

    #[test]
    fn token_roundtrip() {
        let key = test_key();
        let issuer = SessionToken::new(&key);
        let now = 1_700_000_000_000i64;
        let token = issuer.issue(now, 60_000, "sid-1").expect("签发成功");
        assert_eq!(
            issuer.verify(&token, now + 1_000),
            TokenState::Valid {
                expires_at: now + 60_000,
                sid: "sid-1".to_string(),
            }
        );
        assert_eq!(
            issuer.verify(&token, now + 120_000),
            TokenState::Expired {
                expires_at: now + 60_000
            }
        );
        assert_eq!(issuer.verify("v1.abc.def", now), TokenState::Invalid);
        assert_eq!(issuer.verify("v2.abc.def", now), TokenState::Invalid);
    }

    #[test]
    fn token_tamper_rejected() {
        let key = test_key();
        let issuer = SessionToken::new(&key);
        let now = 1_700_000_000_000i64;
        let token = issuer.issue(now, 60_000, "sid-1").expect("签发成功");
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&TokenPayload {
                v: 1,
                iat: now,
                exp: now + 99_999_999,
                jti: "forged".to_string(),
                sid: "sid-1".to_string(),
            })
            .expect("序列化"),
        );
        parts[1] = &forged_payload;
        let forged = parts.join(".");
        assert_eq!(issuer.verify(&forged, now), TokenState::Invalid);
    }

    #[test]
    fn different_key_cannot_verify() {
        let other =
            MasterKey::parse("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")
                .expect("合法");
        let token = SessionToken::new(&test_key())
            .issue(1_700_000_000_000, 60_000, "sid-1")
            .expect("签发");
        assert!(!matches!(
            SessionToken::new(&other).verify(&token, 1_700_000_000_001),
            TokenState::Valid { .. }
        ));
    }

    #[test]
    fn cookie_helpers() {
        let cookie = session_cookie("abc", 3600, true);
        assert!(cookie.contains("cloudfuse_session=abc"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("SameSite=Strict"));
        let http_cookie = session_cookie("abc", 3600, false);
        assert!(!http_cookie.contains("Secure"));
        assert!(http_cookie.contains("HttpOnly"));
        assert!(session_cookie("", 0, true).contains("Max-Age=0"));

        assert_eq!(
            session_token_from_cookie(Some("foo=1; cloudfuse_session=xyz; bar=2")),
            Some("xyz".to_string())
        );
        assert_eq!(session_token_from_cookie(Some("foo=1")), None);
        assert_eq!(session_token_from_cookie(None), None);
    }

    #[test]
    fn random_ids_are_unique() {
        let a = random_id().expect("随机 ID");
        let b = random_id().expect("随机 ID");
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert_eq!(random_hex(4).expect("随机 Hex").len(), 8);
    }

    #[test]
    fn constant_time_str_eq_handles_different_lengths() {
        assert!(constant_time_str_eq("admin-secret", "admin-secret"));
        assert!(!constant_time_str_eq("short", "much-longer-secret-value"));
        assert!(!constant_time_str_eq("", "a"));
        assert!(constant_time_str_eq("", ""));
    }
}
