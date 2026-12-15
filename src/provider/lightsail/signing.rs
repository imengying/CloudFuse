use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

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
    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date.as_bytes(),
    );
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

pub(super) fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

pub(super) fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
