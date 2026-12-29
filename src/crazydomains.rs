use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use ureq::Agent;

use crate::proxy::{ProxyConfig, build_agent};
use crate::security::SecurityPolicy;

const PROD_BASE_URL: &str = "https://reseller-api.ds.network/domains/v1";
const SANDBOX_BASE_URL: &str = "https://reseller-api.sandbox.ds.network/domains/v1";

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

pub trait HttpTransport: Send + Sync {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<HttpResponse, String>;
}

pub struct UreqTransport {
    agent: Agent,
}

impl UreqTransport {
    pub fn from_proxy_config(config: &ProxyConfig) -> Result<Self, String> {
        let agent = build_agent(config)?;
        Ok(Self { agent })
    }
}

impl HttpTransport for UreqTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<HttpResponse, String> {
        let resp = match method {
            "GET" => {
                let mut req = self.agent.get(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                req.call().map_err(|e| format!("HTTP GET error: {e}"))?
            }
            "DELETE" => {
                if let Some(b) = body {
                    let mut req = self.agent.delete(url).force_send_body();
                    for (k, v) in headers {
                        req = req.header(k, v);
                    }
                    req.send(b).map_err(|e| format!("HTTP DELETE error: {e}"))?
                } else {
                    let mut req = self.agent.delete(url);
                    for (k, v) in headers {
                        req = req.header(k, v);
                    }
                    req.call().map_err(|e| format!("HTTP DELETE error: {e}"))?
                }
            }
            "PUT" => {
                let mut req = self.agent.put(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                req.send(body.unwrap_or(""))
                    .map_err(|e| format!("HTTP PUT error: {e}"))?
            }
            "PATCH" => {
                let mut req = self.agent.patch(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                req.send(body.unwrap_or(""))
                    .map_err(|e| format!("HTTP PATCH error: {e}"))?
            }
            _ => {
                let mut req = self.agent.post(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                req.send(body.unwrap_or(""))
                    .map_err(|e| format!("HTTP {method} error: {e}"))?
            }
        };

        let status = resp.status().as_u16();
        let text = resp
            .into_body()
            .read_to_string()
            .map_err(|e| format!("Read body error: {e}"))?;
        Ok(HttpResponse { status, body: text })
    }
}

pub struct CrazyDomainsClient {
    env: HashMap<String, String>,
    policy: SecurityPolicy,
    transport: Box<dyn HttpTransport>,
}

impl CrazyDomainsClient {
    pub fn from_env_with_proxy(proxy_config: &ProxyConfig) -> Result<Self, String> {
        let env: HashMap<String, String> = std::env::vars().collect();
        let transport = UreqTransport::from_proxy_config(proxy_config)?;
        Ok(Self::new(env, Box::new(transport)))
    }

    pub fn new(env: HashMap<String, String>, transport: Box<dyn HttpTransport>) -> Self {
        let policy = SecurityPolicy::from_env(&env);
        Self {
            env,
            policy,
            transport,
        }
    }

    pub fn policy(&self) -> &SecurityPolicy {
        &self.policy
    }

    fn get_env(&self, key: &str) -> Option<&str> {
        self.env
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    }

    fn is_sandbox(&self) -> bool {
        self.get_env("CRAZYDOMAINS_SANDBOX")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
            .unwrap_or(false)
    }

    fn base_url(&self) -> String {
        if let Some(proxy) = self.get_env("CRAZYDOMAINS_PROXY_URL") {
            return proxy.trim_end_matches('/').to_string();
        }
        if let Some(custom) = self.get_env("CRAZYDOMAINS_API_BASE_URL") {
            return custom.trim_end_matches('/').to_string();
        }
        if self.is_sandbox() {
            SANDBOX_BASE_URL.to_string()
        } else {
            PROD_BASE_URL.to_string()
        }
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let proxy_url = self.get_env("CRAZYDOMAINS_PROXY_URL");
        let mut headers: Vec<(String, String)> = vec![
            ("Accept".to_string(), "application/json".to_string()),
            (
                "User-Agent".to_string(),
                format!(
                    "crazydomains-domain-tools-mcp/{}",
                    env!("CARGO_PKG_VERSION")
                ),
            ),
        ];

        let req_id = generate_request_id();
        if proxy_url.is_some() {
            if let Some(tok) = self.get_env("CRAZYDOMAINS_PROXY_TOKEN") {
                headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
            }
            if let Some(api_key) = self.get_env("CRAZYDOMAINS_API_KEY") {
                let sig = compute_signature(&req_id, api_key);
                headers.push(("Api-Request-Id".to_string(), req_id));
                headers.push(("Api-Signature".to_string(), sig));
            }
        } else {
            let api_key = self.get_env("CRAZYDOMAINS_API_KEY").ok_or_else(|| {
                "Missing CrazyDomains / Dreamscape Reseller API credentials. Set CRAZYDOMAINS_API_KEY (or CRAZYDOMAINS_PROXY_URL)."
                    .to_string()
            })?;
            let sig = compute_signature(&req_id, api_key);
            headers.push(("Api-Request-Id".to_string(), req_id));
            headers.push(("Api-Signature".to_string(), sig));
        }

        if let Some(reseller_id) = self.get_env("CRAZYDOMAINS_RESELLER_ID") {
            headers.push(("Api-Reseller-Id".to_string(), reseller_id.to_string()));
        }

        let body_str = match body {
            Some(v) => {
                headers.push(("Content-Type".to_string(), "application/json".to_string()));
                Some(serde_json::to_string(v).map_err(|e| format!("JSON encode error: {e}"))?)
            }
            None => None,
        };

        let clean_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let mut url = format!("{}{clean_path}", self.base_url());
        if !query.is_empty() {
            let qs: Vec<String> = query
                .iter()
                .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
                .collect();
            url.push('?');
            url.push_str(&qs.join("&"));
        }

        let resp = self
            .transport
            .request(method, &url, &headers, body_str.as_deref())?;

        let parsed: Value = if resp.body.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str::<Value>(&resp.body)
                .unwrap_or_else(|_| json!({ "raw": resp.body }))
        };

        let api_error = parsed.get("status").and_then(|v| v.as_bool()) == Some(false)
            || parsed
                .get("status")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("error"))
            || parsed.get("success").and_then(|v| v.as_bool()) == Some(false);
        if resp.status >= 400 || api_error {
            let detail = parsed
                .get("error_message")
                .or_else(|| parsed.get("message"))
                .or_else(|| parsed.get("error"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    if resp.body.is_empty() {
                        format!("HTTP {}", resp.status)
                    } else {
                        resp.body.clone()
                    }
                });
            return Err(format!(
                "CrazyDomains API error (HTTP {}): {detail}",
                resp.status
            ));
        }

        Ok(parsed)
    }
}

pub fn generate_request_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("cd-{nanos:x}-{pid:x}-{seq:x}")
}

/// Computes Dreamscape / CrazyDomains Reseller REST API `Api-Signature`:
/// lowercase hex `MD5(request_id + api_key)`.
pub fn compute_signature(request_id: &str, api_key: &str) -> String {
    let mut input = Vec::with_capacity(request_id.len() + api_key.len());
    input.extend_from_slice(request_id.as_bytes());
    input.extend_from_slice(api_key.as_bytes());
    md5_hex(&input)
}

/// Zero-dependency RFC 1321 MD5 digest (hex-encoded lowercase).
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let o = i * 4;
            *word = u32::from_le_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn normalize_domain(raw: &str) -> Result<String, String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || !domain.contains('.')
        || domain.contains("..")
        || domain.contains('/')
        || domain.contains('\\')
        || domain.contains('?')
        || domain.contains('#')
        || domain.contains('@')
        || domain.chars().any(char::is_whitespace)
    {
        return Err(format!("Invalid domain: '{raw}'"));
    }
    Ok(domain)
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{compute_signature, md5_hex};

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex(b"hello"), "5d41402abc4b2a76b9719d911017c592");
        assert_eq!(
            compute_signature("req123", "secret"),
            md5_hex(b"req123secret")
        );
    }
}
