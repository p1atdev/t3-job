use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::{Host, Url};

type HmacSha256 = Hmac<Sha256>;

const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-type",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    "user-agent",
    "x-t3-job-event",
    "x-t3-job-watch-id",
    "x-t3-job-dispatch-id",
];

/// Secret string wrapper that never prints its inner value in Debug formatting.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SignatureEncoding {
    #[default]
    Hex,
    Base64,
}

impl SignatureEncoding {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Base64 => "base64",
        }
    }

    /// Parses a signature encoding name (`hex` or `base64`).
    ///
    /// # Errors
    ///
    /// Returns an error if `raw` is not a supported signature encoding.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hex" => Ok(Self::Hex),
            "base64" => Ok(Self::Base64),
            other => bail!("invalid signature encoding '{other}' (expected: hex or base64)"),
        }
    }
}

/// Validates a hook alias (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).
///
/// # Errors
///
/// Returns an error if `alias` is empty, exceeds 64 characters, or contains disallowed characters.
pub fn validate_alias(alias: &str) -> Result<()> {
    let mut chars = alias.chars();
    let Some(first) = chars.next() else {
        bail!("hook alias must be 1..=64 characters");
    };
    if alias.len() > 64 {
        bail!("hook alias must be 1..=64 characters");
    }
    if !first.is_ascii_alphanumeric() {
        bail!("hook alias must start with an ASCII letter or digit");
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        bail!("hook alias may contain only ASCII letters, digits, '.', '_', '-'");
    }
    Ok(())
}

/// Validates an HTTP signature header name (RFC 7230 token characters) and rejects reserved headers.
///
/// # Errors
///
/// Returns an error if `header` is empty, too long, contains invalid characters, or is reserved.
pub fn validate_header_name(header: &str) -> Result<()> {
    if header.is_empty() || header.len() > 128 {
        bail!("signature header name must be 1..=128 characters");
    }
    if !header.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    }) {
        bail!("invalid HTTP header name '{header}'");
    }
    let lower = header.to_ascii_lowercase();
    if RESERVED_HEADERS.contains(&lower.as_str()) {
        bail!("header name '{header}' is reserved and cannot be used as a signature header");
    }
    Ok(())
}

/// Validates signature prefix: rejects control chars, excessive length, and leading/trailing whitespace.
///
/// # Errors
///
/// Returns an error if `prefix` exceeds 64 bytes, contains control characters, or has surrounding whitespace.
pub fn validate_signature_prefix(prefix: &str) -> Result<()> {
    if prefix.len() > 64 || prefix.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("invalid signature prefix");
    }
    if prefix != prefix.trim() {
        bail!("signature prefix must not contain leading or trailing whitespace");
    }
    Ok(())
}

/// Returns true iff `url` targets a strictly allowed loopback host (`127.0.0.1`, `localhost`, `[::1]`).
#[must_use]
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validates webhook URL strictly (fail-closed):
/// - Allows ONLY `https://...` or loopback `http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...`
/// - Rejects control characters, non-loopback plain HTTP, unsupported schemes, and embedded userinfo.
/// - Never includes the raw URL in error messages to prevent token leakage.
///
/// # Errors
///
/// Returns an error if the URL is empty, malformed, contains credentials or control characters,
/// or uses a disallowed scheme or non-loopback plaintext HTTP host.
pub fn validate_webhook_url(raw: &str) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("webhook URL cannot be empty");
    }
    if trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        bail!("webhook URL contains invalid control characters");
    }
    let parsed = Url::parse(trimmed).map_err(|_| anyhow::anyhow!("invalid webhook URL syntax"))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("webhook URL must not contain embedded userinfo credentials");
    }

    match parsed.scheme() {
        "https" => {
            if parsed.host().is_none() {
                bail!("https webhook URL must include a host");
            }
            Ok(parsed)
        }
        "http" => {
            if !is_loopback_url(&parsed) {
                bail!(
                    "plaintext http:// webhook URL is rejected for non-loopback host (allowed: https://, http://127.0.0.1, http://localhost, http://[::1])"
                );
            }
            Ok(parsed)
        }
        scheme => {
            bail!("unsupported webhook URL scheme '{scheme}' (allowed: https, or loopback http)");
        }
    }
}

/// Masks path, query, fragment, and userinfo of a webhook URL so tokens are never exposed.
#[must_use]
pub fn redact_url(raw: &str) -> String {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return "<redacted-url>".to_string();
    };
    let scheme = parsed.scheme();
    let host = match parsed.host() {
        Some(Host::Ipv6(ip)) => format!("[{ip}]"),
        Some(other) => other.to_string(),
        None => "<no-host>".to_string(),
    };
    parsed.port().map_or_else(
        || format!("{scheme}://{host}/<redacted>"),
        |port| format!("{scheme}://{host}:{port}/<redacted>"),
    )
}

/// Computes HMAC-SHA256 signature value formatted with prefix and encoding.
///
/// # Errors
///
/// Returns an error if the HMAC key initialization fails.
pub fn sign_payload(
    secret: &str,
    body: &[u8],
    encoding: SignatureEncoding,
    prefix: &str,
) -> Result<String> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow::anyhow!("failed to initialize HMAC-SHA256"))?;
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let encoded = match encoding {
        SignatureEncoding::Hex => hex::encode(bytes),
        SignatureEncoding::Base64 => base64::engine::general_purpose::STANDARD.encode(bytes),
    };
    Ok(format!("{prefix}{encoded}"))
}

/// Validates a T3 Code thread ID (non-empty, 1..=1024 bytes, no whitespace or control characters).
///
/// # Errors
///
/// Returns an error if `thread_id` is empty, exceeds 1024 bytes, or contains whitespace or control characters.
pub fn validate_thread_id(thread_id: &str) -> Result<()> {
    if thread_id.is_empty() || thread_id.len() > 1024 {
        bail!("thread_id must be 1..=1024 bytes");
    }
    if thread_id
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("thread_id must not contain whitespace or control characters");
    }
    Ok(())
}

/// Constant-time equality comparison for bearer tokens / secrets without length leakage.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    let mut diff = 0u8;
    for (&x, &y) in ha.iter().zip(hb.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0 && a.len() == b.len()
}

/// Generates a cryptographically random hex ID with the given prefix.
///
/// # Errors
///
/// Returns an error if the OS random generator fails.
pub fn random_id(prefix: &str) -> Result<String> {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf)
        .map_err(|e| anyhow::anyhow!("failed to generate random bytes: {e}"))?;
    Ok(format!("{prefix}{}", hex::encode(buf)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_url_validation_rules() {
        let _u = validate_webhook_url("https://hooks.example.com/wh/secret123").unwrap();
        let _u = validate_webhook_url("http://127.0.0.1:8787/hook/tok").unwrap();
        let _u = validate_webhook_url("http://localhost:3000/hook?token=abc").unwrap();
        let _u = validate_webhook_url("http://[::1]:8080/hook").unwrap();

        // Rejected non-loopback HTTP & schemes
        let _e = validate_webhook_url("http://example.com/hook").unwrap_err();
        let _e = validate_webhook_url("http://192.168.1.10:8080/hook").unwrap_err();
        let _e = validate_webhook_url("http://0.0.0.0:8080/hook").unwrap_err();
        let _e = validate_webhook_url("http://127.0.0.2:8080/hook").unwrap_err();
        let _e = validate_webhook_url("file:///etc/passwd").unwrap_err();
        let _e = validate_webhook_url("https://user:pass@example.com/hook").unwrap_err();

        // Error message must NOT leak secret token
        let err = validate_webhook_url("http://evil.example/super_secret_token_999")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("super_secret_token_999"));
    }

    #[test]
    fn header_and_prefix_validation() {
        validate_header_name("X-T3-Job-Signature").unwrap();
        let _e = validate_header_name("Content-Type").unwrap_err();
        let _e = validate_header_name("host").unwrap_err();
        let _e = validate_header_name("Transfer-Encoding").unwrap_err();
        let _e = validate_header_name("X-T3-Job-Dispatch-Id").unwrap_err();

        validate_signature_prefix("sha256=").unwrap();
        validate_signature_prefix("").unwrap();
        let _e = validate_signature_prefix(" sha256=").unwrap_err();
        let _e = validate_signature_prefix("sha256= ").unwrap_err();
    }

    #[test]
    fn redact_url_hides_path_and_query() {
        let masked = redact_url("https://t3.example.com:8443/api/webhook/tok_secret?key=xyz#frag");
        assert_eq!(masked, "https://t3.example.com:8443/<redacted>");
        assert!(!masked.contains("tok_secret"));
        assert!(!masked.contains("xyz"));

        let masked_v6 = redact_url("http://[::1]:9000/secret");
        assert_eq!(masked_v6, "http://[::1]:9000/<redacted>");
    }

    #[test]
    fn hmac_signing_hex_and_base64() {
        let sig_hex = sign_payload(
            "my-secret",
            b"{\"hello\":\"world\"}",
            SignatureEncoding::Hex,
            "sha256=",
        )
        .unwrap();
        assert!(sig_hex.starts_with("sha256="));
        assert_eq!(sig_hex.len(), "sha256=".len() + 64);

        let sig_b64 = sign_payload(
            "my-secret",
            b"{\"hello\":\"world\"}",
            SignatureEncoding::Base64,
            "",
        )
        .unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&sig_b64)
                .unwrap()
                .len(),
            32
        );
    }
}
