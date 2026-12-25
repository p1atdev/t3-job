use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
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
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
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
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Base64 => "base64",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hex" => Ok(Self::Hex),
            "base64" => Ok(Self::Base64),
            other => bail!("invalid signature encoding '{other}' (expected: hex or base64)"),
        }
    }
}

/// Validates a hook alias (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).
pub fn validate_alias(alias: &str) -> Result<()> {
    if alias.is_empty() || alias.len() > 64 {
        bail!("hook alias must be 1..=64 characters");
    }
    let mut chars = alias.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        bail!("hook alias must start with an ASCII letter or digit");
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        bail!("hook alias may contain only ASCII letters, digits, '.', '_', '-'");
    }
    Ok(())
}

/// Validates an HTTP signature header name (RFC 7230 token characters) and rejects reserved headers.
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
    match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}/<redacted>"),
        None => format!("{scheme}://{host}/<redacted>"),
    }
}

/// Computes HMAC-SHA256 signature value formatted with prefix and encoding.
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

/// Generates a cryptographically random hex ID with the given prefix.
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
        assert!(validate_webhook_url("https://hooks.example.com/wh/secret123").is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:8787/hook/tok").is_ok());
        assert!(validate_webhook_url("http://localhost:3000/hook?token=abc").is_ok());
        assert!(validate_webhook_url("http://[::1]:8080/hook").is_ok());

        // Rejected non-loopback HTTP & schemes
        assert!(validate_webhook_url("http://example.com/hook").is_err());
        assert!(validate_webhook_url("http://192.168.1.10:8080/hook").is_err());
        assert!(validate_webhook_url("http://0.0.0.0:8080/hook").is_err());
        assert!(validate_webhook_url("http://127.0.0.2:8080/hook").is_err());
        assert!(validate_webhook_url("file:///etc/passwd").is_err());
        assert!(validate_webhook_url("https://user:pass@example.com/hook").is_err());

        // Error message must NOT leak secret token
        let err = validate_webhook_url("http://evil.example/super_secret_token_999")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("super_secret_token_999"));
    }

    #[test]
    fn header_and_prefix_validation() {
        assert!(validate_header_name("X-T3-Job-Signature").is_ok());
        assert!(validate_header_name("Content-Type").is_err());
        assert!(validate_header_name("host").is_err());
        assert!(validate_header_name("Transfer-Encoding").is_err());
        assert!(validate_header_name("X-T3-Job-Dispatch-Id").is_err());

        assert!(validate_signature_prefix("sha256=").is_ok());
        assert!(validate_signature_prefix("").is_ok());
        assert!(validate_signature_prefix(" sha256=").is_err());
        assert!(validate_signature_prefix("sha256= ").is_err());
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
