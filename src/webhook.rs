use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_TYPE, HeaderName, HeaderValue, USER_AGENT};
use reqwest::redirect::Policy;

use crate::security::{is_loopback_url, sign_payload, validate_header_name, validate_webhook_url};
use crate::store::HookRecord;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// 1 initial attempt + up to 3 transient retries (500ms, 2s, 5s default backoff).
pub const MAX_ATTEMPTS: u32 = 4;

#[derive(Debug, Clone)]
pub struct DeliveryOutcome {
    pub delivered: bool,
    pub http_status: Option<u16>,
    pub attempts: u32,
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct WebhookClient {
    /// Used for loopback `http://` and loopback `https://` — unconditionally bypasses `HTTP(S)_PROXY`.
    loopback_client: Client,
    /// Used for non-loopback `https://` webhooks.
    https_client: Client,
    backoffs: [Duration; 3],
}

impl WebhookClient {
    /// Builds a webhook client using default timeouts and retry backoffs.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying HTTP clients cannot be constructed.
    pub fn new() -> Result<Self> {
        let backoffs = if let Ok(raw) = std::env::var("T3_JOB_WEBHOOK_RETRY_MS")
            && let Ok(base_ms) = raw.parse::<u64>()
        {
            let b = base_ms.min(2000);
            [
                Duration::from_millis(b),
                Duration::from_millis(b.saturating_mul(4)),
                Duration::from_millis(b.saturating_mul(10)),
            ]
        } else {
            [
                Duration::from_millis(500),
                Duration::from_secs(2),
                Duration::from_secs(5),
            ]
        };
        Self::with_timeouts(DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, backoffs)
    }

    /// Builds a webhook client with explicit timeouts and retry backoffs.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying HTTP clients cannot be constructed.
    pub fn with_timeouts(
        connect_timeout: Duration,
        request_timeout: Duration,
        backoffs: [Duration; 3],
    ) -> Result<Self> {
        let loopback_client = Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .redirect(Policy::none())
            .no_proxy()
            .build()
            .context("failed to construct loopback HTTP client")?;
        let https_client = Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .redirect(Policy::none())
            .build()
            .context("failed to construct HTTPS client")?;
        Ok(Self {
            loopback_client,
            https_client,
            backoffs,
        })
    }

    pub fn send(
        &self,
        hook: &HookRecord,
        event: &str,
        watch_id: &str,
        dispatch_id: i64,
        body: &[u8],
    ) -> DeliveryOutcome {
        // Re-validate URL right before dispatch (defense-in-depth).
        let validated_url = match validate_webhook_url(hook.url.expose()) {
            Ok(u) => u,
            Err(err) => return failure_outcome(0, None, format!("rejected webhook url: {err}")),
        };

        let signature_header = match build_signature_header(hook, body) {
            Ok(hdr) => hdr,
            Err(err) => return failure_outcome(0, None, err),
        };

        // [P1-1] Always bypass proxy for loopback URLs (including all plaintext http:// URLs).
        let client = if validated_url.scheme() == "http" || is_loopback_url(&validated_url) {
            &self.loopback_client
        } else {
            &self.https_client
        };

        let dispatch_id_str = dispatch_id.to_string();
        let mut last_status = None;
        let mut last_error = None;

        for attempt in 1..=MAX_ATTEMPTS {
            let mut req = client
                .post(validated_url.clone())
                .header(CONTENT_TYPE, "application/json")
                .header(USER_AGENT, format!("t3-job/{}", env!("CARGO_PKG_VERSION")))
                .header("X-T3-Job-Event", event)
                .header("X-T3-Job-Watch-Id", watch_id)
                .header("X-T3-Job-Dispatch-Id", &dispatch_id_str)
                .body(body.to_vec());

            if let Some((name, val)) = &signature_header {
                req = req.header(name.clone(), val.clone());
            }

            let (retryable, outcome) = evaluate_attempt(req, attempt);
            if let Some(done) = outcome {
                return done;
            }
            last_status = retryable.0;
            last_error = Some(retryable.1);
            self.sleep_backoff(attempt);
        }

        DeliveryOutcome {
            delivered: false,
            http_status: last_status,
            attempts: MAX_ATTEMPTS,
            error: last_error,
        }
    }

    fn sleep_backoff(&self, attempt: u32) {
        let delay = usize::try_from(attempt.saturating_sub(1))
            .ok()
            .and_then(|idx| self.backoffs.get(idx))
            .copied()
            .unwrap_or_default();
        if !delay.is_zero() {
            thread::sleep(delay);
        }
    }
}

fn evaluate_attempt(
    req: reqwest::blocking::RequestBuilder,
    attempt: u32,
) -> ((Option<u16>, String), Option<DeliveryOutcome>) {
    match req.send() {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if resp.status().is_success() {
                return (
                    (Some(code), String::new()),
                    Some(DeliveryOutcome {
                        delivered: true,
                        http_status: Some(code),
                        attempts: attempt,
                        error: None,
                    }),
                );
            }
            let transient = code == 429 || (500..=599).contains(&code);
            let msg = format!("webhook returned HTTP {code}");
            if !transient || attempt == MAX_ATTEMPTS {
                return (
                    (Some(code), msg.clone()),
                    Some(failure_outcome(attempt, Some(code), msg)),
                );
            }
            ((Some(code), msg), None)
        }
        Err(err) => {
            // Always strip URL from reqwest::Error so tokens never appear in DB/logs.
            let sanitized = err.without_url().to_string();
            let msg = format!("transport error: {sanitized}");
            if attempt == MAX_ATTEMPTS {
                return (
                    (None, msg.clone()),
                    Some(failure_outcome(attempt, None, msg)),
                );
            }
            ((None, msg), None)
        }
    }
}

fn build_signature_header(
    hook: &HookRecord,
    body: &[u8],
) -> Result<Option<(HeaderName, HeaderValue)>, String> {
    let Some(secret) = &hook.secret else {
        return Ok(None);
    };
    validate_header_name(&hook.header).map_err(|err| format!("invalid signature header: {err}"))?;
    let sig_value = sign_payload(secret.expose(), body, hook.encoding, &hook.prefix)
        .map_err(|err| format!("failed to compute HMAC signature: {err}"))?;
    let name = HeaderName::from_bytes(hook.header.as_bytes())
        .map_err(|_| "invalid signature header or value".to_string())?;
    let val = HeaderValue::from_str(&sig_value)
        .map_err(|_| "invalid signature header or value".to_string())?;
    Ok(Some((name, val)))
}

const fn failure_outcome(
    attempts: u32,
    http_status: Option<u16>,
    error: String,
) -> DeliveryOutcome {
    DeliveryOutcome {
        delivered: false,
        http_status,
        attempts,
        error: Some(error),
    }
}
