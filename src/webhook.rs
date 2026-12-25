use std::thread;
use std::time::Duration;

use reqwest::blocking::Client;
use reqwest::header::{CONTENT_TYPE, HeaderName, HeaderValue, USER_AGENT};
use reqwest::redirect::Policy;

use crate::security::{sign_payload, validate_header_name, validate_webhook_url};
use crate::store::HookRecord;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone)]
pub struct DeliveryOutcome {
    pub delivered: bool,
    pub http_status: Option<u16>,
    pub attempts: u32,
    pub error: Option<String>,
}

pub struct WebhookClient {
    client: Client,
    base_backoff: Duration,
}

impl WebhookClient {
    pub fn new() -> Self {
        let base_backoff_ms = std::env::var("T3_JOB_WEBHOOK_RETRY_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(200)
            .min(2000);
        Self::with_timeouts(
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_REQUEST_TIMEOUT,
            Duration::from_millis(base_backoff_ms),
        )
    }

    pub fn with_timeouts(
        connect_timeout: Duration,
        request_timeout: Duration,
        base_backoff: Duration,
    ) -> Self {
        let client = Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .redirect(Policy::none())
            .build()
            .expect("failed to construct HTTP client");
        Self {
            client,
            base_backoff,
        }
    }

    pub fn send(
        &self,
        hook: &HookRecord,
        event: &str,
        watch_id: &str,
        body: &[u8],
    ) -> DeliveryOutcome {
        // Re-validate URL right before dispatch (defense-in-depth).
        let validated_url = match validate_webhook_url(hook.url.expose()) {
            Ok(u) => u,
            Err(err) => {
                return DeliveryOutcome {
                    delivered: false,
                    http_status: None,
                    attempts: 0,
                    error: Some(format!("rejected webhook url: {err}")),
                };
            }
        };

        let signature_header = if let Some(secret) = &hook.secret {
            if let Err(err) = validate_header_name(&hook.header) {
                return DeliveryOutcome {
                    delivered: false,
                    http_status: None,
                    attempts: 0,
                    error: Some(format!("invalid signature header: {err}")),
                };
            }
            let sig_value = match sign_payload(secret.expose(), body, hook.encoding, &hook.prefix) {
                Ok(v) => v,
                Err(err) => {
                    return DeliveryOutcome {
                        delivered: false,
                        http_status: None,
                        attempts: 0,
                        error: Some(format!("failed to compute HMAC signature: {err}")),
                    };
                }
            };
            match (
                HeaderName::from_bytes(hook.header.as_bytes()),
                HeaderValue::from_str(&sig_value),
            ) {
                (Ok(name), Ok(val)) => Some((name, val)),
                _ => {
                    return DeliveryOutcome {
                        delivered: false,
                        http_status: None,
                        attempts: 0,
                        error: Some("invalid signature header or value".to_string()),
                    };
                }
            }
        } else {
            None
        };

        let mut last_status = None;
        let mut last_error = None;

        for attempt in 1..=MAX_ATTEMPTS {
            let mut req = self
                .client
                .post(validated_url.clone())
                .header(CONTENT_TYPE, "application/json")
                .header(USER_AGENT, format!("t3-job/{}", env!("CARGO_PKG_VERSION")))
                .header("X-T3-Job-Event", event)
                .header("X-T3-Job-Watch-Id", watch_id)
                .body(body.to_vec());

            if let Some((ref name, ref val)) = signature_header {
                req = req.header(name.clone(), val.clone());
            }

            match req.send() {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    last_status = Some(code);
                    if resp.status().is_success() {
                        return DeliveryOutcome {
                            delivered: true,
                            http_status: Some(code),
                            attempts: attempt,
                            error: None,
                        };
                    }
                    let transient = code == 429 || (500..=599).contains(&code);
                    last_error = Some(format!("webhook returned HTTP {code}"));
                    if !transient || attempt == MAX_ATTEMPTS {
                        return DeliveryOutcome {
                            delivered: false,
                            http_status: last_status,
                            attempts: attempt,
                            error: last_error,
                        };
                    }
                }
                Err(err) => {
                    // Always strip URL from reqwest::Error so tokens never appear in DB/logs.
                    let sanitized = err.without_url().to_string();
                    last_error = Some(format!("transport error: {sanitized}"));
                    if attempt == MAX_ATTEMPTS {
                        return DeliveryOutcome {
                            delivered: false,
                            http_status: last_status,
                            attempts: attempt,
                            error: last_error,
                        };
                    }
                }
            }

            let delay = self.base_backoff.saturating_mul(1u32 << (attempt - 1));
            if !delay.is_zero() {
                thread::sleep(delay);
            }
        }

        DeliveryOutcome {
            delivered: false,
            http_status: last_status,
            attempts: MAX_ATTEMPTS,
            error: last_error,
        }
    }
}

impl Default for WebhookClient {
    fn default() -> Self {
        Self::new()
    }
}
