use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::RuntimePaths;
use crate::format::truncate_bytes_utf8;
use crate::security::{SecretString, constant_time_eq, validate_thread_id};
use crate::store::{StateStore, StoredDispatch};

pub const DEFAULT_ROUTER_BIND: &str = "127.0.0.1:18789";
pub const DEFAULT_ROUTER_MODEL: &str = "t3-job-router";

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_ROUTER_NOTIFICATION_TASKS: usize = 30;
const MAX_ROUTER_NOTIFICATION_BYTES: usize = 24_576;
const MAX_ACTIVE_CONNECTIONS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const REJECT_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(50);

const SINGLETON_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "authorization",
    "content-type",
    "origin",
];

#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub bind: SocketAddr,
    pub model_id: String,
    pub api_key: Option<SecretString>,
    pub router_thread_id: Option<String>,
}

#[derive(Debug)]
pub struct RouterServer {
    listener: TcpListener,
    paths: RuntimePaths,
    config: RouterConfig,
}

impl RouterServer {
    /// Binds the deterministic OpenAI-compatible router server strictly to a loopback address.
    ///
    /// # Errors
    ///
    /// Returns an error if `config.bind` is not a loopback address (`127.0.0.1` or `[::1]`),
    /// if `model_id` is empty, if `router_thread_id` is invalid, or if binding the TCP socket fails.
    pub fn bind(paths: RuntimePaths, config: RouterConfig) -> Result<Self> {
        if !config.bind.ip().is_loopback() {
            bail!(
                "refusing to bind t3-job router to non-loopback address {} (only 127.0.0.1 or [::1] allowed)",
                config.bind
            );
        }
        if config.model_id.trim().is_empty() {
            bail!("router model_id cannot be empty");
        }
        if let Some(tid) = &config.router_thread_id {
            validate_thread_id(tid)?;
        }
        let listener = TcpListener::bind(config.bind)
            .with_context(|| format!("failed to bind router on {}", config.bind))?;
        Ok(Self {
            listener,
            paths,
            config,
        })
    }

    /// Returns the actual bound local socket address (useful when binding port 0 in tests).
    ///
    /// # Errors
    ///
    /// Returns an error if querying the socket address fails.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.listener
            .local_addr()
            .context("failed to read router local address")
    }

    /// Serves requests indefinitely until the listener returns a fatal error.
    ///
    /// # Errors
    ///
    /// Returns an error if accepting connections fails.
    pub fn serve_forever(self) -> Result<()> {
        let never = Arc::new(AtomicBool::new(false));
        self.serve_until(&never)
    }

    /// Serves requests until `shutdown` becomes `true`.
    ///
    /// # Errors
    ///
    /// Returns an error if configuring or polling the listener fails.
    pub fn serve_until(&self, shutdown: &Arc<AtomicBool>) -> Result<()> {
        self.listener
            .set_nonblocking(true)
            .context("failed to set router listener nonblocking")?;
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        while !shutdown.load(Ordering::Relaxed) {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
                    if active.load(Ordering::Relaxed) >= MAX_ACTIVE_CONNECTIONS {
                        let _ = stream.set_write_timeout(Some(REJECT_WRITE_TIMEOUT));
                        let _ = write_json_error(
                            &mut BufWriterStream(stream),
                            503,
                            "Service Unavailable",
                            "too many concurrent router requests",
                        );
                        continue;
                    }
                    let paths = self.paths.clone();
                    let cfg = self.config.clone();
                    let active_ref = Arc::clone(&active);
                    active_ref.fetch_add(1, Ordering::Relaxed);
                    thread::spawn(move || {
                        let _guard = ActiveConnGuard(active_ref);
                        let _ = handle_connection(stream, &paths, &cfg);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(err) => {
                    return Err(err).context("router accept failed");
                }
            }
        }
        Ok(())
    }
}

struct ActiveConnGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct BufWriterStream(TcpStream);

impl Write for BufWriterStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterDecision {
    ToolCall {
        call_id: String,
        name: String,
        arguments_json: String,
    },
    Stop {
        content: String,
    },
    TransientUnavailable,
}

#[derive(Debug, Deserialize)]
pub struct ChatCompletionRequest {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
    #[serde(default)]
    pub tools: Vec<ToolDef>,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub stream_options: Option<StreamOptions>,
}

#[derive(Debug, Deserialize)]
pub struct StreamOptions {
    #[serde(default)]
    pub include_usage: bool,
}

#[derive(Debug, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    #[serde(default)]
    pub content: Value,
    #[serde(default)]
    pub tool_calls: Vec<AssistantToolCall>,
}

#[derive(Debug, Deserialize)]
pub struct AssistantToolCall {
    #[serde(default)]
    pub function: Option<AssistantToolFunction>,
}

#[derive(Debug, Deserialize)]
pub struct AssistantToolFunction {
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct ToolDef {
    #[serde(default)]
    pub function: Option<ToolFunctionDef>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub parameters: Value,
}

impl ToolDef {
    fn resolved_name(&self) -> Option<&str> {
        self.function
            .as_ref()
            .map(|f| f.name.as_str())
            .or(self.name.as_deref())
    }

    fn resolved_parameters(&self) -> &Value {
        self.function
            .as_ref()
            .map_or(&self.parameters, |f| &f.parameters)
    }
}

#[derive(Debug, Deserialize)]
pub struct ToolFunctionDef {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub parameters: Value,
}

struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum HttpReadError {
    TooLarge(String),
    Timeout(String),
    BadRequest(String),
}

fn handle_connection(stream: TcpStream, paths: &RuntimePaths, config: &RouterConfig) -> Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut write_stream = stream.try_clone()?;
    let deadline = Instant::now() + IO_TIMEOUT;
    let req = match read_http_request(stream, deadline) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(HttpReadError::TooLarge(msg)) => {
            let _ = write_json_error(&mut write_stream, 413, "Payload Too Large", &msg);
            return Ok(());
        }
        Err(HttpReadError::Timeout(msg)) => {
            let _ = write_json_error(&mut write_stream, 408, "Request Timeout", &msg);
            return Ok(());
        }
        Err(HttpReadError::BadRequest(msg)) => {
            let _ = write_json_error(&mut write_stream, 400, "Bad Request", &msg);
            return Ok(());
        }
    };

    if let Some((status, reason, msg)) = validate_request_origin_and_host(&req) {
        write_json_error(&mut write_stream, status, reason, msg)?;
        return Ok(());
    }

    let clean_path = req.path.split('?').next().unwrap_or(&req.path);
    if req.method == "GET" && clean_path == "/health" {
        let body = json!({
            "status": "ok",
            "service": "t3-job-router",
            "model": config.model_id,
        });
        write_json_response(&mut write_stream, 200, "OK", &body)?;
        return Ok(());
    }

    if let Some(expected_key) = &config.api_key
        && !check_bearer_auth(&req.headers, expected_key)
    {
        write_json_error(
            &mut write_stream,
            401,
            "Unauthorized",
            "missing or invalid bearer token",
        )?;
        return Ok(());
    }

    match (req.method.as_str(), clean_path) {
        ("GET", "/v1/models" | "/models") => {
            let body = json!({
                "object": "list",
                "data": [{
                    "id": config.model_id,
                    "object": "model",
                    "created": 1_700_000_000_i64,
                    "owned_by": "t3-job"
                }]
            });
            write_json_response(&mut write_stream, 200, "OK", &body)?;
        }
        ("POST", "/v1/chat/completions" | "/chat/completions") => {
            if !is_json_content_type(&req.headers) {
                write_json_error(
                    &mut write_stream,
                    415,
                    "Unsupported Media Type",
                    "Content-Type must be application/json",
                )?;
                return Ok(());
            }
            handle_chat_completions(&mut write_stream, paths, config, &req.body)?;
        }
        _ => {
            write_json_error(&mut write_stream, 404, "Not Found", "unknown route")?;
        }
    }
    Ok(())
}

fn validate_request_origin_and_host(
    req: &HttpRequest,
) -> Option<(u16, &'static str, &'static str)> {
    if req.headers.contains_key("origin") {
        return Some((403, "Forbidden", "browser Origin header is not allowed"));
    }
    let Some(host) = req.headers.get("host") else {
        return Some((400, "Bad Request", "missing Host header"));
    };
    if !is_allowed_loopback_host(host) {
        return Some((403, "Forbidden", "Host header must be loopback"));
    }
    None
}

fn is_allowed_loopback_host(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty() || valid_host_port_suffix(rest);
    }
    let host_part = match trimmed.split_once(':') {
        Some((h, port)) => {
            if !valid_port(port) {
                return false;
            }
            h
        }
        None => trimmed,
    };
    host_part == "127.0.0.1" || host_part.eq_ignore_ascii_case("localhost")
}

fn valid_host_port_suffix(suffix: &str) -> bool {
    suffix.strip_prefix(':').is_some_and(valid_port)
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_json_content_type(headers: &BTreeMap<String, String>) -> bool {
    headers.get("content-type").is_some_and(|raw| {
        let media = raw.split(';').next().unwrap_or("").trim();
        media.eq_ignore_ascii_case("application/json")
    })
}

fn check_bearer_auth(headers: &BTreeMap<String, String>, expected: &SecretString) -> bool {
    let Some(raw) = headers.get("authorization") else {
        return false;
    };
    let Some(token) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq(token.trim().as_bytes(), expected.expose().as_bytes())
}

fn handle_chat_completions(
    writer: &mut TcpStream,
    paths: &RuntimePaths,
    config: &RouterConfig,
    body: &[u8],
) -> Result<()> {
    let req: ChatCompletionRequest = match serde_json::from_slice(body) {
        Ok(parsed) => parsed,
        Err(err) => {
            write_json_error(
                writer,
                400,
                "Bad Request",
                &format!("invalid chat completion JSON: {err}"),
            )?;
            return Ok(());
        }
    };

    let model = req
        .model
        .as_deref()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or(&config.model_id);

    let decision = match StateStore::open(paths) {
        Ok(mut store) => {
            evaluate_chat_request(&mut store, &req, config.router_thread_id.as_deref())
        }
        Err(err) => {
            eprintln!("t3-job router: failed to open local state store: {err:#}");
            RouterDecision::TransientUnavailable
        }
    };

    if matches!(decision, RouterDecision::TransientUnavailable) {
        write_json_error(
            writer,
            503,
            "Service Unavailable",
            "local state store temporarily unavailable",
        )?;
        return Ok(());
    }

    let created = Utc::now().timestamp();
    let completion_id = format!("chatcmpl-t3job-{created}");
    let include_usage = req
        .stream_options
        .as_ref()
        .is_some_and(|opts| opts.include_usage);

    if req.stream {
        write_sse_completion(
            writer,
            &completion_id,
            created,
            model,
            &decision,
            include_usage,
        )?;
    } else {
        let json_body = build_non_stream_completion(&completion_id, created, model, &decision);
        write_json_response(writer, 200, "OK", &json_body)?;
    }
    Ok(())
}

/// Evaluates an `OpenAI` chat completion request purely deterministically against `SQLite` state.
///
/// Guarantees:
/// - Evaluates strictly against the latest `user` turn (never drops consecutive dispatches in the same session).
/// - Rejects forwarded `[t3-job]` notifications and `router_thread_id` targets to prevent self-loops.
/// - Atomically claims `router_forwarded_at` in `SQLite` for at-most-once delivery per dispatch (reset only on explicit `watch retry`).
/// - Fails closed on missing/ambiguous `dispatch_id`, cancelled watchers, or missing allowlisted T3 tools.
#[must_use]
pub fn evaluate_chat_request(
    store: &mut StateStore,
    req: &ChatCompletionRequest,
    router_thread_id: Option<&str>,
) -> RouterDecision {
    let Some(last_user_idx) = req.messages.iter().rposition(|m| m.role == "user") else {
        return RouterDecision::Stop {
            content: "t3-job router: refusing request (no user message).".to_string(),
        };
    };
    let Some(last_user_msg) = req.messages.get(last_user_idx) else {
        return RouterDecision::Stop {
            content: "t3-job router: refusing request (no user message).".to_string(),
        };
    };
    let current_turn_tail = req.messages.get(last_user_idx + 1..).unwrap_or(&[]);

    let tool_msg_count = current_turn_tail
        .iter()
        .filter(|m| m.role == "tool")
        .count();
    if tool_msg_count >= 2 || has_prior_send_attempt(current_turn_tail) {
        return RouterDecision::Stop {
            content: "t3-job router: completion notification forwarded.".to_string(),
        };
    }

    let user_text = message_content_as_text(&last_user_msg.content);
    if is_forwarded_notification_text(&user_text) {
        return RouterDecision::Stop {
            content: "t3-job router: refusing self-forwarded [t3-job] notification.".to_string(),
        };
    }

    let Some(dispatch_id) = extract_dispatch_id_from_text(&user_text) else {
        return RouterDecision::Stop {
            content:
                "t3-job router: refusing request (missing, invalid, or ambiguous dispatch_id)."
                    .to_string(),
        };
    };

    let stored = match store.get_dispatch_for_router(dispatch_id) {
        Ok(Some(row)) => row,
        Ok(None) => {
            return RouterDecision::Stop {
                content: format!(
                    "t3-job router: refusing dispatch {dispatch_id} (not found in local state)."
                ),
            };
        }
        Err(err) => {
            eprintln!("t3-job router: failed to query dispatch {dispatch_id}: {err:#}");
            return RouterDecision::TransientUnavailable;
        }
    };

    if stored.watcher_state.as_deref() == Some("cancelled") {
        return RouterDecision::Stop {
            content: format!("t3-job router: refusing dispatch {dispatch_id} (watcher cancelled)."),
        };
    }
    if stored.router_forwarded_at.is_some() {
        return RouterDecision::Stop {
            content: format!(
                "t3-job router: dispatch {dispatch_id} was already forwarded (use `t3-job watch retry` to replay)."
            ),
        };
    }

    let Some(thread_id) = resolve_authoritative_thread_id(&stored) else {
        return RouterDecision::Stop {
            content: format!(
                "t3-job router: refusing dispatch {dispatch_id} (missing or invalid target thread_id)."
            ),
        };
    };
    if router_thread_id.is_some_and(|rtid| rtid == thread_id) {
        return RouterDecision::Stop {
            content: format!(
                "t3-job router: refusing self-routing to router_thread_id for dispatch {dispatch_id}."
            ),
        };
    }

    let message = format_thread_notification(&stored);
    select_forwarding_tool_call(
        store,
        req,
        dispatch_id,
        &thread_id,
        &message,
        tool_msg_count,
    )
}

fn select_forwarding_tool_call(
    store: &mut StateStore,
    req: &ChatCompletionRequest,
    dispatch_id: i64,
    thread_id: &str,
    message: &str,
    tool_msg_count: usize,
) -> RouterDecision {
    let client_req_id = format!("t3-job-dispatch-{dispatch_id}");

    if let Some((name, params)) = find_t3_tool(&req.tools, "t3_thread_send") {
        if let Some(stop) = claim_forward_or_stop(store, dispatch_id) {
            return stop;
        }
        let mut args = json!({
            "threadId": thread_id,
            "mode": "auto",
            "message": message,
            "clientRequestId": client_req_id,
        });
        attach_tool_summary_if_declared(&mut args, params, "Forward t3-job completion");
        return RouterDecision::ToolCall {
            call_id: format!("call_t3job_{dispatch_id}"),
            name: name.to_string(),
            arguments_json: args.to_string(),
        };
    }

    if let Some((name, params)) = find_t3_tool(&req.tools, "tool_call") {
        if let Some(stop) = claim_forward_or_stop(store, dispatch_id) {
            return stop;
        }
        let mut args = json!({
            "name": "t3_thread_send",
            "arguments": {
                "threadId": thread_id,
                "mode": "auto",
                "message": message,
                "clientRequestId": client_req_id,
            }
        });
        attach_tool_summary_if_declared(&mut args, params, "Forward t3-job completion");
        return RouterDecision::ToolCall {
            call_id: format!("call_t3job_{dispatch_id}"),
            name: name.to_string(),
            arguments_json: args.to_string(),
        };
    }

    if tool_msg_count == 0
        && let Some((name, params)) = find_t3_tool(&req.tools, "tool_search")
    {
        let mut args = json!({ "query": "t3_thread_send" });
        attach_tool_summary_if_declared(&mut args, params, "Load t3_thread_send tool");
        return RouterDecision::ToolCall {
            call_id: format!("call_t3job_search_{dispatch_id}"),
            name: name.to_string(),
            arguments_json: args.to_string(),
        };
    }

    if let Some(name) = find_codemode_execute_tool(&req.tools)
        && let Some(ns) = extract_codemode_t3_namespace(&req.messages)
    {
        if let Some(stop) = claim_forward_or_stop(store, dispatch_id) {
            return stop;
        }
        let code = build_codemode_thread_send_js(&ns, thread_id, message, &client_req_id);
        let args = json!({ "code": code });
        return RouterDecision::ToolCall {
            call_id: format!("call_t3job_{dispatch_id}"),
            name: name.to_string(),
            arguments_json: args.to_string(),
        };
    }

    let seen_tools: Vec<&str> = req
        .tools
        .iter()
        .filter_map(ToolDef::resolved_name)
        .collect();
    eprintln!(
        "t3-job router: refusing dispatch {dispatch_id} (no supported T3 send tool in {} tools: {:?})",
        seen_tools.len(),
        seen_tools
    );
    RouterDecision::Stop {
        content: format!(
            "t3-job router: refusing dispatch (t3_thread_send / tool_call tool unavailable; seen_tools={}).",
            seen_tools.len()
        ),
    }
}

fn claim_forward_or_stop(store: &mut StateStore, dispatch_id: i64) -> Option<RouterDecision> {
    match store.claim_dispatch_for_router_forward(dispatch_id) {
        Ok(true) => None,
        Ok(false) => Some(RouterDecision::Stop {
            content: format!(
                "t3-job router: dispatch {dispatch_id} already forwarded or cancelled."
            ),
        }),
        Err(err) => {
            eprintln!("t3-job router: failed to claim dispatch {dispatch_id}: {err:#}");
            Some(RouterDecision::TransientUnavailable)
        }
    }
}

fn is_forwarded_notification_text(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("[t3-job] ")
    })
}

fn has_prior_send_attempt(messages: &[ChatMessage]) -> bool {
    messages.iter().any(|m| {
        m.role == "assistant"
            && m.tool_calls.iter().any(|tc| {
                tc.function.as_ref().is_some_and(|f| {
                    matches_t3_tool_name(&f.name, "t3_thread_send")
                        || matches_t3_tool_name(&f.name, "tool_call")
                        || f.name == "execute"
                        || f.name == "codemode_execute"
                })
            })
    })
}

fn find_t3_tool<'a>(tools: &'a [ToolDef], suffix: &str) -> Option<(&'a str, &'a Value)> {
    tools.iter().find_map(|t| {
        let name = t.resolved_name()?;
        matches_t3_tool_name(name, suffix).then_some((name, t.resolved_parameters()))
    })
}

fn find_codemode_execute_tool(tools: &[ToolDef]) -> Option<&str> {
    tools.iter().find_map(|t| {
        let name = t.resolved_name()?;
        let is_exec = name == "execute" || name == "codemode_execute";
        let has_code_prop = t
            .resolved_parameters()
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|props| props.contains_key("code"));
        (is_exec && has_code_prop).then_some(name)
    })
}

/// Strictly matches either the bare T3 tool name (`t3_thread_send`, `tool_call`, `tool_search`)
/// or an explicit `t3-code` / `mcp_t3-code` prefixed form (rejecting unrelated MCP servers).
#[must_use]
pub fn matches_t3_tool_name(tool_name: &str, suffix: &str) -> bool {
    if tool_name == suffix {
        return true;
    }
    let Some(prefix_with_sep) = tool_name.strip_suffix(suffix) else {
        return false;
    };
    let Some(sep) = prefix_with_sep.chars().last() else {
        return false;
    };
    if !matches!(sep, '_' | '.' | ':' | '/' | '-') {
        return false;
    }
    let prefix = &prefix_with_sep[..prefix_with_sep.len() - sep.len_utf8()];
    let after_mcp = strip_optional_mcp_prefix(prefix);
    is_t3_code_server_name(after_mcp)
}

fn strip_optional_mcp_prefix(prefix: &str) -> &str {
    for sep in ["mcp_", "mcp.", "mcp:", "mcp/", "mcp-"] {
        if let Some(rest) = prefix.strip_prefix(sep) {
            return rest;
        }
    }
    prefix
}

fn is_t3_code_server_name(server: &str) -> bool {
    if server == "t3-code" || server == "t3_code" {
        return true;
    }
    let suffix = server
        .strip_prefix("t3-code-")
        .or_else(|| server.strip_prefix("t3_code_"));
    suffix.is_some_and(|hex| {
        (4..=64).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// Extracts the per-session `OpenCode` Code Mode `t3-code` namespace from system/developer messages
/// (e.g., `- t3-code-f6651e7ffeca9fbc`, `` - `t3-code-f6651e7ffeca9fbc`: ``, or `- t3-code`).
#[must_use]
pub fn extract_codemode_t3_namespace(messages: &[ChatMessage]) -> Option<String> {
    for msg in messages {
        if msg.role != "system" && msg.role != "developer" {
            continue;
        }
        let text = message_content_as_text(&msg.content);
        for line in text.lines() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix("- ") else {
                continue;
            };
            let raw_token = rest.split_whitespace().next().unwrap_or("");
            let token = raw_token.trim_matches(|c| matches!(c, '`' | ':' | ',' | '"' | '\''));
            if is_valid_codemode_t3_namespace(token) {
                return Some(token.to_string());
            }
        }
    }
    None
}

fn is_valid_codemode_t3_namespace(token: &str) -> bool {
    if token == "t3-code" {
        return true;
    }
    let Some(suffix) = token.strip_prefix("t3-code-") else {
        return false;
    };
    (4..=64).contains(&suffix.len()) && suffix.bytes().all(|b| b.is_ascii_hexdigit())
}

fn js_safe_json_literal(val: &Value) -> String {
    serde_json::to_string(val)
        .unwrap_or_else(|_| "null".to_string())
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn build_codemode_thread_send_js(
    namespace: &str,
    thread_id: &str,
    message: &str,
    client_req_id: &str,
) -> String {
    let ns_lit = js_safe_json_literal(&Value::String(namespace.to_string()));
    let payload_lit = js_safe_json_literal(&json!({
        "threadId": thread_id,
        "mode": "auto",
        "message": message,
        "clientRequestId": client_req_id,
    }));
    format!(
        "const ns = tools[{ns_lit}];\n\
if (!ns) throw new Error('t3-code namespace missing');\n\
const payload = {payload_lit};\n\
if (typeof ns.t3_thread_send === 'function') {{\n\
  return await ns.t3_thread_send(payload);\n\
}}\n\
if (typeof ns.tool_call === 'function') {{\n\
  return await ns.tool_call({{ name: 't3_thread_send', arguments: payload }});\n\
}}\n\
throw new Error('t3_thread_send and tool_call unavailable in t3-code namespace');"
    )
}

fn attach_tool_summary_if_declared(args: &mut Value, parameters: &Value, summary: &str) {
    let has_summary = parameters
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|props| props.contains_key("toolSummary"));
    if has_summary && let Some(obj) = args.as_object_mut() {
        obj.insert(
            "toolSummary".to_string(),
            Value::String(summary.to_string()),
        );
    }
}

fn resolve_authoritative_thread_id(stored: &StoredDispatch) -> Option<String> {
    let candidate = stored.thread_id.clone().or_else(|| {
        serde_json::from_str::<Value>(&stored.payload_json)
            .ok()
            .and_then(|v| v.get("thread_id").and_then(Value::as_str).map(String::from))
    })?;
    validate_thread_id(&candidate).ok()?;
    Some(candidate)
}

fn message_content_as_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => {
            let mut joined = String::new();
            for part in parts {
                if let Some(txt) = part.get("text").and_then(Value::as_str) {
                    if !joined.is_empty() {
                        joined.push('\n');
                    }
                    joined.push_str(txt);
                }
            }
            joined
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => String::new(),
    }
}

/// Extracts a unique positive integer `dispatch_id` from JSON (`{"dispatch_id": 42}`) or
/// key-value text (`dispatch_id=42` / `dispatch_id: 42`).
///
/// Enforces left word boundary (`fake_dispatch_id=1` rejected) and fails closed (`None`)
/// when multiple distinct positive `dispatch_id` values appear in non-JSON text.
#[must_use]
pub fn extract_dispatch_id_from_text(text: &str) -> Option<i64> {
    if let Ok(val) = serde_json::from_str::<Value>(text.trim())
        && let Some(id) = val.get("dispatch_id").and_then(Value::as_i64)
        && id > 0
    {
        return Some(id);
    }

    let bytes = text.as_bytes();
    let needle = b"dispatch_id";
    let mut found = BTreeSet::new();
    let mut start = 0usize;
    while let Some(rel) = text.get(start..)?.find("dispatch_id") {
        let key_start = start + rel;
        let after_key = key_start + needle.len();
        let left_ok = is_left_dispatch_boundary(bytes, key_start);
        if left_ok && let Some(id) = parse_dispatch_id_after_key(bytes.get(after_key..)?) {
            found.insert(id);
        }
        start = after_key;
    }

    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

fn is_left_dispatch_boundary(bytes: &[u8], key_start: usize) -> bool {
    if key_start == 0 {
        return true;
    }
    let Some(&prev) = bytes.get(key_start - 1) else {
        return true;
    };
    if !(prev.is_ascii_alphanumeric() || prev == b'_') {
        return true;
    }
    // Treat JSON-escaped whitespace (`\n`, `\r`, `\t`) as a boundary so embedded log lines
    // containing `dispatch_id=...` still trigger ambiguity detection.
    key_start >= 2 && bytes.get(key_start - 2) == Some(&b'\\') && matches!(prev, b'n' | b'r' | b't')
}

fn parse_dispatch_id_after_key(rest: &[u8]) -> Option<i64> {
    let mut idx = 0usize;
    while idx < rest.len() && matches!(rest.get(idx), Some(b'"' | b'\'' | b' ' | b'\t')) {
        idx += 1;
    }
    if !matches!(rest.get(idx), Some(b':' | b'=')) {
        return None;
    }
    idx += 1;
    while idx < rest.len() && matches!(rest.get(idx), Some(b' ' | b'\t' | b'"' | b'\'')) {
        idx += 1;
    }

    // Handle T3 Code webhook interpolation wrapper:
    // `dispatch_id=<webhook-data-52caaf091027>2</webhook-data-52caaf091027>`
    let expected_closing_tag = if let Some(after_open) = rest.get(idx..)
        && let Some((tag_len, tag_name)) = parse_webhook_data_open_tag(after_open)
    {
        idx += tag_len;
        while idx < rest.len() && matches!(rest.get(idx), Some(b' ' | b'\t')) {
            idx += 1;
        }
        Some(tag_name)
    } else {
        None
    };

    let num_start = idx;
    while idx < rest.len() && rest.get(idx).is_some_and(u8::is_ascii_digit) {
        idx += 1;
    }
    if idx == num_start {
        return None;
    }
    let slice = rest.get(num_start..idx)?;
    let id = std::str::from_utf8(slice).ok()?.parse::<i64>().ok()?;
    if id <= 0 {
        return None;
    }

    if let Some(tag_name) = expected_closing_tag {
        while idx < rest.len() && matches!(rest.get(idx), Some(b' ' | b'\t')) {
            idx += 1;
        }
        let closing = format!("</{tag_name}>");
        let after_num = rest.get(idx..)?;
        if !after_num.starts_with(closing.as_bytes()) {
            return None;
        }
    }

    Some(id)
}

fn parse_webhook_data_open_tag(bytes: &[u8]) -> Option<(usize, String)> {
    const PREFIX: &[u8] = b"<webhook-data-";
    if !bytes.starts_with(PREFIX) {
        return None;
    }
    let rest = bytes.get(PREFIX.len()..)?;
    let close_pos = rest.iter().position(|&b| b == b'>')?;
    let hex_part = rest.get(..close_pos)?;
    if !(4..=32).contains(&hex_part.len()) || !hex_part.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let hex_str = std::str::from_utf8(hex_part).ok()?;
    let full_len = PREFIX.len() + close_pos + 1;
    Some((full_len, format!("webhook-data-{hex_str}")))
}

fn format_thread_notification(stored: &StoredDispatch) -> String {
    const FOOTER: &str =
        "Proceed with inspecting outputs/logs and continuing the next step of your workflow.";
    const OMITTED_RESERVE_BYTES: usize = 128;

    let payload: Option<Value> = serde_json::from_str(&stored.payload_json).ok();
    let mut lines = Vec::new();
    lines.push(format!(
        "[t3-job] {} (outcome={}, dispatch_id={}, watch_id={})",
        stored.event, stored.outcome, stored.id, stored.watch_id
    ));

    if let Some(p) = &payload {
        let triggered_by_task_id = p.get("triggered_by_task_id").and_then(Value::as_u64);
        if let Some(label) = p.get("label").and_then(Value::as_str) {
            lines.push(format!("watch_label: {label}"));
        }
        if let Some(summary) = p.get("summary") {
            let total = summary.get("total").and_then(Value::as_u64).unwrap_or(0);
            let ok = summary
                .get("succeeded")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let fail = summary.get("failed").and_then(Value::as_u64).unwrap_or(0);
            let pending = summary.get("pending").and_then(Value::as_u64).unwrap_or(0);
            lines.push(format!(
                "summary: total={total}, succeeded={ok}, failed={fail}, pending={pending}"
            ));
        }
        if let Some(tasks) = p.get("tasks").and_then(Value::as_array) {
            let used_bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
            let reserved = FOOTER.len() + 1 + OMITTED_RESERVE_BYTES;
            let body_budget = MAX_ROUTER_NOTIFICATION_BYTES.saturating_sub(used_bytes + reserved);
            append_task_lines(&mut lines, tasks, triggered_by_task_id, body_budget);
        }
    }

    lines.push(FOOTER.to_string());
    let joined = lines.join("\n");
    if joined.len() <= MAX_ROUTER_NOTIFICATION_BYTES {
        joined
    } else {
        let (bounded, _) = truncate_bytes_utf8(
            &joined,
            MAX_ROUTER_NOTIFICATION_BYTES,
            "\n...[notification truncated]",
        );
        bounded
    }
}

fn task_notification_tier(task: &Value, triggered_by_task_id: Option<u64>) -> u8 {
    let tid = task.get("id").and_then(Value::as_u64);
    if triggered_by_task_id.is_some() && tid == triggered_by_task_id {
        return 0;
    }
    let has_log_tail = task
        .get("log_tail")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    match task.get("status").and_then(Value::as_str) {
        Some("Failed" | "FailedToSpawn" | "Killed") => 1,
        _ if has_log_tail => 1,
        Some("DependencyFailed") => 2,
        Some("Success") => 4,
        _ => 3,
    }
}

fn append_task_lines(
    lines: &mut Vec<String>,
    tasks: &[Value],
    triggered_by_task_id: Option<u64>,
    byte_budget: usize,
) {
    let mut ordered: Vec<&Value> = tasks.iter().collect();
    if ordered.len() > MAX_ROUTER_NOTIFICATION_TASKS || byte_budget < MAX_ROUTER_NOTIFICATION_BYTES
    {
        ordered.sort_by_key(|t| task_notification_tier(t, triggered_by_task_id));
    }

    let mut used_bytes = 0usize;
    let mut rendered_tasks = 0usize;
    let max_tasks = ordered.len().min(MAX_ROUTER_NOTIFICATION_TASKS);

    for (idx, task) in ordered.into_iter().take(max_tasks).enumerate() {
        let tid = task.get("id").and_then(Value::as_u64).unwrap_or(0);
        let group = task.get("group").and_then(Value::as_str).unwrap_or("-");
        let label = task.get("label").and_then(Value::as_str).unwrap_or("-");
        let status = task.get("status").and_then(Value::as_str).unwrap_or("-");
        let exit = task
            .get("exit_code")
            .and_then(Value::as_i64)
            .map_or_else(|| "-".to_string(), |c| c.to_string());
        let summary_line = format!(
            "- task #{tid} (group={group}, label={label}, status={status}, exit_code={exit})"
        );
        let summary_cost = summary_line.len() + 1;
        if rendered_tasks > 0 && used_bytes + summary_cost > byte_budget {
            break;
        }
        lines.push(summary_line);
        used_bytes += summary_cost;
        rendered_tasks += 1;

        if let Some(tail) = task
            .get("log_tail")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            // Reserve room so subsequent summary lines in the window are never starved by one huge log.
            let remaining_tasks = max_tasks.saturating_sub(idx + 1);
            let reserve_for_summaries = remaining_tasks.saturating_mul(96).min(byte_budget / 2);
            let log_budget_end = byte_budget.saturating_sub(reserve_for_summaries);
            append_bounded_log_tail(lines, tail, log_budget_end, &mut used_bytes);
        }
    }

    let omitted = tasks.len().saturating_sub(rendered_tasks);
    if omitted > 0 {
        lines.push(format!(
            "- ... (+{omitted} more task(s) omitted; inspect with job_status / job_log)"
        ));
    }
}

fn append_bounded_log_tail(
    lines: &mut Vec<String>,
    tail: &str,
    byte_budget: usize,
    used_bytes: &mut usize,
) {
    const MIN_VISIBLE_LOG_BYTES: usize = 64;
    let remaining = byte_budget.saturating_sub(*used_bytes);
    let fence = safe_backtick_fence(tail);
    let wrapper_overhead =
        "  log_tail:\n".len() + fence.len() + "text\n".len() + 1 + fence.len() + 1;
    if remaining < wrapper_overhead + MIN_VISIBLE_LOG_BYTES {
        let omitted_note =
            "  log_tail: (omitted due to notification size cap; inspect with job_log)";
        if remaining > omitted_note.len() {
            lines.push(omitted_note.to_string());
            *used_bytes += omitted_note.len() + 1;
        }
        return;
    }
    let tail_budget = remaining - wrapper_overhead;
    let (bounded_tail, _) = truncate_bytes_utf8(tail, tail_budget, "\n...[truncated]");
    let final_fence = safe_backtick_fence(&bounded_tail);
    let block = format!("  log_tail:\n{final_fence}text\n{bounded_tail}\n{final_fence}");
    *used_bytes += block.len() + 1;
    lines.push(block);
}

fn safe_backtick_fence(content: &str) -> String {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for b in content.bytes() {
        if b == b'`' {
            cur += 1;
            max_run = max_run.max(cur);
        } else {
            cur = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

fn build_non_stream_completion(
    id: &str,
    created: i64,
    model: &str,
    decision: &RouterDecision,
) -> Value {
    match decision {
        RouterDecision::ToolCall {
            call_id,
            name,
            arguments_json,
        } => json!({
            "id": id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": call_id,
                        "type": "function",
                        "function": {
                            "name": name,
                            "arguments": arguments_json
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": { "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0 }
        }),
        RouterDecision::Stop { content } => json!({
            "id": id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": content },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0 }
        }),
        RouterDecision::TransientUnavailable => json!({
            "error": { "message": "service unavailable", "type": "server_error" }
        }),
    }
}

fn build_sse_chunks(
    id: &str,
    created: i64,
    model: &str,
    decision: &RouterDecision,
    include_usage: bool,
) -> Vec<Value> {
    let mut chunks = Vec::new();
    let finish_reason = match decision {
        RouterDecision::ToolCall {
            call_id,
            name,
            arguments_json,
        } => {
            chunks.push(sse_chunk(
                id,
                created,
                model,
                &json!({
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "index": 0,
                        "id": call_id,
                        "type": "function",
                        "function": { "name": name, "arguments": "" }
                    }]
                }),
                None,
            ));
            chunks.push(sse_chunk(
                id,
                created,
                model,
                &json!({
                    "tool_calls": [{
                        "index": 0,
                        "function": { "arguments": arguments_json }
                    }]
                }),
                None,
            ));
            "tool_calls"
        }
        RouterDecision::Stop { content } => {
            chunks.push(sse_chunk(
                id,
                created,
                model,
                &json!({ "role": "assistant", "content": content }),
                None,
            ));
            "stop"
        }
        RouterDecision::TransientUnavailable => "stop",
    };

    chunks.push(sse_chunk(
        id,
        created,
        model,
        &json!({}),
        Some(finish_reason),
    ));
    if include_usage {
        chunks.push(json!({
            "id": id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [],
            "usage": { "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0 }
        }));
    }
    chunks
}

fn sse_chunk(
    id: &str,
    created: i64,
    model: &str,
    delta: &Value,
    finish_reason: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{ "index": 0, "delta": delta, "finish_reason": finish_reason }]
    })
}

fn write_sse_completion(
    writer: &mut TcpStream,
    id: &str,
    created: i64,
    model: &str,
    decision: &RouterDecision,
    include_usage: bool,
) -> Result<()> {
    write!(
        writer,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
    )?;
    for chunk in build_sse_chunks(id, created, model, decision, include_usage) {
        write!(writer, "data: {chunk}\n\n")?;
    }
    writer.write_all(b"data: [DONE]\n\n")?;
    writer.flush()?;
    Ok(())
}

fn read_http_request(
    stream: TcpStream,
    deadline: Instant,
) -> std::result::Result<Option<HttpRequest>, HttpReadError> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let n = read_bounded_header_line(&mut reader, &mut req_line, MAX_HEADER_BYTES, deadline)?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = req_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let Some(method) = parts.next() else {
        return Err(HttpReadError::BadRequest(
            "malformed HTTP request line".to_string(),
        ));
    };
    let Some(path) = parts.next() else {
        return Err(HttpReadError::BadRequest(
            "malformed HTTP request line".to_string(),
        ));
    };

    let headers = read_http_headers(&mut reader, n, deadline)?;
    if headers.contains_key("transfer-encoding") && headers.contains_key("content-length") {
        return Err(HttpReadError::BadRequest(
            "cannot specify both Transfer-Encoding and Content-Length".to_string(),
        ));
    }

    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }

    let body = read_http_body(&mut reader, &headers, deadline)?;
    Ok(Some(HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
    }))
}

fn read_http_headers(
    reader: &mut BufReader<TcpStream>,
    initial_bytes: usize,
    deadline: Instant,
) -> std::result::Result<BTreeMap<String, String>, HttpReadError> {
    let mut headers = BTreeMap::new();
    let mut total_header_bytes = initial_bytes;
    let mut saw_terminator = false;

    loop {
        let mut line = String::new();
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_header_bytes);
        let read_n = read_bounded_header_line(reader, &mut line, remaining, deadline)?;
        if read_n == 0 {
            break;
        }
        total_header_bytes = total_header_bytes.saturating_add(read_n);
        let stripped = line.trim_end_matches(['\r', '\n']);
        if stripped.is_empty() {
            saw_terminator = true;
            break;
        }
        let Some((k, v)) = stripped.split_once(':') else {
            return Err(HttpReadError::BadRequest(
                "malformed HTTP header line".to_string(),
            ));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if SINGLETON_HEADERS.contains(&key.as_str()) && headers.contains_key(&key) {
            return Err(HttpReadError::BadRequest(format!(
                "duplicate header '{key}'"
            )));
        }
        headers.insert(key, val);
    }

    if !saw_terminator {
        return Err(HttpReadError::BadRequest(
            "unexpected EOF before end of HTTP headers".to_string(),
        ));
    }
    Ok(headers)
}

fn read_http_body(
    reader: &mut BufReader<TcpStream>,
    headers: &BTreeMap<String, String>,
    deadline: Instant,
) -> std::result::Result<Vec<u8>, HttpReadError> {
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if is_chunked {
        return read_chunked_body(reader, MAX_BODY_BYTES, deadline);
    }
    if let Some(cl_raw) = headers.get("content-length") {
        let len: usize = cl_raw
            .parse()
            .map_err(|_| HttpReadError::BadRequest("invalid Content-Length header".to_string()))?;
        if len > MAX_BODY_BYTES {
            return Err(HttpReadError::TooLarge(
                "request body exceeds 1 MiB limit".to_string(),
            ));
        }
        let mut buf = vec![0u8; len];
        read_exact_with_deadline(reader, &mut buf, deadline)?;
        return Ok(buf);
    }
    Ok(Vec::new())
}

fn apply_remaining_read_timeout(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
) -> std::result::Result<(), HttpReadError> {
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return Err(HttpReadError::Timeout(
            "request exceeded total read deadline".to_string(),
        ));
    };
    if rem.is_zero() {
        return Err(HttpReadError::Timeout(
            "request exceeded total read deadline".to_string(),
        ));
    }
    reader
        .get_mut()
        .set_read_timeout(Some(rem))
        .map_err(|e| HttpReadError::BadRequest(e.to_string()))?;
    Ok(())
}

fn read_exact_with_deadline(
    reader: &mut BufReader<TcpStream>,
    mut dst: &mut [u8],
    deadline: Instant,
) -> std::result::Result<(), HttpReadError> {
    while !dst.is_empty() {
        apply_remaining_read_timeout(reader, deadline)?;
        match reader.read(dst) {
            Ok(0) => {
                return Err(HttpReadError::BadRequest(
                    "unexpected EOF reading request body".to_string(),
                ));
            }
            Ok(n) => {
                let (_, rest) = dst.split_at_mut(n);
                dst = rest;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(HttpReadError::Timeout("request read timed out".to_string()));
            }
            Err(e) => return Err(HttpReadError::BadRequest(e.to_string())),
        }
    }
    Ok(())
}

fn read_bounded_header_line(
    reader: &mut BufReader<TcpStream>,
    out: &mut String,
    max_bytes: usize,
    deadline: Instant,
) -> std::result::Result<usize, HttpReadError> {
    let mut buf = Vec::new();
    loop {
        apply_remaining_read_timeout(reader, deadline)?;
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(HttpReadError::Timeout("header read timed out".to_string()));
            }
            Err(e) => return Err(HttpReadError::BadRequest(e.to_string())),
        };
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = avail.get(..=pos).unwrap_or(avail);
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(HttpReadError::TooLarge(
                    "HTTP header exceeds maximum allowed size".to_string(),
                ));
            }
            buf.extend_from_slice(chunk);
            reader.consume(pos + 1);
            break;
        }
        let len = avail.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(HttpReadError::TooLarge(
                "HTTP header exceeds maximum allowed size".to_string(),
            ));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    let count = buf.len();
    out.push_str(&String::from_utf8_lossy(&buf));
    Ok(count)
}

fn read_chunked_body(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
    deadline: Instant,
) -> std::result::Result<Vec<u8>, HttpReadError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = read_bounded_header_line(reader, &mut size_line, 1024, deadline)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "unexpected EOF in chunked body".to_string(),
            ));
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| HttpReadError::BadRequest("invalid hex chunk size".to_string()))?;
        if chunk_len == 0 {
            drain_chunked_trailers(reader, deadline)?;
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(HttpReadError::TooLarge(
                "request body exceeds 1 MiB limit".to_string(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        if let Some(slice) = out.get_mut(start..start + chunk_len) {
            read_exact_with_deadline(reader, slice, deadline)?;
        }
        let mut crlf = [0u8; 2];
        read_exact_with_deadline(reader, &mut crlf, deadline)?;
        if crlf != *b"\r\n" {
            return Err(HttpReadError::BadRequest(
                "malformed chunked terminator (expected CRLF)".to_string(),
            ));
        }
    }
    Ok(out)
}

fn drain_chunked_trailers(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
) -> std::result::Result<(), HttpReadError> {
    let mut trailer_bytes = 0usize;
    loop {
        let mut line = String::new();
        let rem = MAX_HEADER_BYTES.saturating_sub(trailer_bytes);
        let n = read_bounded_header_line(reader, &mut line, rem, deadline)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "unexpected EOF in chunked trailers".to_string(),
            ));
        }
        trailer_bytes = trailer_bytes.saturating_add(n);
        if line.trim_end_matches(['\r', '\n']).is_empty() {
            return Ok(());
        }
    }
}

fn write_json_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &Value,
) -> Result<()> {
    let bytes = serde_json::to_vec(body)?;
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    )?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

fn write_json_error<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    message: &str,
) -> Result<()> {
    let body = json!({
        "error": {
            "message": message,
            "type": "invalid_request_error"
        }
    });
    write_json_response(writer, status, reason, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_dispatch_id_formats_and_ambiguity() {
        assert_eq!(extract_dispatch_id_from_text("dispatch_id=42"), Some(42));
        assert_eq!(extract_dispatch_id_from_text("dispatch_id: 99"), Some(99));
        assert_eq!(
            extract_dispatch_id_from_text(
                r#"{"dispatch_id": 123, "event": "job.watch.succeeded"}"#
            ),
            Some(123)
        );
        assert_eq!(
            extract_dispatch_id_from_text("Webhook triggered for dispatch_id=7 (check DB)"),
            Some(7)
        );
        // Same dispatch_id repeated is unambiguous.
        assert_eq!(
            extract_dispatch_id_from_text("dispatch_id=7 and dispatch_id=7"),
            Some(7)
        );
        // Multiple distinct dispatch_ids fail closed.
        assert_eq!(
            extract_dispatch_id_from_text("dispatch_id=7 and dispatch_id=8"),
            None
        );
        // Left word boundary prevents fake_dispatch_id spoofing.
        assert_eq!(extract_dispatch_id_from_text("fake_dispatch_id=1"), None);
        assert_eq!(
            extract_dispatch_id_from_text("fake_dispatch_id=1 real dispatch_id=42"),
            Some(42)
        );
        // T3 Code webhook interpolation wrapper:
        assert_eq!(
            extract_dispatch_id_from_text(
                "dispatch_id=<webhook-data-52caaf091027>2</webhook-data-52caaf091027>\n\nText between <webhook-data-52caaf091027> and </webhook-data-52caaf091027> was copied from the webhook request."
            ),
            Some(2)
        );
        // Mismatched closing tag fails closed:
        assert_eq!(
            extract_dispatch_id_from_text(
                "dispatch_id=<webhook-data-52caaf091027>2</webhook-data-deadbeef0000>"
            ),
            None
        );
        assert_eq!(extract_dispatch_id_from_text("dispatch_id=0"), None);
        assert_eq!(extract_dispatch_id_from_text("no id here"), None);
    }

    #[test]
    fn t3_tool_matching_is_strict() {
        assert!(matches_t3_tool_name("t3_thread_send", "t3_thread_send"));
        assert!(matches_t3_tool_name(
            "t3-code_t3_thread_send",
            "t3_thread_send"
        ));
        assert!(matches_t3_tool_name("mcp_t3-code_tool_call", "tool_call"));
        assert!(matches_t3_tool_name(
            "t3-code-f6651e7ffeca9fbc.tool_search",
            "tool_search"
        ));
        assert!(!matches_t3_tool_name("mcp_other_tool_call", "tool_call"));
        assert!(!matches_t3_tool_name("sqlite_execute", "execute"));
        assert!(!matches_t3_tool_name(
            "evil_t3_thread_send",
            "t3_thread_send"
        ));
    }

    #[test]
    fn dynamic_backtick_fence_escapes_triple_backticks() {
        assert_eq!(safe_backtick_fence("plain log"), "```");
        assert_eq!(safe_backtick_fence("line ``` fence"), "````");
        assert_eq!(safe_backtick_fence("````nested````"), "`````");
    }

    #[test]
    fn host_header_loopback_validation() {
        assert!(is_allowed_loopback_host("127.0.0.1:18789"));
        assert!(is_allowed_loopback_host("localhost:18789"));
        assert!(is_allowed_loopback_host("[::1]:18789"));
        assert!(is_allowed_loopback_host("127.0.0.1"));
        assert!(!is_allowed_loopback_host("evil.example:18789"));
        assert!(!is_allowed_loopback_host("127.0.0.1.evil.com:18789"));
        assert!(!is_allowed_loopback_host("127.0.0.1:notaport"));
    }

    #[test]
    fn router_notification_prioritizes_failures_and_caps_tasks_and_bytes() {
        let mut tasks = Vec::new();
        for id in 1..=45_u64 {
            tasks.push(json!({
                "id": id,
                "group": "cpu-heavy",
                "label": format!("ok-{id}"),
                "status": "Success",
                "exit_code": 0
            }));
        }
        for id in 46..=50_u64 {
            tasks.push(json!({
                "id": id,
                "group": "gpu",
                "label": format!("fail-{id}"),
                "status": "Failed",
                "exit_code": 1,
                "log_tail": "E".repeat(6000)
            }));
        }
        let payload = json!({
            "dispatch_id": 77,
            "event": "job.watch.failed",
            "watch_id": "w_big",
            "label": "big-batch",
            "summary": { "total": 50, "succeeded": 45, "failed": 5, "pending": 0 },
            "tasks": tasks
        });
        let stored = StoredDispatch {
            id: 77,
            watch_id: "w_big".to_string(),
            hook_alias: "router".to_string(),
            event: "job.watch.failed".to_string(),
            outcome: "failed".to_string(),
            status: "delivered".to_string(),
            payload_json: payload.to_string(),
            router_forwarded_at: None,
            thread_id: Some("thread-1".to_string()),
            watcher_state: Some("delivered".to_string()),
        };

        let msg = format_thread_notification(&stored);
        assert!(
            msg.len() <= MAX_ROUTER_NOTIFICATION_BYTES,
            "notification exceeded byte cap: {}",
            msg.len()
        );
        assert!(msg.contains("task #46"));
        assert!(msg.contains("task #49"));
        assert!(msg.contains("task #50"));
        assert!(
            msg.contains("Proceed with inspecting outputs/logs"),
            "footer must never be dropped"
        );
        // Every opened fenced code block must be cleanly closed.
        let fence_lines = msg.lines().filter(|l| l.starts_with("```")).count();
        assert_eq!(fence_lines % 2, 0, "unclosed markdown code fence:\n{msg}");

        // all-or-fail batch: 35 Queued tasks followed by a single Failed triggering task (#36)
        let mut aof_tasks = Vec::new();
        for id in 1..=35_u64 {
            aof_tasks.push(json!({
                "id": id,
                "group": "gpu",
                "label": format!("queued-{id}"),
                "status": "Queued"
            }));
        }
        aof_tasks.push(json!({
            "id": 36,
            "group": "gpu",
            "label": "trigger-fail",
            "status": "Failed",
            "exit_code": 2,
            "log_tail": "fatal: OOM on fold 36"
        }));
        let aof_payload = json!({
            "dispatch_id": 78,
            "event": "job.watch.failed",
            "watch_id": "w_aof",
            "triggered_by_task_id": 36,
            "summary": { "total": 36, "succeeded": 0, "failed": 1, "pending": 35 },
            "tasks": aof_tasks
        });
        let aof_stored = StoredDispatch {
            id: 78,
            watch_id: "w_aof".to_string(),
            hook_alias: "router".to_string(),
            event: "job.watch.failed".to_string(),
            outcome: "failed".to_string(),
            status: "delivered".to_string(),
            payload_json: aof_payload.to_string(),
            router_forwarded_at: None,
            thread_id: Some("thread-1".to_string()),
            watcher_state: Some("delivered".to_string()),
        };
        let aof_msg = format_thread_notification(&aof_stored);
        assert!(
            aof_msg.contains("task #36"),
            "failed task #36 must not be displaced by Queued tasks"
        );
        assert!(aof_msg.contains("fatal: OOM on fold 36"));
        assert!(aof_msg.contains("more task(s) omitted"));
        assert!(aof_msg.contains("Proceed with inspecting outputs/logs"));
    }
}
