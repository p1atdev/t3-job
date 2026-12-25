mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

use common::{MockHttpServer, create_stateful_pueue, t3_job_bin};

fn send_rpc(
    stdin: &mut impl Write,
    stdout: &mut BufReader<std::process::ChildStdout>,
    msg: Value,
) -> Value {
    let line = serde_json::to_string(&msg).unwrap();
    writeln!(stdin, "{line}").unwrap();
    stdin.flush().unwrap();
    let mut resp_line = String::new();
    let n = stdout.read_line(&mut resp_line).unwrap();
    assert!(n > 0, "MCP server closed stdout unexpectedly");
    serde_json::from_str(&resp_line).unwrap()
}

fn call_tool(
    stdin: &mut impl Write,
    stdout: &mut BufReader<std::process::ChildStdout>,
    id: i64,
    name: &str,
    arguments: Value,
) -> (Value, bool) {
    let resp = send_rpc(
        stdin,
        stdout,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }),
    );
    assert!(
        resp.get("error").is_none(),
        "unexpected JSON-RPC error: {resp}"
    );
    let is_error = resp["result"]["isError"].as_bool().unwrap_or(false);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    if is_error {
        (Value::String(text.to_string()), true)
    } else {
        (serde_json::from_str(text).unwrap(), false)
    }
}

#[test]
fn mcp_stdio_full_e2e_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let mut init_tasks = BTreeMap::new();
    init_tasks.insert(
        5,
        json!({
            "id": 5, "group": "gpu", "label": "existing-job", "path": tmp.path(),
            "original_command": "train.py", "status": "Running"
        }),
    );
    let mut init_logs = BTreeMap::new();
    let log_lines = (1..=80)
        .map(|i| format!("epoch {i:02}: loss=0.{i:03}"))
        .collect::<Vec<_>>()
        .join("\n");
    init_logs.insert(5, log_lines);

    let mock = create_stateful_pueue(tmp.path(), &init_tasks, &init_logs);

    let mut child = Command::new(t3_job_bin())
        .env("T3_JOB_STATE_DIR", &state_dir)
        .env("T3_JOB_CONFIG", tmp.path().join("no-config.toml"))
        .env("PUEUE_BIN", &mock.bin_path)
        .env("T3_JOB_WEBHOOK_RETRY_MS", "20")
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn t3-job mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // 1. initialize
    let init_resp = send_rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        }),
    );
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "t3-job");
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");

    // 2. notifications/initialized (must NOT produce a response)
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    // 3. tools/list -> verify exact 6 tools
    let list_resp = send_rpc(
        &mut stdin,
        &mut stdout,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    assert_eq!(list_resp["id"], 2);
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        tool_names,
        vec![
            "job_submit",
            "job_bind_hook",
            "job_watch",
            "job_status",
            "job_log",
            "job_cancel",
        ]
    );

    // 4. job_bind_hook (reject non-loopback plain HTTP first)
    let (bad_err, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        3,
        "job_bind_hook",
        json!({
            "alias": "bad",
            "webhook_url": "http://evil.example/tok_secret_123"
        }),
    );
    assert!(is_err);
    assert!(!bad_err.as_str().unwrap().contains("tok_secret_123"));

    // Bind valid loopback hook with HMAC secret
    let (bound, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        4,
        "job_bind_hook",
        json!({
            "alias": "thread-main",
            "webhook_url": format!("{}/t3/wh_secret_777", server.base_url()),
            "secret": "mcp_secret_999",
            "header": "X-Webhook-Signature",
            "prefix": "sha256=",
            "ttl_days": 14
        }),
    );
    assert!(!is_err, "unexpected error: {bound}");
    assert_eq!(bound["alias"], "thread-main");
    assert_eq!(bound["has_secret"], true);
    let bound_str = bound.to_string();
    assert!(!bound_str.contains("wh_secret_777"));
    assert!(!bound_str.contains("mcp_secret_999"));

    // 5. job_submit batch of 2 jobs + auto-watch on `thread-main`
    let (sub, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        5,
        "job_submit",
        json!({
            "jobs": [
                {
                    "group": "gpu",
                    "label": "train-a",
                    "cwd": tmp.path(),
                    "command": ["python3", "train.py", "--seed", "1"]
                },
                {
                    "group": "cpu-heavy",
                    "label": "eval-a",
                    "cwd": tmp.path(),
                    "after": [100],
                    "command": ["python3", "eval.py"]
                }
            ],
            "hook_alias": "thread-main",
            "watch_mode": "all-or-fail",
            "watch_label": "exp-batch-1"
        }),
    );
    assert!(!is_err, "unexpected error: {sub}");
    assert_eq!(sub["task_ids"], json!([100, 101]));
    let batch_watch_id = sub["watch"]["watcher"]["id"].as_str().unwrap().to_string();
    assert_eq!(sub["watch"]["watcher"]["state"], "active");
    assert_eq!(sub["watch"]["watcher"]["task_ids"], json!([100, 101]));

    // 6. job_watch: add an extra watch on task 5, list watchers, cancel the extra watch
    let (w_added, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        6,
        "job_watch",
        json!({
            "action": "add",
            "task_ids": [5],
            "hook_alias": "thread-main",
            "mode": "each",
            "label": "existing-watch"
        }),
    );
    assert!(!is_err, "unexpected error: {w_added}");
    let extra_watch_id = w_added["watcher"]["id"].as_str().unwrap().to_string();

    let (w_list, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        7,
        "job_watch",
        json!({ "action": "list" }),
    );
    assert!(!is_err);
    assert_eq!(w_list["watchers"].as_array().unwrap().len(), 2);

    let (w_cancel, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        8,
        "job_watch",
        json!({ "action": "cancel", "watch_id": extra_watch_id }),
    );
    assert!(!is_err);
    assert_eq!(w_cancel["cancelled"], true);

    // 7. job_status (filtered by group=gpu + include_watchers)
    let (st, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        9,
        "job_status",
        json!({ "group": "gpu", "include_watchers": true }),
    );
    assert!(!is_err, "unexpected error: {st}");
    let gpu_tasks = st["tasks"].as_array().unwrap();
    assert_eq!(gpu_tasks.len(), 2); // task 5 + task 100
    assert_eq!(st["active_watchers"].as_array().unwrap().len(), 1);

    // 8. job_log (with lines=10 and max_bytes=120 cap)
    let (log_res, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        10,
        "job_log",
        json!({ "task_id": 5, "lines": 10, "max_bytes": 120 }),
    );
    assert!(!is_err, "unexpected error: {log_res}");
    assert_eq!(log_res["truncated"], true);
    let log_str = log_res["log"].as_str().unwrap();
    assert!(log_str.len() <= 120);
    assert!(log_str.contains("epoch 80: loss=0.080"));

    // 9. job_cancel (kill task 100, cancel batch watcher, delete hook)
    let (cancel_res, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        11,
        "job_cancel",
        json!({
            "task_ids": [100],
            "watch_id": batch_watch_id,
            "hook_alias": "thread-main"
        }),
    );
    assert!(!is_err, "unexpected error: {cancel_res}");
    assert_eq!(cancel_res["killed_task_ids"], json!([100]));
    assert_eq!(cancel_res["watch"]["cancelled"], true);
    assert_eq!(cancel_res["hook"]["deleted"], true);
    assert_eq!(mock.killed_ids(), vec![100]);

    // Close stdin and verify clean exit
    drop(stdin);
    let exit = child.wait().unwrap();
    assert!(exit.success());
}
