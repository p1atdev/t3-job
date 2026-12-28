#![expect(
    clippy::tests_outside_test_module,
    reason = "integration test crate under tests/ is compiled only in test mode"
)]

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

use common::{MockHttpServer, create_stateful_pueue, t3_job_bin};

#[expect(
    clippy::unwrap_used,
    reason = "test helper panics on MCP I/O or JSON parse error"
)]
fn send_raw_line(
    stdin: &mut impl Write,
    stdout: &mut BufReader<std::process::ChildStdout>,
    raw_line: &str,
) -> Value {
    writeln!(stdin, "{raw_line}").unwrap();
    stdin.flush().unwrap();
    let mut resp_line = String::new();
    let n = stdout.read_line(&mut resp_line).unwrap();
    assert!(n > 0, "MCP server closed stdout unexpectedly");
    serde_json::from_str(&resp_line).unwrap()
}

#[expect(
    clippy::unwrap_used,
    reason = "test helper panics on JSON serialization error"
)]
fn send_rpc(
    stdin: &mut impl Write,
    stdout: &mut BufReader<std::process::ChildStdout>,
    msg: &Value,
) -> Value {
    let line = serde_json::to_string(msg).unwrap();
    send_raw_line(stdin, stdout, &line)
}

#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helper panics on unexpected MCP response shape"
)]
fn call_tool(
    stdin: &mut impl Write,
    stdout: &mut BufReader<std::process::ChildStdout>,
    id: i64,
    name: &str,
    arguments: &Value,
) -> (Value, bool) {
    let resp = send_rpc(
        stdin,
        stdout,
        &json!({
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
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "full MCP JSON-RPC lifecycle end-to-end test over one stdio session"
)]
fn mcp_stdio_full_e2e_lifecycle_and_hardening() {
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
    init_tasks.insert(
        6,
        json!({
            "id": 6, "group": "cpu-light", "label": "null-log-job", "path": tmp.path(),
            "original_command": "true", "status": {"Done": {"result": "Success"}}
        }),
    );
    let mut init_logs = BTreeMap::new();
    let log_lines = (1..=80)
        .map(|i| format!("epoch {i:02}: loss=0.{i:03}"))
        .collect::<Vec<_>>()
        .join("\n");
    init_logs.insert(5, log_lines);

    let mock = create_stateful_pueue(tmp.path(), &init_tasks, &init_logs);
    mock.set_log_null(6);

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

    // 1. [P2-3] Unsupported protocolVersion negotiates to supported default version
    let init_unsupported = send_rpc(
        &mut stdin,
        &mut stdout,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "1999-01-01",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        }),
    );
    assert_eq!(init_unsupported["id"], 1);
    assert_eq!(init_unsupported["result"]["serverInfo"]["name"], "t3-job");
    assert_eq!(init_unsupported["result"]["protocolVersion"], "2025-03-26");

    // 2. [P2-3] Non-object JSON returns -32600; oversized (>1 MiB) line returns -32600 without crashing server
    let non_obj = send_raw_line(&mut stdin, &mut stdout, "12345");
    assert_eq!(non_obj["error"]["code"], -32600);

    let huge_line = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\",\"pad\":\"{}\"}}",
        "x".repeat(1_100_000)
    );
    let too_big = send_raw_line(&mut stdin, &mut stdout, &huge_line);
    assert_eq!(too_big["error"]["code"], -32600);

    // Server still alive and responsive after oversized line!
    let ping = send_rpc(
        &mut stdin,
        &mut stdout,
        &json!({"jsonrpc": "2.0", "id": 100, "method": "ping"}),
    );
    assert_eq!(ping["id"], 100);
    assert!(ping.get("error").is_none());

    // 3. notifications/initialized (must NOT produce a response)
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    // 4. tools/list -> verify exact 6 tools
    let list_resp = send_rpc(
        &mut stdin,
        &mut stdout,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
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

    // 5. job_bind_hook rejects non-loopback plain HTTP and empty secret
    let (bad_err, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        3,
        "job_bind_hook",
        &json!({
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
        &json!({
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

    // 6. [P2-3] Unknown field typo (`watch_hook` instead of `hook_alias`) is rejected!
    let (typo_err, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        40,
        "job_submit",
        &json!({
            "command": ["echo", "hi"],
            "watch_hook": "thread-main"
        }),
    );
    assert!(is_err);
    assert!(typo_err.as_str().unwrap().contains("unknown field"));

    // 7. job_submit batch of 2 jobs + auto-watch on `thread-main`
    let (sub, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        5,
        "job_submit",
        &json!({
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

    // [P2-4] Overwriting hook alias with active watcher bound is blocked unless overwrite=true
    let (ow_err, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        51,
        "job_bind_hook",
        &json!({
            "alias": "thread-main",
            "webhook_url": format!("{}/t3/other_thread", server.base_url())
        }),
    );
    assert!(is_err);
    assert!(ow_err.as_str().unwrap().contains("overwrite"));

    // 8. job_watch: add watch on task 5, list, cancel, and retry a delivery_failed watch on task 6
    let (w_added, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        6,
        "job_watch",
        &json!({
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
        &json!({ "action": "list" }),
    );
    assert!(!is_err);
    assert_eq!(w_list["watchers"].as_array().unwrap().len(), 2);

    let (w_cancel, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        8,
        "job_watch",
        &json!({ "action": "cancel", "watch_id": extra_watch_id }),
    );
    assert!(!is_err);
    assert_eq!(w_cancel["cancelled"], true);

    // Trigger a delivery_failed on task 6 (401), then recover via MCP job_watch(action='retry')
    server.queue_statuses(&[401, 200]);
    let (w6, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        81,
        "job_watch",
        &json!({
            "action": "add",
            "task_ids": [6],
            "hook_alias": "thread-main"
        }),
    );
    assert!(!is_err, "unexpected error: {w6}");
    let w6_id = w6["watcher"]["id"].as_str().unwrap().to_string();
    assert_eq!(w6["watcher"]["state"], "delivery_failed");

    let (w6_retry, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        82,
        "job_watch",
        &json!({ "action": "retry", "watch_id": w6_id }),
    );
    assert!(!is_err, "unexpected error: {w6_retry}");
    assert_eq!(w6_retry["retried"], 1);
    assert_eq!(w6_retry["dispatches"][0]["delivered"], true);

    // 9. job_status (filtered by group=gpu + include_watchers)
    let (st, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        9,
        "job_status",
        &json!({ "group": "gpu", "include_watchers": true }),
    );
    assert!(!is_err, "unexpected error: {st}");
    let gpu_tasks = st["tasks"].as_array().unwrap();
    assert_eq!(gpu_tasks.len(), 2); // task 5 + task 100
    assert_eq!(st["active_watchers"].as_array().unwrap().len(), 1);

    // 10. [P1-3 & P2-1] job_log: normal cap, max_lines=1, output:null (no task.envs leak), missing task error, invalid bounds
    let (log_res, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        10,
        "job_log",
        &json!({ "task_id": 5, "lines": 10, "max_bytes": 120 }),
    );
    assert!(!is_err, "unexpected error: {log_res}");
    assert_eq!(log_res["truncated"], true);
    let log_str = log_res["log"].as_str().unwrap();
    assert!(log_str.len() <= 120);
    assert!(log_str.contains("epoch 80: loss=0.080"));
    assert!(!log_str.contains("MUST_NOT_LEAK_FROM_JSON"));

    // max_lines == 1 works without panic
    let (log_1, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        101,
        "job_log",
        &json!({ "task_id": 5, "lines": 1, "max_bytes": 64 }),
    );
    assert!(!is_err, "unexpected error: {log_1}");
    assert!(log_1["log"].as_str().unwrap().lines().count() <= 1);

    // output: null returns empty string and NEVER leaks task.envs JSON
    let (log_null, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        102,
        "job_log",
        &json!({ "task_id": 6 }),
    );
    assert!(!is_err, "unexpected error: {log_null}");
    assert_eq!(log_null["log"], "");
    assert!(!log_null.to_string().contains("MUST_NOT_LEAK_FROM_JSON"));

    // Missing task ID returns tool error (never `"{}"`)
    let (log_missing, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        103,
        "job_log",
        &json!({ "task_id": 99999 }),
    );
    assert!(is_err);
    assert!(log_missing.as_str().unwrap().contains("not found"));

    // Lower bounds: lines=0 or max_bytes<64 rejected
    let (_, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        104,
        "job_log",
        &json!({ "task_id": 5, "lines": 0 }),
    );
    assert!(is_err);
    let (_, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        105,
        "job_log",
        &json!({ "task_id": 5, "max_bytes": 16 }),
    );
    assert!(is_err);

    // 11. job_cancel (kill task 100, cancel batch watcher, delete hook)
    let (cancel_res, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        11,
        "job_cancel",
        &json!({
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

    drop(stdin);
    let exit = child.wait().unwrap();
    assert!(exit.success());
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "MCP bounded output test covering status filters, command unwrap, and watch list limits"
)]
fn mcp_job_status_and_watch_list_are_bounded_and_unwrap_commands() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let wrapped_cmd = "export CUDA_VISIBLE_DEVICES='' UV_CACHE_DIR='/tmp/uv'; set -- 'python3' 'train.py' '--fold' '0'; case \"$1\" in ''|-*) printf '%s\\n' 't3-job: refusing executable starting with -' >&2; exit 127 ;; *) exec \"$@\" ;; esac";
    let mut init_tasks = BTreeMap::new();
    for id in 1..=60_u64 {
        let result = if id % 10 == 0 {
            json!({"Failed": 1})
        } else {
            json!("Success")
        };
        init_tasks.insert(
            id,
            json!({
                "id": id,
                "group": "cpu-heavy",
                "label": format!("done-{id}"),
                "path": tmp.path(),
                "original_command": wrapped_cmd,
                "status": {"Done": {"result": result}}
            }),
        );
    }
    init_tasks.insert(
        61,
        json!({
            "id": 61,
            "group": "gpu",
            "label": "live-job",
            "path": tmp.path(),
            "original_command": wrapped_cmd,
            "status": "Running"
        }),
    );

    let mock = create_stateful_pueue(tmp.path(), &init_tasks, &BTreeMap::new());
    let mut child = Command::new(t3_job_bin())
        .env("T3_JOB_STATE_DIR", &state_dir)
        .env("T3_JOB_CONFIG", tmp.path().join("no-config.toml"))
        .env("PUEUE_BIN", &mock.bin_path)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn t3-job mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // Default job_status: 1 active + 10 recent done = 11 tasks, accurate full summary, unwrapped command.
    let (st, is_err) = call_tool(&mut stdin, &mut stdout, 1, "job_status", &json!({}));
    assert!(!is_err, "unexpected error: {st}");
    assert_eq!(st["summary"]["total"], 61);
    assert_eq!(st["summary"]["active"], 1);
    assert_eq!(st["summary"]["running"], 1);
    assert_eq!(st["summary"]["done"], 60);
    assert_eq!(st["summary"]["succeeded"], 54);
    assert_eq!(st["summary"]["failed"], 6);
    assert_eq!(st["summary"]["returned"], 11);
    assert_eq!(st["summary"]["omitted"], 50);
    let tasks = st["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 11);
    assert_eq!(tasks.last().unwrap()["id"], 61);
    assert_eq!(
        tasks.last().unwrap()["command"],
        "python3 train.py --fold 0"
    );

    // full_command=true preserves raw wrapper; state=active returns only active task.
    let (st_active, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        2,
        "job_status",
        &json!({ "state": "active", "full_command": true }),
    );
    assert!(!is_err);
    assert_eq!(st_active["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(st_active["tasks"][0]["command"], wrapped_cmd);

    // state=failed with limit=3 returns the 3 newest failed tasks (40, 50, 60).
    let (st_fail, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        3,
        "job_status",
        &json!({ "state": "failed", "limit": 3 }),
    );
    assert!(!is_err);
    let fail_ids: Vec<u64> = st_fail["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_u64().unwrap())
        .collect();
    assert_eq!(fail_ids, vec![40, 50, 60]);

    // Explicit task_ids bypasses default done omission.
    let (st_ids, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        4,
        "job_status",
        &json!({ "task_ids": [1, 2] }),
    );
    assert!(!is_err);
    assert_eq!(st_ids["tasks"].as_array().unwrap().len(), 2);

    // Validation errors on limit=0, empty task_ids, or invalid state.
    let (_, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        5,
        "job_status",
        &json!({ "limit": 0 }),
    );
    assert!(is_err);
    let (_, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        50,
        "job_status",
        &json!({ "task_ids": [] }),
    );
    assert!(is_err);
    let (_, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        6,
        "job_status",
        &json!({ "state": "bogus" }),
    );
    assert!(is_err);

    // job_watch(action='list', limit=2) caps returned watchers and reports total/omitted.
    let (_, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        7,
        "job_bind_hook",
        &json!({
            "alias": "h1",
            "webhook_url": format!("{}/hook", server.base_url())
        }),
    );
    assert!(!is_err);
    for id in [1_u64, 2, 3, 4] {
        let (_, is_err) = call_tool(
            &mut stdin,
            &mut stdout,
            10 + id.cast_signed(),
            "job_watch",
            &json!({ "action": "add", "task_ids": [id], "hook_alias": "h1" }),
        );
        assert!(!is_err);
    }
    let (wlist, is_err) = call_tool(
        &mut stdin,
        &mut stdout,
        20,
        "job_watch",
        &json!({ "action": "list", "include_inactive": true, "limit": 2 }),
    );
    assert!(!is_err, "unexpected error: {wlist}");
    assert_eq!(wlist["total"], 4);
    assert_eq!(wlist["returned"], 2);
    assert_eq!(wlist["omitted"], 2);
    assert_eq!(wlist["watchers"].as_array().unwrap().len(), 2);

    drop(stdin);
    let exit = child.wait().unwrap();
    assert!(exit.success());
}
