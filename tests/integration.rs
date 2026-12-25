mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;

use serde_json::{Value, json};
use tempfile::TempDir;

use common::{MockHttpServer, create_capture_pueue, create_stateful_pueue, t3_job_bin};
use t3_job::security::{SignatureEncoding, sign_payload};

fn run_cli(
    state_dir: &Path,
    pueue_bin: Option<&Path>,
    args: &[&str],
    stdin_data: Option<&str>,
    extra_env: &[(&str, &str)],
) -> std::process::Output {
    let mut cmd = Command::new(t3_job_bin());
    cmd.env("T3_JOB_STATE_DIR", state_dir)
        .env("T3_JOB_CONFIG", state_dir.join("nonexistent-config.toml"))
        .env("T3_JOB_WEBHOOK_RETRY_MS", "20");
    if let Some(p) = pueue_bin {
        cmd.env("PUEUE_BIN", p);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn t3-job");
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
    }
    child.wait_with_output().expect("wait t3-job")
}

#[test]
fn submit_quoting_flock_fd_close_cuda_and_validation() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let (fake_pueue, captured) = create_capture_pueue(tmp.path());
    let lock_path = tmp.path().join("gpu.lock");

    // 1. CPU dry-run sets CUDA_VISIBLE_DEVICES='' and no flock
    let out = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "submit",
            "-g",
            "cpu-light",
            "-l",
            "study-test",
            "-w",
            tmp.path().to_str().unwrap(),
            "-a",
            "3,4",
            "-o",
            "-5",
            "--env",
            "MY_VAR=hello world",
            "--dry-run",
            "--",
            "python3",
            "-c",
            "print('hi $USER')",
            "arg with spaces",
        ],
        None,
        &[],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("'add' '--print-task-id' '-g' 'cpu-light'"));
    assert!(stdout.contains("'-a' '3' '-a' '4'"));
    assert!(stdout.contains("'-o' '-5'"));
    assert!(stdout.contains("CUDA_VISIBLE_DEVICES='\\'''\\''"));
    assert!(stdout.contains("MY_VAR='\\''hello world'\\''"));
    assert!(!stdout.contains("flock"));

    // 2. Reject invalid group, invalid --after variants, invalid --priority, empty command, and CUDA override without --allow-gpu
    let bad_group = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["submit", "-g", "bogus", "--dry-run", "--", "echo", "hi"],
        None,
        &[],
    );
    assert!(!bad_group.status.success());
    assert!(String::from_utf8_lossy(&bad_group.stderr).contains("unsupported group"));

    for bad_after in ["", "12,", ",12", "12,,13", "12;rm", "12\n13", "12\n"] {
        let res = run_cli(
            &state_dir,
            Some(&fake_pueue),
            &["submit", "-a", bad_after, "--dry-run", "--", "echo", "hi"],
            None,
            &[],
        );
        assert!(
            !res.status.success(),
            "expected failure for --after {bad_after:?}"
        );
        assert!(String::from_utf8_lossy(&res.stderr).contains("invalid --after"));
    }

    for bad_prio in ["", "abc", "5\n", "+5"] {
        let res = run_cli(
            &state_dir,
            Some(&fake_pueue),
            &["submit", "-o", bad_prio, "--dry-run", "--", "echo", "hi"],
            None,
            &[],
        );
        assert!(
            !res.status.success(),
            "expected failure for --priority {bad_prio:?}"
        );
        assert!(String::from_utf8_lossy(&res.stderr).contains("invalid --priority"));
    }

    let empty_cmd = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["submit", "-g", "cpu-light", "--dry-run", "--"],
        None,
        &[],
    );
    assert!(!empty_cmd.status.success());
    assert!(String::from_utf8_lossy(&empty_cmd.stderr).contains("missing command"));

    let bad_cuda_env = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "submit",
            "-g",
            "cpu-heavy",
            "--env",
            "CUDA_VISIBLE_DEVICES=0",
            "--dry-run",
            "--",
            "echo",
            "hi",
        ],
        None,
        &[],
    );
    assert!(!bad_cuda_env.status.success());
    assert!(String::from_utf8_lossy(&bad_cuda_env.stderr).contains("--allow-gpu"));

    // 3. CPU group: leading FOO=bar in command must NOT override env or run as assignment
    let res_env = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "submit",
            "-g",
            "cpu-heavy",
            "-w",
            tmp.path().to_str().unwrap(),
            "--",
            "CUDA_VISIBLE_DEVICES=0",
            "python3",
            "-c",
            "print('should-not-run')",
        ],
        None,
        &[],
    );
    assert!(
        res_env.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res_env.stderr)
    );
    let argv: Vec<String> = serde_json::from_str(&fs::read_to_string(&captured).unwrap()).unwrap();
    let cmd_str = &argv[argv.iter().position(|a| a == "--").unwrap() + 1];
    let run_sh = Command::new("/bin/sh")
        .args(["-c", cmd_str])
        .output()
        .unwrap();
    assert!(!run_sh.status.success());
    assert!(!String::from_utf8_lossy(&run_sh.stdout).contains("should-not-run"));

    // 4. GPU group: leading `-c` must NOT trigger flock's `-c` shell evaluation
    let marker = tmp.path().join("pwned");
    let res_flock = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "submit",
            "-g",
            "gpu",
            "-w",
            tmp.path().to_str().unwrap(),
            "--",
            "-c",
            &format!("touch {}", marker.display()),
        ],
        None,
        &[("T3_JOB_GPU_LOCK", lock_path.to_str().unwrap())],
    );
    assert!(
        res_flock.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res_flock.stderr)
    );
    let argv: Vec<String> = serde_json::from_str(&fs::read_to_string(&captured).unwrap()).unwrap();
    let cmd_str = &argv[argv.iter().position(|a| a == "--").unwrap() + 1];
    assert!(cmd_str.contains("flock -o --"));
    assert!(!cmd_str.contains("CUDA_VISIBLE_DEVICES"));
    let run_flock = Command::new("/bin/sh")
        .args(["-c", cmd_str])
        .output()
        .unwrap();
    assert!(!run_flock.status.success());
    assert!(!marker.exists());

    // 5. GPU group: `flock -o` closes the lock FD before exec'ing child process
    let res_fd = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "submit",
            "-g",
            "gpu",
            "-w",
            tmp.path().to_str().unwrap(),
            "--",
            "python3",
            "-c",
            "import os, sys; lock=os.path.realpath(sys.argv[1]); fds=[os.path.realpath(f'/proc/self/fd/{f}') for f in os.listdir('/proc/self/fd')]; print('INHERITED' if lock in fds else 'CLOSED')",
            lock_path.to_str().unwrap(),
        ],
        None,
        &[("T3_JOB_GPU_LOCK", lock_path.to_str().unwrap())],
    );
    assert!(
        res_fd.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res_fd.stderr)
    );
    let argv: Vec<String> = serde_json::from_str(&fs::read_to_string(&captured).unwrap()).unwrap();
    let cmd_str = &argv[argv.iter().position(|a| a == "--").unwrap() + 1];
    let run_fd = Command::new("/bin/sh")
        .args(["-c", cmd_str])
        .output()
        .unwrap();
    assert!(
        run_fd.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_fd.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_fd.stdout).trim(), "CLOSED");

    // 6. POSIX single-quote fidelity with hostile payload
    let hostile = "a'b $(touch /tmp/t3_job_never) ; echo nope\nline2";
    let res_q = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "submit",
            "-g",
            "cpu-heavy",
            "-w",
            tmp.path().to_str().unwrap(),
            "--",
            "python3",
            "-c",
            "import json, os, sys; print(json.dumps({'arg': sys.argv[1], 'cuda': os.environ.get('CUDA_VISIBLE_DEVICES')}))",
            hostile,
        ],
        None,
        &[],
    );
    assert!(res_q.status.success());
    let argv: Vec<String> = serde_json::from_str(&fs::read_to_string(&captured).unwrap()).unwrap();
    let cmd_str = &argv[argv.iter().position(|a| a == "--").unwrap() + 1];
    let run_q = Command::new("/bin/sh")
        .args(["-c", cmd_str])
        .output()
        .unwrap();
    assert!(run_q.status.success());
    let payload: Value = serde_json::from_slice(&run_q.stdout).unwrap();
    assert_eq!(payload["arg"], hostile);
    assert_eq!(payload["cuda"], "");
}

#[test]
fn config_toml_profiles_default_env_and_subcommand_guards() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let config_path = tmp.path().join("config.toml");
    fs::write(
        &config_path,
        r#"
default_group = "cpu-light"

[groups.gpu]
parallel = 1
gpu_lock = true
hide_cuda = false

[groups.cpu-heavy]
parallel = 1
gpu_lock = false
hide_cuda = true

[groups.cpu-light]
parallel = 2
gpu_lock = false
hide_cuda = true

[groups.default]
parallel = 1
gpu_lock = false
hide_cuda = true

[default_env]
T3_TEST_DEFAULT_ENV = "/nvme/cache"

[profiles.train]
group = "gpu"
[profiles.train.env]
PYTORCH_CUDA_ALLOC_CONF = "expandable_segments:True"
"#,
    )
    .unwrap();

    let (fake_pueue, captured) = create_capture_pueue(tmp.path());
    let res = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "--config",
            config_path.to_str().unwrap(),
            "submit",
            "--profile",
            "train",
            "--dry-run",
            "--",
            "echo",
            "ok",
        ],
        None,
        &[],
    );
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("'-g' 'gpu'"));
    assert!(out.contains("T3_TEST_DEFAULT_ENV"));
    assert!(out.contains("PYTORCH_CUDA_ALLOC_CONF"));

    // Guard kill/wait without args, pause/start bad group
    assert!(
        !run_cli(&state_dir, Some(&fake_pueue), &["kill"], None, &[])
            .status
            .success()
    );
    assert!(
        !run_cli(&state_dir, Some(&fake_pueue), &["wait"], None, &[])
            .status
            .success()
    );
    assert!(
        !run_cli(
            &state_dir,
            Some(&fake_pueue),
            &["pause", "bogus"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert!(
        !run_cli(
            &state_dir,
            Some(&fake_pueue),
            &["start", "bogus"],
            None,
            &[]
        )
        .status
        .success()
    );

    let res_pause = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["pause", "--wait", "gpu"],
        None,
        &[],
    );
    assert!(res_pause.status.success());
    let argv: Vec<String> = serde_json::from_str(&fs::read_to_string(&captured).unwrap()).unwrap();
    assert_eq!(argv, vec!["pause", "--wait", "-g", "gpu"]);
}

#[test]
fn hook_security_permissions_symlink_rejection_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");

    // 1. Reject missing stdin mode (cannot pass URL via CLI)
    let no_stdin = run_cli(&state_dir, None, &["hook", "set", "main"], None, &[]);
    assert!(!no_stdin.status.success());
    assert!(String::from_utf8_lossy(&no_stdin.stderr).contains("--url-stdin"));

    // 2. Reject non-loopback plain HTTP and ensure secret token is NOT echoed in error
    let bad_http = run_cli(
        &state_dir,
        None,
        &["hook", "set", "bad", "--url-stdin"],
        Some("http://example.com/webhook/SECRET_TOKEN_XYZ\n"),
        &[],
    );
    assert!(!bad_http.status.success());
    let stderr = String::from_utf8_lossy(&bad_http.stderr);
    assert!(stderr.contains("plaintext http://"));
    assert!(!stderr.contains("SECRET_TOKEN_XYZ"));

    // 3. Register valid hook via --json-stdin with secret, verify 0700 dir & 0600 db
    let hook_json = json!({
        "webhook_url": "https://connect.example.com:8443/wh/TOP_SECRET_URL_TOK?sig=1",
        "secret": "SUPER_HMAC_SECRET_999",
        "header": "X-Webhook-Signature",
        "prefix": "sha256=",
        "ttl_days": 7
    })
    .to_string();
    let set_res = run_cli(
        &state_dir,
        None,
        &["hook", "set", "thread-1", "--json-stdin", "--json"],
        Some(&hook_json),
        &[],
    );
    assert!(
        set_res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&set_res.stderr)
    );
    let set_out = String::from_utf8_lossy(&set_res.stdout);
    assert!(!set_out.contains("TOP_SECRET_URL_TOK"));
    assert!(!set_out.contains("SUPER_HMAC_SECRET_999"));
    assert!(set_out.contains("https://connect.example.com:8443/<redacted>"));

    // Check 0700 state_dir and 0600 state.sqlite3
    let dir_mode = fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let db_mode = fs::metadata(state_dir.join("state.sqlite3"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(db_mode, 0o600);

    // 4. hook list masks token and hides secret
    let list_res = run_cli(&state_dir, None, &["hook", "list"], None, &[]);
    assert!(list_res.status.success());
    let list_out = String::from_utf8_lossy(&list_res.stdout);
    assert!(list_out.contains("thread-1"));
    assert!(list_out.contains("https://connect.example.com:8443/<redacted>"));
    assert!(!list_out.contains("TOP_SECRET_URL_TOK"));
    assert!(!list_out.contains("SUPER_HMAC_SECRET_999"));

    // 5. Reject symlinked --secret-file
    let victim = tmp.path().join("victim-secret");
    fs::write(&victim, "secret-value").unwrap();
    let sym_secret = tmp.path().join("sym-secret");
    symlink(&victim, &sym_secret).unwrap();
    let sym_res = run_cli(
        &state_dir,
        None,
        &[
            "hook",
            "set",
            "local-sym",
            "--url-stdin",
            "--secret-file",
            sym_secret.to_str().unwrap(),
        ],
        Some("http://127.0.0.1:9999/hook\n"),
        &[],
    );
    assert!(!sym_res.status.success());

    // 6. Reject symlinked state_dir and symlinked state.sqlite3
    let real_dir = tmp.path().join("real-state");
    fs::create_dir(&real_dir).unwrap();
    let sym_state_dir = tmp.path().join("sym-state");
    symlink(&real_dir, &sym_state_dir).unwrap();
    let sym_dir_res = run_cli(&sym_state_dir, None, &["hook", "list"], None, &[]);
    assert!(!sym_dir_res.status.success());

    let db_sym_dir = tmp.path().join("db-sym-state");
    fs::create_dir(&db_sym_dir).unwrap();
    let victim_db = tmp.path().join("victim.db");
    fs::write(&victim_db, "original").unwrap();
    symlink(&victim_db, db_sym_dir.join("state.sqlite3")).unwrap();
    let sym_db_res = run_cli(&db_sym_dir, None, &["hook", "list"], None, &[]);
    assert!(!sym_db_res.status.success());
    assert_eq!(fs::read_to_string(&victim_db).unwrap(), "original");
}

#[test]
fn watch_modes_hmac_log_truncation_immediate_fire_and_parallel_dedup() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let mut tasks = BTreeMap::new();
    tasks.insert(
        10,
        json!({
            "id": 10, "group": "gpu", "label": "fold-1", "path": "/repo",
            "original_command": "train 1", "status": "Running"
        }),
    );
    tasks.insert(
        11,
        json!({
            "id": 11, "group": "gpu", "label": "fold-2", "path": "/repo",
            "original_command": "train 2", "status": "Running"
        }),
    );
    tasks.insert(
        12,
        json!({
            "id": 12, "group": "cpu-heavy", "label": "eval", "path": "/repo",
            "original_command": "eval", "status": "Queued"
        }),
    );
    let mut logs = BTreeMap::new();
    // 60 lines of >200 bytes each (~14 KiB total) including multi-byte UTF-8
    let big_log = (1..=60)
        .map(|i| format!("ERR line {i:03}: 日本語エラーログ {}", "x".repeat(250)))
        .collect::<Vec<_>>()
        .join("\n");
    logs.insert(11, big_log);
    logs.insert(10, "ok line 1\nok line 2\n".to_string());

    let mock = create_stateful_pueue(tmp.path(), &tasks, &logs);

    // Register hook with HMAC-SHA256
    let secret = "whsec_test_hmac_key_2026";
    let hook_payload = json!({
        "webhook_url": format!("{}/wh/secret_tok_abc", server.base_url()),
        "secret": secret,
        "header": "X-T3-Sig",
        "prefix": "sha256=",
        "encoding": "hex"
    })
    .to_string();
    let bind = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["hook", "set", "main", "--json-stdin"],
        Some(&hook_payload),
        &[],
    );
    assert!(
        bind.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&bind.stderr)
    );

    // --- Test A: all-or-fail fail-fast + HMAC + log_tail cap (<=30 lines, <=8 KiB) ---
    let w_add = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &[
            "watch",
            "add",
            "--tasks",
            "10,11,12",
            "--hook",
            "main",
            "--mode",
            "all-or-fail",
            "--label",
            "cv-batch",
            "--json",
        ],
        None,
        &[],
    );
    assert!(
        w_add.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&w_add.stderr)
    );
    let w_info: Value = serde_json::from_slice(&w_add.stdout).unwrap();
    assert_eq!(w_info["watcher"]["state"], "active");
    assert_eq!(server.received().len(), 0);

    // Task 10 succeeds -> still waiting on 11 & 12
    mock.set_task(
        10,
        json!({
            "id": 10, "group": "gpu", "label": "fold-1", "path": "/repo",
            "original_command": "train 1",
            "status": {"Done": {"start": "2026-12-26T00:00:00Z", "end": "2026-12-26T00:01:30Z", "result": "Success"}}
        }),
    );
    let cb10 = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["callback", "10", "0"],
        None,
        &[],
    );
    assert!(cb10.status.success());
    assert_eq!(server.received().len(), 0);

    // Task 11 fails while 12 is still Queued -> fail-fast fires immediately!
    mock.set_task(
        11,
        json!({
            "id": 11, "group": "gpu", "label": "fold-2", "path": "/repo",
            "original_command": "train 2",
            "status": {"Done": {"start": "2026-12-26T00:00:00Z", "end": "2026-12-26T00:00:45Z", "result": {"Failed": 137}}}
        }),
    );
    let cb11 = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["callback", "11", "137"],
        None,
        &[],
    );
    assert!(cb11.status.success());

    let reqs = server.received();
    assert_eq!(reqs.len(), 1);
    let req = &reqs[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/wh/secret_tok_abc");

    // Verify HMAC-SHA256 signature over exact raw body bytes
    let expected_sig = sign_payload(secret, &req.body, SignatureEncoding::Hex, "sha256=").unwrap();
    assert_eq!(
        req.headers.get("x-t3-sig").map(String::as_str),
        Some(expected_sig.as_str())
    );

    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(body["event"], "job.watch.failed");
    assert_eq!(body["outcome"], "failed");
    assert_eq!(body["label"], "cv-batch");
    assert_eq!(body["triggered_by_task_id"], 11);
    assert_eq!(body["summary"]["succeeded"], 1);
    assert_eq!(body["summary"]["failed"], 1);
    assert_eq!(body["summary"]["pending"], 1);

    let tasks_arr = body["tasks"].as_array().unwrap();
    let t10 = tasks_arr.iter().find(|t| t["id"] == 10).unwrap();
    let t11 = tasks_arr.iter().find(|t| t["id"] == 11).unwrap();
    assert!(t10.get("log_tail").is_none()); // succeeded task is lightweight
    let tail = t11["log_tail"]
        .as_str()
        .expect("failed task must include log_tail");
    assert!(
        tail.len() <= 8192,
        "log_tail exceeded 8 KiB: {}",
        tail.len()
    );
    assert!(
        tail.lines().count() <= 30,
        "log_tail exceeded 30 lines: {}",
        tail.lines().count()
    );
    assert!(tail.contains("ERR line 060:"));

    // Task 12 finishing later must NOT fire the already-fired watcher again
    mock.set_task(
        12,
        json!({
            "id": 12, "group": "cpu-heavy", "label": "eval", "path": "/repo",
            "original_command": "eval",
            "status": {"Done": {"result": "DependencyFailed"}}
        }),
    );
    let cb12 = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["callback", "12", "None"],
        None,
        &[],
    );
    assert!(cb12.status.success());
    assert_eq!(server.received().len(), 1);

    // --- Test B: Race-free immediate dispatch when tasks are ALREADY Done at `watch add` ---
    server.clear();
    mock.set_task(
        20,
        json!({
            "id": 20, "group": "cpu-light", "label": "fast", "path": "/repo",
            "original_command": "true",
            "status": {"Done": {"result": "Success"}}
        }),
    );
    let fast_w = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &[
            "watch",
            "add",
            "--tasks",
            "20",
            "--hook",
            "main",
            "--mode",
            "all-or-fail",
            "--json",
        ],
        None,
        &[],
    );
    assert!(fast_w.status.success());
    let fast_val: Value = serde_json::from_slice(&fast_w.stdout).unwrap();
    assert_eq!(fast_val["watcher"]["state"], "fired");
    assert_eq!(server.received().len(), 1);
    let fast_body: Value = serde_json::from_slice(&server.received()[0].body).unwrap();
    assert_eq!(fast_body["event"], "job.watch.succeeded");
    assert_eq!(fast_body["outcome"], "success");

    // Late callback for task 20 must NOT double-fire
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "20", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 1);

    // --- Test C: `all` mode waits for all Done even after a failure ---
    server.clear();
    mock.set_task(
        30,
        json!({"id": 30, "group": "cpu-light", "status": "Running"}),
    );
    mock.set_task(
        31,
        json!({"id": 31, "group": "cpu-light", "status": "Running"}),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &[
                "watch", "add", "--tasks", "30,31", "--hook", "main", "--mode", "all"
            ],
            None,
            &[],
        )
        .status
        .success()
    );
    mock.set_task(
        30,
        json!({"id": 30, "group": "cpu-light", "status": {"Done": {"result": "Killed"}}}),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "30", "None"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 0); // NOT fired yet in `all` mode
    mock.set_task(
        31,
        json!({"id": 31, "group": "cpu-light", "status": {"Done": {"result": "Success"}}}),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "31", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 1);
    let all_body: Value = serde_json::from_slice(&server.received()[0].body).unwrap();
    assert_eq!(all_body["event"], "job.watch.completed");
    assert_eq!(all_body["outcome"], "failed");

    // --- Test D: `each` mode fires once per task ---
    server.clear();
    mock.set_task(
        40,
        json!({"id": 40, "group": "cpu-light", "status": "Running"}),
    );
    mock.set_task(
        41,
        json!({"id": 41, "group": "cpu-light", "status": "Running"}),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &[
                "watch", "add", "--tasks", "40,41", "--hook", "main", "--mode", "each"
            ],
            None,
            &[],
        )
        .status
        .success()
    );
    mock.set_task(
        40,
        json!({"id": 40, "group": "cpu-light", "status": {"Done": {"result": "Success"}}}),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "40", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 1);
    // Repeated callback for 40 must NOT re-fire
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "40", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 1);
    mock.set_task(41, json!({"id": 41, "group": "cpu-light", "status": {"Done": {"result": {"FailedToSpawn": "ENOENT"}}}}));
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "41", "None"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 2);
    let e2: Value = serde_json::from_slice(&server.received()[1].body).unwrap();
    assert_eq!(e2["event"], "job.task.failed");
    assert_eq!(e2["triggered_by_task_id"], 41);

    // --- Test E: Parallel concurrent callbacks MUST NEVER double-fire ---
    server.clear();
    mock.set_task(50, json!({"id": 50, "group": "gpu", "status": "Running"}));
    mock.set_task(51, json!({"id": 51, "group": "gpu", "status": "Running"}));
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &[
                "watch",
                "add",
                "--tasks",
                "50,51",
                "--hook",
                "main",
                "--mode",
                "all-or-fail"
            ],
            None,
            &[],
        )
        .status
        .success()
    );
    mock.set_task(
        50,
        json!({"id": 50, "group": "gpu", "status": {"Done": {"result": "Success"}}}),
    );
    mock.set_task(
        51,
        json!({"id": 51, "group": "gpu", "status": {"Done": {"result": "Success"}}}),
    );

    let mut handles = Vec::new();
    for i in 0..8 {
        let sd = state_dir.clone();
        let pb = mock.bin_path.clone();
        let tid = if i % 2 == 0 { "50" } else { "51" };
        handles.push(thread::spawn(move || {
            let out = run_cli(&sd, Some(&pb), &["callback", tid, "0"], None, &[]);
            assert!(
                out.status.success(),
                "stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(
        server.received().len(),
        1,
        "concurrent callbacks must fire strictly once"
    );
}

#[test]
fn webhook_transient_retry_and_callback_symlink_protection() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();
    // Fail twice with 503, succeed on 3rd attempt
    server.queue_statuses(&[503, 503, 200]);

    let mut tasks = BTreeMap::new();
    tasks.insert(
        70,
        json!({"id": 70, "group": "cpu-light", "status": {"Done": {"result": "Success"}}}),
    );
    let mock = create_stateful_pueue(tmp.path(), &tasks, &BTreeMap::new());

    let hook_json = json!({
        "webhook_url": format!("{}/retry-hook/secret_retry_tok", server.base_url())
    })
    .to_string();
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["hook", "set", "r", "--json-stdin"],
            Some(&hook_json),
            &[]
        )
        .status
        .success()
    );

    let add = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "add", "--tasks", "70", "--hook", "r", "--json"],
        None,
        &[],
    );
    assert!(add.status.success());
    let val: Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(val["immediate_dispatches"][0]["delivered"], true);
    assert_eq!(val["immediate_dispatches"][0]["attempts"], 3);
    assert_eq!(server.received().len(), 3);

    // Non-numeric callback ignored safely, missing task writes fallback history record
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "99;id", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "999", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    let hist = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["history", "5"],
        None,
        &[],
    );
    assert!(hist.status.success());
    let hist_out = String::from_utf8_lossy(&hist.stdout);
    assert!(hist_out.contains("\"id\":999"));
    assert!(hist_out.contains("missing_or_cleaned"));

    // Symlink history file rejected (O_NOFOLLOW)
    let victim = tmp.path().join("victim-hist.txt");
    fs::write(&victim, "untouched\n").unwrap();
    let sym_hist = tmp.path().join("sym-hist.jsonl");
    symlink(&victim, &sym_hist).unwrap();
    let sym_cb = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["callback", "70", "0"],
        None,
        &[("T3_JOB_HISTORY_FILE", sym_hist.to_str().unwrap())],
    );
    assert!(!sym_cb.status.success());
    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched\n");
}

#[test]
fn submit_with_watch_hook_secret_file_hook_prune_and_setup_groups() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let mock = create_stateful_pueue(tmp.path(), &BTreeMap::new(), &BTreeMap::new());

    // Register hook via --url-stdin + --secret-file (regular file)
    let secret_file = tmp.path().join("wh.secret");
    fs::write(&secret_file, "file_secret_value_123\n").unwrap();
    let set = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &[
            "hook",
            "set",
            "batch-hook",
            "--url-stdin",
            "--secret-file",
            secret_file.to_str().unwrap(),
            "--header",
            "X-Custom-Sig",
            "--prefix",
            "v1=",
            "--encoding",
            "base64",
        ],
        Some(&format!("{}/wh/file_tok\n", server.base_url())),
        &[],
    );
    assert!(
        set.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&set.stderr)
    );
    let set_out = String::from_utf8_lossy(&set.stdout);
    assert!(!set_out.contains("file_secret_value_123"));
    assert!(!set_out.contains("file_tok"));

    // One-shot submit --watch-hook
    let sub = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &[
            "submit",
            "-g",
            "cpu-light",
            "-l",
            "one-shot",
            "-w",
            tmp.path().to_str().unwrap(),
            "--watch-hook",
            "batch-hook",
            "--watch-mode",
            "all-or-fail",
            "--",
            "echo",
            "hello",
        ],
        None,
        &[],
    );
    assert!(
        sub.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sub.stderr)
    );
    let task_id: u64 = String::from_utf8_lossy(&sub.stdout).trim().parse().unwrap();
    assert_eq!(task_id, 100);

    // Complete task 100 -> verify base64 HMAC signature delivered
    mock.set_task(
        100,
        json!({
            "id": 100, "group": "cpu-light", "label": "one-shot", "path": tmp.path(),
            "status": {"Done": {"result": "Success"}}
        }),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "100", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    let reqs = server.received();
    assert_eq!(reqs.len(), 1);
    let expected_sig = sign_payload(
        "file_secret_value_123",
        &reqs[0].body,
        SignatureEncoding::Base64,
        "v1=",
    )
    .unwrap();
    assert_eq!(
        reqs[0].headers.get("x-custom-sig").map(String::as_str),
        Some(expected_sig.as_str())
    );

    // Permanent 401 does NOT retry (attempts == 1) and does not leak URL token
    server.clear();
    server.queue_statuses(&[401]);
    mock.set_task(
        101,
        json!({"id": 101, "group": "cpu-light", "status": {"Done": {"result": "Success"}}}),
    );
    let w401 = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &[
            "watch",
            "add",
            "--tasks",
            "101",
            "--hook",
            "batch-hook",
            "--json",
        ],
        None,
        &[],
    );
    assert!(w401.status.success());
    let w401_val: Value = serde_json::from_slice(&w401.stdout).unwrap();
    assert_eq!(w401_val["immediate_dispatches"][0]["delivered"], false);
    assert_eq!(w401_val["immediate_dispatches"][0]["http_status"], 401);
    assert_eq!(w401_val["immediate_dispatches"][0]["attempts"], 1);
    assert!(!w401_val.to_string().contains("file_tok"));
    assert_eq!(server.received().len(), 1);

    // hook prune --watch-retention-days 0 removes the 2 fired watchers
    let prune = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["hook", "prune", "--watch-retention-days", "0", "--json"],
        None,
        &[],
    );
    assert!(prune.status.success());
    let prune_val: Value = serde_json::from_slice(&prune.stdout).unwrap();
    assert_eq!(prune_val["inactive_watchers_removed"], 2);

    // hook rm deletes hook cleanly
    let rm = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["hook", "rm", "batch-hook", "--json"],
        None,
        &[],
    );
    assert!(rm.status.success());
    let rm_val: Value = serde_json::from_slice(&rm.stdout).unwrap();
    assert_eq!(rm_val["deleted"], true);

    // setup-groups strictly parses top-level group keys even when "gpu" appears inside a value
    let calls_log = tmp.path().join("setup_calls.jsonl");
    let mock_setup = tmp.path().join("mock-setup-pueue");
    fs::write(
        &mock_setup,
        format!(
            r#"#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
with open({log:?}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\n")
if args == ["group", "--json"]:
    print(json.dumps({{"groups": {{"default": {{"status": "Running", "note": "gpu"}}, "cpu-light": {{"status": "Running"}}}}}}))
elif args == ["group"]:
    print("ok")
"#,
            log = calls_log.to_string_lossy()
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_setup, fs::Permissions::from_mode(0o755)).unwrap();
    let sg = run_cli(&state_dir, Some(&mock_setup), &["setup-groups"], None, &[]);
    assert!(
        sg.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sg.stderr)
    );
    let calls: Vec<Vec<String>> = fs::read_to_string(&calls_log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(calls.contains(&vec![
        "group".into(),
        "add".into(),
        "-p".into(),
        "1".into(),
        "gpu".into()
    ]));
    assert!(calls.contains(&vec![
        "group".into(),
        "add".into(),
        "-p".into(),
        "1".into(),
        "cpu-heavy".into()
    ]));
    assert!(calls.contains(&vec![
        "parallel".into(),
        "-g".into(),
        "cpu-light".into(),
        "2".into()
    ]));
    assert!(calls.contains(&vec![
        "parallel".into(),
        "-g".into(),
        "default".into(),
        "1".into()
    ]));

    // Missing/unexecutable pueue binary during callback still records fallback history
    let missing_cb = run_cli(
        &state_dir,
        Some(&tmp.path().join("does-not-exist-pueue")),
        &["callback", "888", "2"],
        None,
        &[],
    );
    assert!(missing_cb.status.success());
    let hist = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["history", "1"],
        None,
        &[],
    );
    let hist_out = String::from_utf8_lossy(&hist.stdout);
    assert!(hist_out.contains("\"id\":888"));
    assert!(hist_out.contains("\"exit_code\":2"));
    assert!(hist_out.contains("missing_or_cleaned"));
}
