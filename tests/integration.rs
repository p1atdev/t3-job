#![expect(
    clippy::tests_outside_test_module,
    reason = "integration test crate under tests/ is compiled only in test mode"
)]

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

#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helper panics on process spawn or stdin pipe failure"
)]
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
        .env("T3_JOB_WEBHOOK_RETRY_MS", "20")
        .env_remove("RACING_GPU_LOCK")
        .env_remove("RACING_JOB_HISTORY_FILE")
        .env_remove("T3_JOB_GPU_LOCK")
        .env_remove("T3_JOB_HISTORY_FILE");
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
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "multi-step end-to-end integration test sharing stateful mock queue"
)]
fn submit_quoting_flock_fd_close_cuda_bash_dash_and_validation() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let (fake_pueue, captured) = create_capture_pueue(tmp.path());
    let lock_path = tmp.path().join("gpu.lock");

    // 1. CPU dry-run sets CUDA_VISIBLE_DEVICES='' and no flock; relative cwd normalized to absolute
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
            ".",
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
    assert!(!stdout.contains("'-w' '.'")); // [P2-2] relative cwd normalized to absolute
    assert!(!stdout.contains("flock"));

    // 1b. [P1-7] Submit without `--` delimiter also works cleanly while rejecting unknown flags
    let out_no_sep = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "submit",
            "-g",
            "cpu-light",
            "--dry-run",
            "python3",
            "-c",
            "print(1)",
        ],
        None,
        &[],
    );
    assert!(
        out_no_sep.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_no_sep.stderr)
    );
    assert!(String::from_utf8_lossy(&out_no_sep.stdout).contains("python3"));

    let bad_flag = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["submit", "--unknown-flag", "--", "echo", "hi"],
        None,
        &[],
    );
    assert!(!bad_flag.status.success());

    // 2. Reject invalid group, invalid --after, invalid --priority, invalid --delay, empty cmd, leading `-` cmd[0]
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

    let bad_delay = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["submit", "-d", "-10s", "--dry-run", "--", "echo", "hi"],
        None,
        &[],
    );
    assert!(!bad_delay.status.success());

    let empty_cmd = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["submit", "-g", "cpu-light", "--dry-run", "--"],
        None,
        &[],
    );
    assert!(!empty_cmd.status.success());
    assert!(String::from_utf8_lossy(&empty_cmd.stderr).contains("missing command"));

    // [P1-2] Reject leading `-` executable names (`-c`, `-a`, `-l`) and empty executable
    for bad_exe in ["-c", "-a", "-l", ""] {
        let res = run_cli(
            &state_dir,
            Some(&fake_pueue),
            &["submit", "-g", "gpu", "--dry-run", "--", bad_exe, "python3"],
            None,
            &[],
        );
        assert!(
            !res.status.success(),
            "expected rejection for cmd[0]={bad_exe:?}"
        );
        assert!(
            String::from_utf8_lossy(&res.stderr).contains("start with '-'")
                || String::from_utf8_lossy(&res.stderr).contains("empty")
        );
    }

    // Explicit `./-foo` is permitted by submit validation
    let dot_dash = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &[
            "submit",
            "-g",
            "cpu-light",
            "--dry-run",
            "--",
            "./-foo",
            "arg1",
        ],
        None,
        &[],
    );
    assert!(dot_dash.status.success());

    // [P1-2] Regression test: even under `/bin/bash -c`, the POSIX `case` wrapper refuses `-c`
    // and never allows `bash`'s `exec -c` to wipe `CUDA_VISIBLE_DEVICES`.
    let bash_guard_cmd = "export CUDA_VISIBLE_DEVICES=''; set -- '-c' 'python3' '-c' 'import os; print(os.environ.get(\"CUDA_VISIBLE_DEVICES\", \"CLEARED\"))'; case \"$1\" in ''|-*) printf '%s\\n' 't3-job: refusing executable starting with -' >&2; exit 127 ;; *) exec \"$@\" ;; esac";
    let bash_run = Command::new("/bin/bash")
        .args(["-c", bash_guard_cmd])
        .output()
        .unwrap();
    assert_eq!(bash_run.status.code(), Some(127));
    assert!(!String::from_utf8_lossy(&bash_run.stdout).contains("CLEARED"));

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
    for shell in ["/bin/sh", "/bin/bash"] {
        let run_sh = Command::new(shell).args(["-c", cmd_str]).output().unwrap();
        assert!(!run_sh.status.success());
        assert!(!String::from_utf8_lossy(&run_sh.stdout).contains("should-not-run"));
    }

    // 4. GPU group: `flock -o` closes the lock FD before exec'ing child process (works under both /bin/sh and /bin/bash)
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
    assert!(cmd_str.contains("flock -o --"));
    assert!(!cmd_str.contains("CUDA_VISIBLE_DEVICES"));
    for shell in ["/bin/sh", "/bin/bash"] {
        let run_fd = Command::new(shell).args(["-c", cmd_str]).output().unwrap();
        assert!(
            run_fd.status.success(),
            "shell={shell} stderr: {}",
            String::from_utf8_lossy(&run_fd.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&run_fd.stdout).trim(), "CLOSED");
    }

    // 5. POSIX single-quote fidelity with hostile payload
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
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "multi-step end-to-end integration test sharing stateful mock queue"
)]
fn config_toml_profiles_default_env_racing_compat_and_guards() {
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
T3_TEST_DEFAULT_ENV = "/nvme/default"

[profiles.train]
group = "gpu"
[profiles.train.env]
PYTORCH_CUDA_ALLOC_CONF = "expandable_segments:True"
"#,
    )
    .unwrap();

    let (fake_pueue, captured) = create_capture_pueue(tmp.path());

    // [P1-7] Even when caller sets T3_TEST_DEFAULT_ENV, it is explicitly exported to the wrapped command;
    // RACING_GPU_LOCK is used as fallback when T3_JOB_GPU_LOCK is unset.
    let racing_lock = tmp.path().join("racing-gpu.lock");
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
        &[
            ("T3_TEST_DEFAULT_ENV", "/caller/override"),
            ("RACING_GPU_LOCK", racing_lock.to_str().unwrap()),
        ],
    );
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("'-g' 'gpu'"));
    assert!(out.contains("/caller/override"));
    assert!(out.contains("PYTORCH_CUDA_ALLOC_CONF"));
    assert!(out.contains(racing_lock.to_str().unwrap()));

    // [P2-2] Config group starting with `-` is rejected
    let bad_cfg = tmp.path().join("bad-group.toml");
    fs::write(
        &bad_cfg,
        "default_group = \"-bad\"\n[groups.\"-bad\"]\nparallel = 1\n",
    )
    .unwrap();
    let bad_cfg_res = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["--config", bad_cfg.to_str().unwrap(), "hook", "list"],
        None,
        &[],
    );
    assert!(!bad_cfg_res.status.success());

    // [P1-7] history 0 returns empty immediately; RACING_JOB_HISTORY_FILE override is honored
    let custom_hist_dir = tmp.path().join("shared_parent");
    fs::create_dir(&custom_hist_dir).unwrap();
    fs::set_permissions(&custom_hist_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let custom_hist = custom_hist_dir.join("racing-hist.jsonl");
    let cb_out = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["callback", "123", "-9"], // [P1-6] negative exit code!
        None,
        &[("RACING_JOB_HISTORY_FILE", custom_hist.to_str().unwrap())],
    );
    assert!(
        cb_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cb_out.stderr)
    );
    // [P1-4] Existing parent dir permissions MUST NOT be mutated to 0700!
    assert_eq!(
        fs::metadata(&custom_hist_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::metadata(&custom_hist).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let h0 = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["history", "0"],
        None,
        &[("RACING_JOB_HISTORY_FILE", custom_hist.to_str().unwrap())],
    );
    assert!(h0.status.success());
    assert_eq!(h0.stdout, b"");

    let h1 = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["history", "5"],
        None,
        &[("RACING_JOB_HISTORY_FILE", custom_hist.to_str().unwrap())],
    );
    assert!(h1.status.success());
    let h1_text = String::from_utf8_lossy(&h1.stdout);
    assert!(h1_text.contains("\"id\":123"));
    assert!(h1_text.contains("\"exit_code\":-9"));
    assert!(h1_text.contains("\"result\":\"Failed\""));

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
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "multi-step end-to-end integration test sharing stateful mock queue"
)]
fn hook_security_permissions_symlink_invalid_urls_headers_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");

    // 1. Reject missing stdin mode (cannot pass URL via CLI)
    let no_stdin = run_cli(&state_dir, None, &["hook", "set", "main"], None, &[]);
    assert!(!no_stdin.status.success());
    assert!(String::from_utf8_lossy(&no_stdin.stderr).contains("--url-stdin"));

    // 2. [P3-2] Reject invalid URL patterns without leaking tokens
    for bad_url in [
        "http://example.com/webhook/SECRET_TOKEN_1",
        "http://192.168.1.50:8080/webhook/SECRET_TOKEN_2",
        "http://0.0.0.0:8080/webhook/SECRET_TOKEN_3",
        "https://user:pass@example.com/webhook/SECRET_TOKEN_4",
        "file:///etc/passwd",
    ] {
        let res = run_cli(
            &state_dir,
            None,
            &["hook", "set", "bad", "--url-stdin"],
            Some(&format!("{bad_url}\n")),
            &[],
        );
        assert!(
            !res.status.success(),
            "expected URL rejection for {bad_url}"
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(!stderr.contains("SECRET_TOKEN_"));
    }

    // 3. [P3-1] Reject explicit empty secret, reserved header, padded prefix, permissive/empty secret-file
    let empty_sec = run_cli(
        &state_dir,
        None,
        &["hook", "set", "bad-sec", "--json-stdin"],
        Some(r#"{"webhook_url":"http://127.0.0.1:8080/h","secret":""}"#),
        &[],
    );
    assert!(!empty_sec.status.success());
    assert!(String::from_utf8_lossy(&empty_sec.stderr).contains("cannot be empty"));

    let bad_hdr = run_cli(
        &state_dir,
        None,
        &[
            "hook",
            "set",
            "bad-hdr",
            "--url-stdin",
            "--header",
            "Content-Type",
        ],
        Some("http://127.0.0.1:8080/h\n"),
        &[],
    );
    assert!(!bad_hdr.status.success());
    assert!(String::from_utf8_lossy(&bad_hdr.stderr).contains("reserved"));

    let bad_prefix = run_cli(
        &state_dir,
        None,
        &[
            "hook",
            "set",
            "bad-pfx",
            "--url-stdin",
            "--prefix",
            " sha256=",
        ],
        Some("http://127.0.0.1:8080/h\n"),
        &[],
    );
    assert!(!bad_prefix.status.success());
    assert!(String::from_utf8_lossy(&bad_prefix.stderr).contains("whitespace"));

    let permissive_secret = tmp.path().join("world.secret");
    fs::write(&permissive_secret, "abc123\n").unwrap();
    fs::set_permissions(&permissive_secret, fs::Permissions::from_mode(0o644)).unwrap();
    let perm_res = run_cli(
        &state_dir,
        None,
        &[
            "hook",
            "set",
            "bad-perm",
            "--url-stdin",
            "--secret-file",
            permissive_secret.to_str().unwrap(),
        ],
        Some("http://127.0.0.1:8080/h\n"),
        &[],
    );
    assert!(!perm_res.status.success());
    assert!(String::from_utf8_lossy(&perm_res.stderr).contains("0600"));

    let empty_file = tmp.path().join("empty.secret");
    fs::write(&empty_file, "\n").unwrap();
    fs::set_permissions(&empty_file, fs::Permissions::from_mode(0o600)).unwrap();
    let empty_file_res = run_cli(
        &state_dir,
        None,
        &[
            "hook",
            "set",
            "bad-empty",
            "--url-stdin",
            "--secret-file",
            empty_file.to_str().unwrap(),
        ],
        Some("http://127.0.0.1:8080/h\n"),
        &[],
    );
    assert!(!empty_file_res.status.success());

    // 4. Register valid hook via --json-stdin with secret, verify 0700 dir & 0600 db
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

    // 5. hook list masks token and hides secret
    let list_res = run_cli(&state_dir, None, &["hook", "list"], None, &[]);
    assert!(list_res.status.success());
    let list_out = String::from_utf8_lossy(&list_res.stdout);
    assert!(list_out.contains("thread-1"));
    assert!(list_out.contains("https://connect.example.com:8443/<redacted>"));
    assert!(!list_out.contains("TOP_SECRET_URL_TOK"));
    assert!(!list_out.contains("SUPER_HMAC_SECRET_999"));

    // 6. Reject symlinked --secret-file, state_dir, state.sqlite3, and state.sqlite3-journal
    let victim = tmp.path().join("victim-secret");
    fs::write(&victim, "secret-value").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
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

    let real_dir = tmp.path().join("real-state");
    fs::create_dir(&real_dir).unwrap();
    let sym_state_dir = tmp.path().join("sym-state");
    symlink(&real_dir, &sym_state_dir).unwrap();
    assert!(
        !run_cli(&sym_state_dir, None, &["hook", "list"], None, &[])
            .status
            .success()
    );

    let db_sym_dir = tmp.path().join("db-sym-state");
    fs::create_dir(&db_sym_dir).unwrap();
    let victim_db = tmp.path().join("victim.db");
    fs::write(&victim_db, "original").unwrap();
    symlink(&victim_db, db_sym_dir.join("state.sqlite3")).unwrap();
    assert!(
        !run_cli(&db_sym_dir, None, &["hook", "list"], None, &[])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&victim_db).unwrap(), "original");

    // [P1-4] Symlinked -journal sidecar is also rejected
    let journal_sym_dir = tmp.path().join("journal-sym-state");
    fs::create_dir(&journal_sym_dir).unwrap();
    symlink(&victim_db, journal_sym_dir.join("state.sqlite3-journal")).unwrap();
    assert!(
        !run_cli(&journal_sym_dir, None, &["hook", "list"], None, &[])
            .status
            .success()
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "multi-step end-to-end integration test sharing stateful mock queue"
)]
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
    let big_log = (1..=60)
        .map(|i| format!("ERR line {i:03}: 日本語エラーログ {}", "x".repeat(250)))
        .collect::<Vec<_>>()
        .join("\n");
    logs.insert(11, big_log);
    logs.insert(10, "ok line 1\nok line 2\n".to_string());

    let mock = create_stateful_pueue(tmp.path(), &tasks, &logs);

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

    // --- Test A: all-or-fail fail-fast + HMAC + dispatch_id + log_tail cap (<=30 lines, <=8 KiB) ---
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

    // [P2-4] Overwriting hook URL with active watcher bound MUST fail unless --overwrite is passed
    let overwrite_blocked = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["hook", "set", "main", "--url-stdin"],
        Some(&format!("{}/wh/other_thread_url\n", server.base_url())),
        &[],
    );
    assert!(!overwrite_blocked.status.success());
    assert!(String::from_utf8_lossy(&overwrite_blocked.stderr).contains("--overwrite"));

    // Task 10 succeeds -> still waiting on 11 & 12
    mock.set_task(
        10,
        json!({
            "id": 10, "group": "gpu", "label": "fold-1", "path": "/repo",
            "original_command": "train 1",
            "status": {"Done": {"start": "2026-12-26T00:00:00Z", "end": "2026-12-26T00:01:30Z", "result": "Success"}}
        }),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "10", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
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
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "11", "137"],
            None,
            &[]
        )
        .status
        .success()
    );

    let reqs = server.received();
    assert_eq!(reqs.len(), 1);
    let req = &reqs[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/wh/secret_tok_abc");

    let expected_sig = sign_payload(secret, &req.body, SignatureEncoding::Hex, "sha256=").unwrap();
    assert_eq!(
        req.headers.get("x-t3-sig").map(String::as_str),
        Some(expected_sig.as_str())
    );
    // [P2-4] dispatch_id header and payload field must match
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    let dispatch_id = body["dispatch_id"].as_i64().unwrap();
    assert!(dispatch_id > 0);
    assert_eq!(
        req.headers.get("x-t3-job-dispatch-id").map(String::as_str),
        Some(dispatch_id.to_string().as_str())
    );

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
    assert!(t10.get("log_tail").is_none());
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
    assert!(!tail.contains("MUST_NOT_LEAK_FROM_JSON"));

    // Task 12 finishing later must NOT fire again
    mock.set_task(
        12,
        json!({
            "id": 12, "group": "cpu-heavy", "label": "eval", "path": "/repo",
            "original_command": "eval",
            "status": {"Done": {"result": "DependencyFailed"}}
        }),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "12", "None"],
            None,
            &[]
        )
        .status
        .success()
    );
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
    assert_eq!(fast_val["watcher"]["state"], "delivered");
    assert_eq!(fast_val["watcher"]["delivery_status"], "delivered");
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
    assert_eq!(server.received().len(), 0);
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

    // --- Test D: `each` mode fires once per task with distinct dispatch_ids ---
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
    mock.set_task(
        41,
        json!({"id": 41, "group": "cpu-light", "status": {"Done": {"result": {"FailedToSpawn": "ENOENT"}}}}),
    );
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
    let e1: Value = serde_json::from_slice(&server.received()[0].body).unwrap();
    let e2: Value = serde_json::from_slice(&server.received()[1].body).unwrap();
    assert_ne!(e1["dispatch_id"], e2["dispatch_id"]);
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
fn loopback_bypasses_http_proxy_and_never_follows_302_redirects() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();
    let redirect_target = MockHttpServer::start();

    let mut tasks = BTreeMap::new();
    tasks.insert(
        70,
        json!({"id": 70, "group": "cpu-light", "status": {"Done": {"result": "Success"}}}),
    );
    tasks.insert(
        71,
        json!({"id": 71, "group": "cpu-light", "status": {"Done": {"result": "Success"}}}),
    );
    let mock = create_stateful_pueue(tmp.path(), &tasks, &BTreeMap::new());

    let hook_json = json!({
        "webhook_url": format!("{}/proxy-check/secret_tok", server.base_url())
    })
    .to_string();
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["hook", "set", "lp", "--json-stdin"],
            Some(&hook_json),
            &[],
        )
        .status
        .success()
    );

    // [P1-1] Dead HTTP_PROXY must be bypassed for loopback http://127.0.0.1!
    let add_proxy = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "add", "--tasks", "70", "--hook", "lp", "--json"],
        None,
        &[
            ("HTTP_PROXY", "http://127.0.0.1:1"),
            ("http_proxy", "http://127.0.0.1:1"),
            ("ALL_PROXY", "http://127.0.0.1:1"),
        ],
    );
    assert!(add_proxy.status.success());
    let val: Value = serde_json::from_slice(&add_proxy.stdout).unwrap();
    assert_eq!(val["immediate_dispatches"][0]["delivered"], true);
    assert_eq!(val["watcher"]["state"], "delivered");
    assert_eq!(server.received().len(), 1);

    // [P3-2] HTTP 302 redirect must NOT be followed!
    server.clear();
    server.queue_redirect(&format!("{}/leaked-target", redirect_target.base_url()));
    let add_redir = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "add", "--tasks", "71", "--hook", "lp", "--json"],
        None,
        &[],
    );
    assert!(add_redir.status.success());
    let rval: Value = serde_json::from_slice(&add_redir.stdout).unwrap();
    assert_eq!(rval["immediate_dispatches"][0]["delivered"], false);
    assert_eq!(rval["immediate_dispatches"][0]["http_status"], 302);
    assert_eq!(rval["immediate_dispatches"][0]["attempts"], 1);
    assert_eq!(rval["watcher"]["state"], "delivery_failed");
    assert_eq!(redirect_target.received().len(), 0);
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "multi-step end-to-end integration test sharing stateful mock queue"
)]
fn watcher_unknown_id_pueue_reset_reuse_and_delivery_retry() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let mut tasks = BTreeMap::new();
    tasks.insert(
        1,
        json!({"id": 1, "group": "gpu", "status": {"Done": {"result": "Success"}}}),
    );
    let mock = create_stateful_pueue(tmp.path(), &tasks, &BTreeMap::new());

    let hook_json = json!({
        "webhook_url": format!("{}/reset-hook/tok_reset", server.base_url())
    })
    .to_string();
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["hook", "set", "h", "--json-stdin"],
            Some(&hook_json),
            &[],
        )
        .status
        .success()
    );

    // 1. [P1-5] Unknown task ID rejected by `watch add`
    let unknown = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "add", "--tasks", "99999", "--hook", "h"],
        None,
        &[],
    );
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("not found"));

    // 2. [P1-5] `pueue reset` task ID reuse must NOT falsely fire from pre-reset history
    // Record old task 1 completion into history
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "1", "0"],
            None,
            &[]
        )
        .status
        .success()
    );

    // Simulate `pueue reset` + new task 1 currently Running
    mock.set_task(
        1,
        json!({"id": 1, "group": "gpu", "label": "new-after-reset", "status": "Running"}),
    );
    let w_new = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "add", "--tasks", "1", "--hook", "h", "--json"],
        None,
        &[],
    );
    assert!(w_new.status.success());
    let w_new_val: Value = serde_json::from_slice(&w_new.stdout).unwrap();
    let wid = w_new_val["watcher"]["id"].as_str().unwrap().to_string();
    assert_eq!(w_new_val["watcher"]["state"], "active");
    assert_eq!(server.received().len(), 0);

    // Even if a spurious callback arrives while task 1 is still Running (or task 1 temporarily absent from status),
    // old pre-reset history MUST NOT fire this watcher or pollute history with Running!
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "1", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 0);

    // 3. [P1-5] Simulate webhook failure (401 -> delivery_failed), then recover with `watch retry`!
    server.queue_statuses(&[401]);
    mock.set_task(
        1,
        json!({"id": 1, "group": "gpu", "label": "new-after-reset", "status": {"Done": {"result": "Success"}}}),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "1", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 1);

    // `watch list` shows delivery_failed watcher
    let wlist = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "list", "--json"],
        None,
        &[],
    );
    assert!(wlist.status.success());
    let wlist_val: Value = serde_json::from_slice(&wlist.stdout).unwrap();
    assert_eq!(wlist_val[0]["id"], wid);
    assert_eq!(wlist_val[0]["state"], "delivery_failed");
    assert_eq!(wlist_val[0]["delivery_status"], "failed");
    assert_eq!(wlist_val[0]["last_http_status"], 401);

    // Now server returns 200 -> `t3-job watch retry <wid>` delivers cleanly and marks watcher `delivered`
    server.queue_statuses(&[200]);
    let retry = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "retry", &wid, "--json"],
        None,
        &[],
    );
    assert!(retry.status.success());
    let retry_val: Value = serde_json::from_slice(&retry.stdout).unwrap();
    assert_eq!(retry_val["retried"], 1);
    assert_eq!(retry_val["dispatches"][0]["delivered"], true);
    assert_eq!(server.received().len(), 2);

    // Active watch list is now empty (watcher transitioned to `delivered`)
    let wlist_after = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "list", "--json"],
        None,
        &[],
    );
    let after_val: Value = serde_json::from_slice(&wlist_after.stdout).unwrap();
    assert_eq!(after_val.as_array().unwrap().len(), 0);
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
            &[],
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

    // Symlink history file rejected (O_NOFOLLOW) on BOTH callback write and history read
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

    let sym_read = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["history", "5"],
        None,
        &[("T3_JOB_HISTORY_FILE", sym_hist.to_str().unwrap())],
    );
    assert!(!sym_read.status.success());
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "multi-step end-to-end integration test sharing stateful mock queue"
)]
fn submit_with_watch_hook_secret_file_hook_prune_and_setup_groups() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let mock = create_stateful_pueue(tmp.path(), &BTreeMap::new(), &BTreeMap::new());

    // Register hook via --url-stdin + 0600 --secret-file
    let secret_file = tmp.path().join("wh.secret");
    fs::write(&secret_file, "file_secret_value_123\n").unwrap();
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).unwrap();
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
    assert_eq!(w401_val["watcher"]["state"], "delivery_failed");
    assert!(!w401_val.to_string().contains("file_tok"));
    assert_eq!(server.received().len(), 1);

    // hook prune --watch-retention-days 0 removes the 1 delivered watcher (keeps delivery_failed watcher intact!)
    let prune = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["hook", "prune", "--watch-retention-days", "0", "--json"],
        None,
        &[],
    );
    assert!(prune.status.success());
    let prune_val: Value = serde_json::from_slice(&prune.stdout).unwrap();
    assert_eq!(prune_val["inactive_watchers_removed"], 1);

    // hook rm deletes hook and cancels remaining delivery_failed watcher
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
    assert_eq!(rm_val["cancelled_watchers"], 1);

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

#[test]
fn r2_pueue_reset_ghost_id_rejected_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let mut tasks = BTreeMap::new();
    tasks.insert(
        1,
        json!({"id": 1, "group": "gpu", "status": {"Done": {"result": "Success"}}}),
    );
    let mock = create_stateful_pueue(tmp.path(), &tasks, &BTreeMap::new());

    let hook_json = json!({
        "webhook_url": format!("{}/ghost/tok", server.base_url())
    })
    .to_string();
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["hook", "set", "g", "--json-stdin"],
            Some(&hook_json),
            &[],
        )
        .status
        .success()
    );

    // Record task 1 in history, then simulate `pueue reset` (task 1 gone from status_json)
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "1", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    mock.remove_task(1);

    // [R2-P1-1] `watch add --tasks 1` MUST fail closed and NEVER fire a ghost webhook from history
    let ghost = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "add", "--tasks", "1", "--hook", "g"],
        None,
        &[],
    );
    assert!(!ghost.status.success());
    assert!(String::from_utf8_lossy(&ghost.stderr).contains("not found in pueue status"));
    assert_eq!(server.received().len(), 0);
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "multi-step end-to-end integration test sharing stateful mock queue"
)]
fn r2_expired_hook_retry_full_payload_each_mode_continuation_and_inflight_dedup() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let mut tasks = BTreeMap::new();
    tasks.insert(
        1,
        json!({"id": 1, "group": "gpu", "label": "step-1", "path": "/repo", "status": "Running"}),
    );
    tasks.insert(
        2,
        json!({"id": 2, "group": "gpu", "label": "step-2", "path": "/repo", "status": "Running"}),
    );
    tasks.insert(
        3,
        json!({"id": 3, "group": "cpu-light", "label": "single-job", "path": "/repo", "status": "Running"}),
    );
    let mut logs = BTreeMap::new();
    logs.insert(3, "fatal error on single-job\n".to_string());
    let mock = create_stateful_pueue(tmp.path(), &tasks, &logs);

    let hook_url = format!("{}/r2-hook/tok_r2", server.base_url());
    let hook_json = json!({ "webhook_url": hook_url, "ttl_days": 7 }).to_string();
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["hook", "set", "exp", "--json-stdin"],
            Some(&hook_json),
            &[],
        )
        .status
        .success()
    );

    // Register two watchers: (A) all-or-fail on task 3, (B) each on tasks 1,2
    let w_single = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &[
            "watch",
            "add",
            "--tasks",
            "3",
            "--hook",
            "exp",
            "--mode",
            "all-or-fail",
            "--label",
            "single-watch",
            "--json",
        ],
        None,
        &[],
    );
    assert!(w_single.status.success());
    let w_single_id = serde_json::from_slice::<Value>(&w_single.stdout).unwrap()["watcher"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let w_each = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &[
            "watch",
            "add",
            "--tasks",
            "1,2",
            "--hook",
            "exp",
            "--mode",
            "each",
            "--label",
            "each-watch",
            "--json",
        ],
        None,
        &[],
    );
    assert!(w_each.status.success());
    let w_each_id = serde_json::from_slice::<Value>(&w_each.stdout).unwrap()["watcher"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Expire hook `exp` in SQLite before tasks finish
    {
        let conn = rusqlite::Connection::open(state_dir.join("state.sqlite3")).unwrap();
        conn.execute(
            "UPDATE hooks SET expires_at = '2020-01-01T00:00:00Z' WHERE alias = 'exp'",
            [],
        )
        .unwrap();
    }

    // Complete task 3 (Failed) and task 1 (Success) while hook is expired -> both fail delivery
    mock.set_task(
        3,
        json!({"id": 3, "group": "cpu-light", "label": "single-job", "path": "/repo", "status": {"Done": {"result": {"Failed": 2}}}}),
    );
    mock.set_task(
        1,
        json!({"id": 1, "group": "gpu", "label": "step-1", "path": "/repo", "status": {"Done": {"result": "Success"}}}),
    );
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["callback", "3", "2"],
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
            &["callback", "1", "0"],
            None,
            &[]
        )
        .status
        .success()
    );
    assert_eq!(server.received().len(), 0);

    // [R2-P1-2] Each watcher with task 2 still pending MUST remain `active` (not abandoned!)
    let list_before = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "list", "--all", "--json"],
        None,
        &[],
    );
    let watchers_before: Vec<Value> = serde_json::from_slice(&list_before.stdout).unwrap();
    let ws = watchers_before
        .iter()
        .find(|w| w["id"] == w_single_id)
        .unwrap();
    let we = watchers_before
        .iter()
        .find(|w| w["id"] == w_each_id)
        .unwrap();
    assert_eq!(ws["state"], "delivery_failed");
    assert_eq!(we["state"], "active");
    assert_eq!(we["delivery_status"], "failed");

    // Renew hook `exp` with same URL & fresh TTL, then run `watch retry`
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["hook", "set", "exp", "--json-stdin"],
            Some(&hook_json),
            &[],
        )
        .status
        .success()
    );
    let retry_all = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "retry", "--json"],
        None,
        &[],
    );
    assert!(retry_all.status.success());
    let retry_val: Value = serde_json::from_slice(&retry_all.stdout).unwrap();
    assert_eq!(retry_val["retried"], 2);
    assert_eq!(server.received().len(), 2);

    // Verify retried payloads are COMPLETE WebhookPayloads (NOT "{}"), including log_tail for task 3!
    let payloads: Vec<Value> = server
        .received()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    let p_single = payloads
        .iter()
        .find(|p| p["watch_id"] == w_single_id)
        .expect("missing retried single-watch payload");
    assert!(p_single["dispatch_id"].as_i64().unwrap() > 0);
    assert_eq!(p_single["event"], "job.watch.failed");
    assert_eq!(p_single["tasks"][0]["id"], 3);
    assert!(
        p_single["tasks"][0]["log_tail"]
            .as_str()
            .unwrap()
            .contains("fatal error on single-job")
    );

    let p_each_1 = payloads
        .iter()
        .find(|p| p["watch_id"] == w_each_id)
        .expect("missing retried each-watch task 1 payload");
    assert_eq!(p_each_1["event"], "job.task.succeeded");
    assert_eq!(p_each_1["triggered_by_task_id"], 1);
    assert_eq!(p_each_1["tasks"][0]["id"], 1);

    // [R2-P1-2] Now complete task 2 with a 350ms delayed HTTP response AND run `watch retry`
    // concurrently while task 2's dispatch is in-flight `pending` -> MUST fire task 2 strictly ONCE!
    server.clear();
    server.queue_delayed_status(200, 350);
    mock.set_task(
        2,
        json!({"id": 2, "group": "gpu", "label": "step-2", "path": "/repo", "status": {"Done": {"result": "Success"}}}),
    );

    let sd_clone = state_dir.clone();
    let pb_clone = mock.bin_path.clone();
    let cb_thread = thread::spawn(move || {
        let out = run_cli(
            &sd_clone,
            Some(&pb_clone),
            &["callback", "2", "0"],
            None,
            &[],
        );
        assert!(out.status.success());
    });

    // Wait briefly so callback has claimed dispatch 2 (status='pending', fresh lease) and is mid-HTTP
    thread::sleep(std::time::Duration::from_millis(100));
    let concurrent_retry = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "retry", &w_each_id, "--json"],
        None,
        &[],
    );
    assert!(concurrent_retry.status.success());
    let cr_val: Value = serde_json::from_slice(&concurrent_retry.stdout).unwrap();
    assert_eq!(
        cr_val["retried"], 0,
        "in-flight pending dispatch must NOT be reclaimed by concurrent watch retry"
    );

    cb_thread.join().unwrap();
    assert_eq!(
        server.received().len(),
        1,
        "task 2 must be delivered strictly once"
    );
    let p_each_2: Value = serde_json::from_slice(&server.received()[0].body).unwrap();
    assert_eq!(p_each_2["event"], "job.task.succeeded");
    assert_eq!(p_each_2["triggered_by_task_id"], 2);

    // After both tasks delivered, each-watch transitions cleanly to `delivered`
    let list_final = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "list", "--all", "--json"],
        None,
        &[],
    );
    let final_watchers: Vec<Value> = serde_json::from_slice(&list_final.stdout).unwrap();
    let we_final = final_watchers
        .iter()
        .find(|w| w["id"] == w_each_id)
        .unwrap();
    assert_eq!(we_final["state"], "delivered");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "multi-step end-to-end integration test sharing stateful mock queue"
)]
fn r2_config_symlink_dangling_history_symlink_control_chars_and_unknown_fields() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let (fake_pueue, _) = create_capture_pueue(tmp.path());

    // 1. [R2-P2-1] Config::load rejects symlinked config.toml (without leaking target contents)
    let secret_target = tmp.path().join("sensitive.txt");
    fs::write(&secret_target, "SENSITIVE_SECRET_LINE = not toml !!!").unwrap();
    let sym_cfg = tmp.path().join("sym-config.toml");
    symlink(&secret_target, &sym_cfg).unwrap();
    let cfg_res = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["--config", sym_cfg.to_str().unwrap(), "hook", "list"],
        None,
        &[],
    );
    assert!(!cfg_res.status.success());
    let cfg_err = String::from_utf8_lossy(&cfg_res.stderr);
    assert!(cfg_err.contains("symlink"));
    assert!(!cfg_err.contains("SENSITIVE_SECRET_LINE"));

    // 2. [R2-P2-1] `cmd_history` rejects dangling symlink fail-closed (does NOT say "No job history yet")
    let dangling_hist = tmp.path().join("dangling-history.jsonl");
    symlink(tmp.path().join("does-not-exist-target"), &dangling_hist).unwrap();
    let dang_res = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["history", "10"],
        None,
        &[("T3_JOB_HISTORY_FILE", dangling_hist.to_str().unwrap())],
    );
    assert!(!dang_res.status.success());
    assert!(String::from_utf8_lossy(&dang_res.stderr).contains("symlink"));

    // 3. [R2-P2-2] Control characters (\n, \x1b) rejected in --label, --delay, --env, and watch --label
    for bad in ["bad\nlabel", "ansi\x1b[31mred"] {
        let r_lbl = run_cli(
            &state_dir,
            Some(&fake_pueue),
            &["submit", "-l", bad, "--dry-run", "--", "echo", "hi"],
            None,
            &[],
        );
        assert!(
            !r_lbl.status.success(),
            "expected --label rejection for {bad:?}"
        );
        assert!(String::from_utf8_lossy(&r_lbl.stderr).contains("control"));

        let r_dly = run_cli(
            &state_dir,
            Some(&fake_pueue),
            &["submit", "-d", bad, "--dry-run", "--", "echo", "hi"],
            None,
            &[],
        );
        assert!(
            !r_dly.status.success(),
            "expected --delay rejection for {bad:?}"
        );

        let env_arg = format!("FOO={bad}");
        let r_env = run_cli(
            &state_dir,
            Some(&fake_pueue),
            &["submit", "--env", &env_arg, "--dry-run", "--", "echo", "hi"],
            None,
            &[],
        );
        assert!(
            !r_env.status.success(),
            "expected --env rejection for {bad:?}"
        );
    }

    // watch --label control character rejection
    let mut tasks = BTreeMap::new();
    tasks.insert(5, json!({"id": 5, "group": "gpu", "status": "Running"}));
    let mock = create_stateful_pueue(tmp.path(), &tasks, &BTreeMap::new());
    assert!(
        run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &["hook", "set", "ctl", "--url-stdin"],
            Some("http://127.0.0.1:9999/h\n"),
            &[],
        )
        .status
        .success()
    );
    for bad in ["bad\nwatch", "esc\x1bwatch"] {
        let r_w = run_cli(
            &state_dir,
            Some(&mock.bin_path),
            &[
                "watch", "add", "--tasks", "5", "--hook", "ctl", "--label", bad,
            ],
            None,
            &[],
        );
        assert!(
            !r_w.status.success(),
            "expected watch --label rejection for {bad:?}"
        );
        assert!(String::from_utf8_lossy(&r_w.stderr).contains("control"));
    }

    // 4. [R2-P3-1] Unknown fields rejected in HookStdinJson and config.toml
    let bad_hook_json = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["hook", "set", "typo", "--json-stdin"],
        Some(r#"{"webhook_url":"http://127.0.0.1:9999/h","hmac_secret":"oops"}"#),
        &[],
    );
    assert!(!bad_hook_json.status.success());

    let bad_toml = tmp.path().join("typo-config.toml");
    fs::write(
        &bad_toml,
        "default_group = \"cpu-light\"\ngpu_lock_file = \"/tmp/x.lock\"\n",
    )
    .unwrap();
    let bad_toml_res = run_cli(
        &state_dir,
        Some(&fake_pueue),
        &["--config", bad_toml.to_str().unwrap(), "hook", "list"],
        None,
        &[],
    );
    assert!(!bad_toml_res.status.success());
    assert!(String::from_utf8_lossy(&bad_toml_res.stderr).contains("parse TOML"));
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "end-to-end bounded output verification for CLI status, log, history, watch list, and multi-fail webhook budget"
)]
fn bounded_outputs_cli_status_log_history_watch_list_and_webhook_log_budget() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let server = MockHttpServer::start();

    let wrapped_cmd = "export CUDA_VISIBLE_DEVICES='' UV_CACHE_DIR='/tmp/uv'; set -- 'uv' 'run' 'python' 'train.py' '--fold' '0'; case \"$1\" in ''|-*) printf '%s\\n' 't3-job: refusing executable starting with -' >&2; exit 127 ;; *) exec \"$@\" ;; esac";
    let mut tasks = BTreeMap::new();
    let mut logs = BTreeMap::new();
    let big_log = (1..=100)
        .map(|i| format!("line-{i:03}: {}", "x".repeat(120)))
        .collect::<Vec<_>>()
        .join("\n");

    for id in 1..=50_u64 {
        let is_fail = id <= 12;
        let status = if is_fail {
            json!({"Done": {"start": "2026-12-28T00:00:00Z", "end": "2026-12-28T00:01:05Z", "result": {"Failed": 1}}})
        } else {
            json!({"Done": {"start": "2026-12-28T00:00:00Z", "end": "2026-12-28T00:00:12Z", "result": "Success"}})
        };
        tasks.insert(
            id,
            json!({
                "id": id,
                "group": "cpu-heavy",
                "label": format!("job-{id}"),
                "path": tmp.path(),
                "original_command": wrapped_cmd,
                "status": status
            }),
        );
        if is_fail || id == 50 {
            logs.insert(id, big_log.clone());
        }
    }
    tasks.insert(
        51,
        json!({
            "id": 51,
            "group": "gpu",
            "label": "live-train",
            "path": tmp.path(),
            "original_command": wrapped_cmd,
            "status": "Running"
        }),
    );
    logs.insert(51, big_log);

    let mock = create_stateful_pueue(tmp.path(), &tasks, &logs);

    // 1. CLI `t3-job status` defaults to bounded compact output with unwrapped commands and omission footer.
    let st_out = run_cli(&state_dir, Some(&mock.bin_path), &["status"], None, &[]);
    assert!(
        st_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    let st_text = String::from_utf8_lossy(&st_out.stdout);
    assert!(st_text.contains("Showing 11 of 51 tasks (40 omitted"));
    assert!(st_text.contains("uv run python train.py --fold 0"));
    assert!(!st_text.contains("refusing executable starting with -"));
    assert!(
        st_text.len() < 4096,
        "compact status should stay tiny: {}",
        st_text.len()
    );

    // CLI `t3-job status --json --active` returns structured bounded JSON.
    let st_json = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["status", "--active", "--json"],
        None,
        &[],
    );
    assert!(st_json.status.success());
    let st_val: Value = serde_json::from_slice(&st_json.stdout).unwrap();
    assert_eq!(st_val["summary"]["total"], 51);
    assert_eq!(st_val["summary"]["active"], 1);
    assert_eq!(st_val["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(st_val["tasks"][0]["id"], 51);

    // 2. CLI `t3-job log` bounds output, unwraps command, caps group queries, and guards `--full` without ID.
    let log_one = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["log", "51", "--lines", "10", "--max-bytes", "400"],
        None,
        &[],
    );
    assert!(log_one.status.success());
    let log_one_text = String::from_utf8_lossy(&log_one.stdout);
    assert!(log_one_text.contains("=== Task #51 [gpu] Running"));
    assert!(log_one_text.contains("cmd: uv run python train.py --fold 0"));
    assert!(!log_one_text.contains("refusing executable starting with -"));
    assert!(log_one_text.contains("line-100:"));
    assert!(log_one_text.len() < 1024);

    let log_group = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["log", "-g", "cpu-heavy", "--limit", "2", "--json"],
        None,
        &[],
    );
    assert!(
        log_group.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&log_group.stderr)
    );
    let log_group_val: Value = serde_json::from_slice(&log_group.stdout).unwrap();
    assert_eq!(log_group_val["tasks"].as_array().unwrap().len(), 2);
    assert_eq!(log_group_val["omitted_tasks"], 48);

    let log_full_no_id = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["log", "--full"],
        None,
        &[],
    );
    assert!(!log_full_no_id.status.success());

    // 3. CLI `t3-job history` unwraps wrapped commands by default and preserves them with --full-command.
    let cb = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["callback", "50", "0"],
        None,
        &[],
    );
    assert!(cb.status.success());
    let hist_compact = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["history", "5"],
        None,
        &[],
    );
    assert!(hist_compact.status.success());
    let hist_compact_text = String::from_utf8_lossy(&hist_compact.stdout);
    assert!(hist_compact_text.contains("uv run python train.py --fold 0"));
    assert!(!hist_compact_text.contains("refusing executable starting with -"));

    let hist_full = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["history", "5", "--full-command"],
        None,
        &[],
    );
    assert!(hist_full.status.success());
    let hist_full_text = String::from_utf8_lossy(&hist_full.stdout);
    assert!(hist_full_text.contains("refusing executable starting with -"));

    // 4. Multi-fail batch webhook caps total log_tail bytes (<= 16 KiB) and attached log count (<= 8).
    let bind = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["hook", "set", "batch", "--url-stdin"],
        Some(&format!("{}/hook\n", server.base_url())),
        &[],
    );
    assert!(bind.status.success());

    let w_batch = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &[
            "watch",
            "add",
            "--tasks",
            "1,2,3,4,5,6,7,8,9,10,11,12",
            "--hook",
            "batch",
            "--mode",
            "all",
            "--log-tail-lines",
            "30",
        ],
        None,
        &[],
    );
    assert!(
        w_batch.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&w_batch.stderr)
    );
    let reqs = server.received();
    assert_eq!(reqs.len(), 1);
    let payload: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    let payload_tasks = payload["tasks"].as_array().unwrap();
    assert_eq!(payload_tasks.len(), 12);
    let log_tails: Vec<&str> = payload_tasks
        .iter()
        .filter_map(|t| t.get("log_tail").and_then(Value::as_str))
        .collect();
    assert!(log_tails.len() <= 8, "attached logs should be capped at 8");
    let total_log_bytes: usize = log_tails.iter().map(|s| s.len()).sum();
    assert!(
        total_log_bytes <= 16_384,
        "total webhook log_tail bytes exceeded 16 KiB: {total_log_bytes}"
    );

    // 5. CLI `watch list --all --limit 1` bounds output while preserving JSON array compatibility.
    for tid in ["48", "49"] {
        assert!(
            run_cli(
                &state_dir,
                Some(&mock.bin_path),
                &["watch", "add", "--tasks", tid, "--hook", "batch"],
                None,
                &[],
            )
            .status
            .success()
        );
    }
    let wl_text = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "list", "--all", "--limit", "1"],
        None,
        &[],
    );
    assert!(wl_text.status.success());
    assert!(String::from_utf8_lossy(&wl_text.stdout).contains("Showing 1 of 3 watchers"));

    let wl_json = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["watch", "list", "--all", "--limit", "2", "--json"],
        None,
        &[],
    );
    assert!(wl_json.status.success());
    let wl_arr: Vec<Value> = serde_json::from_slice(&wl_json.stdout).unwrap();
    assert_eq!(wl_arr.len(), 2);

    // 6. Review regression checks:
    // - `status` rejects non-numeric positional args without --raw and rejects --raw flag conflicts
    let bad_status_query = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["status", "--json", "status=running"],
        None,
        &[],
    );
    assert!(!bad_status_query.status.success());
    let bad_status_raw_conflict = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["status", "--raw", "--failed"],
        None,
        &[],
    );
    assert!(!bad_status_raw_conflict.status.success());
    let bad_log_raw_conflict = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["log", "--raw", "--max-bytes", "100", "51"],
        None,
        &[],
    );
    assert!(!bad_log_raw_conflict.status.success());
    let bad_log_id_with_group = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["log", "-g", "gpu", "51"],
        None,
        &[],
    );
    assert!(!bad_log_id_with_group.status.success());

    // - `status --state all` returns all tasks (consistent with `--all`)
    let st_state_all = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["status", "--state", "all", "--json"],
        None,
        &[],
    );
    assert!(st_state_all.status.success());
    let st_state_all_val: Value = serde_json::from_slice(&st_state_all.stdout).unwrap();
    assert_eq!(st_state_all_val["tasks"].as_array().unwrap().len(), 51);

    // - multi-task `log 1 2 --max-bytes 200` strictly respects `--max-bytes < 512`
    let log_small_cap = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["log", "1", "2", "--max-bytes", "200", "--json"],
        None,
        &[],
    );
    assert!(log_small_cap.status.success());
    let log_small_val: Value = serde_json::from_slice(&log_small_cap.stdout).unwrap();
    for entry in log_small_val["tasks"].as_array().unwrap() {
        assert!(entry["log"].as_str().unwrap().len() <= 200);
    }

    // - `log --limit 3` with no Running tasks (only Done + unstarted Queued) inspects 3 recent Done tasks
    mock.set_task(
        51,
        json!({
            "id": 51,
            "group": "gpu",
            "label": "queued-unstarted",
            "path": tmp.path(),
            "original_command": wrapped_cmd,
            "status": "Queued"
        }),
    );
    let log_done_limit = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["log", "--limit", "3", "--json"],
        None,
        &[],
    );
    assert!(log_done_limit.status.success());
    let log_done_val: Value = serde_json::from_slice(&log_done_limit.stdout).unwrap();
    let log_done_ids: Vec<u64> = log_done_val["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["task_id"].as_u64().unwrap())
        .collect();
    assert_eq!(log_done_ids, vec![48, 49, 50]);

    // - `log -g gpu --limit 1` prefers Running/Done over trailing unstarted Queued tasks in the group
    mock.set_task(
        52,
        json!({
            "id": 52,
            "group": "gpu",
            "label": "gpu-running",
            "path": tmp.path(),
            "original_command": wrapped_cmd,
            "status": "Running"
        }),
    );
    mock.set_task(
        53,
        json!({
            "id": 53,
            "group": "gpu",
            "label": "gpu-queued-after",
            "path": tmp.path(),
            "original_command": wrapped_cmd,
            "status": "Queued"
        }),
    );
    let log_grp_started = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["log", "-g", "gpu", "--limit", "1", "--json"],
        None,
        &[],
    );
    assert!(log_grp_started.status.success());
    let log_grp_val: Value = serde_json::from_slice(&log_grp_started.stdout).unwrap();
    assert_eq!(log_grp_val["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(log_grp_val["tasks"][0]["task_id"], 52);

    // - DependencyFailed tasks do NOT dilute the 8 KiB log_tail budget of the real failing task
    let mut dep_tasks = BTreeMap::new();
    let mut dep_logs = BTreeMap::new();
    dep_tasks.insert(
        1,
        json!({
            "id": 1,
            "group": "gpu",
            "label": "root-fail",
            "path": tmp.path(),
            "status": {"Done": {"result": {"Failed": 1}}}
        }),
    );
    dep_logs.insert(
        1,
        (1..=30)
            .map(|i| format!("root-err-{i:02}: {}", "z".repeat(200)))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    for id in 2..=10_u64 {
        dep_tasks.insert(
            id,
            json!({
                "id": id,
                "group": "gpu",
                "label": format!("dep-{id}"),
                "path": tmp.path(),
                "status": {"Done": {"result": "DependencyFailed"}}
            }),
        );
    }
    let dep_dir = tmp.path().join("dep");
    fs::create_dir(&dep_dir).unwrap();
    let dep_mock = create_stateful_pueue(&dep_dir, &dep_tasks, &dep_logs);
    let dep_state = tmp.path().join("dep-state");
    server.clear();
    assert!(
        run_cli(
            &dep_state,
            Some(&dep_mock.bin_path),
            &["hook", "set", "dep", "--url-stdin"],
            Some(&format!("{}/hook\n", server.base_url())),
            &[],
        )
        .status
        .success()
    );
    assert!(
        run_cli(
            &dep_state,
            Some(&dep_mock.bin_path),
            &[
                "watch",
                "add",
                "--tasks",
                "1,2,3,4,5,6,7,8,9,10",
                "--hook",
                "dep",
                "--mode",
                "all",
                "--log-tail-lines",
                "30",
            ],
            None,
            &[],
        )
        .status
        .success()
    );
    let dep_reqs = server.received();
    assert_eq!(dep_reqs.len(), 1);
    let dep_payload: Value = serde_json::from_slice(&dep_reqs[0].body).unwrap();
    let root_tail = dep_payload["tasks"][0]["log_tail"].as_str().unwrap();
    assert!(
        root_tail.len() > 5000,
        "root failure should retain full 8 KiB budget (got {} bytes)",
        root_tail.len()
    );

    // - `history --all` without numeric limit prints > 20 entries
    for id in 25..=50_u64 {
        assert!(
            run_cli(
                &state_dir,
                Some(&mock.bin_path),
                &["callback", &id.to_string(), "0"],
                None,
                &[],
            )
            .status
            .success()
        );
    }
    let hist_all = run_cli(
        &state_dir,
        Some(&mock.bin_path),
        &["history", "--all"],
        None,
        &[],
    );
    assert!(hist_all.status.success());
    let hist_all_lines = String::from_utf8_lossy(&hist_all.stdout).lines().count();
    assert!(
        hist_all_lines >= 26,
        "history --all without count must not truncate to 20 (got {hist_all_lines})"
    );
}
