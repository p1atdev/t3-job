# `t3-job`

Project-agnostic Rust (`edition = "2024"`) job manager wrapping [`pueue`](https://github.com/Nukesor/pueue) with **T3 Code Webhook auto-resume** and a built-in **MCP stdio server** (`t3-job mcp`).

Designed so an AI agent can enqueue heavy workloads (GPU training, large evaluations, backtests, batch builds), **end its turn cleanly**, and be **automatically woken up in the exact same T3 Code thread** the moment all jobs succeed or any job fails fast.

---

## Architecture

```text
T3 Code Thread (Agent)
  │  1. schedule_task(type:"webhook", bindToCurrentThread:true) -> webhookUrl (+ optional secret)
  │  2. MCP `job_bind_hook` (or `t3-job hook set <alias> --json-stdin`) -> ~/.local/state/t3-job/state.sqlite3 (0600, WAL)
  │  3. MCP `job_submit` (or `t3-job submit ... --watch-hook <alias>`) -> enqueues via `pueue add` & registers watcher
  │  4. Agent ends turn (zero polling!)
  ▼
pueued (systemd --user)
  │  runs job with:
  │   - GPU groups: `flock -o -- <gpu_lock> /bin/sh -c 'exec "$@"' sh <argv...>` (non-inherited FD, no `-c` injection)
  │   - CPU groups: `export CUDA_VISIBLE_DEVICES=''; set -- <argv...>; exec "$@"` (no env override)
  │  on task finish -> invokes `t3-job callback {{ id }} {{ exit_code }}`
  ▼
t3-job callback
  │  1. Reads structured task metadata from `pueue status --json`
  │  2. Records history to SQLite + `history.jsonl` (0600, O_NOFOLLOW)
  │  3. Evaluates active watchers atomically (`BEGIN IMMEDIATE` — zero double-fire)
  │  4. Attaches capped failure log tail (<=30 lines, <=8 KiB) & HMAC-SHA256 signature
  │  5. POSTs JSON to T3 Code webhook (short timeout, <=3 retries on transient errors, no redirects)
  ▼
T3 Code Thread automatically wakes up with structured results!
```

### Security Model
- **State permissions**: `~/.local/state/t3-job/` is `0700`; `state.sqlite3` and `history.jsonl` are `0600` opened with `O_NOFOLLOW` + regular-file verification (symlinks and FIFOs are rejected).
- **No secrets in `ps`**: CLI `hook set` rejects URL/secret arguments and only reads from `--url-stdin`, `--json-stdin`, or `--secret-file` (`O_NOFOLLOW`).
- **Fail-closed URL policy**: Only `https://...` and loopback `http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...` are permitted. Non-loopback plaintext `http://`, embedded credentials, and HTTP redirects are rejected.
- **Redaction everywhere**: `hook list`, CLI/MCP responses, error messages, and SQLite dispatch logs mask URL paths/queries (`https://host/<redacted>`) and never emit secrets.

---

## Installation

```bash
# Build and install single binary to ~/.local/bin/t3-job
cargo install --path . --root ~/.local --force
# or: cargo build --release && install -m 0755 target/release/t3-job ~/.local/bin/t3-job
```

### Configure `t3-job` (optional)

```bash
install -d -m 0700 ~/.config/t3-job ~/.local/state/t3-job
install -m 0600 ops/config.toml.example ~/.config/t3-job/config.toml
```

If `~/.config/t3-job/config.toml` is absent, safe defaults (`gpu:1`, `cpu-heavy:1`, `cpu-light:2`, `default:1`) are used automatically.

### Configure `pueued`

Update `daemon.callback` in `~/.config/pueue/pueue.yml` (see [`ops/pueue.yml.example`](ops/pueue.yml.example) and [`ops/pueued.service.example`](ops/pueued.service.example)):

```yaml
daemon:
  callback: "t3-job callback {{ id }} {{ exit_code }}"
```

> **Note on running queues**: Reloading or restarting `pueued.service` kills currently running tasks. Only switch `pueue.yml` and restart `pueued` during an idle maintenance window (`t3-job status`).

Initialize configured queue groups idempotently:

```bash
t3-job setup-groups
```

---

## T3 Code Integration (MCP + Auto-Resume Flow)

### 1. Register `t3-job` as a T3 Code MCP server

Register the stdio MCP server in T3 Code (via `t3_mcp_server_update` in a T3 thread, or T3 Settings):

- **Command**: `/home/<user>/.local/bin/t3-job` (or `t3-job` if on `PATH`)
- **Args**: `["mcp"]`

Exposed MCP tools (6 tools sharing the exact same core as the CLI):
1. `job_bind_hook` — Register/update a T3 webhook URL (+ optional HMAC secret/header/prefix/encoding/TTL) under a reusable alias.
2. `job_submit` — Enqueue 1 or more commands (`command` or `jobs[]`) with optional `hook_alias` + `watch_mode` for one-shot submit + watch.
3. `job_watch` — `add` / `list` / `cancel` completion join watchers.
4. `job_status` — Structured queue groups + tasks (+ optional `active_watchers`).
5. `job_log` — Trailing task log with line and byte caps.
6. `job_cancel` — Kill task(s) and/or cancel a watcher or remove a hook alias.

### 2. Recommended Thread Auto-Resume Workflow

1. **Once per thread**, call T3 Code's `schedule_task`:
   ```json
   {
     "title": "t3-job completion callback",
     "bindToCurrentThread": true,
     "schedule": {
       "type": "webhook",
       "signature": {
         "header": "X-T3-Job-Signature",
         "encoding": "hex",
         "prefix": "sha256=",
         "secret": "<generated-random-secret>"
       }
     },
     "prompt": "t3-job webhook received: inspect the payload, review failed log_tail or continue the next experiment stage."
   }
   ```
2. **Bind the returned `webhookUrl`** once in `t3-job` via MCP `job_bind_hook`:
   ```json
   {
     "alias": "thread-exp",
     "webhook_url": "<webhookUrl from schedule_task>",
     "secret": "<same secret>",
     "header": "X-T3-Job-Signature",
     "prefix": "sha256=",
     "ttl_days": 14
   }
   ```
3. **Submit a batch & watch in one call** via MCP `job_submit`:
   ```json
   {
     "jobs": [
       { "group": "gpu", "label": "fold-0", "cwd": "/path/to/project", "command": ["uv", "run", "python", "train.py", "--fold", "0"] },
       { "group": "gpu", "label": "fold-1", "cwd": "/path/to/project", "command": ["uv", "run", "python", "train.py", "--fold", "1"] }
     ],
     "hook_alias": "thread-exp",
     "watch_mode": "all-or-fail",
     "watch_label": "cv-run-01"
   }
   ```
4. **End the agent turn**. No polling loop or `sleep` needed!
   - If all tasks succeed -> webhook fires once (`event: "job.watch.succeeded"`).
   - If any task fails (`Failed` / `FailedToSpawn` / `Killed` / `DependencyFailed`) -> webhook fires immediately (`event: "job.watch.failed"`) with the failing task's last `<=30` lines (`<=8 KiB`) in `log_tail`.
   - If tasks already finished before `watch add` completed -> immediate race-free dispatch occurs inside `add_watch_and_evaluate`.

---

## CLI Quick Reference

```bash
# Submit jobs
id1=$(t3-job submit -g gpu -l train-1 -- uv run python train.py)
id2=$(t3-job submit -g cpu-heavy -l eval-1 --after "$id1" -- uv run python eval.py)

# Register a hook safely via stdin (never pass URL/secret as CLI args)
printf '%s\n' '{"webhook_url":"https://...","secret":"...","ttl_days":14}' \
  | t3-job hook set thread-main --json-stdin

# Or URL from stdin + secret from file
printf '%s\n' 'http://127.0.0.1:8787/hook' \
  | t3-job hook set local --url-stdin --secret-file ~/.config/t3-job/local.secret

# Inspect / prune hooks (tokens and secrets are always masked)
t3-job hook list
t3-job hook prune
t3-job hook rm thread-main

# Register a join barrier over multiple tasks (modes: all-or-fail | all | each)
t3-job watch add --tasks "$id1,$id2" --hook thread-main --mode all-or-fail --label "train+eval"
t3-job watch list
t3-job watch cancel w_...

# Or submit + watch in one command
t3-job submit -g gpu -l quick-train --watch-hook thread-main --watch-mode all-or-fail -- python train.py

# Standard queue operations
t3-job status
t3-job log "$id1"
t3-job follow "$id1"
t3-job wait "$id1"
t3-job kill "$id1"
t3-job pause --wait gpu
t3-job start gpu
t3-job clean
t3-job history 20
```

---

## Migrating from `racing-job`

`t3-job` is command-compatible with `racing-job` (`submit`, `status`, `log`, `follow`, `wait`, `kill`, `pause`, `start`, `clean`, `history`, `setup-groups`).

To preserve existing scripts invoking `racing-job` (including `RACING_GPU_LOCK` / `RACING_JOB_HISTORY_FILE` and `UV_CACHE_DIR` defaults), replace `~/.local/bin/racing-job` with a thin compatibility shim once `t3-job` is installed:

```bash
#!/usr/bin/env bash
set -euo pipefail
export T3_JOB_GPU_LOCK="${RACING_GPU_LOCK:-${T3_JOB_GPU_LOCK:-${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/racing-gpu-train.lock}}"
export T3_JOB_HISTORY_FILE="${RACING_JOB_HISTORY_FILE:-${T3_JOB_HISTORY_FILE:-${XDG_STATE_HOME:-$HOME/.local/state}/racing-jobs/history.jsonl}}"
export UV_CACHE_DIR="${UV_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/uv}"
exec t3-job "$@"
```

And switch `pueue.yml`'s `daemon.callback` from `racing-pueue-callback {{ id }} {{ exit_code }}` to `t3-job callback {{ id }} {{ exit_code }}` during an idle queue window.
