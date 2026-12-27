# `t3-job`

Project-agnostic Rust (`edition = "2024"`) job manager wrapping [`pueue`](https://github.com/Nukesor/pueue) with **T3 Code Webhook auto-resume** and a built-in **MCP stdio server** (`t3-job mcp`).

Designed so an AI agent can enqueue heavy workloads (GPU training, large evaluations, backtests, batch builds), **end its turn cleanly**, and be **automatically woken up in the exact same T3 Code thread** the moment all jobs succeed or any job fails fast.

---

## Architecture

```text
T3 Code Thread (Agent)
  │  1. schedule_task(type:"webhook", bindToCurrentThread:true) -> webhookUrl (+ optional secret)
  │  2. MCP `job_bind_hook` (or `t3-job hook set thread-<id> --json-stdin`) -> ~/.local/state/t3-job/state.sqlite3 (0600, WAL)
  │  3. MCP `job_submit` (or `t3-job submit ... --watch-hook thread-<id>`) -> enqueues via `pueue add` & registers watcher
  │  4. Agent ends turn (zero polling!)
  ▼
pueued (systemd --user)
  │  runs job with:
  │   - GPU groups: `flock -o -- <gpu_lock> /bin/sh -c 'case "$1" in ""|-*) ... exit 127 ;; *) exec "$@" ;; esac' sh <argv...>`
  │   - CPU groups: `export CUDA_VISIBLE_DEVICES=''; set -- <argv...>; case "$1" in ''|-*) ... exit 127 ;; *) exec "$@" ;; esac`
  │  on task finish -> invokes `t3-job callback {{ id }} {{ exit_code }}`
  ▼
t3-job callback
  │  1. Reads structured task metadata from `pueue status --json`
  │  2. Records `Done` history to SQLite + `history.jsonl` (0600, O_NOFOLLOW)
  │  3. Evaluates active watchers atomically (`BEGIN IMMEDIATE`: `active -> dispatching -> delivered | delivery_failed`)
  │  4. Attaches unique `dispatch_id`, capped failure `log_tail` (<=30 lines, <=8 KiB), & HMAC-SHA256 signature
  │  5. POSTs JSON to T3 Code webhook (no redirects, loopback bypasses HTTP_PROXY, retries on transient errors)
  ▼
T3 Code Thread automatically wakes up with structured results!
```

### Security Model
- **State permissions**: `~/.local/state/t3-job/` is `0700`; `state.sqlite3` (`-wal`/`-shm`/`-journal` sidecars checked) and `history.jsonl` are `0600` opened with `O_NOFOLLOW` + regular-file verification (symlinks and FIFOs are rejected). Arbitrary `T3_JOB_HISTORY_FILE` parent directories are never `chmod`ed.
- **No secrets in `ps`**: CLI `hook set` rejects URL/secret arguments and only reads from `--url-stdin`, `--json-stdin`, or `--secret-file` (`O_NOFOLLOW`, `0600`-only, non-empty).
- **Fail-closed URL & proxy policy**: Only `https://...` and loopback `http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...` are permitted. Loopback requests unconditionally bypass `HTTP_PROXY`/`HTTPS_PROXY`. Non-loopback plaintext `http://`, embedded credentials, reserved signature headers, and HTTP redirects (`3xx`) are rejected.
- **Redaction everywhere**: `hook list`, CLI/MCP responses, error messages, and SQLite dispatch logs mask URL paths/queries (`https://host/<redacted>`) and never emit secrets.
- **Shell safety**: Leading `-` executable names (`-c`, `-a`, `-l`) are rejected at submit time and guarded in POSIX `case` blocks (compatible with both `dash` and `bash`).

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

> **GPU lock**: To customize the shared GPU lock file path, set `gpu_lock_path` in `~/.config/t3-job/config.toml` (e.g. `"/run/user/1000/t3-job-gpu.lock"`) or pass `T3_JOB_GPU_LOCK`. Override precedence is `T3_JOB_GPU_LOCK` > `config.gpu_lock_path` > `${XDG_RUNTIME_DIR:-/run/user/<uid>}/t3-job-gpu.lock`.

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
1. `job_bind_hook` — Register/update a T3 webhook URL (+ optional HMAC secret/header/prefix/encoding/TTL/overwrite) under a thread-specific alias.
2. `job_submit` — Enqueue 1 or more commands (`command` or `jobs[]`) with optional `hook_alias` + `watch_mode` for one-shot submit + watch.
3. `job_watch` — `add` / `list` / `cancel` / `retry` completion join watchers (with `delivery_status` visibility).
4. `job_status` — Structured queue groups + tasks (+ optional `active_watchers`).
5. `job_log` — Trailing task log with line (`1..=500`) and byte (`64..=65536`) caps.
6. `job_cancel` — Kill task(s) and/or cancel a watcher or remove a hook alias.

### 2. Zero-Setup Auto-Resume via Deterministic LLM-Free Router (`t3-job router`) — Recommended when T3 Connect is OFF

Instead of creating and cleaning up a webhook in every thread (which also requires T3 Connect to return `webhookUrl` from `schedule_task`), you can wire **one** shared loopback webhook to `t3-job`'s built-in deterministic OpenAI-compatible router (`t3-job router`, zero LLM inference/tokens, strict SQLite `dispatch_id` verification, allowlisted `t3_thread_send` only):

1. **Generate a `0600` router Bearer key and run `t3-job router` on loopback (`systemd --user`)**:
   ```bash
   install -d -m 0700 ~/.config/t3-job
   umask 077 && openssl rand -hex 32 > ~/.config/t3-job/router.key
   cp ops/t3-job-router.service.example ~/.config/systemd/user/t3-job-router.service
   systemctl --user daemon-reload
   systemctl --user enable --now t3-job-router.service
   curl -sS http://127.0.0.1:18789/health
   ```
   (Note: `t3-job router` requires `--api-key-file` or `T3_JOB_ROUTER_API_KEY` by default unless `--allow-unauthenticated` is explicitly passed. Keep `UnsetEnvironment=T3CODE_THREAD_ID` in daemon units so shared daemons never inherit a stale thread ID.)
2. **Add an OpenCode custom OpenAI-compatible provider** pointing to `http://127.0.0.1:18789/v1` with model `t3-job-router` and the `apiKey` from `~/.config/t3-job/router.key`.
3. **Create one pinned router thread in T3 Code** (`full-access`, model = `t3-job-router`) with one Webhook Scheduled Task (`bindToCurrentThread: true`, `freshSession: true`, `dedupe.replayKey: "{{body.dispatch_id}}"`, prompt: `dispatch_id={{body.dispatch_id}}`), copy its loopback URL from T3 Settings, and register it once:
   ```bash
   printf '%s\n' 'http://127.0.0.1:<port>/...' | t3-job hook set router --url-stdin --ttl-days 0
   ```
4. **Enable `default_hook = "router"` (and optionally `router_thread_id = "<router-thread-id>"`) in `~/.config/t3-job/config.toml`**.
   From then on, any T3 thread simply calls `job_submit` and ends its turn: `t3-job` automatically records `T3CODE_THREAD_ID`, attaches the `router` watcher (pass `watch_mode: "none"` or `T3_JOB_DEFAULT_HOOK=none` to opt out), and on completion/fail-fast the deterministic router forwards `t3_thread_send(mode: "auto")` directly back to the originating thread.

### 3. Alternative: Per-Thread Direct Webhook Workflow (requires T3 Connect)

1. **Once per thread**, call T3 Code's `schedule_task`:
   - `webhookUrl` is returned **at creation time only** when T3 Connect and run permission are enabled (otherwise retrieve it in T3 Settings).
   - Configure `dedupe.replayKey: "{{body.dispatch_id}}"` so every distinct dispatch (including multiple task notifications in `each` mode) is preserved while true network retries are deduplicated.
   ```json
   {
     "title": "t3-job completion callback",
     "bindToCurrentThread": true,
     "schedule": {
       "type": "webhook",
       "dedupe": {
         "replayKey": "{{body.dispatch_id}}"
       },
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
2. **Bind the returned `webhookUrl`** under a **thread-specific alias** (e.g. `thread-<short-id>`) via MCP `job_bind_hook` so parallel threads never overwrite each other's webhook URL:
   ```json
   {
     "alias": "thread-74c4c7",
     "webhook_url": "<webhookUrl from schedule_task>",
     "secret": "<same secret>",
     "header": "X-T3-Job-Signature",
     "prefix": "sha256=",
     "ttl_days": 14
   }
   ```
   (If an alias already has active/pending watchers bound to a different URL, `job_bind_hook` / `hook set` fails closed unless `overwrite: true` / `--overwrite` is explicitly passed.)
3. **Submit a batch & watch in one call** via MCP `job_submit`:
   ```json
   {
     "jobs": [
       { "group": "gpu", "label": "fold-0", "cwd": "/path/to/project", "command": ["uv", "run", "python", "train.py", "--fold", "0"] },
       { "group": "gpu", "label": "fold-1", "cwd": "/path/to/project", "command": ["uv", "run", "python", "train.py", "--fold", "1"] }
     ],
     "hook_alias": "thread-74c4c7",
     "watch_mode": "all-or-fail",
     "watch_label": "cv-run-01"
   }
   ```
4. **End the agent turn**. No polling loop or `sleep` needed!
   - Watcher states progress: `active` → `dispatching` → `delivered` (or `delivery_failed` if the webhook endpoint was unreachable after retries, recoverable with `t3-job watch retry` or MCP `job_watch(action: "retry")`).
   - Every webhook POST carries `body.dispatch_id` and header `X-T3-Job-Dispatch-Id`.
   - If all tasks succeed → webhook fires once (`event: "job.watch.succeeded"`).
   - If any task fails (`Failed` / `FailedToSpawn` / `Killed` / `DependencyFailed`) → webhook fires immediately (`event: "job.watch.failed"`) with the failing task's last `<=30` lines (`<=8 KiB`) in `log_tail`.
   - If tasks already finished before `watch add` completed → immediate race-free dispatch occurs inside `add_watch_and_evaluate`.

---

## CLI Quick Reference

```bash
# Submit jobs (both with `--` and trailing command syntax supported).
# When `default_hook` is enabled inside a T3 thread, pass `--watch-mode none` on individual submits
# if you plan to attach a single combined join barrier via `t3-job watch add` afterwards.
id1=$(t3-job submit -g gpu -l train-1 --watch-mode none -- uv run python train.py)
id2=$(t3-job submit -g cpu-heavy -l eval-1 --after "$id1" --watch-mode none -- uv run python eval.py)

# Register a thread-specific hook safely via stdin (never pass URL/secret as CLI args)
printf '%s\n' '{"webhook_url":"https://...","secret":"...","ttl_days":14}' \
  | t3-job hook set thread-74c4c7 --json-stdin

# Or URL from stdin + secret from 0600 file
printf '%s\n' 'http://127.0.0.1:8787/hook' \
  | t3-job hook set local --url-stdin --secret-file ~/.config/t3-job/local.secret

# Inspect / prune hooks (tokens and secrets are always masked)
t3-job hook list
t3-job hook prune
t3-job hook rm thread-74c4c7

# Register / inspect / retry / cancel join barriers (modes: all-or-fail | all | each)
t3-job watch add --tasks "$id1,$id2" --hook thread-74c4c7 --mode all-or-fail --label "train+eval"
t3-job watch list
t3-job watch retry
t3-job watch cancel w_...

# Or submit + watch in one command
t3-job submit -g gpu -l quick-train --watch-hook thread-74c4c7 --watch-mode all-or-fail -- python train.py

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
