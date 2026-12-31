# `t3-job` 詳細リファレンス

MCP 全ツールスキーマ、CLI サブコマンド、Direct Per-Thread Webhook モード、設定・環境変数、トラブルシューティング、グローバル配置手順のリファレンス。

---

## 1. MCP ツール全パラメータ一覧（サーバー名: `t3-job`）

全ツールは `additionalProperties: false`（未定義フィールドはエラー）。

### 共通バリデーション制約
- `alias` / `hook_alias`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
- `group`: `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`
- `env` キー: `^[A-Za-z_][A-Za-z0-9_]*$`（値および `label` / `delay` に制御文字不可）
- `command`: `command[0]` は空文字・先頭 `-` 不可（`command[1..]` の先頭 `-` は可）、全要素 NUL 不可

### `job_submit`
1 件（`command`）または複数件（`jobs`）を `pueue` に投入し、既定で完了 watcher を登録する。

> **重要**: `jobs` を指定したとき、トップレベルの単発用フィールド（`group`, `profile`, `label`, `after`, `cwd`, `priority`, `delay`, `stashed`, `allow_gpu`, `no_gpu_lock`, `env`）は**エラーにならず無言で無視**される。`jobs[]` 全体に効くトップレベル引数は `hook_alias`, `thread_id`, `watch_mode`, `watch_label`, `log_tail_lines`, `dry_run` のみ。

| パラメータ | 型 | 既定 / 制約 | 説明 |
|---|---|---|---|
| `command` | `string[]` | `jobs` と排他 | 単発ジョブの argv 配列 |
| `jobs` | `JobSpec[]` | `command` と排他、1 件以上 | 一括投入するジョブ配列（各要素に `command` 必須、以下の単発用項目を要素ごとに指定） |
| `group` | `string` | `profile.group` > `default_group` (`cpu-light`) | 単発 `command` 専用（`jobs` 指定時は無視）。キューグループ名 |
| `profile` | `string` | なし | 単発 `command` 専用（`jobs` 指定時は無視）。`config.toml` の `[profiles.<name>]` |
| `label` | `string` | なし | 単発 `command` 専用（`jobs` 指定時は無視）。表示用ラベル |
| `after` | `integer[]` | `[]` | 単発 `command` 専用（`jobs` 指定時は無視）。依存タスク ID 配列 |
| `cwd` | `string` | `cwd` > `profile.cwd` > 呼び出し元 CWD | 単発 `command` 専用（`jobs` 指定時は無視）。作業ディレクトリ（絶対パス推奨、**投入時に存在チェック**。`dry_run: true` 時のみスキップ） |
| `priority` | `integer` | なし | 単発 `command` 専用（`jobs` 指定時は無視）。優先度（大きいほど優先） |
| `delay` | `string` | なし | 単発 `command` 専用（`jobs` 指定時は無視）。遅延実行（`pueue add -d` へ転送、先頭 `-` 不可） |
| `stashed` | `boolean` | `false` | 単発 `command` 専用（`jobs` 指定時は無視）。`Stashed` 状態で投入（`t3-job` に `pueue enqueue` ラッパーがないため通常の自動再開運用では非推奨） |
| `allow_gpu` | `boolean` | `false` | 単発 `command` 専用（`jobs` 指定時は無視）。CPU グループでも `CUDA_VISIBLE_DEVICES=""` を設定しない |
| `no_gpu_lock` | `boolean` | `false` | 単発 `command` 専用（`jobs` 指定時は無視）。GPU グループでも `flock` ラップを外す |
| `env` | `Record<string, string>` | `{}` | 単発 `command` 専用（`jobs` 指定時は無視）。追加環境変数（`default_env` → `profile.env` → `env` の順で上書き） |
| `hook_alias` | `string` | `default_hook`（`T3CODE_THREAD_ID` または `thread_id` があるとき） | 通知先 hook alias（`watch_mode: "none"` と併用不可） |
| `thread_id` | `string` | `T3CODE_THREAD_ID` | 再開対象 T3 スレッド ID |
| `watch_mode` | `enum` | `"all-or-fail"` | `"all-or-fail"` / `"all"` / `"each"` / `"none"` |
| `watch_label` | `string` | 単発時は `label` を継承 | watcher のラベル |
| `log_tail_lines` | `integer` | `30` (`0..=30`) | 失敗時に通知へ添付する末尾ログ行数（1 タスク最大 8 KiB、Webhook 全体で最大 8 タスク・合計 16 KiB、`DependencyFailed`/`FailedToSpawn` は対象外） |
| `dry_run` | `boolean` | `false` | 投入せず展開結果の計画のみ返す |

> **再開通知のサイズ上限**: `t3-job router` が生成する再開メッセージは **最大 30 タスク・24 KiB**（失敗タスク優先で超過分は省略）。大規模バッチで省略されたタスクは `job_status` / `job_log` で確認する。

### `job_watch`
完了 join watcher の追加・一覧・解除・失敗通知の再送を行う。

| パラメータ | 型 | 既定 / 制約 | 説明 |
|---|---|---|---|
| `action` | `enum` *(必須)* | — | `"add"` / `"list"` / `"cancel"` / `"retry"` |
| `task_ids` | `integer[]` | `add` 時必須（1 件以上） | 監視対象の既存タスク ID（`pueue status` に存在必須） |
| `hook_alias` | `string` | `default_hook`（`thread_id` 必要） | 通知先 hook alias |
| `thread_id` | `string` | `T3CODE_THREAD_ID` | 再開対象 T3 スレッド ID |
| `mode` | `enum` | `"all-or-fail"` | `"all-or-fail"` / `"all"` / `"each"` |
| `label` | `string` | なし | watcher ラベル |
| `log_tail_lines` | `integer` | `30` (`0..=30`) | 失敗時添付ログ行数 |
| `watch_id` | `string` | `cancel` 時必須、`retry` 時任意 | 対象 watcher ID（`w_...`） |
| `include_inactive` | `boolean` | `false` | `list` 時に `delivered` / `cancelled` も含める |
| `limit` | `integer` | `50` (`1..=200`) | `list` の最大返却件数 |

> `action: "add"` はレースフリー。登録前にすでに全タスク完了／失敗済みでも即座に評価・送信される。

### `job_status`
キューグループ状態、全件数サマリー、件数制限付きタスク一覧（コマンドのラップ解除・短縮済み）を返す。

| パラメータ | 型 | 既定 / 制約 | 説明 |
|---|---|---|---|
| `group` | `string` | なし | 単一グループに絞り込み |
| `task_ids` | `integer[]` | なし（空配列不可） | 特定タスク ID のみ取得 |
| `state` | `enum` | `"default"` | `"default"`（active + 直近完了）/ `"active"` / `"running"` / `"queued"` / `"done"` / `"succeeded"` / `"failed"` / `"all"` |
| `limit` | `integer` | `30`（`task_ids` 指定時は `200`、範囲 `1..=200`） | 最大返却タスク数 |
| `recent_done` | `integer` | `10` (`0..=50`) | `state="default"` 時に含める直近完了件数 |
| `full_command` | `boolean` | `false` | `true` で `flock`/POSIX guard ラップ込みの生コマンドを返す |
| `include_watchers` | `boolean` | `false` | `active` / `dispatching` / `delivery_failed` の watcher のみ同梱（`delivered` / `cancelled` を見るには `job_watch({ action: "list", include_inactive: true })` を使う） |
| `watchers_limit` | `integer` | `20` (`1..=100`) | `include_watchers=true` 時の最大返却 watcher 数 |

### `job_log`
指定タスクの末尾ログを取得する（末尾専用。先頭や全文が必要な場合は CLI `t3-job log <TASK_ID> --full` を使用）。

| パラメータ | 型 | 既定 / 制約 | 説明 |
|---|---|---|---|
| `task_id` | `integer` *(必須)* | `>= 0` | 対象タスク ID |
| `lines` | `integer` | `50` (`1..=500`) | 末尾行数上限 |
| `max_bytes` | `integer` | `16384` (`64..=65536`) | バイト数上限 |

### `job_cancel`
タスク kill、watcher キャンセル、hook alias 削除を実行する（少なくとも 1 つ必須）。

| パラメータ | 型 | 説明 |
|---|---|---|
| `task_ids` | `integer[]` | `pueue kill` するタスク ID 配列（通知も止める場合は `watch_id` を同時指定、または先に `job_watch(action: "cancel")`） |
| `watch_id` | `string` | キャンセルする watcher ID |
| `hook_alias` | `string` | 削除する hook alias（紐づく active watcher も自動キャンセル）。**共有 `default_hook`（例: `"router"`）は絶対に渡さないこと（Direct Webhook のスレッド固有 alias 専用）** |

### `job_bind_hook`
Direct Per-Thread Webhook モード等で webhook URL をローカル SQLite（`0600`）へ登録・更新する。

| パラメータ | 型 | 既定 / 制約 | 説明 |
|---|---|---|---|
| `alias` | `string` *(必須)* | スレッド固有推奨（例: `thread-74c4c7`） | hook alias 名 |
| `webhook_url` | `string` *(必須)* | `https://` または loopback `http://127.0.0.1\|localhost\|[::1]` | 送信先 URL（認証情報埋め込み・非 loopback HTTP 不可） |
| `secret` | `string` | なし | HMAC-SHA256 署名用シークレット（非空） |
| `header` | `string` | `"X-T3-Job-Signature"` | 署名 HTTP ヘッダ名 |
| `prefix` | `string` | `"sha256="` | 署名値プレフィックス |
| `encoding` | `enum` | `"hex"` | `"hex"` / `"base64"` |
| `ttl_days` | `integer` | `30` (`0` で無期限) | 有効期限（日） |
| `overwrite` | `boolean` | `false` | active watcher が参照中でも別 URL で上書き許可 |

---

## 2. CLI サブコマンド一覧

グローバルオプション: `--config <PATH>`, `--state-dir <DIR>`

```bash
# 投入（--priority は符号付き整数のみ、先頭 `+` 不可）
t3-job submit [-g GROUP] [--profile NAME] [-l LABEL] [-a ID[,ID...]] [-w CWD] \
  [-o PRIORITY] [-d DELAY] [-s] [--allow-gpu] [--no-gpu-lock] [--env K=V]... \
  [--watch-hook ALIAS] [--thread-id TID] [--watch-mode all-or-fail|all|each|none] \
  [--watch-label LABEL] [--log-tail-lines N] [--dry-run] [--json] -- <cmd...>

# 状態確認（既定はコンパクト表示）
t3-job status [-g GROUP] [--active | --failed | --all | --state STATE] \
  [-n LIMIT] [--recent-done N] [--full-command] [-j|--json] [TASK_ID...]
t3-job status --raw [pueue status args...]

# ログ確認（TASK_ID 明示と -g/--limit は併用不可。既定は 50 行 / 16 KiB）
t3-job log [-l|-n LINES] [--max-bytes BYTES] [--full-command] [-j|--json] [TASK_ID...]
t3-job log [-l|-n LINES] [--max-bytes BYTES] [-g GROUP] [--limit N] [--full-command] [-j|--json]
t3-job log -f|--full [--full-command] [-j|--json] <TASK_ID...>
t3-job log --raw -- [pueue log args...]

# キュー制御・履歴
t3-job kill <TASK_ID...>
t3-job pause [--wait] [GROUP]                 # GROUP 省略は --all。--wait なしは SIGSTOP で GPU/flock 保持凍結
t3-job start [GROUP]                          # GROUP 省略は --all（タスク単位の enqueue ではない）
t3-job clean [pueue clean args...]            # 共有キューから完了タスクを削除（エージェントによる勝手な実行禁止）
t3-job history [N] [--all] [--full-command]   # JSONL（既定 20 件、上限 200 件）
t3-job follow <TASK_ID>                       # 人間向け対話確認（エージェントのポーリングには使わない）
t3-job wait <TASK_ID...>                      # ブロッキング待機（T3 エージェントでは自動再開を使う）
t3-job setup-groups                           # config.toml に従い pueued グループを冪等初期化

# Watcher 管理
t3-job watch add --tasks ID1,ID2 [--hook ALIAS] [--thread-id TID] [--mode MODE] [--label LABEL] [--log-tail-lines N] [--json]
t3-job watch list [--all] [-n LIMIT] [--json]
t3-job watch cancel <WATCH_ID> [--json]
t3-job watch retry [WATCH_ID] [--json]

# Hook 管理（URL・シークレットは必ず stdin / 0600 ファイル経由）
printf '%s\n' '{"webhook_url":"https://...","secret":"...","ttl_days":14}' | t3-job hook set <ALIAS> --json-stdin
printf '%s\n' 'http://127.0.0.1:8787/hook' | t3-job hook set <ALIAS> --url-stdin --secret-file <0600-FILE>
t3-job hook list [--json]
t3-job hook rm <ALIAS> [--json]               # 共有 default_hook ("router") は削除禁止
t3-job hook prune [--watch-retention-days 14] [--json]

# デーモン・サーバー
t3-job mcp
t3-job router [--bind 127.0.0.1:18789] [--model-id t3-job-router] \
  [--api-key-file FILE | --allow-unauthenticated] [--router-thread-id TID]
  # --bind は 127.0.0.1 または [::1] の IP リテラル限定（localhost 不可）
  # --api-key-file も T3_JOB_ROUTER_API_KEY も無い場合は --allow-unauthenticated が無いと起動拒否
t3-job callback <TASK_ID> [EXIT_CODE]
```

---

## 3. Direct Per-Thread Webhook モード（Router 未使用時の代替手順）

`default_hook = "router"` が設定されていない環境で T3 Connect を使う場合（`webhookUrl` は **T3 Connect および実行権限が有効なとき、作成時レスポンスでのみ** 返却される）：

1. スレッドにつき 1 回、T3 Code の `schedule_task` を呼び出す（`type` / `dedupe` / `signature` は `schedule` の下にネストし、`signature.encoding` も必須。Router を介さないため `prompt` に起床後の行動指示を書く）：
   ```json
   {
     "title": "t3-job completion callback",
     "bindToCurrentThread": true,
     "schedule": {
       "type": "webhook",
       "dedupe": { "replayKey": "{{body.dispatch_id}}" },
       "signature": {
         "header": "X-T3-Job-Signature",
         "encoding": "hex",
         "prefix": "sha256=",
         "secret": "<generated-random-secret>"
       }
     },
     "prompt": "t3-job webhook received: inspect payload (outcome={{body.outcome}}, watch_id={{body.watch_id}}), review failed log_tail or continue the next stage."
   }
   ```
2. `job_bind_hook` でスレッド固有の alias（例: `thread-74c4c7`）に返却された `webhookUrl` と同じ `secret` / `header` / `prefix` / `encoding` を登録する（並列スレッド間の競合防止のため必ず固有 alias にする）。
3. `job_submit` および多段パイプラインの `job_watch(action: "add")` の**両方**に `hook_alias: "thread-74c4c7"` を渡して投入・監視登録し、ターンを終了する。

---

## 4. 設定ファイル・環境変数

### 主要ファイル
- `~/.config/t3-job/config.toml` (`0600`): `default_group`, `default_hook`, `router_thread_id`, `pueue_bin`, `gpu_lock_path`, `[groups.*]`, `[default_env]`, `[profiles.*]`
- `~/.config/t3-job/router.key` (`0600`): `t3-job router` の Bearer API キー
- `~/.local/state/t3-job/` (`0700`): state ディレクトリ
- `~/.local/state/t3-job/state.sqlite3` (`0600`, WAL): hooks / watchers / dispatches / history
- `~/.local/state/t3-job/history.jsonl` (`0600`): 完了履歴 JSONL
- `${XDG_RUNTIME_DIR:-/run/user/<uid>}/t3-job-gpu.lock`: 既定の GPU 排他 `flock` ファイル

### 環境変数
| 変数 | 効果 |
|---|---|
| `T3CODE_THREAD_ID` | T3 Code が自動設定。router 自動再開の宛先スレッド ID |
| `T3_JOB_CONFIG` | `config.toml` パスを上書き |
| `T3_JOB_STATE_DIR` | state ディレクトリを上書き |
| `T3_JOB_DEFAULT_HOOK` | `default_hook` を上書き（`none` / `off` / 空文字で自動監視を無効化） |
| `T3_JOB_ROUTER_THREAD_ID` | 自己ルーティング防止の deny-list スレッド ID を上書き |
| `T3_JOB_ROUTER_API_KEY` | `t3-job router` の Bearer キー（`--api-key-file` 代替） |
| `T3_JOB_GPU_LOCK` | GPU 排他ロックファイルパスを最優先上書き（レガシー互換 `RACING_GPU_LOCK` も `config.gpu_lock_path` より優先） |
| `T3_JOB_HISTORY_FILE` | `history.jsonl` パスを上書き（レガシー互換 `RACING_JOB_HISTORY_FILE` あり） |
| `T3_JOB_WEBHOOK_RETRY_MS` | Webhook リトライ基準バックオフ（単一整数ミリ秒、上限 `2000`。実リトライ間隔は `[b, 4b, 10b]`、既定 `500` → 500ms / 2s / 5s。初回含め最大 4 回試行） |
| `PUEUE_BIN` | `pueue` バイナリパスを上書き |

---

## 5. トラブルシューティング

- **自動再開が発火しない / `delivery_failed` になる**:
  1. `job_watch({ "action": "list", "include_inactive": true })`（CLI: `t3-job watch list --all`）で watcher の `state` と `delivery_status` を確認する。
  2. Router ヘルス確認: `curl -sS http://127.0.0.1:18789/health`
  3. サービスログ確認: `journalctl --user -u t3-job-router.service -n 50 --no-pager`
  4. `dispatches.status` が `failed` または期限切れ `pending` の場合は `job_watch({ "action": "retry" })`（CLI: `t3-job watch retry`）で再送する。
  5. **注意**: Webhook POST 自体は `200 OK`（`state = "delivered"`）になった直後に `t3-job-router.service` 停止等でスレッド転送だけ失敗した場合は `watch retry` の対象外（`retried: 0`）。調査時点で対象タスクが既に `Done` なら、そのまま `job_status` / `job_log` で結果を回収して次工程へ進めばよい。
- **Hook TTL（既定 30 日）期限切れ時の復旧順序**:
  - ジョブ実行中に hook が期限切れになっても dispatch ペイロードは SQLite に保存済みのため、**hook を再登録してから `watch retry`** を実行すれば再送できる。先に `t3-job hook prune` を実行すると期限切れ hook に紐づく `active` / `delivery_failed` watcher まで `cancelled` になり再送不能になるため注意。
- **`job_submit({ jobs: [...] })` の途中失敗**:
  - バッチ投入は非トランザクション。途中インデックスや直後の watcher 登録で失敗した場合、それ以前のジョブは既に `pueue` に投入済み（エラー文の `already submitted task_ids: [...]` を参照）。再投入前に `job_cancel` で停止するか、`job_watch(action: "add")` で既存タスクを監視に回収する。
- **起動済みスレッドで MCP と `config.toml` の新設定が噛み合わない**:
  - 既存の T3 スレッドは起動時の `t3-job mcp` サブプロセスを保持し続ける。バイナリ更新直後は `systemctl --user restart t3-job-router.service` を実行し、既存スレッドでは一時的にシェル CLI（`t3-job`）を使う（新規スレッドでは自動的に更新版 MCP が起動する）。
- **`pueued` の再起動注意**:
  - `pueued.service` を再起動すると実行中タスクが kill される。設定変更・再起動は必ず `t3-job status --active` で実行中タスクが 0 件であることを確認してから行う。
- **`refusing to target router_thread_id`**:
  - ルーター専用スレッド自身への自己通知防止ガード。通常スレッドから投入するか、`config.toml` の `router_thread_id` 設定を確認する。

---

## 6. 他プロジェクトでもスキルを有効化する（グローバル配置）

本リポジトリ内の `.agents/skills/t3-job/` は正規ソースだが、ワークスペース探索だけでは**別リポジトリを開いている T3 スレッド**から検出されない。全プロジェクトで自動検出させたい場合は、利用しているエージェントハーネスのグローバルスキルディレクトリへシンボリックリンク（またはコピー）する。

```bash
# Antigravity
ln -sfn /path/to/t3-job/.agents/skills/t3-job ~/.gemini/config/skills/t3-job

# クロスエージェント標準（必要に応じて）
mkdir -p ~/.agents/skills
ln -sfn /path/to/t3-job/.agents/skills/t3-job ~/.agents/skills/t3-job
```
