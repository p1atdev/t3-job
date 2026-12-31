---
name: t3-job
description: >-
  Submit, monitor, inspect, and manage long-running or resource-intensive
  background jobs on pueue (GPU training, large evaluations, backtests, batch
  builds, heavy test suites) through the t3-job MCP tools (job_submit,
  job_status, job_log, job_watch, job_cancel, job_bind_hook) or the t3-job CLI.
  Use this skill whenever an agent needs to enqueue workloads into pueue with
  GPU/CPU resource isolation, chain dependent job pipelines, rely on
  zero-polling T3 Code auto-resume, inspect bounded queue status or task logs,
  cancel jobs/watchers, or retry failed completion notifications.
---

# `t3-job` 利用ガイド（Agent Skill）

`t3-job` は `pueue` をラップし、**GPU 排他ロック／CPU 分離**と **T3 Code スレッドのゼロポーリング自動再開**を提供するジョブ管理ツール。MCP サーバー（`t3-job`）と CLI（`t3-job`）が同一のコア・SQLite 状態を共有する。

> ハーネスによって MCP ツールは `mcp__t3-job__job_submit` / `mcp_t3-job_job_submit` 等のプレフィックス付き、または lazy MCP（`ServerName: "t3-job"`）として公開される。ツール一覧に `t3-job` サーバーがある場合は CLI ではなく MCP ツールを使うこと。

詳細な全パラメータ仕様・Direct Webhook 設定・グローバル配置・トラブルシューティングは [references/reference.md](./references/reference.md) を参照。

---

## 鉄則（ゼロポーリング運用）

1. **投入したら `watch` 付与を確認して即座にターンを終了する**:
   - T3 Code スレッド内では `default_hook = "router"` と `T3CODE_THREAD_ID` により、`job_submit`（または `t3-job submit`）だけで完了／fail-fast 監視が自動付与される。
   - **重要**: `default_hook` 未設定や `T3CODE_THREAD_ID` 欠落時でも `job_submit` はエラーにならず `"watch": null` で素通りする。`watch_mode: "none"` 以外では、**レスポンスの `watch.watcher.id` が返っていることを確認してからターンを終了する**こと（`watch: null` だった場合は `thread_id` 明示、または [references/reference.md](./references/reference.md) §3 の Direct Webhook 手順へ切り替える）。
   - `sleep`、`schedule` タイマー、`t3-job wait`、`t3-job follow`、`job_status` のポーリングループは使わない。
2. **原則 MCP ツールを優先する**: 構造化 JSON で返り、`jobs[]` で複数ジョブを 1 つの join watcher に束ねられる。MCP が未接続・旧バイナリのスレッド、または CLI 専用機能（`pause` / `start` / `clean` / `history` / `log --full` / `status --raw`）が必要な場合のみ CLI を使う。
3. **再開通知を受けたらそのまま次工程へ進む**: 自動再開メッセージ（`[t3-job] ...`）にはタスク結果サマリーと失敗時の `log_tail`（タスクあたり最大 30 行 / 8 KiB）が含まれる。追加ログが必要な場合だけ `job_log`（末尾最大 500 行 / 64 KiB）を呼ぶ。長大ログの先頭や全文が必要なら CLI `t3-job log <TASK_ID> --full` を使う。
4. **`cwd` を絶対パスで明示する**: MCP プロセスの CWD と作業リポジトリが異なる場合があるため、投入時は対象ディレクトリの絶対パスを指定する。

---

## キューグループの選び方

| グループ | 並列数 | GPU ロック | `CUDA_VISIBLE_DEVICES` | 用途 |
|---|---:|---|---|---|
| `gpu` | 1 | `flock` 排他あり | そのまま | GPU 学習・推論・CUDA ベンチマーク |
| `cpu-heavy` | 1 | なし | `""`（隠蔽） | 重い CPU 計算・大規模バックテスト・重いビルド |
| `cpu-light` *(既定)* | 2 | なし | `""`（隠蔽） | 軽〜中規模のバッチ処理・テスト・前処理 |
| `default` | 1 | なし | `""`（隠蔽） | 汎用直列ジョブ |

> CPU グループ（`hide_cuda = true`）では `env` に `CUDA_VISIBLE_DEVICES` を設定するとエラーになる。意図的に GPU を見せる必要がある場合のみ `allow_gpu: true`（CLI: `--allow-gpu`）を併用する。

---

## 呼び方パターン（MCP ツール / CLI）

### 1. 単発ジョブ投入（自動再開あり）

**MCP (`job_submit`)**:
```json
{
  "group": "gpu",
  "label": "train-v1",
  "cwd": "/abs/path/to/project",
  "command": ["uv", "run", "python", "train.py", "--epochs", "20"]
}
```

**CLI**:
```bash
t3-job submit -g gpu -l train-v1 -w /abs/path/to/project --json -- uv run python train.py --epochs 20
```

- 監視を付けずに投げっぱなしにしたい場合のみ `watch_mode: "none"`（CLI: `--watch-mode none`）を指定する。
- 事前確認したい場合は `dry_run: true`（CLI: `--dry-run`）を使う。

### 2. 複数ジョブの並列バッチ投入（1 回の再開でまとめて受取）

`jobs[]` で一括投入すると全タスクに対して 1 つの watcher が付き、**全成功**または**最初の失敗（fail-fast）**で 1 回だけスレッドが再開する。

> **重要（`jobs[]` の罠）**: `jobs` を指定した場合、トップレベルの `group` / `cwd` / `env` / `profile` / `label` / `after` 等は**共通デフォルトとして継承されず無言で無視される**。必ず各 `jobs[i]` 要素ごとに `group` と絶対パス `cwd` を個別指定すること（`jobs[]` 全体に効くトップレベル引数は `hook_alias`, `thread_id`, `watch_mode`, `watch_label`, `log_tail_lines`, `dry_run` のみ）。

**MCP (`job_submit`)**:
```json
{
  "jobs": [
    { "group": "gpu", "label": "fold-0", "cwd": "/abs/path/to/project", "command": ["uv", "run", "python", "train.py", "--fold", "0"] },
    { "group": "gpu", "label": "fold-1", "cwd": "/abs/path/to/project", "command": ["uv", "run", "python", "train.py", "--fold", "1"] }
  ],
  "watch_mode": "all-or-fail",
  "watch_label": "cv-run-01"
}
```

### 3. 依存パイプライン（`after` を使った多段ジョブ）

前段の `task_id` が確定してから後段を投入するため、**中間投入はすべて `watch_mode: "none"` にし、最後に `job_watch(action: "add")` で 1 本のバリア監視を張る**。

**MCP**:
1. 前段投入: `job_submit({ group: "gpu", label: "train", cwd: "/abs/path", command: [...], watch_mode: "none" })` → `task_ids: [101]`
2. 後段投入: `job_submit({ group: "cpu-heavy", label: "eval", cwd: "/abs/path", after: [101], command: [...], watch_mode: "none" })` → `task_ids: [102]`
3. まとめて監視登録:
   ```json
   {
     "action": "add",
     "task_ids": [101, 102],
     "mode": "all-or-fail",
     "label": "train+eval"
   }
   ```
4. `watcher.id` を確認してターンを終了する（前段失敗時は後段が `DependencyFailed` となり fail-fast で即通知される）。

**CLI**:
```bash
# --json を付けないことで stdout に数値 task_id のみ返る
id1=$(t3-job submit -g gpu -l train -w /abs/path --watch-mode none -- uv run python train.py)
id2=$(t3-job submit -g cpu-heavy -l eval -w /abs/path --after "$id1" --watch-mode none -- uv run python eval.py)
t3-job watch add --tasks "$id1,$id2" --mode all-or-fail --label "train+eval" --json
```

### 4. 状態・ログ・監視の確認

**状態確認**:
- MCP `job_status`: 引数 `{}` で既定表示（全グループ要約 + アクティブタスク + 直近完了 10 件）。必要に応じて `group`, `state` (`active` / `running` / `queued` / `failed` / `succeeded` / `done` / `all`), `task_ids`, `limit`, `include_watchers: true` を指定。
- CLI: `t3-job status` / `t3-job status --active` / `t3-job status --failed -n 20` / `t3-job status --json`

**ログ確認**:
- MCP `job_log`: `{"task_id": 101, "lines": 100, "max_bytes": 32768}`（末尾取得専用：既定 50 行 / 16 KiB、上限 500 行 / 64 KiB）
- CLI: `t3-job log 101` / `t3-job log 101 --full` / `t3-job log -g gpu --limit 3`

**監視一覧・失敗通知の再送**:
- MCP `job_watch`:
  - 一覧: `{"action": "list", "include_inactive": false}`（`delivered` / `cancelled` も見たい場合は `include_inactive: true`）
  - 再送: `{"action": "retry"}`（特定のみなら `"watch_id": "w_..."`）
- CLI: `t3-job watch list` / `t3-job watch list --all` / `t3-job watch retry`

### 5. キャンセル（タスク強制終了・監視解除）

- `Killed` は失敗判定のため、watcher を残したまま kill すると不要な失敗再開通知が発火する。**通知も止める場合は必ず watcher 解除を同時または先に行う**。
- **警告**: `hook_alias` の削除（`job_cancel({ "hook_alias": ... })` / `t3-job hook rm`）は Direct Webhook で作成したスレッド固有 alias 専用。**共有 `default_hook`（`"router"`）は絶対に削除しない**（他スレッドを含む全 active watcher が一括キャンセルされ、ルーター連携が壊れる）。

**MCP (`job_cancel`)**:
```json
{ "task_ids": [101, 102], "watch_id": "w_..." }
```
*(watcher 解除と kill を安全に分離したい場合は先に `job_watch({ "action": "cancel", "watch_id": "w_..." })` を呼んでから `job_cancel({ "task_ids": [101, 102] })` を呼ぶ。)*

**CLI（必ず `watch cancel` を先にする）**:
```bash
t3-job watch cancel w_... && t3-job kill 101 102
```

---

## Watcher モードの使い分け

| `watch_mode` / `mode` | 発火タイミング | 主な用途 |
|---|---|---|
| `all-or-fail` *(既定)* | 全タスク成功で 1 回、または最初の失敗で即 1 回（失敗 `log_tail` 付き） | ほぼすべての実験・ビルド・パイプライン |
| `all` | 全タスクが終了状態に到達した時点で 1 回 | 一部失敗しても全結果を待ってから集計したいバッチ |
| `each` | 各タスクが完了するたびに 1 回ずつ | 完了したタスクから順次処理したい場合 |
| `none` *(submit のみ)* | 監視を付けない（`default_hook` を無効化） | 依存パイプラインの中間投入、通知不要な単発ジョブ |

---

## コマンド指定・共有キュー運用上の注意点

- **`command` は argv 配列（シェル非経由）**: `|`, `>`, `&&`, `$VAR`, グロブ等を使いたい場合は **`["bash", "-c", "cmd1 && cmd2 | tee out.log"]`** のように非ログインシェルで包む（`-l` はプロファイル再読込で `CUDA_VISIBLE_DEVICES=""` や `env` / `PATH` を上書きする恐れがあるため避ける）。
- **シェル環境変数は引き継がれない**: ジョブは `pueued` 配下で起動するため、直前のシェルでの `export` や `source .venv/bin/activate` は無効。必要な環境変数は `env`（CLI: `--env`）で明示し、Python 仮想環境は `uv run` や `.venv/bin/python` を使う。
- **先頭 `-` の実行ファイルは拒否される**: `command[0]` が空文字または `-` 始まりのコマンドはセキュリティ上拒否される（引数 `command[1..]` の `-` 始まりは可）。
- **`command` と `jobs` は排他 / `hook_alias` と `watch_mode: "none"` は併用不可**。
- **共有 `pueued` キューを壊さない**: エージェントは勝手に `t3-job clean`（他スレッドの `job_log` / `watch add` / `after` 参照を破壊）やグループ省略の `t3-job pause`（全グループ停止）を実行しない。一時停止が必要な場合は必ず `t3-job pause --wait <GROUP>` を使う（`--wait` なしは `SIGSTOP` で GPU VRAM・`flock` を掴んだまま凍結する）。
- **CLI の `t3-job hook set` に秘密情報を引数渡ししない**: URL やシークレットは必ず `--url-stdin` / `--json-stdin` / `--secret-file`（`0600` ファイル）経由で渡す。
- **自動再開が来ないときの初動確認**:
  1. `job_status({})` と **`job_watch({ "action": "list", "include_inactive": true })`**（CLI: `t3-job watch list --all`）でタスク状態と watcher の `state` / `delivery_status` を確認する（`job_status({ include_watchers: true })` は `delivered` / `cancelled` を返さない点に注意）。
  2. `delivery_failed` 等があれば `job_watch({ "action": "retry" })`（CLI: `t3-job watch retry`）を実行する。
  3. 詳細は [references/reference.md](./references/reference.md) §5 を参照する。
