use std::collections::BTreeMap;

use anyhow::{Result, bail};
use chrono::Utc;
use serde::Serialize;

use crate::pueue::{DoneResult, PueueClient, PueueTaskInfo, TaskLifecycle};
use crate::store::{
    ClaimHookState, ClaimedDispatch, HistoryRecord, MAX_LOG_TAIL_LINES, StateStore, WatchMode,
    WatcherCreateParams, WatcherRecord,
};
use crate::webhook::{DeliveryOutcome, WebhookClient};

pub const MAX_FAILED_LOG_BYTES: usize = 8192;
pub const MAX_TOTAL_WEBHOOK_LOG_BYTES: usize = 16_384;
pub const MAX_WEBHOOK_LOG_TAIL_TASKS: usize = 8;
const MIN_PER_TASK_WEBHOOK_LOG_BYTES: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct WebhookPayload {
    pub dispatch_id: i64,
    pub event: String,
    pub watch_id: String,
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub mode: WatchMode,
    pub outcome: String,
    pub triggered_by_task_id: Option<u64>,
    pub fired_at: String,
    pub summary: WebhookSummary,
    pub tasks: Vec<WebhookTaskEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookSummary {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub pending: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookTaskEntry {
    pub id: u64,
    pub group: Option<String>,
    pub label: Option<String>,
    pub status: String,
    pub exit_code: Option<i32>,
    pub duration_secs: Option<f64>,
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spawn_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_tail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchAddResult {
    pub watcher: WatcherRecord,
    pub immediate_dispatches: Vec<DispatchSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DispatchSummary {
    pub dispatch_id: i64,
    pub watch_id: String,
    pub hook_alias: String,
    pub event: String,
    pub outcome: String,
    pub delivered: bool,
    pub http_status: Option<u16>,
    pub attempts: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WatchSpec<'a> {
    pub hook_alias: &'a str,
    pub task_ids: &'a [u64],
    pub mode: WatchMode,
    pub label: Option<String>,
    pub thread_id: Option<String>,
    pub log_tail_lines: u32,
}

/// Registers a watcher after verifying all task IDs exist in `pueue status`.
///
/// Immediately evaluates for race-free dispatch without referencing pre-existing history.
///
/// # Errors
///
/// Returns an error if `spec.task_ids` is empty, `pueue status` fails, any task ID is missing,
/// or storing/evaluating the watcher fails.
pub fn add_watch_and_evaluate(
    store: &mut StateStore,
    pueue: &PueueClient,
    webhook: &WebhookClient,
    spec: WatchSpec<'_>,
) -> Result<WatchAddResult> {
    if spec.task_ids.is_empty() {
        bail!("watch requires at least one task id");
    }

    let mut eval_tasks = pueue.status_json()?.tasks;
    let unknown: Vec<u64> = spec
        .task_ids
        .iter()
        .copied()
        .filter(|id| !eval_tasks.contains_key(id))
        .collect();
    if !unknown.is_empty() {
        bail!("task ID(s) not found in pueue status: {unknown:?}");
    }

    let watcher = store.create_watcher(WatcherCreateParams {
        hook_alias: spec.hook_alias,
        task_ids: spec.task_ids,
        mode: spec.mode,
        label: spec.label,
        thread_id: spec.thread_id,
        log_tail_lines: spec.log_tail_lines,
    })?;

    // Re-query live status after watcher insert to close the narrow window between
    // pre-check and DB insert, keeping `eval_tasks` as fallback if cleaned concurrently.
    if let Ok(fresh) = pueue.status_json() {
        for (id, info) in fresh.tasks {
            eval_tasks.insert(id, info);
        }
    }

    let claimed = store.claim_triggered_dispatches(&eval_tasks, Some(&watcher.id), None)?;
    let immediate_dispatches = execute_dispatches(store, pueue, webhook, claimed);

    let updated_watcher = store.get_watcher(&watcher.id)?.unwrap_or(watcher);

    Ok(WatchAddResult {
        watcher: updated_watcher,
        immediate_dispatches,
    })
}

/// Retries failed or expired-lease dispatches (optionally filtered to a single `watch_id`).
///
/// Refuses to transmit empty/incomplete `"{}"` payloads.
///
/// # Errors
///
/// Returns an error if claiming retryable dispatches from SQLite fails.
pub fn retry_failed_dispatches(
    store: &mut StateStore,
    webhook: &WebhookClient,
    watch_id: Option<&str>,
) -> Result<Vec<DispatchSummary>> {
    let items = store.claim_retryable_dispatches(watch_id)?;
    let mut summaries = Vec::with_capacity(items.len());

    for item in items {
        if !is_complete_payload_json(&item.payload_json) {
            let err_msg = "stored dispatch payload is incomplete; refusing to send empty payload";
            let _ = store.finalize_dispatch(
                item.dispatch_id,
                &item.payload_json,
                false,
                None,
                0,
                Some(err_msg),
            );
            summaries.push(DispatchSummary {
                dispatch_id: item.dispatch_id,
                watch_id: item.watch_id,
                hook_alias: item.hook.alias,
                event: item.event,
                outcome: item.outcome,
                delivered: false,
                http_status: None,
                attempts: 0,
                error: Some(err_msg.to_string()),
            });
            continue;
        }

        let delivery = webhook.send(
            &item.hook,
            &item.event,
            &item.watch_id,
            item.dispatch_id,
            item.payload_json.as_bytes(),
        );
        let _ = store.finalize_dispatch(
            item.dispatch_id,
            &item.payload_json,
            delivery.delivered,
            delivery.http_status,
            delivery.attempts,
            delivery.error.as_deref(),
        );
        summaries.push(DispatchSummary {
            dispatch_id: item.dispatch_id,
            watch_id: item.watch_id,
            hook_alias: item.hook.alias,
            event: item.event,
            outcome: item.outcome,
            delivered: delivery.delivered,
            http_status: delivery.http_status,
            attempts: delivery.attempts,
            error: delivery.error,
        });
    }

    Ok(summaries)
}

fn is_complete_payload_json(raw: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.contains_key("dispatch_id") && obj.contains_key("event") && obj.contains_key("tasks")
}

/// Handles `pueued` daemon callback: `t3-job callback <task_id> [exit_code]`.
///
/// # Errors
///
/// Returns an error if recording history or claiming triggered dispatches fails.
pub fn handle_pueue_callback(
    store: &mut StateStore,
    pueue: &PueueClient,
    webhook: &WebhookClient,
    task_id_raw: &str,
    fallback_exit_raw: Option<&str>,
) -> Result<Vec<DispatchSummary>> {
    // Match pueue-callback.sh safety: ignore non-numeric task IDs without error.
    if task_id_raw.is_empty() || !task_id_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(Vec::new());
    }
    let Ok(task_id) = task_id_raw.parse::<u64>() else {
        return Ok(Vec::new());
    };
    let fallback_exit = fallback_exit_raw.and_then(|raw| {
        let rest = raw.strip_prefix('-').unwrap_or(raw);
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            raw.parse::<i32>().ok()
        } else {
            None
        }
    });

    let mut live_tasks = match pueue.status_json() {
        Ok(st) => st.tasks,
        Err(_) => BTreeMap::new(),
    };

    let recorded_at = Utc::now().to_rfc3339();
    // [P1-5] Only record `Done` terminal tasks in history (ignore non-Done states like Running/Queued).
    let maybe_history = if let Some(task) = live_tasks.get(&task_id) {
        task.lifecycle.done_result().map(|done| HistoryRecord {
            recorded_at,
            id: task_id,
            group: task.group.clone(),
            label: task.label.clone(),
            path: task.path.clone(),
            result: done.result_label().to_string(),
            exit_code: done.exit_code(),
            enqueued_at: task.enqueued_at.clone(),
            start: task.start.clone(),
            end: task.end.clone(),
            command: task.command.clone(),
            spawn_error: done.spawn_error().map(String::from),
            status_lookup: None,
        })
    } else {
        let (result_str, done_res) = match fallback_exit {
            Some(0) => ("Success".to_string(), DoneResult::Success),
            Some(code) => ("Failed".to_string(), DoneResult::Failed(code)),
            None => (
                "Unknown".to_string(),
                DoneResult::Other("Unknown".to_string()),
            ),
        };
        // Inject synthetic terminal task info so watchers still evaluate if pueue clean raced.
        live_tasks.insert(
            task_id,
            PueueTaskInfo {
                id: task_id,
                group: None,
                label: None,
                path: None,
                command: None,
                lifecycle: TaskLifecycle::Done(done_res),
                enqueued_at: None,
                start: None,
                end: None,
                duration_secs: None,
            },
        );
        Some(HistoryRecord {
            recorded_at,
            id: task_id,
            group: None,
            label: None,
            path: None,
            result: result_str,
            exit_code: fallback_exit,
            enqueued_at: None,
            start: None,
            end: None,
            command: None,
            spawn_error: None,
            status_lookup: Some("missing_or_cleaned".to_string()),
        })
    };

    if let Some(history_record) = maybe_history {
        store.record_history(&history_record)?;
    }

    let claimed = store.claim_triggered_dispatches(&live_tasks, None, Some(task_id))?;
    Ok(execute_dispatches(store, pueue, webhook, claimed))
}

fn execute_dispatches(
    store: &mut StateStore,
    pueue: &PueueClient,
    webhook: &WebhookClient,
    claimed: Vec<ClaimedDispatch>,
) -> Vec<DispatchSummary> {
    let mut summaries = Vec::with_capacity(claimed.len());

    for item in claimed {
        // [R2-P1-2] ALWAYS construct and persist the complete WebhookPayload before checking
        // hook availability or sending HTTP, so `watch retry` after hook renewal has the full payload.
        let payload = build_payload(&item, pueue);
        let payload_json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
        let _ = store.store_dispatch_payload(item.dispatch_id, &payload_json);

        let (hook_alias, delivery): (String, DeliveryOutcome) = match &item.hook_state {
            ClaimHookState::Ready(hook) => (
                hook.alias.clone(),
                webhook.send(
                    hook,
                    &item.event,
                    &item.watcher.id,
                    item.dispatch_id,
                    payload_json.as_bytes(),
                ),
            ),
            ClaimHookState::Missing => (
                item.watcher.hook_alias.clone(),
                DeliveryOutcome {
                    delivered: false,
                    http_status: None,
                    attempts: 0,
                    error: Some("hook not found".to_string()),
                },
            ),
            ClaimHookState::Expired => (
                item.watcher.hook_alias.clone(),
                DeliveryOutcome {
                    delivered: false,
                    http_status: None,
                    attempts: 0,
                    error: Some("hook expired".to_string()),
                },
            ),
        };

        let _ = store.finalize_dispatch(
            item.dispatch_id,
            &payload_json,
            delivery.delivered,
            delivery.http_status,
            delivery.attempts,
            delivery.error.as_deref(),
        );

        summaries.push(DispatchSummary {
            dispatch_id: item.dispatch_id,
            watch_id: item.watcher.id,
            hook_alias,
            event: item.event,
            outcome: item.outcome,
            delivered: delivery.delivered,
            http_status: delivery.http_status,
            attempts: delivery.attempts,
            error: delivery.error,
        });
    }

    summaries
}

fn build_payload(claimed: &ClaimedDispatch, pueue: &PueueClient) -> WebhookPayload {
    let max_lines = claimed.watcher.log_tail_lines.min(MAX_LOG_TAIL_LINES) as usize;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut pending = 0usize;

    // Only count tasks that may actually have process logs (exclude DependencyFailed / FailedToSpawn),
    // and prioritize `triggered_by_task_id` so the triggering failure never loses its log slot.
    let mut log_eligible_indices: Vec<usize> = claimed
        .tasks
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            t.lifecycle
                .done_result()
                .is_some_and(DoneResult::may_have_failure_log)
        })
        .map(|(idx, _)| idx)
        .collect();
    if let Some(trig_id) = claimed.triggered_by_task_id
        && let Some(pos) = log_eligible_indices
            .iter()
            .position(|&idx| claimed.tasks.get(idx).is_some_and(|t| t.id == trig_id))
    {
        let trig_idx = log_eligible_indices.remove(pos);
        log_eligible_indices.insert(0, trig_idx);
    }

    let log_slots = log_eligible_indices.len().min(MAX_WEBHOOK_LOG_TAIL_TASKS);
    let per_task_budget = MAX_TOTAL_WEBHOOK_LOG_BYTES
        .checked_div(log_slots)
        .map_or(0, |budget| {
            budget.clamp(MIN_PER_TASK_WEBHOOK_LOG_BYTES, MAX_FAILED_LOG_BYTES)
        });
    let mut remaining_log_budget = MAX_TOTAL_WEBHOOK_LOG_BYTES;
    let mut fetched_logs: BTreeMap<usize, String> = BTreeMap::new();
    if max_lines > 0 && per_task_budget > 0 {
        for idx in log_eligible_indices
            .into_iter()
            .take(MAX_WEBHOOK_LOG_TAIL_TASKS)
        {
            if remaining_log_budget < MIN_PER_TASK_WEBHOOK_LOG_BYTES {
                break;
            }
            let Some(task) = claimed.tasks.get(idx) else {
                continue;
            };
            let cap = per_task_budget.min(remaining_log_budget);
            if let Ok(res) = pueue.task_log_tail(task.id, max_lines, cap)
                && res.found
                && !res.log.is_empty()
            {
                remaining_log_budget = remaining_log_budget.saturating_sub(res.log.len());
                fetched_logs.insert(idx, res.log);
            }
        }
    }

    let mut entries = Vec::with_capacity(claimed.tasks.len());
    for (idx, task) in claimed.tasks.iter().enumerate() {
        let done = task.lifecycle.done_result();
        match done {
            Some(r) if r.is_success() => succeeded += 1,
            Some(_) => failed += 1,
            None => pending += 1,
        }

        entries.push(WebhookTaskEntry {
            id: task.id,
            group: task.group.clone(),
            label: task.label.clone(),
            status: task.lifecycle.status_label().to_string(),
            exit_code: done.and_then(DoneResult::exit_code),
            duration_secs: task.duration_secs,
            path: task.path.clone(),
            spawn_error: done.and_then(DoneResult::spawn_error).map(String::from),
            log_tail: fetched_logs.remove(&idx),
        });
    }

    WebhookPayload {
        dispatch_id: claimed.dispatch_id,
        event: claimed.event.clone(),
        watch_id: claimed.watcher.id.clone(),
        label: claimed.watcher.label.clone(),
        thread_id: claimed.watcher.thread_id.clone(),
        mode: claimed.watcher.mode,
        outcome: claimed.outcome.clone(),
        triggered_by_task_id: claimed.triggered_by_task_id,
        fired_at: claimed.fired_at.clone(),
        summary: WebhookSummary {
            total: claimed.tasks.len(),
            succeeded,
            failed,
            pending,
        },
        tasks: entries,
    }
}
