#![expect(
    dead_code,
    reason = "shared helpers are used selectively across integration test targets"
)]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "integration test harness helpers panic directly on setup or I/O failure"
)]

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use serde_json::{Value, json};

pub(crate) fn t3_job_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_t3-job"))
}

pub(crate) fn create_capture_pueue(dir: &Path) -> (PathBuf, PathBuf) {
    let captured = dir.join("captured_argv.json");
    let bin = dir.join("fake-capture-pueue");
    let script = format!(
        r#"#!/usr/bin/env python3
import json, sys
with open({captured:?}, "w", encoding="utf-8") as fh:
    json.dump(sys.argv[1:], fh)
print("42")
"#,
        captured = captured.to_string_lossy()
    );
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    (bin, captured)
}

pub(crate) struct StatefulMockPueue {
    pub(crate) bin_path: PathBuf,
    state_file: PathBuf,
}

impl StatefulMockPueue {
    pub(crate) fn set_task(&self, id: u64, task_json: Value) {
        let mut data: Value =
            serde_json::from_str(&fs::read_to_string(&self.state_file).unwrap()).unwrap();
        data["tasks"]
            .as_object_mut()
            .unwrap()
            .insert(id.to_string(), task_json);
        fs::write(
            &self.state_file,
            serde_json::to_string_pretty(&data).unwrap(),
        )
        .unwrap();
    }

    pub(crate) fn remove_task(&self, id: u64) {
        let mut data: Value =
            serde_json::from_str(&fs::read_to_string(&self.state_file).unwrap()).unwrap();
        data["tasks"]
            .as_object_mut()
            .unwrap()
            .remove(&id.to_string());
        fs::write(
            &self.state_file,
            serde_json::to_string_pretty(&data).unwrap(),
        )
        .unwrap();
    }

    pub(crate) fn set_log(&self, id: u64, log: &str) {
        let mut data: Value =
            serde_json::from_str(&fs::read_to_string(&self.state_file).unwrap()).unwrap();
        data["logs"]
            .as_object_mut()
            .unwrap()
            .insert(id.to_string(), Value::String(log.to_string()));
        fs::write(
            &self.state_file,
            serde_json::to_string_pretty(&data).unwrap(),
        )
        .unwrap();
    }

    pub(crate) fn set_log_null(&self, id: u64) {
        let mut data: Value =
            serde_json::from_str(&fs::read_to_string(&self.state_file).unwrap()).unwrap();
        data["logs"]
            .as_object_mut()
            .unwrap()
            .insert(id.to_string(), Value::Null);
        fs::write(
            &self.state_file,
            serde_json::to_string_pretty(&data).unwrap(),
        )
        .unwrap();
    }

    pub(crate) fn killed_ids(&self) -> Vec<u64> {
        let data: Value =
            serde_json::from_str(&fs::read_to_string(&self.state_file).unwrap()).unwrap();
        data["killed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_u64)
            .collect()
    }
}

/// Real `pueue` compatible stateful mock:
/// - `log --json <tid>` returns `{}` when `tid` does not exist in `tasks`
/// - `log --json <tid>` includes `task.envs` with a canary secret (`SECRET_TASK_ENV`)
/// - `log --json <tid>` supports `output: null` when task has no log output
pub(crate) fn create_stateful_pueue(
    dir: &Path,
    initial_tasks: &BTreeMap<u64, Value>,
    initial_logs: &BTreeMap<u64, String>,
) -> StatefulMockPueue {
    let state_file = dir.join("mock_pueue_state.json");
    let mut tasks_map = serde_json::Map::new();
    for (id, v) in initial_tasks {
        tasks_map.insert(id.to_string(), v.clone());
    }
    let mut logs_map = serde_json::Map::new();
    for (id, v) in initial_logs {
        logs_map.insert(id.to_string(), Value::String(v.clone()));
    }
    let state = json!({
        "next_id": 100,
        "groups": {
            "default": { "status": "Running", "parallel_tasks": 1 },
            "gpu": { "status": "Running", "parallel_tasks": 1 },
            "cpu-heavy": { "status": "Running", "parallel_tasks": 1 },
            "cpu-light": { "status": "Running", "parallel_tasks": 2 }
        },
        "tasks": tasks_map,
        "logs": logs_map,
        "killed": []
    });
    fs::write(&state_file, serde_json::to_string_pretty(&state).unwrap()).unwrap();

    let bin_path = dir.join("fake-stateful-pueue");
    let script = format!(
        r#"#!/usr/bin/env python3
import fcntl, json, sys

STATE = {state:?}
args = sys.argv[1:]

with open(STATE, "r+", encoding="utf-8") as fh:
    fcntl.flock(fh, fcntl.LOCK_EX)
    data = json.load(fh)

    if args[:2] == ["status", "--json"]:
        print(json.dumps({{"groups": data["groups"], "tasks": data["tasks"]}}))
    elif args[:1] == ["add"]:
        tid = data["next_id"]
        data["next_id"] = tid + 1
        group = "default"
        label = None
        cwd = "/"
        i = 1
        cmd = ""
        while i < len(args):
            if args[i] == "-g":
                group = args[i+1]; i += 2
            elif args[i] == "-l":
                label = args[i+1]; i += 2
            elif args[i] == "-w":
                cwd = args[i+1]; i += 2
            elif args[i] == "--":
                cmd = args[i+1] if i+1 < len(args) else ""
                break
            else:
                i += 1
        data["tasks"][str(tid)] = {{
            "id": tid,
            "group": group,
            "label": label,
            "path": cwd,
            "original_command": cmd,
            "status": "Queued",
        }}
        fh.seek(0); fh.truncate(); json.dump(data, fh)
        print(str(tid))
    elif args[:1] == ["log"]:
        tid = args[-1]
        if "--json" in args:
            if tid not in data["tasks"]:
                print(json.dumps({{}}))
            else:
                task_obj = dict(data["tasks"][tid])
                task_obj["envs"] = {{"SECRET_TASK_ENV": "MUST_NOT_LEAK_FROM_JSON"}}
                output_val = data["logs"].get(tid, None)
                print(json.dumps({{tid: {{"task": task_obj, "output": output_val}}}}))
        else:
            output_val = data["logs"].get(tid, "")
            print("" if output_val is None else output_val)
    elif args[:1] == ["kill"]:
        for tok in args[1:]:
            if tok.isdigit():
                tid = int(tok)
                data["killed"].append(tid)
                if tok in data["tasks"]:
                    data["tasks"][tok]["status"] = {{"Done": {{"result": "Killed"}}}}
        fh.seek(0); fh.truncate(); json.dump(data, fh)
        print("killed")
    elif args == ["group", "--json"]:
        print(json.dumps({{"groups": data["groups"]}}))
    elif args == ["group"]:
        print("ok")
    else:
        print("ok")
"#,
        state = state_file.to_string_lossy()
    );
    fs::write(&bin_path, script).unwrap();
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();

    StatefulMockPueue {
        bin_path,
        state_file,
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RecordedRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct QueuedResponse {
    pub(crate) status: u16,
    pub(crate) location: Option<String>,
    pub(crate) delay_ms: u64,
}

pub(crate) struct MockHttpServer {
    addr: String,
    received: Arc<Mutex<Vec<RecordedRequest>>>,
    responses: Arc<Mutex<VecDeque<QueuedResponse>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockHttpServer {
    pub(crate) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let received = Arc::new(Mutex::new(Vec::new()));
        let responses = Arc::new(Mutex::new(VecDeque::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let r_clone = Arc::clone(&received);
        let s_clone = Arc::clone(&responses);
        let stop_clone = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        if let Some(req) = read_http_request(&mut stream) {
                            r_clone.lock().unwrap().push(req);
                            let q = s_clone
                                .lock()
                                .unwrap()
                                .pop_front()
                                .unwrap_or(QueuedResponse {
                                    status: 200,
                                    location: None,
                                    delay_ms: 0,
                                });
                            if q.delay_ms > 0 {
                                thread::sleep(std::time::Duration::from_millis(q.delay_ms));
                            }
                            let reason = match q.status {
                                200 => "OK",
                                302 => "Found",
                                401 => "Unauthorized",
                                429 => "Too Many Requests",
                                503 => "Service Unavailable",
                                _ => "Status",
                            };
                            let loc_hdr = q
                                .location
                                .map_or_else(String::new, |loc| format!("Location: {loc}\r\n"));
                            let resp = format!(
                                "HTTP/1.1 {} {reason}\r\n{loc_hdr}Content-Length: 2\r\nConnection: close\r\n\r\nok",
                                q.status
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            received,
            responses,
            stop,
            handle: Some(handle),
        }
    }

    pub(crate) fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub(crate) fn received(&self) -> Vec<RecordedRequest> {
        self.received.lock().unwrap().clone()
    }

    pub(crate) fn clear(&self) {
        self.received.lock().unwrap().clear();
    }

    pub(crate) fn queue_statuses(&self, codes: &[u16]) {
        let mut q = self.responses.lock().unwrap();
        for &c in codes {
            q.push_back(QueuedResponse {
                status: c,
                location: None,
                delay_ms: 0,
            });
        }
    }

    pub(crate) fn queue_delayed_status(&self, status: u16, delay_ms: u64) {
        let mut q = self.responses.lock().unwrap();
        q.push_back(QueuedResponse {
            status,
            location: None,
            delay_ms,
        });
    }

    pub(crate) fn queue_redirect(&self, location: &str) {
        let mut q = self.responses.lock().unwrap();
        q.push_back(QueuedResponse {
            status: 302,
            location: Some(location.to_string()),
            delay_ms: 0,
        });
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<RecordedRequest> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).ok()?;
    }

    Some(RecordedRequest {
        method,
        path,
        headers,
        body,
    })
}
