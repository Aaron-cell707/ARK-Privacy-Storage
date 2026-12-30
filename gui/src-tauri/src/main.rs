//! ARK-PS Windows desktop backend (Tauri 2).
//!
//! Every archive operation goes through the typed `arkps-core` API. The
//! frontend never parses CLI text, never touches the filesystem and never sees
//! key material other than the password the user typed for one request.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use arkps_core::{
    ApiError, ArchiveHandle, ArchiveSession, CancellationToken, ChangePasswordOptions,
    CompactOptions, ConflictPolicy, CreateOptions, EntryKind, EntrySort, KdfCostInfo,
    OperationProgress, RotateDekOptions,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};

// ---------------------------------------------------------------------------
// Error and view types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UiError {
    code: String,
    message: String,
    ambiguous_password: bool,
    /// Whether a usable archive exists on disk after this failure
    /// (Some(true) = committed and openable, Some(false) = nothing usable,
    /// None = unknown, the user must check).
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_created: Option<bool>,
    /// Path of a half-finished file that was left behind for inspection.
    #[serde(skip_serializing_if = "Option::is_none")]
    leftover_path: Option<String>,
    /// Concrete next step shown to the user.
    #[serde(skip_serializing_if = "Option::is_none")]
    guidance: Option<String>,
}

impl From<ApiError> for UiError {
    fn from(e: ApiError) -> Self {
        UiError {
            code: e.code.as_str().to_string(),
            message: e.message,
            ambiguous_password: e.ambiguous_password,
            archive_created: e.archive_created,
            leftover_path: e.leftover_path,
            guidance: e.guidance,
        }
    }
}

impl UiError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        UiError {
            code: code.to_string(),
            message: message.into(),
            ambiguous_password: false,
            archive_created: None,
            leftover_path: None,
            guidance: None,
        }
    }
}

type UiResult<T> = Result<T, UiError>;

fn busy() -> UiError {
    UiError::new(
        "BUSY",
        "该归档正在执行其他任务，或已被另一个进程以独占方式打开。",
    )
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct EntryView {
    path: String,
    name: String,
    kind: &'static str,
    size: u64,
    blocks: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryView {
    commit_id: u64,
    tail_bytes: u64,
    via: String,
    note: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionView {
    id: String,
    path: String,
    name: String,
    writable: bool,
    locked: bool,
    read_only_reason: Option<String>,
    format_version: u16,
    archive_id: String,
    file_bytes: u64,
    live_bytes: u64,
    entries: usize,
    newest_commit: u64,
    active_key_slots: usize,
    key_slot_capacity: usize,
    active_slot: usize,
    key_state_pending: bool,
    key_table_index: Option<usize>,
    recovery: Option<RecoveryView>,
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

struct SessionSlot {
    id: String,
    path: PathBuf,
    writable: bool,
    read_only_reason: Option<String>,
    inner: Mutex<Option<ArchiveSession>>,
}

impl SessionSlot {
    fn view(&self) -> UiResult<SessionView> {
        let mut guard = self.inner.try_lock().map_err(|_| busy())?;
        let base = |locked: bool| SessionView {
            id: self.id.clone(),
            path: self.path.to_string_lossy().to_string(),
            name: self
                .path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| self.path.display().to_string()),
            writable: self.writable,
            locked,
            read_only_reason: self.read_only_reason.clone(),
            format_version: 0,
            archive_id: String::new(),
            file_bytes: 0,
            live_bytes: 0,
            entries: 0,
            newest_commit: 0,
            active_key_slots: 0,
            key_slot_capacity: 0,
            active_slot: 0,
            key_state_pending: false,
            key_table_index: None,
            recovery: None,
        };
        let Some(session) = guard.as_mut() else {
            return Ok(base(true));
        };
        let m = session.metadata()?;
        Ok(SessionView {
            id: self.id.clone(),
            path: self.path.to_string_lossy().to_string(),
            name: self
                .path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| self.path.display().to_string()),
            writable: self.writable,
            locked: false,
            read_only_reason: self.read_only_reason.clone(),
            format_version: m.format_version,
            archive_id: m.archive_id,
            file_bytes: m.file_bytes,
            live_bytes: m.live_bytes,
            entries: m.entries,
            newest_commit: m.newest_commit,
            active_key_slots: m.active_key_slots,
            key_slot_capacity: m.key_slot_capacity,
            active_slot: m.active_slot,
            key_state_pending: session.key_state_pending(),
            key_table_index: session.key_table_index(),
            recovery: m.recovery.as_ref().map(|r| RecoveryView {
                commit_id: r.commit_id,
                tail_bytes: r.uncommitted_tail_bytes,
                via: r.via.clone(),
                note: r.note.clone(),
            }),
        })
    }

    fn lock_now(&self) -> UiResult<()> {
        let mut guard = self.inner.try_lock().map_err(|_| busy())?;
        // Dropping ArchiveSession releases the file handle, the path lock and
        // zeroizes the in-memory password copy owned by the session.
        *guard = None;
        Ok(())
    }

    fn with_session<T>(&self, f: impl FnOnce(&mut ArchiveSession) -> UiResult<T>) -> UiResult<T> {
        let mut guard = self.inner.try_lock().map_err(|_| busy())?;
        let session = guard
            .as_mut()
            .ok_or_else(|| UiError::new("LOCKED", "归档已锁定，请先输入密码解锁。"))?;
        f(session)
    }
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

/// One measured phase of a job: the phase name exactly as the core reported it
/// plus the wall-clock milliseconds actually spent inside it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PhaseSpan {
    phase: String,
    ms: u128,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct JobEvent {
    job_id: String,
    kind: String,
    status: String,
    phase: String,
    files_done: usize,
    files_total: usize,
    bytes_done: u64,
    bytes_total: Option<u64>,
    /// Instantaneous throughput (time-aware EMA over the data phase), bytes/s.
    speed_bytes_per_sec: f64,
    /// bytes_done / time actually spent in the byte-reporting phase.
    average_bytes_per_sec: f64,
    elapsed_ms: u128,
    phase_elapsed_ms: u128,
    eta_seconds: Option<u64>,
    /// What the ETA covers: "data" = remaining *data-processing* time only.
    eta_scope: Option<String>,
    /// "preliminary" (first samples) or "stable" (>= 5 samples, >= 1.5 s).
    eta_confidence: Option<String>,
    current_file: Option<String>,
    current_file_bytes: u64,
    current_file_size: u64,
    blocks_done: u64,
    blocks_total: u64,
    /// Bytes appended to the archive file so far (output side).
    written_bytes: u64,
    /// Wall-clock time actually spent in each phase that ran, in the order the
    /// phases occurred. Phases that never ran are absent — never zero-filled.
    phase_ms: Vec<PhaseSpan>,
    /// Time from command acceptance to the worker announcing RUNNING (the only
    /// real "queue" window this app has; normally under a millisecond).
    queue_ms: u128,
    message: String,
    error_code: Option<String>,
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_created: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    leftover_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guidance: Option<String>,
}

struct JobRecord {
    token: CancellationToken,
    status: String,
    message: String,
}

/// Minimum gap between two routine progress events (<= ~8 Hz).
const EMIT_MIN_GAP: Duration = Duration::from_millis(120);
/// If the core goes quiet (Argon2id, fsync, index encode) the heartbeat keeps
/// the elapsed clock and the "still running" state alive.
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(400);
/// Time constant of the throughput EMA.
const SPEED_TAU_SECS: f64 = 1.5;

#[derive(Default)]
struct SinkState {
    phase: String,
    status: String,
    files_done: usize,
    files_total: usize,
    bytes_done: u64,
    bytes_total: Option<u64>,
    current_file: Option<String>,
    current_file_bytes: u64,
    current_file_size: u64,
    blocks_done: u64,
    blocks_total: u64,
    written_bytes: u64,
    phase_started: Option<Instant>,
    /// Closed phase spans, in occurrence order. A span is closed on phase
    /// change and once more at terminal time, so the list always adds up to
    /// the wall-clock time spent after the queue.
    phase_spans: Vec<(String, u128)>,
    /// Queue window: sink creation -> worker RUNNING announcement.
    queue_ms: u128,
    data_started: Option<Instant>,
    last_sample_at: Option<Instant>,
    last_sample_bytes: u64,
    samples: u32,
    smooth_bps: f64,
    last_emit_at: Option<Instant>,
    terminal: bool,
}

struct SinkShared {
    app: AppHandle,
    job_id: String,
    kind: Mutex<String>,
    started: Instant,
    state: Mutex<SinkState>,
}

/// Final-state details of a job, surfaced to the UI so that a failed or
/// cancelled operation can explain what really happened on disk.
#[derive(Debug, Clone, Default)]
struct JobOutcome {
    archive_created: Option<bool>,
    leftover_path: Option<String>,
    guidance: Option<String>,
}

/// Build a `JobEvent` from the current sink state. `force` bypasses the emit
/// throttle (phase change, first event, terminal event).
fn assemble(shared: &SinkShared, st: &mut SinkState, force: bool) -> Option<JobEvent> {
    let now = Instant::now();
    if !force {
        if let Some(last) = st.last_emit_at {
            if now.duration_since(last) < EMIT_MIN_GAP {
                return None;
            }
        }
    }
    st.last_emit_at = Some(now);
    let elapsed = now.duration_since(shared.started);
    let phase_elapsed = st
        .phase_started
        .map(|t| now.duration_since(t))
        .unwrap_or(elapsed);
    let data_elapsed = st
        .data_started
        .map(|t| now.duration_since(t).as_secs_f64())
        .unwrap_or(0.0);
    let average = if data_elapsed > 0.2 {
        st.bytes_done as f64 / data_elapsed
    } else {
        0.0
    };
    let in_data = st.phase == "data" || st.phase.ends_with(":data");
    let mut eta = None;
    let mut confidence = None;
    if in_data {
        if let Some(total) = st.bytes_total {
            let remaining = total.saturating_sub(st.bytes_done);
            if remaining > 0 && st.smooth_bps > 1024.0 * 1024.0 {
                eta = Some((remaining as f64 / st.smooth_bps).ceil() as u64);
                confidence = Some(if st.samples >= 5 && data_elapsed >= 1.5 {
                    "stable".to_string()
                } else {
                    "preliminary".to_string()
                });
            }
        }
    }
    let phase_ms: Vec<PhaseSpan> = st
        .phase_spans
        .iter()
        .map(|(p, ms)| PhaseSpan {
            phase: p.clone(),
            ms: *ms,
        })
        .collect();
    let kind = shared
        .kind
        .lock()
        .map(|k| k.clone())
        .unwrap_or_default();
    Some(JobEvent {
        job_id: shared.job_id.clone(),
        kind,
        status: st.status.clone(),
        phase: st.phase.clone(),
        files_done: st.files_done,
        files_total: st.files_total,
        bytes_done: st.bytes_done,
        bytes_total: st.bytes_total,
        speed_bytes_per_sec: if in_data { st.smooth_bps } else { 0.0 },
        average_bytes_per_sec: average,
        elapsed_ms: elapsed.as_millis(),
        phase_elapsed_ms: phase_elapsed.as_millis(),
        eta_seconds: eta,
        eta_scope: eta.map(|_| "data".to_string()),
        eta_confidence: confidence,
        current_file: st.current_file.clone(),
        current_file_bytes: st.current_file_bytes,
        current_file_size: st.current_file_size,
        blocks_done: st.blocks_done,
        blocks_total: st.blocks_total,
        written_bytes: st.written_bytes,
        phase_ms,
        queue_ms: st.queue_ms,
        message: String::new(),
        error_code: None,
        result: None,
        archive_created: None,
        leftover_path: None,
        guidance: None,
    })
}

struct ProgressSink {
    shared: Arc<SinkShared>,
    token: CancellationToken,
    stop: Arc<AtomicBool>,
}

impl Drop for ProgressSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl ProgressSink {
    fn new(app: AppHandle, job_id: String, token: CancellationToken) -> Self {
        let shared = Arc::new(SinkShared {
            app,
            job_id,
            kind: Mutex::new(String::new()),
            started: Instant::now(),
            state: Mutex::new(SinkState::default()),
        });
        let sink = Self {
            shared,
            token,
            stop: Arc::new(AtomicBool::new(false)),
        };
        sink.spawn_heartbeat();
        sink
    }

    fn with_kind(self, kind: &str) -> Self {
        if let Ok(mut k) = self.shared.kind.lock() {
            *k = kind.to_string();
        }
        self
    }

    fn is_kind(&self, kind: &str) -> bool {
        self.shared
            .kind
            .lock()
            .map(|k| k.as_str() == kind)
            .unwrap_or(false)
    }

    fn job_id(&self) -> String {
        self.shared.job_id.clone()
    }

    /// Announce that the worker has actually started, so the UI leaves the
    /// "排队" state within milliseconds instead of waiting for the first block.
    fn begin(&self) {
        let mut out = None;
        if let Ok(mut st) = self.shared.state.lock() {
            if st.terminal {
                return;
            }
            st.status = "RUNNING".into();
            st.phase = "start".into();
            let now = Instant::now();
            st.phase_started = Some(now);
            st.queue_ms = now.duration_since(self.shared.started).as_millis();
            out = assemble(&self.shared, &mut st, true);
        }
        if let Some(ev) = out {
            self.publish(ev);
        }
    }

    fn emit(&self, p: &OperationProgress) {
        let now = Instant::now();
        let mut out = None;
        if let Ok(mut st) = self.shared.state.lock() {
            if st.terminal {
                return;
            }
            let phase_changed = st.phase != p.phase;
            let byte_phase = p.phase == "data" || p.phase.ends_with(":data");
            if byte_phase {
                if st.data_started.is_none() {
                    st.data_started = Some(now);
                }
                match st.last_sample_at {
                    Some(prev) => {
                        let dt = now.duration_since(prev).as_secs_f64();
                        if dt >= 0.05 {
                            let delta = p.bytes_done.saturating_sub(st.last_sample_bytes) as f64;
                            let inst = delta / dt;
                            let alpha = 1.0 - (-dt / SPEED_TAU_SECS).exp();
                            st.smooth_bps = if st.samples == 0 {
                                inst
                            } else {
                                alpha * inst + (1.0 - alpha) * st.smooth_bps
                            };
                            st.samples = st.samples.saturating_add(1);
                            st.last_sample_at = Some(now);
                            st.last_sample_bytes = p.bytes_done;
                        }
                    }
                    None => {
                        st.last_sample_at = Some(now);
                        st.last_sample_bytes = p.bytes_done;
                    }
                }
            } else if phase_changed {
                st.last_sample_at = None;
                st.last_sample_bytes = p.bytes_done;
            }
            if phase_changed {
                // Close the span of the phase we are leaving before switching,
                // so per-phase times are contiguous and never double count.
                if let Some(started) = st.phase_started {
                    if !st.phase.is_empty() {
                        let closed = st.phase.clone();
                        let ms = now.duration_since(started).as_millis();
                        st.phase_spans.push((closed, ms));
                    }
                }
                st.phase_started = Some(now);
            }
            st.phase = p.phase.clone();
            st.files_done = p.files_done;
            st.files_total = p.files_total;
            st.bytes_done = p.bytes_done;
            if p.bytes_total.is_some() {
                st.bytes_total = p.bytes_total;
            }
            if p.current_file.is_some() {
                st.current_file = p.current_file.clone();
            }
            st.current_file_bytes = p.current_file_bytes;
            st.current_file_size = p.current_file_size;
            st.blocks_done = p.blocks_done;
            st.blocks_total = p.blocks_total;
            st.written_bytes = p.written_bytes;
            st.status = if p.phase.ends_with("commit") {
                "COMMITTING".into()
            } else if self.token.is_cancelled() {
                "CANCEL_REQUESTED".into()
            } else {
                "RUNNING".into()
            };
            out = assemble(&self.shared, &mut st, phase_changed);
        }
        if let Some(ev) = out {
            self.publish(ev);
        }
    }

    fn publish(&self, ev: JobEvent) {
        let _ = self.shared.app.emit("job-event", ev);
    }

    fn spawn_heartbeat(&self) {
        let shared = self.shared.clone();
        let stop = self.stop.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(HEARTBEAT_INTERVAL);
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let mut out = None;
            if let Ok(mut st) = shared.state.lock() {
                if st.terminal {
                    break;
                }
                out = assemble(&shared, &mut st, false);
            }
            if let Some(ev) = out {
                let _ = shared.app.emit("job-event", ev);
            }
        });
    }

    fn finish(
        &self,
        state: &Inner,
        status: &str,
        message: &str,
        error_code: Option<String>,
        result: Option<Value>,
    ) {
        self.finish_with(state, status, message, error_code, result, &JobOutcome::default())
    }

    fn finish_with(
        &self,
        state: &Inner,
        status: &str,
        message: &str,
        error_code: Option<String>,
        result: Option<Value>,
        outcome: &JobOutcome,
    ) {
        if let Ok(mut jobs) = state.jobs.lock() {
            if let Some(j) = jobs.get_mut(&self.shared.job_id) {
                j.status = status.to_string();
                j.message = message.to_string();
            }
        }
        let mut out = None;
        if let Ok(mut st) = self.shared.state.lock() {
            st.terminal = true;
            st.status = status.to_string();
            let elapsed = self.shared.started.elapsed().as_millis();
            // The completion summary keeps reporting throughput; the heartbeat
            // stops here, so the average has to be computed once, now.
            let data_elapsed = st
                .data_started
                .map(|t| t.elapsed().as_secs_f64())
                .unwrap_or(0.0);
            let average = if data_elapsed > 0.2 && st.bytes_done > 0 {
                st.bytes_done as f64 / data_elapsed
            } else {
                0.0
            };
            // Close the final phase so the breakdown covers the whole run after
            // the queue window; phases that never ran stay absent.
            if !st.phase.is_empty() {
                if let Some(started) = st.phase_started.take() {
                    let closed = st.phase.clone();
                    let ms = started.elapsed().as_millis();
                    st.phase_spans.push((closed, ms));
                }
            }
            let phase_ms: Vec<PhaseSpan> = st
                .phase_spans
                .iter()
                .map(|(p, ms)| PhaseSpan {
                    phase: p.clone(),
                    ms: *ms,
                })
                .collect();
            let kind = self
                .shared
                .kind
                .lock()
                .map(|k| k.clone())
                .unwrap_or_default();
            out = Some(JobEvent {
                job_id: self.shared.job_id.clone(),
                kind,
                status: status.to_string(),
                phase: String::new(),
                files_done: st.files_done,
                files_total: st.files_total,
                bytes_done: st.bytes_done,
                bytes_total: st.bytes_total,
                speed_bytes_per_sec: st.smooth_bps,
                average_bytes_per_sec: average,
                elapsed_ms: elapsed,
                phase_elapsed_ms: 0,
                eta_seconds: None,
                eta_scope: None,
                eta_confidence: None,
                current_file: None,
                current_file_bytes: 0,
                current_file_size: 0,
                blocks_done: st.blocks_done,
                blocks_total: st.blocks_total,
                written_bytes: st.written_bytes,
                phase_ms,
                queue_ms: st.queue_ms,
                message: message.to_string(),
                error_code,
                result,
                archive_created: outcome.archive_created,
                leftover_path: outcome.leftover_path.clone(),
                guidance: outcome.guidance.clone(),
            });
        }
        if let Some(ev) = out {
            self.publish(ev);
        }
    }
}

// ---------------------------------------------------------------------------
// Preferences / recent list
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Preferences {
    remember_recent: bool,
    idle_lock_minutes: u64,
    recent: Vec<String>,
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Inner {
    sessions: Mutex<HashMap<String, Arc<SessionSlot>>>,
    jobs: Mutex<HashMap<String, JobRecord>>,
    next_session: AtomicU64,
    next_job: AtomicU64,
    startup_archive: Mutex<Option<String>>,
    prefs: Mutex<Option<Preferences>>,
}

#[derive(Clone)]
struct AppState {
    inner: Arc<Inner>,
}

impl AppState {
    fn session(&self, id: &str) -> UiResult<Arc<SessionSlot>> {
        self.inner
            .sessions
            .lock()
            .map_err(|_| UiError::new("INTERNAL", "会话表不可用"))?
            .get(id)
            .cloned()
            .ok_or_else(|| UiError::new("NOTFOUND", "归档会话不存在或已关闭。"))
    }

    fn insert_session(&self, slot: Arc<SessionSlot>) {
        if let Ok(mut map) = self.inner.sessions.lock() {
            map.insert(slot.id.clone(), slot);
        }
    }

    fn remove_session(&self, id: &str) -> UiResult<()> {
        let slot = self.session(id)?;
        slot.lock_now()?;
        if let Ok(mut map) = self.inner.sessions.lock() {
            map.remove(id);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn open_session(path: &Path, password: &str) -> UiResult<(ArchiveSession, bool, Option<String>)> {
    if password.is_empty() {
        return Err(UiError::new("USAGE", "密码不能为空。"));
    }
    match ArchiveSession::open_for_write(path, password.as_bytes()) {
        Ok(s) => Ok((s, true, None)),
        Err(e) if e.code == arkps_core::ErrorCode::Unsupported => {
            let s = ArchiveSession::open(path, password.as_bytes())?;
            Ok((
                s,
                false,
                Some("该归档为旧格式（v2/v3），当前以只读方式打开；请使用迁移功能生成 v4 归档。".into()),
            ))
        }
        Err(e) => Err(e.into()),
    }
}

fn new_session_slot(
    state: &Inner,
    path: PathBuf,
    session: ArchiveSession,
    writable: bool,
    reason: Option<String>,
) -> Arc<SessionSlot> {
    let n = state.next_session.fetch_add(1, Ordering::Relaxed) + 1;
    Arc::new(SessionSlot {
        id: format!("s{n}"),
        path,
        writable,
        read_only_reason: reason,
        inner: Mutex::new(Some(session)),
    })
}

fn entries_from(
    session: &mut ArchiveSession,
    prefix: Option<&str>,
    sort: &str,
    descending: bool,
) -> UiResult<Vec<EntryView>> {
    let sort = match sort {
        "size" => EntrySort::Size,
        "blocks" => EntrySort::Blocks,
        _ => EntrySort::Path,
    };
    let list = session.list(prefix, sort, descending)?;
    Ok(list
        .into_iter()
        .map(|e| {
            let name = e
                .path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(&e.path)
                .to_string();
            EntryView {
                path: e.path,
                name,
                kind: match e.kind {
                    arkps_core::EntryKind::Directory => "directory",
                    arkps_core::EntryKind::File => "file",
                },
                size: e.size,
                blocks: e.blocks,
            }
        })
        .collect())
}

fn resolve_conflict(s: &str) -> ConflictPolicy {
    match s {
        "skip" => ConflictPolicy::Skip,
        "replace" => ConflictPolicy::Replace,
        _ => ConflictPolicy::Reject,
    }
}

fn prefs_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|d| d.join("preferences.json"))
}

fn load_prefs(app: &AppHandle) -> Preferences {
    let Some(path) = prefs_path(app) else {
        return Preferences::default();
    };
    std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_prefs(app: &AppHandle, prefs: &Preferences) -> UiResult<()> {
    let Some(path) = prefs_path(app) else {
        return Err(UiError::new("IO", "无法定位应用配置目录。"));
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| UiError::new("IO", format!("创建配置目录失败：{e}")))?;
    }
    let data = serde_json::to_vec_pretty(prefs)
        .map_err(|e| UiError::new("INTERNAL", format!("序列化设置失败：{e}")))?;
    std::fs::write(&path, data).map_err(|e| UiError::new("IO", format!("写入设置失败：{e}")))
}

fn digest_session(slot: &SessionSlot) -> UiResult<SessionView> {
    slot.view()
}

fn job_id(inner: &Inner) -> String {
    format!("j{}", inner.next_job.fetch_add(1, Ordering::Relaxed) + 1)
}

// ---------------------------------------------------------------------------
// Session commands
// ---------------------------------------------------------------------------

#[tauri::command]
async fn open_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    password: String,
) -> UiResult<SessionView> {
    let p = PathBuf::from(&path);
    if !p.is_file() {
        return Err(UiError::new("NOTFOUND", format!("文件不存在：{path}")));
    }
    let state_inner = state.inner.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let (mut session, writable, reason) = open_session(&p, &password)?;
        let meta = session.metadata()?;
        let slot = new_session_slot(&state_inner, p, session, writable, reason);
        let view = slot.view()?;
        state_inner
            .sessions
            .lock()
            .map_err(|_| UiError::new("INTERNAL", "会话表不可用"))?
            .insert(slot.id.clone(), slot);
        let _ = meta;
        Ok::<SessionView, UiError>(view)
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("后台任务失败：{e}")))??;
    remember_recent(&app, &path);
    Ok(result)
}

#[tauri::command]
async fn create_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    output: String,
    password: String,
    inputs: Vec<String>,
    level: String,
    block_size: u32,
    shuffle_window: u32,
) -> UiResult<SessionView> {
    if password.is_empty() {
        return Err(UiError::new("USAGE", "密码不能为空。"));
    }
    if inputs.is_empty() {
        return Err(UiError::new("USAGE", "请至少选择一个文件或文件夹。"));
    }
    let path = PathBuf::from(&output);
    if path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("arkps")) != Some(true)
    {
        return Err(UiError::new("USAGE", "归档扩展名必须为 .arkps"));
    }
    if path.exists() {
        return Err(UiError::new("CONFLICT", "输出文件已存在，请选择其他名称。"));
    }
    let inner = state.inner.clone();
    let password_for_job = password;
    let result = tauri::async_runtime::spawn_blocking(move || {
        let inputs: Vec<PathBuf> = inputs.into_iter().map(PathBuf::from).collect();
        let mut opts = CreateOptions::default();
        opts.compression_level = match level.as_str() {
            "store" => 0,
            "fast" => 1,
            "high" => 9,
            _ => 3,
        };
        opts.block_size = block_size.clamp(64 * 1024, 16 * 1024 * 1024);
        opts.shuffle_window = shuffle_window.clamp(1, 64);
        let session =
            ArchiveHandle::new(&path).create(password_for_job.as_bytes(), &opts, &inputs)?;
        let slot = new_session_slot(&inner, path.clone(), session, true, None);
        let view = slot.view()?;
        inner
            .sessions
            .lock()
            .map_err(|_| UiError::new("INTERNAL", "会话表不可用"))?
            .insert(slot.id.clone(), slot);
        Ok::<SessionView, UiError>(view)
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("后台任务失败：{e}")))??;
    remember_recent(&app, &output);
    Ok(result)
}

#[tauri::command]
async fn unlock_session(
    state: State<'_, AppState>,
    session_id: String,
    password: String,
) -> UiResult<SessionView> {
    let slot = state.session(&session_id)?;
    let inner = state.inner.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (session, writable, reason) = open_session(&slot.path, &password)?;
        {
            let mut guard = slot.inner.try_lock().map_err(|_| busy())?;
            *guard = Some(session);
        }
        // writable/reason are fixed at first open; refresh the flag from the
        // freshly opened session without touching the slot layout.
        let _ = (writable, reason);
        slot.view()
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("后台任务失败：{e}")))?
}

#[tauri::command]
fn lock_session(state: State<'_, AppState>, session_id: String) -> UiResult<SessionView> {
    let slot = state.session(&session_id)?;
    slot.lock_now()?;
    slot.view()
}

#[tauri::command]
fn close_session(state: State<'_, AppState>, session_id: String) -> UiResult<()> {
    state.remove_session(&session_id)
}

#[tauri::command]
fn session_view(state: State<'_, AppState>, session_id: String) -> UiResult<SessionView> {
    state.session(&session_id)?.view()
}

#[tauri::command]
fn list_entries(
    state: State<'_, AppState>,
    session_id: String,
    prefix: Option<String>,
    sort: String,
    descending: bool,
) -> UiResult<Vec<EntryView>> {
    let slot = state.session(&session_id)?;
    slot.with_session(|s| entries_from(s, prefix.as_deref(), &sort, descending))
}

#[tauri::command]
fn search_entries(
    state: State<'_, AppState>,
    session_id: String,
    query: String,
    limit: usize,
) -> UiResult<Vec<EntryView>> {
    let slot = state.session(&session_id)?;
    slot.with_session(|s| {
        let list = s.search(&query, limit.clamp(1, 5000))?;
        Ok(list
            .into_iter()
            .map(|e| {
                let name = e
                    .path
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or(&e.path)
                    .to_string();
                EntryView {
                    path: e.path,
                    name,
                    kind: match e.kind {
                        arkps_core::EntryKind::Directory => "directory",
                        arkps_core::EntryKind::File => "file",
                    },
                    size: e.size,
                    blocks: e.blocks,
                }
            })
            .collect())
    })
}

#[tauri::command]
fn archive_statistics(state: State<'_, AppState>, session_id: String) -> UiResult<Value> {
    let slot = state.session(&session_id)?;
    slot.with_session(|s| {
        let st = s.statistics()?;
        Ok(json!({
            "entries": st.entries,
            "files": st.files,
            "directories": st.directories,
            "liveBytes": st.live_bytes,
            "archiveBytes": st.archive_bytes,
            "dataBlocks": st.data_blocks,
            "newestCommit": st.newest_commit,
            "commits": st.commits_in_memory,
        }))
    })
}

#[tauri::command]
fn archive_history(
    state: State<'_, AppState>,
    session_id: String,
    limit: usize,
) -> UiResult<Vec<Value>> {
    let slot = state.session(&session_id)?;
    slot.with_session(|s| {
        let list = s.history(limit.clamp(1, 5000))?;
        Ok(list
            .into_iter()
            .map(|c| {
                json!({
                    "id": c.commit_id,
                    "offset": c.offset,
                    "frameLen": c.frame_len,
                    "entries": c.entries,
                    "indexBytes": c.index_bytes,
                })
            })
            .collect())
    })
}

#[tauri::command]
fn history_entries(
    state: State<'_, AppState>,
    session_id: String,
    commit: u64,
) -> UiResult<Vec<EntryView>> {
    let slot = state.session(&session_id)?;
    slot.with_session(|s| {
        let map = s.entries_at(commit)?;
        Ok(map
            .into_iter()
            .map(|e| {
                let name = e
                    .path
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or(&e.path)
                    .to_string();
                EntryView {
                    path: e.path,
                    name,
                    kind: if e.kind == EntryKind::Directory {
                        "directory"
                    } else {
                        "file"
                    },
                    size: e.size,
                    blocks: 0,
                }
            })
            .collect())
    })
}

// ---------------------------------------------------------------------------
// File dialogs (native, Rust side; no shell plugin)
// ---------------------------------------------------------------------------

#[tauri::command]
async fn pick_archive_file() -> UiResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        Ok(rfd::FileDialog::new()
            .add_filter("ARK-PS 归档", &["arkps"])
            .pick_file()
            .map(|p| p.to_string_lossy().to_string()))
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("对话框失败：{e}")))?
}

#[tauri::command]
async fn pick_save_archive(default_name: String) -> UiResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        Ok(rfd::FileDialog::new()
            .add_filter("ARK-PS 归档", &["arkps"])
            .set_file_name(&default_name)
            .save_file()
            .map(|p| {
                let mut s = p.to_string_lossy().to_string();
                if !s.to_ascii_lowercase().ends_with(".arkps") {
                    s.push_str(".arkps");
                }
                s
            }))
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("对话框失败：{e}")))?
}

#[tauri::command]
async fn pick_input_files() -> UiResult<Vec<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        Ok(rfd::FileDialog::new()
            .pick_files()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect())
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("对话框失败：{e}")))?
}

#[tauri::command]
async fn pick_input_folder() -> UiResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        Ok(rfd::FileDialog::new()
            .pick_folder()
            .map(|p| p.to_string_lossy().to_string()))
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("对话框失败：{e}")))?
}

#[tauri::command]
async fn pick_extract_folder() -> UiResult<Option<String>> {
    pick_input_folder().await
}

#[tauri::command]
async fn pick_replace_file() -> UiResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        Ok(rfd::FileDialog::new()
            .pick_file()
            .map(|p| p.to_string_lossy().to_string()))
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("对话框失败：{e}")))?
}

#[tauri::command]
fn check_disk_space(path: String) -> UiResult<u64> {
    free_space(&PathBuf::from(path)).ok_or_else(|| UiError::new("IO", "无法读取磁盘可用空间。"))
}

/// Header-only KDF cost estimate for the pre-unlock warning. The value is not
/// authenticated; the core re-validates and the process governor enforces the
/// real limit when the password is actually submitted.
#[tauri::command]
fn inspect_kdf_cost(path: String) -> UiResult<Value> {
    let p = PathBuf::from(path);
    let i: KdfCostInfo =
        arkps_core::inspect_kdf_cost(&p).map_err(|e| UiError::new(e.kind.as_str(), e.message))?;
    Ok(json!({
        "formatVersion": i.format_version,
        "activeSlots": i.active_slots,
        "totalMiB": i.total_m_kib as f64 / 1024.0,
        "totalPasses": i.total_t_cost,
        "maxSlotMiB": i.max_slot_m_kib as f64 / 1024.0,
        "maxSlotPasses": i.max_slot_t_cost,
        "estimatedPeakBytes": i.estimated_peak_bytes,
        "expensive": i.expensive,
        "headerAuthenticated": i.header_authenticated,
    }))
}

// ---------------------------------------------------------------------------
// Background jobs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddJobSpec {
    session_id: String,
    inputs: Vec<String>,
    conflict: String,
}

#[tauri::command]
fn start_add_job(
    app: AppHandle,
    state: State<'_, AppState>,
    spec: AddJobSpec,
) -> UiResult<String> {
    let slot = state.session(&spec.session_id)?;
    if !slot.writable {
        return Err(UiError::new("UNSUPPORTED", "该归档以只读方式打开。"));
    }
    let id = job_id(&state.inner);
    let token = CancellationToken::new();
    register_job(&state.inner, &id, token.clone());
    let inner = state.inner.clone();
    let jid = id.clone();
    // The sink exists before the worker thread starts so the very first
    // event (RUNNING) leaves the queue state immediately.
    let sink = ProgressSink::new(app.clone(), jid.clone(), token.clone());
    sink.begin();
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = slot.inner.try_lock().map_err(|_| busy())?;
            let session = guard
                .as_mut()
                .ok_or_else(|| UiError::new("LOCKED", "归档已锁定。"))?;
            let inputs: Vec<PathBuf> = spec.inputs.iter().map(PathBuf::from).collect();
            let conflict = resolve_conflict(&spec.conflict);
            let mut cb = |p: &OperationProgress| sink.emit(p);
            let r = session.add(&inputs, conflict, &token, Some(&mut cb))?;
            Ok::<Value, UiError>(json!({
                "kind": "add",
                "files": r.files,
                "bytes": r.bytes,
                "blocksReused": r.blocks_reused,
                "bytesReused": r.bytes_reused,
                "commit": r.commit,
            }))
        }));
        finish_common(&inner, &sink, &jid, &app, result);
    });
    Ok(id)
}

fn register_job(inner: &Inner, id: &str, token: CancellationToken) {
    if let Ok(mut jobs) = inner.jobs.lock() {
        jobs.insert(
            id.to_string(),
            JobRecord {
                token,
                status: "QUEUED".into(),
                message: String::new(),
            },
        );
    }
}

fn finish_common(
    inner: &Inner,
    sink: &ProgressSink,
    id: &str,
    app: &AppHandle,
    result: std::thread::Result<UiResult<Value>>,
) {
    match result {
        Ok(Ok(value)) => {
            let outcome = JobOutcome {
                // A create job that reaches this branch has a committed,
                // openable archive — say so explicitly.
                archive_created: if sink.is_kind("create") { Some(true) } else { None },
                leftover_path: None,
                guidance: None,
            };
            sink.finish_with(inner, "COMPLETED", "操作完成。", None, Some(value), &outcome);
        }
        Ok(Err(e)) => {
            let cancelled = e.code == "CANCELLED";
            let (status, msg) = if cancelled {
                (
                    "CANCELLED",
                    "已取消；归档未提交，未写入任何内容。".to_string(),
                )
            } else if e.code == "BUSY" {
                ("FAILED", e.message.clone())
            } else if e.code == "DISKFULL" {
                ("FAILED", format!("磁盘空间不足：{}", e.message))
            } else if e.code == "IO" {
                // A create job that provably wrote no commit is a plain
                // failure, not a "re-verify the archive" situation.
                if sink.is_kind("create") && e.archive_created == Some(false) {
                    ("FAILED", format!("创建失败：{}", e.message))
                } else {
                    (
                        "RECOVERY_REQUIRED",
                        format!("写入过程中发生 I/O 错误：{}", e.message),
                    )
                }
            } else {
                ("FAILED", e.message.clone())
            };
            let outcome = JobOutcome {
                archive_created: e.archive_created,
                leftover_path: e.leftover_path.clone(),
                guidance: e.guidance.clone(),
            };
            sink.finish_with(inner, status, &msg, Some(e.code), None, &outcome);
        }
        Err(_) => {
            let outcome = JobOutcome {
                archive_created: None,
                leftover_path: None,
                guidance: Some("后台任务异常终止；请重新打开归档确认状态，或使用独立恢复工具检查。".into()),
            };
            sink.finish_with(
                inner,
                "FAILED",
                "后台任务异常终止；请重新打开归档确认状态。",
                Some("INTERNAL".into()),
                None,
                &outcome,
            );
        }
    }
    let _ = app;
    let _ = id;
}

#[tauri::command]
fn cancel_job(app: AppHandle, state: State<'_, AppState>, job_id: String) -> UiResult<String> {
    let (token, status) = {
        let jobs = state
            .inner
            .jobs
            .lock()
            .map_err(|_| UiError::new("INTERNAL", "任务表不可用"))?;
        let job = jobs
            .get(&job_id)
            .ok_or_else(|| UiError::new("NOTFOUND", "任务不存在。"))?;
        (job.token.clone(), job.status.clone())
    };
    if matches!(
        status.as_str(),
        "COMPLETED" | "CANCELLED" | "FAILED" | "RECOVERY_REQUIRED"
    ) {
        return Ok(format!("任务已结束（{status}），无法取消。"));
    }
    token.cancel();
    if let Ok(mut jobs) = state.inner.jobs.lock() {
        if let Some(j) = jobs.get_mut(&job_id) {
            j.status = "CANCEL_REQUESTED".into();
        }
    }
    let _ = app.emit(
        "job-event",
        JobEvent {
            job_id,
            kind: String::new(),
            status: "CANCEL_REQUESTED".into(),
            phase: String::new(),
            files_done: 0,
            files_total: 0,
            bytes_done: 0,
            bytes_total: None,
            speed_bytes_per_sec: 0.0,
            average_bytes_per_sec: 0.0,
            elapsed_ms: 0,
            phase_elapsed_ms: 0,
            eta_seconds: None,
            eta_scope: None,
            eta_confidence: None,
            current_file: None,
            current_file_bytes: 0,
            current_file_size: 0,
            blocks_done: 0,
            blocks_total: 0,
            written_bytes: 0,
            phase_ms: Vec::new(),
            queue_ms: 0,
            message: "已请求取消；正在当前文件/数据块的边界安全停止。".into(),
            error_code: None,
            result: None,
            archive_created: None,
            leftover_path: None,
            guidance: None,
        },
    );
    Ok("已请求取消。提交记录一旦写入，操作将完成而不是报告为已取消。".into())
}

// ---------------------------------------------------------------------------
// Preferences and Windows integration
// ---------------------------------------------------------------------------

#[tauri::command]
fn get_preferences(app: AppHandle, state: State<'_, AppState>) -> UiResult<Preferences> {
    let mut slot = state
        .inner
        .prefs
        .lock()
        .map_err(|_| UiError::new("INTERNAL", "设置不可用"))?;
    if slot.is_none() {
        *slot = Some(load_prefs(&app));
    }
    Ok(slot.clone().unwrap_or_default())
}

#[tauri::command]
fn set_preferences(
    app: AppHandle,
    state: State<'_, AppState>,
    remember_recent: bool,
    idle_lock_minutes: u64,
) -> UiResult<Preferences> {
    let mut prefs = load_prefs(&app);
    prefs.remember_recent = remember_recent;
    prefs.idle_lock_minutes = idle_lock_minutes.min(240);
    if !remember_recent {
        prefs.recent.clear();
    }
    save_prefs(&app, &prefs)?;
    if let Ok(mut slot) = state.inner.prefs.lock() {
        *slot = Some(prefs.clone());
    }
    Ok(prefs)
}

#[tauri::command]
fn clear_recent(app: AppHandle, state: State<'_, AppState>) -> UiResult<Preferences> {
    let mut prefs = load_prefs(&app);
    prefs.recent.clear();
    save_prefs(&app, &prefs)?;
    if let Ok(mut slot) = state.inner.prefs.lock() {
        *slot = Some(prefs.clone());
    }
    Ok(prefs)
}

fn remember_recent(app: &AppHandle, path: &str) {
    let mut prefs = load_prefs(app);
    if !prefs.remember_recent {
        return;
    }
    prefs.recent.retain(|p| !p.eq_ignore_ascii_case(path));
    prefs.recent.insert(0, path.to_string());
    prefs.recent.truncate(12);
    let _ = save_prefs(app, &prefs);
}

#[tauri::command]
fn take_startup_archive(state: State<'_, AppState>) -> Option<String> {
    state.inner.startup_archive.lock().ok()?.take()
}

#[tauri::command]
fn app_version() -> Value {
    json!({
        "name": "ARK-PS",
        "version": env!("CARGO_PKG_VERSION"),
        "channel": "Personal Candidate",
        "format": 4
    })
}

#[cfg(windows)]
mod assoc {
    use super::UiResult;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    const PROGID: &str = "ARKPS.Archive";

    pub fn status() -> bool {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(r"Software\Classes\.arkps", KEY_READ)
            .ok()
            .and_then(|k| k.get_value::<String, _>("").ok())
            .map(|v| v == PROGID)
            .unwrap_or(false)
    }

    pub fn set(enable: bool) -> UiResult<bool> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if enable {
            let exe = std::env::current_exe()
                .map_err(|e| super::UiError::new("IO", format!("无法定位程序：{e}")))?;
            let (classes, _) = hkcu
                .create_subkey(r"Software\Classes\.arkps")
                .map_err(|e| super::UiError::new("IO", format!("写入注册表失败：{e}")))?;
            classes
                .set_value("", &PROGID)
                .map_err(|e| super::UiError::new("IO", format!("写入注册表失败：{e}")))?;
            let (prog, _) = hkcu
                .create_subkey(format!(r"Software\Classes\{PROGID}"))
                .map_err(|e| super::UiError::new("IO", format!("写入注册表失败：{e}")))?;
            prog.set_value("", &"ARK-PS 加密归档")
                .map_err(|e| super::UiError::new("IO", format!("写入注册表失败：{e}")))?;
            let (cmd, _) = hkcu
                .create_subkey(format!(r"Software\Classes\{PROGID}\shell\open\command"))
                .map_err(|e| super::UiError::new("IO", format!("写入注册表失败：{e}")))?;
            cmd.set_value("", &format!("\"{}\" \"%1\"", exe.display()))
                .map_err(|e| super::UiError::new("IO", format!("写入注册表失败：{e}")))?;
            let (icon, _) = hkcu
                .create_subkey(format!(r"Software\Classes\{PROGID}\DefaultIcon"))
                .map_err(|e| super::UiError::new("IO", format!("写入注册表失败：{e}")))?;
            icon.set_value("", &format!("{},0", exe.display()))
                .map_err(|e| super::UiError::new("IO", format!("写入注册表失败：{e}")))?;
        } else {
            let _ = hkcu.delete_subkey_all(r"Software\Classes\.arkps");
            let _ = hkcu.delete_subkey_all(format!(r"Software\Classes\{PROGID}"));
        }
        Ok(status())
    }

    pub fn _touch_flags() {
        let _ = (KEY_READ, KEY_WRITE);
    }
}

#[tauri::command]
fn file_association_status() -> bool {
    #[cfg(windows)]
    {
        assoc::status()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[tauri::command]
fn set_file_association(enable: bool) -> UiResult<bool> {
    #[cfg(windows)]
    {
        assoc::set(enable)
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        Err(UiError::new("UNSUPPORTED", "仅支持 Windows。"))
    }
}

// ---------------------------------------------------------------------------
// Disk space
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn free_space(path: &Path) -> Option<u64> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

#[cfg(not(windows))]
fn free_space(_path: &Path) -> Option<u64> {
    None
}

// ---------------------------------------------------------------------------
// WebView2 memory target
// ---------------------------------------------------------------------------

/// Best-effort WebView2 memory target. `low` lets the engine drop caches while
/// the app is idle (no archive open); `normal` restores full rendering before
/// the user opens or unlocks an archive. This is an official WebView2 API and
/// does not alter the security model.
#[tauri::command]
fn set_webview_memory_target(window: tauri::WebviewWindow, low: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
        };
        use windows::core::Interface;
        let level = if low {
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
        } else {
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
        };
        window
            .with_webview(move |platform| {
                // SAFETY: called on the UI thread with a live controller; the
                // interface is checked by `cast` and errors are ignored because
                // this is a best-effort memory hint.
                unsafe {
                    if let Ok(core) = platform.controller().CoreWebView2() {
                        if let Ok(v19) = core.cast::<ICoreWebView2_19>() {
                            let _ = v19.SetMemoryUsageTargetLevel(level);
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
    }
    #[cfg(not(windows))]
    {
        let _ = (window, low);
    }
    Ok(())
}

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() {
    let startup = std::env::args()
        .skip(1)
        .find(|a| a.to_ascii_lowercase().ends_with(".arkps"))
        .filter(|a| Path::new(a).is_file());

    tauri::Builder::default()
        .manage(AppState {
            inner: Arc::new(Inner::default()),
        })
        .setup(move |app| {
            if let Some(path) = startup.clone() {
                if let Some(state) = app.try_state::<AppState>() {
                    if let Ok(mut slot) = state.inner.startup_archive.lock() {
                        *slot = Some(path);
                    }
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            open_archive,
            create_archive,
            unlock_session,
            lock_session,
            close_session,
            session_view,
            list_entries,
            search_entries,
            archive_statistics,
            archive_history,
            history_entries,
            pick_archive_file,
            pick_save_archive,
            pick_input_files,
            pick_input_folder,
            pick_extract_folder,
            pick_replace_file,
            check_disk_space,
            inspect_kdf_cost,
            start_add_job,
            start_create_job,
            cancel_job,
            get_preferences,
            set_preferences,
            clear_recent,
            take_startup_archive,
            app_version,
            file_association_status,
            set_file_association,
            start_delete_job,
            start_extract_job,
            start_extract_history_job,
            start_replace_job,
            start_rename_job,
            start_move_job,
            start_copy_job,
            start_mkdir_job,
            start_restore_job,
            start_verify_job,
            start_compact_job,
            start_change_password_job,
            start_rotate_dek_job,
            start_migrate_job,
            idle_lock_all,
            set_webview_memory_target,
            start_drag_out,
        ])
        .run(tauri::generate_context!())
        .expect("ARK-PS desktop failed to start");
}

// Placeholder job commands are implemented below; kept separate so the
// generic runner stays readable.
include!("jobs.rs");
mod dragout;

/// Extract the selected entries to a private temp folder, then start a native
/// Explorer drag on a dedicated OLE thread. Returns as soon as the extraction
/// is complete; the drag continues independently.
#[tauri::command]
async fn start_drag_out(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    session_id: String,
    paths: Vec<String>,
) -> UiResult<()> {
    let slot = state.session(&session_id)?;
    let prepared = tauri::async_runtime::spawn_blocking(move || {
        slot.with_session(|s| dragout::prepare_drag(s, &paths))
    })
    .await
    .map_err(|e| UiError::new("INTERNAL", format!("拖出任务异常: {e}")))??;
    window
        .run_on_main_thread(move || dragout::start_drag_on_main(prepared.0, prepared.1))
        .map_err(|e| UiError::new("INTERNAL", format!("无法启动拖出: {e}")))?;
    Ok(())
}

// `TryLockError` is referenced to keep the import meaningful on all targets.
#[allow(dead_code)]
fn _unused(_e: TryLockError<()>) {}
