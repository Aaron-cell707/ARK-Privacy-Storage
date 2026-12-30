//! Stable core API for GUI / automation.
//!
//! The GUI must never parse CLI text. Everything it needs is exported here:
//! typed errors with stable codes, explicit session state, progress reporting
//! and cooperative cancellation.
//!
//! Cancellation contract:
//! * `CancelledBeforeCommit` means the operation stopped before the COMMIT
//!   record was written. Any uncommitted tail is truncated by the next write.
//! * Once COMMIT is durable the operation is not cancellable; callers get
//!   `Completed` with the commit id. There is deliberately no way to report a
//!   committed operation as "cancelled".

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::archive::{Archive, CommitInfo, RecoveryInfo};
use crate::compact::{self, CompactOptions, CompactReport};
use crate::error::{CoreError, ErrorKind, Result};
use crate::keylife::{
    self, ChangePasswordOptions, ChangePasswordReport, RotateDekOptions, RotateDekReport,
};
use crate::reader::{
    ArchiveStatistics, EntryInfo, EntrySort, ExtractOptions, ExtractReport, InspectReport,
    VerifyReport,
};
use crate::writer::{
    self, AddOptions, AddReport, ConflictPolicy, CreateOptions, Progress, ProgressFn,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Usage,
    Auth,
    Structure,
    NoCommit,
    Io,
    Busy,
    NotFound,
    Unsupported,
    Conflict,
    Cancelled,
    KeySlotsFull,
    DiskFull,
}

impl ErrorCode {
    pub fn from_kind(k: ErrorKind) -> Self {
        match k {
            ErrorKind::Usage => ErrorCode::Usage,
            ErrorKind::Auth => ErrorCode::Auth,
            ErrorKind::Struct => ErrorCode::Structure,
            ErrorKind::NoCommit => ErrorCode::NoCommit,
            ErrorKind::Io => ErrorCode::Io,
            ErrorKind::Busy => ErrorCode::Busy,
            ErrorKind::NotFound => ErrorCode::NotFound,
            ErrorKind::Unsupported => ErrorCode::Unsupported,
            ErrorKind::Conflict => ErrorCode::Conflict,
            ErrorKind::Cancelled => ErrorCode::Cancelled,
            ErrorKind::KeySlotsFull => ErrorCode::KeySlotsFull,
            ErrorKind::DiskFull => ErrorCode::DiskFull,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Usage => "USAGE",
            ErrorCode::Auth => "AUTH",
            ErrorCode::Structure => "STRUCT",
            ErrorCode::NoCommit => "NOCOMMIT",
            ErrorCode::Io => "IO",
            ErrorCode::Busy => "BUSY",
            ErrorCode::NotFound => "NOTFOUND",
            ErrorCode::Unsupported => "UNSUPPORTED",
            ErrorCode::Conflict => "CONFLICT",
            ErrorCode::Cancelled => "CANCELLED",
            ErrorCode::KeySlotsFull => "KEYSLOTSFULL",
            ErrorCode::DiskFull => "DISKFULL",
        }
    }
    pub fn exit_code(self) -> i32 {
        match self {
            ErrorCode::Usage => 1,
            ErrorCode::Auth => 2,
            ErrorCode::Structure => 3,
            ErrorCode::NoCommit => 4,
            ErrorCode::Io => 5,
            ErrorCode::Busy => 6,
            ErrorCode::NotFound => 7,
            ErrorCode::Unsupported => 8,
            ErrorCode::Conflict => 9,
            ErrorCode::Cancelled => 10,
            ErrorCode::KeySlotsFull => 11,
            ErrorCode::DiskFull => 12,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    /// True when the failure is an authentication failure and the cause may be
    /// either a wrong password or a damaged slot; never claim tampering.
    pub ambiguous_password: bool,
    /// `Some(false)`: the target definitely holds no valid archive.
    /// `Some(true)`: a committed archive exists. `None`: unknown.
    pub archive_created: Option<bool>,
    /// File the user must inspect because it was kept on purpose.
    pub leftover_path: Option<String>,
    /// One-line next step shown by the GUI.
    pub guidance: Option<String>,
}

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        ApiError {
            code: ErrorCode::from_kind(e.kind),
            message: e.message,
            ambiguous_password: e.ambiguous_password,
            archive_created: e.archive_created,
            leftover_path: e.leftover_path,
            guidance: e.guidance,
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for ApiError {}

pub type ApiResult<T> = std::result::Result<T, ApiError>;

fn map<T>(r: Result<T>) -> ApiResult<T> {
    r.map_err(ApiError::from)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub blocks: usize,
}

impl From<EntryInfo> for ArchiveEntry {
    fn from(e: EntryInfo) -> Self {
        ArchiveEntry {
            path: e.path,
            kind: if e.is_dir {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            size: e.size,
            blocks: e.blocks,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ArchiveMetadata {
    pub archive_id: String,
    pub format_version: u16,
    pub suite: u16,
    pub block_size: u32,
    pub shuffle_window: u32,
    pub checkpoint_interval: u32,
    pub file_bytes: u64,
    pub entries: usize,
    pub live_bytes: u64,
    pub commits_in_memory: usize,
    pub newest_commit: u64,
    pub newest_offset: u64,
    pub checkpoint_used: bool,
    pub recovery: Option<RecoveryInfo>,
    pub active_key_slots: usize,
    pub key_slot_capacity: usize,
    pub active_slot: usize,
}

#[derive(Debug, Clone, Default)]
pub struct OperationProgress {
    pub phase: String,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_done: u64,
    pub bytes_total: Option<u64>,
    pub current_file: Option<String>,
    pub current_file_bytes: u64,
    pub current_file_size: u64,
    pub blocks_done: u64,
    pub blocks_total: u64,
    /// Bytes appended to the archive so far (output side).
    pub written_bytes: u64,
}

impl OperationProgress {
    fn from_core(p: Progress) -> Self {
        OperationProgress {
            phase: p.phase.to_string(),
            files_done: p.files_done,
            files_total: p.files_total,
            bytes_done: p.bytes_done,
            bytes_total: (p.bytes_total > 0).then_some(p.bytes_total),
            current_file: if p.current_file.is_empty() {
                None
            } else {
                Some(p.current_file)
            },
            current_file_bytes: p.current_file_bytes,
            current_file_size: p.current_file_size,
            blocks_done: p.blocks_done,
            blocks_total: p.blocks_total,
            written_bytes: p.written_bytes,
        }
    }
}

pub type ProgressCallback<'a> = &'a mut dyn FnMut(&OperationProgress);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationOutcome {
    Completed,
    CancelledBeforeCommit,
}

#[derive(Debug, Clone)]
pub struct OperationResult {
    pub outcome: OperationOutcome,
    pub commit: Option<u64>,
    pub files: usize,
    pub bytes: u64,
    pub blocks_reused: usize,
    pub bytes_reused: u64,
    pub message: String,
}

impl OperationResult {
    fn done(commit: u64, report: &AddReport) -> Self {
        OperationResult {
            outcome: OperationOutcome::Completed,
            commit: Some(commit),
            files: report.entries,
            bytes: report.data_bytes,
            blocks_reused: report.blocks_reused,
            bytes_reused: report.bytes_reused,
            message: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    flag: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Relaxed);
    }
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
    pub fn handle(&self) -> Arc<AtomicBool> {
        self.flag.clone()
    }
    fn check(&self) -> ApiResult<()> {
        if self.is_cancelled() {
            Err(ApiError {
                code: ErrorCode::Cancelled,
                message: "cancelled before commit".into(),
                ambiguous_password: false,
            archive_created: None,
            leftover_path: None,
            guidance: None,
            })
        } else {
            Ok(())
        }
    }
}

/// Lightweight handle. It does not hold a file lock; a lock is held by an
/// `ArchiveSession` for as long as it stays open.
#[derive(Debug, Clone)]
pub struct ArchiveHandle {
    pub path: PathBuf,
}

impl ArchiveHandle {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        ArchiveHandle { path: path.into() }
    }
    pub fn exists(&self) -> bool {
        self.path.is_file()
    }
    pub fn open(&self, password: &[u8]) -> ApiResult<ArchiveSession> {
        ArchiveSession::open(&self.path, password)
    }
    pub fn open_for_write(&self, password: &[u8]) -> ApiResult<ArchiveSession> {
        ArchiveSession::open_for_write(&self.path, password)
    }
    pub fn create(
        &self,
        password: &[u8],
        opts: &CreateOptions,
        inputs: &[PathBuf],
    ) -> ApiResult<ArchiveSession> {
        create_session(&self.path, password, opts, inputs)
    }

    /// Same as [`ArchiveHandle::create`] but with a progress callback.
    pub fn create_with_progress(
        &self,
        password: &[u8],
        opts: &CreateOptions,
        inputs: &[PathBuf],
        progress: Option<ProgressCallback<'_>>,
    ) -> ApiResult<ArchiveSession> {
        create_session_with_progress(&self.path, password, opts, inputs, progress)
    }
}

pub fn create_session(
    path: &Path,
    password: &[u8],
    opts: &CreateOptions,
    inputs: &[PathBuf],
) -> ApiResult<ArchiveSession> {
    let archive = map(writer::create_archive(path, password, opts, inputs))?;
    Ok(ArchiveSession {
        path: path.to_path_buf(),
        password: Zeroizing::new(password.to_vec()),
        archive: Some(archive),
        writable: true,
    })
}

/// Create an archive while reporting real progress. The callback receives the
/// phases `kdf`, `init`, `scan`, `write:data`, `write:index`, `write:commit`
/// and `write:done`.
pub fn create_session_with_progress(
    path: &Path,
    password: &[u8],
    opts: &CreateOptions,
    inputs: &[PathBuf],
    progress: Option<ProgressCallback<'_>>,
) -> ApiResult<ArchiveSession> {
    let mut cb = progress;
    let want = cb.is_some();
    let mut adapter = |p: Progress| {
        if let Some(cb) = cb.as_deref_mut() {
            let phase = p.phase;
            let mut mapped = OperationProgress::from_core(p);
            mapped.phase = if phase == "data" || phase == "index" || phase == "commit" || phase == "done" {
                format!("write:{phase}")
            } else {
                phase.to_string()
            };
            cb(&mapped);
        }
    };
    let archive = map(writer::create_archive_with_progress(
        path,
        password,
        opts,
        inputs,
        if want { Some(&mut adapter) } else { None },
    ))?;
    Ok(ArchiveSession {
        path: path.to_path_buf(),
        password: Zeroizing::new(password.to_vec()),
        archive: Some(archive),
        writable: true,
    })
}

pub struct ArchiveSession {
    path: PathBuf,
    password: Zeroizing<Vec<u8>>,
    archive: Option<Archive>,
    /// Whether a lock/unlock cycle must reopen the archive for writing.
    writable: bool,
}

impl ArchiveSession {
    pub fn open(path: &Path, password: &[u8]) -> ApiResult<Self> {
        let archive = map(Archive::open(path, password))?;
        Ok(Self {
            path: path.to_path_buf(),
            password: Zeroizing::new(password.to_vec()),
            archive: Some(archive),
            writable: false,
        })
    }

    pub fn open_for_write(path: &Path, password: &[u8]) -> ApiResult<Self> {
        let archive = map(Archive::open_for_write(path, password))?;
        Ok(Self {
            path: path.to_path_buf(),
            password: Zeroizing::new(password.to_vec()),
            archive: Some(archive),
            writable: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Paths that were skipped because they are the archive file being written
    /// (or its own temporary output). Empty for a normal open.
    pub fn self_excluded(&self) -> Vec<String> {
        self.archive
            .as_ref()
            .map(|a| a.self_excluded.clone())
            .unwrap_or_default()
    }

    pub fn is_locked(&self) -> bool {
        self.archive.is_none()
    }

    /// Whether the current session can modify the archive.
    pub fn is_writable(&self) -> bool {
        self.archive.as_ref().is_some_and(|a| a.is_writable())
    }

    /// True when the authenticated key-table state is ahead of the newest
    /// commit (an interrupted password change that is still usable). The next
    /// committing write repairs it.
    pub fn key_state_pending(&self) -> bool {
        self.archive.as_ref().is_some_and(|a| a.key_state_pending)
    }

    /// Which of the two v4 key tables unlocked this session (0 or 1).
    pub fn key_table_index(&self) -> Option<usize> {
        self.archive.as_ref().map(|a| a.table_index)
    }

    /// Drop the file handle and release the lock. The password stays in
    /// zeroizing memory so `unlock` does not need the user to retype it.
    pub fn lock(&mut self) {
        self.archive = None;
    }

    pub fn unlock(&mut self) -> ApiResult<()> {
        if self.archive.is_none() {
            let archive = if self.writable {
                Archive::open_for_write(&self.path, &self.password)
            } else {
                Archive::open(&self.path, &self.password)
            };
            self.archive = Some(map(archive)?);
        }
        Ok(())
    }

    pub fn refresh(&mut self) -> ApiResult<()> {
        self.with(|a| a.refresh())
    }

    fn with<T>(&mut self, f: impl FnOnce(&mut Archive) -> Result<T>) -> ApiResult<T> {
        let a = self.archive.as_mut().ok_or(ApiError {
            code: ErrorCode::Usage,
            message: "archive session is locked".into(),
            ambiguous_password: false,
        archive_created: None,
        leftover_path: None,
        guidance: None,
        })?;
        map(f(a))
    }

    fn writable(&mut self) -> ApiResult<&mut Archive> {
        let a = self.archive.as_mut().ok_or(ApiError {
            code: ErrorCode::Usage,
            message: "archive session is locked".into(),
            ambiguous_password: false,
        archive_created: None,
        leftover_path: None,
        guidance: None,
        })?;
        if !a.is_writable() {
            return Err(ApiError {
                code: ErrorCode::Usage,
                message: "archive session is read-only; open_for_write is required".into(),
                ambiguous_password: false,
            archive_created: None,
            leftover_path: None,
            guidance: None,
            });
        }
        Ok(a)
    }

    pub fn list(
        &mut self,
        prefix: Option<&str>,
        sort: EntrySort,
        descending: bool,
    ) -> ApiResult<Vec<ArchiveEntry>> {
        self.with(|a| {
            Ok(a.entry_infos(prefix, sort, descending)
                .into_iter()
                .map(ArchiveEntry::from)
                .collect())
        })
    }

    pub fn search(&mut self, query: &str, limit: usize) -> ApiResult<Vec<ArchiveEntry>> {
        self.with(|a| {
            Ok(a.search_entries(query, limit)
                .into_iter()
                .map(ArchiveEntry::from)
                .collect())
        })
    }

    pub fn statistics(&mut self) -> ApiResult<ArchiveStatistics> {
        self.with(|a| Ok(a.statistics()))
    }

    pub fn metadata(&mut self) -> ApiResult<ArchiveMetadata> {
        self.with(|a| {
            let i = a.inspect()?;
            Ok(ArchiveMetadata {
                archive_id: i.archive_id,
                format_version: i.format_version,
                suite: i.suite,
                block_size: i.block_size,
                shuffle_window: i.shuffle_window,
                checkpoint_interval: i.checkpoint_interval,
                file_bytes: i.file_bytes,
                entries: i.entries,
                live_bytes: i.live_bytes,
                commits_in_memory: i.commits_in_memory,
                newest_commit: i.newest_commit_id,
                newest_offset: i.newest_offset,
                checkpoint_used: i.checkpoint_used,
                recovery: i.recovery,
                active_key_slots: i.key_slots,
                key_slot_capacity: arkps_format::SLOT_COUNT,
                active_slot: i.active_slot as usize,
            })
        })
    }

    pub fn inspect(&mut self) -> ApiResult<InspectReport> {
        self.with(|a| a.inspect())
    }

    pub fn verify(&mut self, full: bool) -> ApiResult<VerifyReport> {
        self.with(|a| a.verify(full))
    }

    /// Verify while reporting real block/byte progress (phase `verify`).
    pub fn verify_with_progress(
        &mut self,
        full: bool,
        progress: Option<ProgressCallback<'_>>,
    ) -> ApiResult<VerifyReport> {
        let a = self.archive.as_mut().ok_or(ApiError {
            code: ErrorCode::Usage,
            message: "archive session is locked".into(),
            ambiguous_password: false,
            archive_created: None,
            leftover_path: None,
            guidance: None,
        })?;
        let mut cb = progress;
        let want = cb.is_some();
        let mut adapter = |p: Progress| {
            if let Some(cb) = cb.as_deref_mut() {
                cb(&OperationProgress::from_core(p));
            }
        };
        map(a.verify_with_progress(full, if want { Some(&mut adapter) } else { None }))
    }

    pub fn history(&mut self, limit: usize) -> ApiResult<Vec<CommitInfo>> {
        self.with(|a| a.history(limit))
    }

    /// Entries as they existed at `commit`, for the history browser. This is a
    /// read-only replay; it never mutates the archive.
    pub fn entries_at(&mut self, commit: u64) -> ApiResult<Vec<ArchiveEntry>> {
        self.with(|a| {
            let state = a.state_at(commit)?;
            let mut out: Vec<ArchiveEntry> = state
                .iter()
                .filter(|(_, e)| e.is_live())
                .map(|(p, e)| {
                    ArchiveEntry::from(EntryInfo {
                        path: p.clone(),
                        kind: e.kind,
                        is_dir: e.kind == arkps_format::KIND_DIR,
                        size: e.size,
                        blocks: e.blocks.len(),
                    })
                })
                .collect();
            out.sort_by(|x, y| x.path.cmp(&y.path));
            Ok(out)
        })
    }

    pub fn add(
        &mut self,
        inputs: &[PathBuf],
        conflict: ConflictPolicy,
        cancel: &CancellationToken,
        progress: Option<ProgressCallback<'_>>,
    ) -> ApiResult<OperationResult> {
        cancel.check()?;
        let a = self.writable()?;
        let mut opts = AddOptions::new(3);
        opts.conflict = conflict;
        opts.cancel = Some(cancel.handle());
        let mut cb = progress;
        let want = cb.is_some();
        let mut adapter = |p: Progress| {
            if let Some(cb) = cb.as_deref_mut() {
                let phase = p.phase;
                let mut mapped = OperationProgress::from_core(p);
                mapped.phase = format!("write:{phase}");
                cb(&mapped);
            }
        };
        let pf: Option<ProgressFn<'_>> = if want {
            Some(&mut adapter)
        } else {
            None
        };
        let r = map(a.add_paths(inputs, &opts, pf, None))?;
        Ok(OperationResult::done(r.commit_id, &r))
    }

    pub fn delete(&mut self, paths: &[String], cancel: &CancellationToken) -> ApiResult<OperationResult> {
        cancel.check()?;
        let a = self.writable()?;
        let r = map(a.delete_paths(paths))?;
        Ok(OperationResult::done(r.commit_id, &r))
    }

    pub fn rename(&mut self, from: &str, to: &str) -> ApiResult<OperationResult> {
        let a = self.writable()?;
        let r = map(a.rename_path(from, to))?;
        Ok(OperationResult::done(r.commit_id, &r))
    }

    pub fn copy(&mut self, pairs: &[(String, String)]) -> ApiResult<OperationResult> {
        let a = self.writable()?;
        let r = map(a.copy_paths(pairs))?;
        Ok(OperationResult::done(r.commit_id, &r))
    }

    pub fn mkdir(&mut self, path: &str) -> ApiResult<OperationResult> {
        let a = self.writable()?;
        let r = map(a.mkdir_path(path))?;
        Ok(OperationResult::done(r.commit_id, &r))
    }

    pub fn replace(
        &mut self,
        pairs: &[(String, PathBuf)],
        cancel: &CancellationToken,
    ) -> ApiResult<OperationResult> {
        self.replace_with_progress(pairs, cancel, None)
    }

    /// Replace archive entries with local files, reporting real byte progress.
    pub fn replace_with_progress(
        &mut self,
        pairs: &[(String, PathBuf)],
        cancel: &CancellationToken,
        progress: Option<ProgressCallback<'_>>,
    ) -> ApiResult<OperationResult> {
        cancel.check()?;
        let a = self.writable()?;
        let mut opts = AddOptions::new(3);
        opts.conflict = ConflictPolicy::Replace;
        opts.cancel = Some(cancel.handle());
        let mut cb = progress;
        let want = cb.is_some();
        let mut adapter = |p: Progress| {
            if let Some(cb) = cb.as_deref_mut() {
                let phase = p.phase;
                let mut mapped = OperationProgress::from_core(p);
                mapped.phase = format!("write:{phase}");
                cb(&mapped);
            }
        };
        let r = map(a.replace_paths(pairs, &opts, if want { Some(&mut adapter) } else { None }))?;
        Ok(OperationResult::done(r.commit_id, &r))
    }

    pub fn restore(
        &mut self,
        paths: &[String],
        commit: u64,
        cancel: &CancellationToken,
    ) -> ApiResult<OperationResult> {
        cancel.check()?;
        let a = self.writable()?;
        let r = map(a.restore_paths(paths, commit))?;
        Ok(OperationResult::done(r.commit_id, &r))
    }

    pub fn extract(
        &mut self,
        output: &Path,
        paths: &[String],
        cancel: &CancellationToken,
        progress: Option<ProgressCallback<'_>>,
    ) -> ApiResult<ExtractReport> {
        cancel.check()?;
        let a = self.archive.as_mut().ok_or(ApiError {
            code: ErrorCode::Usage,
            message: "archive session is locked".into(),
            ambiguous_password: false,
        archive_created: None,
        leftover_path: None,
        guidance: None,
        })?;
        let opts = ExtractOptions {
            output: output.to_path_buf(),
            include: None,
            paths: paths.to_vec(),
            progress: progress.is_some(),
            cancel: Some(cancel.handle()),
        };
        let mut cb = progress;
        let want = cb.is_some();
        let mut adapter = |p: Progress| {
            if let Some(cb) = cb.as_deref_mut() {
                let phase = p.phase;
                let mut mapped = OperationProgress::from_core(p);
                mapped.phase = format!("extract:{phase}");
                cb(&mapped);
            }
        };
        map(a.extract(&opts, if want { Some(&mut adapter) } else { None }))
    }

    /// Extract from a historical commit. Read-only: the archive is not
    /// modified; the block data is authenticated exactly like a normal extract.
    pub fn extract_at(
        &mut self,
        output: &Path,
        paths: &[String],
        commit: u64,
        cancel: &CancellationToken,
        progress: Option<ProgressCallback<'_>>,
    ) -> ApiResult<ExtractReport> {
        cancel.check()?;
        let a = self.archive.as_mut().ok_or(ApiError {
            code: ErrorCode::Usage,
            message: "archive session is locked".into(),
            ambiguous_password: false,
        archive_created: None,
        leftover_path: None,
        guidance: None,
        })?;
        let opts = ExtractOptions {
            output: output.to_path_buf(),
            include: None,
            paths: paths.to_vec(),
            progress: progress.is_some(),
            cancel: Some(cancel.handle()),
        };
        let mut cb = progress;
        let want = cb.is_some();
        let mut adapter = |p: Progress| {
            if let Some(cb) = cb.as_deref_mut() {
                let phase = p.phase;
                let mut mapped = OperationProgress::from_core(p);
                mapped.phase = format!("history-extract:{phase}");
                cb(&mapped);
            }
        };
        map(a.extract_at(
            commit,
            &opts,
            if want { Some(&mut adapter) } else { None },
        ))
    }

    /// Compaction rewrites the whole archive. The session is locked for the
    /// duration because compact() takes the exclusive file lock itself.
    pub fn compact(&mut self, opts: &CompactOptions) -> ApiResult<CompactReport> {
        self.compact_with_progress(opts, None)
    }

    /// Compaction with phase progress (`compact:rebuild`, `compact:verify`,
    /// `compact:publish`).
    pub fn compact_with_progress(
        &mut self,
        opts: &CompactOptions,
        progress: Option<ProgressCallback<'_>>,
    ) -> ApiResult<CompactReport> {
        self.lock();
        let mut cb = progress;
        let want = cb.is_some();
        let mut adapter = |phase: &str, done: u64, total: u64| {
            if let Some(cb) = cb.as_deref_mut() {
                cb(&OperationProgress {
                    phase: phase.to_string(),
                    bytes_done: done,
                    bytes_total: (total > 0).then_some(total),
                    ..Default::default()
                });
            }
        };
        let r = map(compact::compact_with_progress(
            &self.path,
            &self.password,
            opts,
            if want { Some(&mut adapter) } else { None },
        ));
        self.unlock()?;
        r
    }

    /// Change the password (key slot change only; the DEK is not rotated).
    /// The session is reopened with the new password afterwards.
    pub fn change_password(
        &mut self,
        new_password: &[u8],
        opts: &ChangePasswordOptions,
    ) -> ApiResult<ChangePasswordReport> {
        let mut a = self.archive.take().ok_or(ApiError {
            code: ErrorCode::Usage,
            message: "archive session is locked".into(),
            ambiguous_password: false,
        archive_created: None,
        leftover_path: None,
        guidance: None,
        })?;
        let r = keylife::change_password(&mut a, &self.password, new_password, opts);
        self.archive = Some(a);
        let r = map(r)?;
        self.password = Zeroizing::new(new_password.to_vec());
        Ok(r)
    }

    /// Re-encrypt the live archive under a fresh random DEK and archive id.
    /// The session is locked while the rebuild runs; on success it is reopened
    /// with the new password. On failure the old password remains valid and the
    /// original file is expected to be untouched.
    pub fn rotate_dek(
        &mut self,
        new_password: &[u8],
        opts: &RotateDekOptions,
        cancel: &CancellationToken,
        progress: Option<ProgressCallback<'_>>,
    ) -> ApiResult<RotateDekReport> {
        let total: u64 = self
            .archive
            .as_ref()
            .map(|a| a.entries.values().filter(|e| e.is_live()).map(|e| e.size).sum())
            .unwrap_or(0);
        self.lock();
        let want = progress.is_some();
        let mut cb = progress;
        let mut adapter = |done: u64| {
            if let Some(cb) = cb.as_deref_mut() {
                cb(&OperationProgress {
                    phase: "rotate:reencrypt".into(),
                    files_done: 0,
                    files_total: 0,
                    bytes_done: done,
                    bytes_total: (total > 0).then_some(total),
                    ..Default::default()
                });
            }
        };
        let r = map(keylife::rotate_dek_with(
            &self.path,
            &self.password,
            new_password,
            opts,
            Some(cancel),
            if want { Some(&mut adapter) } else { None },
        ));
        if r.is_ok() {
            self.password = Zeroizing::new(new_password.to_vec());
        }
        let _ = self.unlock();
        r
    }

    /// v2 -> v3 migration into `output`.
    pub fn migrate(
        &mut self,
        output: &Path,
        opts: &keylife::MigrateOptions,
    ) -> ApiResult<keylife::MigrateReport> {
        self.lock();
        let r = map(keylife::migrate(&self.path, &self.password, output, opts));
        if let Err(e) = self.unlock() {
            if opts.replace_original {
                // The original path now holds v3; an old-password reopen failure
                // is a real problem, surface the migration error if any.
                return r.map_err(|_| e);
            }
        }
        r
    }
}
