//! Archive creation, incremental append, logical delete and rename.
//!
//! Transaction order (identical for create and every append):
//! ```text
//!   DATA...        append + fsync per shuffle window
//!   INDEX          append + fsync
//!   COMMIT         append + fsync   <- commit point
//!   TRAILER 48 B   append + fsync   <- discovery hint only
//! ```
//! A crash before the COMMIT fsync leaves ignored bytes after the previous
//! trailer; the next writer truncates them explicitly and says so.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use arkps_crypto::{self, DerivedKeys};
use arkps_format::{self as fmt, CommitBody, Entry, Header, IndexKind, IndexPayload, KeySlot, Segment};
use zeroize::Zeroizing;

use crate::archive::{Archive, CommitMeta};
use crate::error::{CoreError, ErrorKind, Result};
use crate::keys::{new_slot, KeySet};
use crate::record::{append_record, sync};

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub block_size: u32,
    pub shuffle_window: u32,
    pub checkpoint_interval: u32,
    pub kdf_m_cost_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
    pub compression_level: i32,
    /// Cooperative cancellation. Checked before the target file is created and
    /// between files/blocks; a cancelled creation never leaves a committed
    /// archive and cleans up the empty target it created.
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl Default for CreateOptions {
    fn default() -> Self {
        CreateOptions {
            block_size: 1024 * 1024,
            shuffle_window: 8,
            checkpoint_interval: 64,
            kdf_m_cost_kib: 65_536,
            kdf_t_cost: 3,
            kdf_p_cost: 1,
            compression_level: 3,
            cancel: None,
        }
    }
}

/// One real progress sample.
///
/// The counters are deliberately separate (see MAINT-002 §2.1): `bytes_done`
/// is *input* bytes whose blocks have been compressed, encrypted and handed to
/// the writer, not the compressed output size. `written_bytes` is what actually
/// reached the archive file so far and is only used for the detail view.
///
/// Phases (`phase`): `scan`, `kdf`, `init`, `data`, `index`, `commit`, `done`.
#[derive(Debug, Clone, Default)]
pub struct Progress {
    pub phase: &'static str,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    /// Archive-relative path of the file being processed right now.
    pub current_file: String,
    pub current_file_bytes: u64,
    pub current_file_size: u64,
    pub blocks_done: u64,
    pub blocks_total: u64,
    /// Bytes appended to the archive file so far (compressed + encrypted).
    pub written_bytes: u64,
}

pub type ProgressFn<'a> = &'a mut dyn FnMut(Progress);

/// Minimum gap between two *routine* progress callbacks. Phase changes and the
/// final sample are never delayed. 120 ms keeps the GUI at ~8 Hz without making
/// the writer pay for an event per 1 MiB block.
const PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_millis(120);

/// Throttling wrapper around the caller's callback.
struct Emitter<'a> {
    cb: Option<ProgressFn<'a>>,
    last: Instant,
    interval: std::time::Duration,
}

impl<'a> Emitter<'a> {
    fn new(cb: Option<ProgressFn<'a>>) -> Self {
        Emitter {
            cb,
            last: Instant::now()
                .checked_sub(PROGRESS_INTERVAL)
                .unwrap_or_else(Instant::now),
            interval: PROGRESS_INTERVAL,
        }
    }

    fn active(&self) -> bool {
        self.cb.is_some()
    }

    /// Always delivered (phase changes, completion).
    fn force(&mut self, p: Progress) {
        if let Some(cb) = self.cb.as_deref_mut() {
            cb(p);
            self.last = Instant::now();
        }
    }

    /// Delivered only if the throttle window has elapsed.
    fn tick(&mut self, p: Progress) {
        if self.cb.is_none() {
            return;
        }
        if self.last.elapsed() >= self.interval {
            self.force(p);
        }
    }
}

/// Running totals collected while walking the input list.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScanStats {
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
}

struct ScanTracker<'a> {
    stats: ScanStats,
    last: Instant,
    cb: Option<&'a mut dyn FnMut(&ScanStats)>,
}

impl<'a> ScanTracker<'a> {
    fn new(cb: Option<&'a mut dyn FnMut(&ScanStats)>) -> Self {
        ScanTracker {
            stats: ScanStats::default(),
            last: Instant::now()
                .checked_sub(PROGRESS_INTERVAL)
                .unwrap_or_else(Instant::now),
            cb,
        }
    }

    fn add_dir(&mut self) {
        self.stats.dirs += 1;
        self.maybe();
    }

    fn add_file(&mut self, bytes: u64) {
        self.stats.files += 1;
        self.stats.bytes = self.stats.bytes.saturating_add(bytes);
        self.maybe();
    }

    fn maybe(&mut self) {
        if self.stats.files % 256 != 0 && self.last.elapsed() < PROGRESS_INTERVAL {
            return;
        }
        self.flush();
    }

    fn flush(&mut self) {
        if let Some(cb) = self.cb.as_deref_mut() {
            cb(&self.stats);
            self.last = Instant::now();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Fail the whole batch before writing any data (default).
    Reject,
    /// Leave the existing entry untouched and skip the incoming one.
    Skip,
    /// Replace an existing file; merge into an existing directory.
    Replace,
}

impl Default for ConflictPolicy {
    fn default() -> Self {
        ConflictPolicy::Reject
    }
}

#[derive(Debug, Clone, Default)]
pub struct AddOptions {
    pub compression_level: i32,
    pub force_checkpoint: bool,
    pub progress: bool,
    pub conflict: ConflictPolicy,
    /// Cooperative cancellation. Checked between files and immediately before
    /// the commit record is written; cancelling never leaves a half commit.
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl AddOptions {
    pub fn new(level: i32) -> Self {
        AddOptions {
            compression_level: level,
            force_checkpoint: false,
            progress: false,
            conflict: ConflictPolicy::Reject,
            cancel: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AddReport {
    pub commit_id: u64,
    pub entries: usize,
    pub blocks: usize,
    pub blocks_reused: usize,
    pub bytes_reused: u64,
    pub data_bytes: u64,
    pub index_bytes: u64,
    pub commit_bytes: u64,
    pub trailer_bytes: u64,
    pub total_bytes: u64,
    pub archive_bytes: u64,
    pub checkpoint: bool,
    pub recovery_truncated: u64,
    pub skipped: Vec<String>,
    /// Inputs that were left out because they are the archive being written
    /// (or one of its aliases: case variants, `..` paths, junctions, hardlinks).
    /// Never silent: both CLI and GUI surface this list.
    pub excluded: Vec<String>,
    pub duration_ms: u128,
}

#[derive(Debug, Clone)]
pub struct InputItem {
    pub path: String,
    pub source: Option<PathBuf>,
    pub kind: u8,
    pub size: u64,
}

/// Set of files that must never become inputs of the archive currently being
/// written. Populated from the writer's own open handle (filesystem identity)
/// plus a canonical, case-folded path key. Both are needed:
///
/// * the identity catches hardlinks, junctions, `\\?\` paths and `..` aliases;
/// * the path key still works when the file cannot be opened for a stat (the
///   writer itself holds it with `share_mode(0)`, so any *new* open is denied).
#[derive(Debug, Default, Clone)]
pub struct SelfExclusion {
    ids: Vec<arkps_storage::FileId>,
    keys: Vec<String>,
}

impl SelfExclusion {
    /// Build from the archive that is about to be written. `handle` must be the
    /// exclusive writer handle, so its identity is the file being produced.
    pub fn for_writer(path: &Path, handle: &std::fs::File) -> Self {
        let mut s = SelfExclusion::default();
        s.keys.push(path_key(path));
        if let Ok(id) = arkps_storage::handle_id(handle) {
            s.ids.push(id);
        }
        s
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty() && self.keys.is_empty()
    }

    fn matches_key(&self, path: &Path) -> bool {
        let k = path_key(path);
        self.keys.iter().any(|x| x == &k)
    }

    fn matches_id(&self, id: arkps_storage::FileId) -> bool {
        self.ids.iter().any(|x| *x == id)
    }

    /// True when this directory entry is the archive being written.
    /// Returns `Ok(true)` for "exclude", `Ok(false)` for "keep", and an error
    /// only when the file cannot be inspected for a reason unrelated to us.
    fn is_self(&self, path: &Path) -> Result<bool> {
        if self.matches_key(path) {
            return Ok(true);
        }
        match arkps_storage::path_id(path) {
            Ok(id) => Ok(self.matches_id(id)),
            // Our own output holds `share_mode(0)`; a stat on it is denied.
            // The path key above already decided the plain case; if the key
            // did not match, this is a *different* file held by someone else.
            Err(e) if arkps_storage::is_busy_io(&e) => Err(CoreError::io(format!(
                "cannot inspect {}: it is held exclusively by another process ({e})",
                path.display()
            ))),
            Err(e) => Err(CoreError::io(format!(
                "cannot inspect {}: {e}",
                path.display()
            ))),
        }
    }
}

/// Canonical, case-folded key for a path. Uses the canonical form when the
/// file exists and falls back to `canonical(parent) + name` for paths that do
/// not exist yet (the creation target, before it is created).
pub(crate) fn path_key(path: &Path) -> String {
    let canon = std::fs::canonicalize(path).or_else(|_| {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let name = path.file_name().map(|n| n.to_os_string());
        Ok::<PathBuf, std::io::Error>(match name {
            Some(n) => parent.join(n),
            None => parent,
        })
    });
    let mut s = canon
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| path.to_string_lossy().to_string());
    // Windows paths are case-insensitive; long-path prefixes are equivalent.
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    s.to_lowercase()
}

pub fn collect_inputs(inputs: &[PathBuf]) -> Result<Vec<InputItem>> {
    Ok(collect_inputs_excluding(inputs, None)?.0)
}

/// Walk every input and return `(items, excluded)`. `excluded` lists inputs
/// that were recognised as the archive currently being written and therefore
/// skipped; it is returned to the caller so the skip is never silent.
pub fn collect_inputs_excluding(
    inputs: &[PathBuf],
    exclude: Option<&SelfExclusion>,
) -> Result<(Vec<InputItem>, Vec<String>)> {
    collect_inputs_excluding_with(inputs, exclude, None)
}

/// Same walk, with a throttled callback so a long scan of a deep tree can show
/// "files discovered / bytes discovered" instead of a frozen counter. The
/// callback only observes the walk: it cannot change what gets archived.
pub fn collect_inputs_excluding_with(
    inputs: &[PathBuf],
    exclude: Option<&SelfExclusion>,
    on_scan: Option<&mut dyn FnMut(&ScanStats)>,
) -> Result<(Vec<InputItem>, Vec<String>)> {
    let mut out = Vec::new();
    let mut excluded = Vec::new();
    let mut scan = ScanTracker::new(on_scan);
    for input in inputs {
        if let Some(ex) = exclude {
            if !ex.is_empty() && ex.is_self(input)? {
                // The whole input *is* the archive: refusing is the only safe
                // answer, excluding it would silently archive nothing.
                return Err(CoreError::usage(format!(
                    "输出归档不能同时作为输入：{}",
                    input.display()
                ))
                .with_outcome(
                    Some(false),
                    None,
                    "请把归档保存到输入目录之外，或选择其他文件。",
                ));
            }
        }
        let meta = std::fs::metadata(input)
            .map_err(|e| CoreError::io(format!("stat {}: {e}", input.display())))?;
        if meta.is_file() {
            let name = input
                .file_name()
                .ok_or_else(|| CoreError::usage("input has no file name"))?
                .to_string_lossy()
                .to_string();
            fmt::validate_path(&name)?;
            scan.add_file(meta.len());
            out.push(InputItem {
                path: name,
                source: Some(input.clone()),
                kind: fmt::KIND_FILE,
                size: meta.len(),
            });
        } else if meta.is_dir() {
            let root = input
                .file_name()
                .ok_or_else(|| CoreError::usage("input directory has no name"))?
                .to_string_lossy()
                .to_string();
            fmt::validate_path(&root)?;
            walk_dir(input, &root, &mut out, exclude, &mut excluded, &mut scan)?;
        } else {
            return Err(CoreError::usage(format!(
                "unsupported input type: {}",
                input.display()
            )));
        }
    }
    scan.flush();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    for w in out.windows(2) {
        if w[0].path == w[1].path {
            return Err(CoreError::usage(format!(
                "duplicate archive path in this batch: {}",
                w[0].path
            )));
        }
    }
    excluded.sort();
    excluded.dedup();
    Ok((out, excluded))
}

/// Windows path identity is case-insensitive. We do not attempt full Unicode
/// case folding; ASCII + simple lowercase covers the practical collision set
/// and is deliberately stricter than "write and hope".
pub(crate) fn path_eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

pub(crate) fn kind_name(kind: u8) -> &'static str {
    match kind {
        fmt::KIND_FILE => "file",
        fmt::KIND_DIR => "directory",
        _ => "tombstone",
    }
}

fn walk_dir(
    dir: &Path,
    rel: &str,
    out: &mut Vec<InputItem>,
    exclude: Option<&SelfExclusion>,
    excluded: &mut Vec<String>,
    scan: &mut ScanTracker<'_>,
) -> Result<()> {
    fmt::validate_path(rel)?;
    scan.add_dir();
    out.push(InputItem {
        path: rel.to_string(),
        source: None,
        kind: fmt::KIND_DIR,
        size: 0,
    });
    let rd = std::fs::read_dir(dir)
        .map_err(|e| CoreError::io(format!("read_dir {}: {e}", dir.display())))?;
    let mut children: Vec<InputItem> = Vec::new();
    for item in rd {
        let item = item.map_err(|e| CoreError::io(format!("read_dir entry: {e}")))?;
        let path = item.path();
        let name = item.file_name().to_string_lossy().to_string();
        let child_rel = format!("{rel}/{name}");
        // Skip the archive we are writing *before* touching it: with
        // `share_mode(0)` any stat/open on our own output fails, and a failed
        // stat must not abort the whole creation.
        if let Some(ex) = exclude {
            if !ex.is_empty() && ex.is_self(&path)? {
                excluded.push(child_rel);
                continue;
            }
        }
        let ft = item
            .file_type()
            .map_err(|e| CoreError::io(format!("file_type: {e}")))?;
        if ft.is_dir() {
            walk_dir(&path, &child_rel, &mut children, exclude, excluded, scan)?;
        } else if ft.is_file() {
            let len = item
                .metadata()
                .map_err(|e| CoreError::io(format!("metadata: {e}")))?
                .len();
            scan.add_file(len);
            children.push(InputItem {
                path: child_rel,
                source: Some(path),
                kind: fmt::KIND_FILE,
                size: len,
            });
        }
    }
    children.sort_by(|a, b| a.path.cmp(&b.path));
    out.extend(children);
    Ok(())
}

struct Pending {
    entry_idx: usize,
    block_idx: usize,
    id: [u8; 16],
    flags: u8,
    payload: Vec<u8>,
}

#[derive(Default)]
struct Counters {
    data: u64,
    index: u64,
    commit: u64,
    trailer: u64,
}

/// One pending index change. `reuse` is the previous entry at the same path;
/// block-level replacement reuses identical blocks instead of re-encrypting.
struct Change {
    path: String,
    entry: Entry,
    source: Option<PathBuf>,
    reuse: Option<Entry>,
}

pub fn create_archive(
    path: &Path,
    password: &[u8],
    opts: &CreateOptions,
    inputs: &[PathBuf],
) -> Result<Archive> {
    create_archive_with_progress(path, password, opts, inputs, None)
}

/// Same as [`create_archive`], but reports real, phase-tagged progress:
/// `kdf` (Argon2id, no fake percentage), `init` (header durable), then the
/// normal `scan` / `data` / `index` / `commit` / `done` sequence produced by
/// `add_paths` and `commit_changed`.
pub fn create_archive_with_progress(
    path: &Path,
    password: &[u8],
    opts: &CreateOptions,
    inputs: &[PathBuf],
    mut progress: Option<ProgressFn<'_>>,
) -> Result<Archive> {
    // --- Pre-write self-inclusion preflight -------------------------------
    // Reject the case where an input *is* the target before anything is
    // written, so a refusal leaves no file behind at all.
    let target_key = path_key(path);
    for input in inputs {
        if path_key(input) == target_key {
            return Err(CoreError::usage(format!(
                "输出归档不能同时作为输入：{}",
                input.display()
            ))
            .with_outcome(
                Some(false),
                None,
                "请把归档保存到输入目录之外，或改选其他文件后重试。",
            ));
        }
    }
    check_cancel(opts.cancel.as_deref())?;

    // Argon2id has no trustworthy internal progress; report the phase and let
    // the UI tick its own clock instead of inventing a percentage.
    if let Some(cb) = progress.as_deref_mut() {
        cb(Progress {
            phase: "kdf",
            ..Default::default()
        });
    }
    let archive_id = arkps_crypto::random_array::<16>()?;
    let dek: Zeroizing<[u8; arkps_crypto::DEK_LEN]> = Zeroizing::new(arkps_crypto::random_array()?);
    let slot = new_slot(
        password,
        &dek,
        &archive_id,
        0,
        opts.kdf_m_cost_kib,
        opts.kdf_t_cost,
        opts.kdf_p_cost,
        fmt::FORMAT_VERSION_V4,
    )?;
    let mut slots = [KeySlot::empty(); fmt::SLOT_COUNT];
    slots[0] = slot;
    let mut header = Header::new_v4(
        opts.block_size,
        archive_id,
        slots,
        0,
        opts.shuffle_window,
        opts.checkpoint_interval,
    )?;
    let mac = arkps_crypto::slot_table_mac(
        &dek,
        &archive_id,
        0,
        &header.tables[0].mac_body(),
    );
    header.tables[0].mac = mac;
    header.select_table(0);
    header.sync_raw();
    let keys = KeySet::V3(DerivedKeys::derive(&dek, &archive_id, fmt::FORMAT_VERSION_V4));

    let mut created = false;
    let mut header_durable = false;
    let mut owned_id: Option<arkps_storage::FileId> = None;
    let attempt = (|| -> Result<Archive> {
        let writer = arkps_storage::create_writer(path)?;
        created = true;
        let (mut file, path_lock) = writer.split();
        // Identity of the very file we just created. Used to exclude it from
        // the input walk and to prove ownership before deleting a failure.
        owned_id = arkps_storage::handle_id(&file).ok();
        file.write_all(&header.encode())
            .map_err(|e| CoreError::io(format!("write header: {e}")))?;
        sync(&mut file)?;
        // Persist the directory entry so a crash immediately after creation does
        // not leave a zero-length name with no committed header.
        arkps_storage::sync_parent_dir(path)?;
        header_durable = true;
        if let Some(cb) = progress.as_deref_mut() {
            cb(Progress {
                phase: "init",
                ..Default::default()
            });
        }

        let mut archive = Archive::new_empty(
            path,
            file,
            path_lock,
            header,
            keys,
            Some(dek),
            Some(0),
        );
        let mut add = AddOptions::new(opts.compression_level);
        add.force_checkpoint = true;
        add.cancel = opts.cancel.clone();
        if inputs.is_empty() {
            // A brand-new empty archive still needs commit 1 (an empty full index).
            archive.commit_changed(
                Vec::new(),
                true,
                opts.compression_level,
                progress,
                None,
                0,
                opts.cancel.as_deref(),
            )?;
        } else {
            let r = archive.add_paths(inputs, &add, progress, None)?;
            archive.self_excluded = r.excluded;
        }
        Ok(archive)
    })();

    match attempt {
        Ok(archive) => Ok(archive),
        Err(e) => {
            // `attempt` has returned, so the Archive (file handle + path lock)
            // is already dropped: the OS lock is released before we touch the
            // file again. Now decide whether the residue can be removed.
            Err(dispose_failed_create(
                path,
                password,
                created,
                header_durable,
                owned_id,
                e,
            ))
        }
    }
}

/// Post-failure disposition of a create attempt.
///
/// Rules:
/// * nothing was created -> just annotate the error;
/// * the header was never durable -> the file cannot be a valid archive, and we
///   created it in this call, so remove it;
/// * otherwise a commit may or may not exist: reopen it with the password we
///   used. `NOCOMMIT` is the only proof that there is no recoverable state; any
///   other outcome keeps the file and tells the user to inspect it.
///
/// Ownership is re-checked by filesystem identity immediately before the
/// unlink, so a file replaced by another program is never deleted.
fn dispose_failed_create(
    path: &Path,
    password: &[u8],
    created: bool,
    header_durable: bool,
    owned_id: Option<arkps_storage::FileId>,
    e: CoreError,
) -> CoreError {
    let shown = path.display().to_string();
    if !created {
        return e.with_outcome(
            Some(false),
            None,
            "未创建任何文件，可直接重试。",
        );
    }

    if header_durable {
        match Archive::open(path, password) {
            Ok(_) => {
                // A committing write got far enough to be authoritative.
                return e.with_outcome(
                    Some(true),
                    Some(shown),
                    "归档中已存在有效提交，文件已保留。请打开它确认内容；如需重做，先删除该文件。",
                );
            }
            Err(err) if err.kind == ErrorKind::NoCommit => {
                // No commit anywhere in the file: nothing to recover.
            }
            Err(err) => {
                return e.with_outcome(
                    None,
                    Some(shown),
                    format!(
                        "无法判定归档状态（{}）。文件已保留，请用独立恢复工具做只读检查后再决定是否删除。",
                        err.kind.as_str()
                    ),
                );
            }
        }
    }

    // Ownership proof: the on-disk file must still be the object we created.
    match (owned_id, arkps_storage::path_id(path)) {
        (Some(owned), Ok(now)) if owned == now => {}
        (None, _) => {
            return e.with_outcome(
                Some(false),
                Some(shown),
                "无法确认文件身份，未自动删除。请确认该文件不是你要保留的数据后手动删除。",
            );
        }
        _ => {
            return e.with_outcome(
                None,
                Some(shown),
                "文件身份已变化（可能被其他程序替换或移动），未自动删除。请手动检查该路径。",
            );
        }
    }

    match std::fs::remove_file(path) {
        Ok(()) => e.with_outcome(
            Some(false),
            None,
            "未生成有效归档；本次失败产生的半成品已自动清理，可立即重试。",
        ),
        Err(err) => e.with_outcome(
            Some(false),
            Some(shown),
            format!("未生成有效归档；但半成品无法自动删除（{err}）。请手动删除该文件后重试。"),
        ),
    }
}

impl Archive {
    pub fn add_paths(
        &mut self,
        inputs: &[PathBuf],
        opts: &AddOptions,
        mut progress: Option<ProgressFn<'_>>,
        progress_total: Option<u64>,
    ) -> Result<AddReport> {
        self.require_v3_mutable()?;
        if !self.writable {
            return Err(CoreError::usage("archive is opened read-only"));
        }
        let truncated = self.truncate_uncommitted_tail()?;
        if inputs.is_empty() {
            return Err(CoreError::usage("no input path given"));
        }
        check_cancel(opts.cancel.as_deref())?;
        // Never walk into the archive we are writing: a folder added from the
        // archive's own directory must not swallow the .arkps file itself.
        let exclusion = SelfExclusion::for_writer(&self.path, &self.file);
        // --- scan phase: report what the walk has found so far --------------
        let mut last_scan = ScanStats::default();
        let (items, excluded) = {
            let mut sink = |st: &ScanStats| {
                if let Some(cb) = progress.as_deref_mut() {
                    cb(Progress {
                        phase: "scan",
                        files_done: st.files,
                        files_total: 0,
                        bytes_done: st.bytes,
                        bytes_total: 0,
                        ..Default::default()
                    });
                }
            };
            let mut observe = |st: &ScanStats| {
                last_scan = *st;
                sink(st);
            };
            collect_inputs_excluding_with(inputs, Some(&exclusion), Some(&mut observe))?
        };
        let scanned = last_scan;
        if let Some(cb) = progress.as_deref_mut() {
            // Scan finished: the totals are now exact, so the UI can leave
            // indeterminate mode and compute a real percentage.
            cb(Progress {
                phase: "scan",
                files_done: scanned.files,
                files_total: scanned.files,
                bytes_done: scanned.bytes,
                bytes_total: scanned.bytes,
                ..Default::default()
            });
        }
        let block_size = self.header.block_size as u64;
        let mut changed: Vec<Change> = Vec::with_capacity(items.len());
        let mut skipped: Vec<String> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for it in items {
            check_cancel(opts.cancel.as_deref())?;
            if let Some(other) = seen.iter().find(|p| path_eq_ci(p, &it.path)) {
                if other == &it.path {
                    return Err(CoreError::usage(format!(
                        "duplicate archive path in this batch: {}",
                        it.path
                    )));
                }
                return Err(CoreError::new(
                    ErrorKind::Conflict,
                    format!(
                        "case-insensitive path collision inside batch: {} vs {}",
                        other, it.path
                    ),
                ));
            }
            seen.push(it.path.clone());

            let mut reuse = None;
            if let Some(existing) = self.entries.get(&it.path) {
                if existing.kind == it.kind && it.kind == fmt::KIND_DIR {
                    // Re-adding an existing directory: merge children, no change.
                    continue;
                }
                if existing.kind != it.kind {
                    match opts.conflict {
                        ConflictPolicy::Skip => {
                            skipped.push(it.path);
                            continue;
                        }
                        _ => {
                            return Err(CoreError::new(
                                ErrorKind::Conflict,
                                format!(
                                    "type conflict at {}: existing {}, incoming {}",
                                    it.path,
                                    kind_name(existing.kind),
                                    kind_name(it.kind)
                                ),
                            ))
                        }
                    }
                }
                match opts.conflict {
                    ConflictPolicy::Reject => {
                        return Err(CoreError::new(
                            ErrorKind::Conflict,
                            format!("entry already exists: {}", it.path),
                        ))
                    }
                    ConflictPolicy::Skip => {
                        skipped.push(it.path);
                        continue;
                    }
                    ConflictPolicy::Replace => reuse = Some(existing.clone()),
                }
            }
            // Windows cannot hold two entries that differ only by case.
            if let Some(other) = self
                .entries
                .keys()
                .find(|p| p.as_str() != it.path && path_eq_ci(p, &it.path))
            {
                return Err(CoreError::new(
                    ErrorKind::Conflict,
                    format!(
                        "case-insensitive collision with existing entry: {} vs {}",
                        other, it.path
                    ),
                ));
            }
            let blocks = if it.kind == fmt::KIND_FILE {
                let n = it.size.div_ceil(block_size) as usize;
                vec![
                    fmt::BlockRef {
                        id: [0u8; 16],
                        offset: 0,
                        frame_len: 0
                    };
                    n
                ]
            } else {
                Vec::new()
            };
            changed.push(Change {
                path: it.path,
                entry: Entry {
                    kind: it.kind,
                    size: it.size,
                    blocks,
                },
                source: it.source,
                reuse,
            });
        }
        if changed.is_empty() {
            return Ok(AddReport {
                commit_id: self.newest.body.commit_id,
                entries: 0,
                skipped,
                excluded,
                ..Default::default()
            });
        }
        let mut report = self.commit_changed(
            changed,
            opts.force_checkpoint,
            opts.compression_level,
            progress,
            progress_total,
            truncated,
            opts.cancel.as_deref(),
        )?;
        report.skipped = skipped;
        report.excluded = excluded;
        Ok(report)
    }

    pub fn delete_paths(&mut self, paths: &[String]) -> Result<AddReport> {
        self.require_v3_mutable()?;
        if !self.writable {
            return Err(CoreError::usage("archive is opened read-only"));
        }
        if paths.is_empty() {
            return Err(CoreError::usage("no path to delete"));
        }
        let truncated = self.truncate_uncommitted_tail()?;
        let mut targets: Vec<String> = Vec::new();
        for p in paths {
            fmt::validate_path(p)?;
            if !self.entries.contains_key(p) {
                return Err(CoreError::not_found(format!(
                    "no such entry in archive: {p}"
                )));
            }
            let prefix = format!("{p}/");
            for key in self.entries.keys() {
                if key == p || key.starts_with(&prefix) {
                    targets.push(key.clone());
                }
            }
        }
        targets.sort();
        targets.dedup();
        let changed: Vec<Change> = targets
            .into_iter()
            .map(|p| Change {
                path: p,
                entry: Entry::tombstone(),
                source: None,
                reuse: None,
            })
            .collect();
        self.commit_changed(changed, false, 3, None, None, truncated, None)
    }

    pub fn rename_path(&mut self, from: &str, to: &str) -> Result<AddReport> {
        self.require_v3_mutable()?;
        if !self.writable {
            return Err(CoreError::usage("archive is opened read-only"));
        }
        fmt::validate_path(from)?;
        fmt::validate_path(to)?;
        if !self.entries.contains_key(from) {
            return Err(CoreError::not_found(format!("no such entry: {from}")));
        }
        if to == from {
            return Err(CoreError::usage("source and destination are identical"));
        }
        if to.starts_with(&format!("{from}/")) {
            return Err(CoreError::usage("cannot move a directory inside itself"));
        }
        // A pure case change is legal and must not be rejected as a collision
        // with itself (Windows resolves both names to one file). Its parent is
        // the same directory, so a case-only parent mismatch must not fail the
        // parent lookup either.
        let case_only = path_eq_ci(from, to);
        if !case_only {
            if let Some((parent, _)) = to.rsplit_once('/') {
                match self.entries.get(parent) {
                    Some(e) if e.kind == fmt::KIND_DIR => {}
                    Some(_) => {
                        return Err(CoreError::new(
                            ErrorKind::Conflict,
                            format!("destination parent is a file: {parent}"),
                        ))
                    }
                    None => {
                        return Err(CoreError::not_found(format!(
                            "destination parent does not exist: {parent}"
                        )))
                    }
                }
            }
        }
        let truncated = self.truncate_uncommitted_tail()?;
        let prefix = format!("{from}/");
        let mut moves: Vec<(String, String)> = Vec::new();
        for key in self.entries.keys() {
            if key == from {
                moves.push((key.clone(), to.to_string()));
            } else if key.starts_with(&prefix) {
                moves.push((key.clone(), format!("{to}/{}", &key[prefix.len()..])));
            }
        }
        // A pure case change is legal and must not be rejected as a collision
        // with itself (Windows would resolve both names to one file).
        let moving: std::collections::BTreeSet<&str> =
            moves.iter().map(|(old, _)| old.as_str()).collect();
        for (_, new) in &moves {
            if !case_only && self.entries.contains_key(new) && !moving.contains(new.as_str()) {
                return Err(CoreError::new(
                    ErrorKind::Conflict,
                    format!("destination already exists: {new}"),
                ));
            }
            if let Some(other) = self.entries.keys().find(|p| {
                path_eq_ci(p, new)
                    && p.as_str() != new.as_str()
                    && !moving.contains(p.as_str())
            }) {
                return Err(CoreError::new(
                    ErrorKind::Conflict,
                    format!("case-insensitive destination collision: {new} vs {other}"),
                ));
            }
        }
        let mut changed: Vec<Change> = Vec::new();
        for (old, new) in &moves {
            if let Some(e) = self.entries.get(old) {
                changed.push(Change {
                    path: new.clone(),
                    entry: e.clone(),
                    source: None,
                    reuse: None,
                });
            }
            changed.push(Change {
                path: old.clone(),
                entry: Entry::tombstone(),
                source: None,
                reuse: None,
            });
        }
        self.commit_changed(changed, false, 3, None, None, truncated, None)
    }

    /// Replace existing files from local sources, keeping the archive path.
    /// Bytes that are identical at the same block index are reused in place, so
    /// a small edit near the end of a large file rewrites only the changed tail.
    pub fn replace_paths(
        &mut self,
        pairs: &[(String, PathBuf)],
        opts: &AddOptions,
        progress: Option<ProgressFn<'_>>,
    ) -> Result<AddReport> {
        self.require_v3_mutable()?;
        if !self.writable {
            return Err(CoreError::usage("archive is opened read-only"));
        }
        if pairs.is_empty() {
            return Err(CoreError::usage("no replacement given"));
        }
        let block_size = self.header.block_size as u64;
        let truncated = self.truncate_uncommitted_tail()?;
        let exclusion = SelfExclusion::for_writer(&self.path, &self.file);
        let mut changed: Vec<Change> = Vec::new();
        for (target, source) in pairs {
            fmt::validate_path(target)?;
            // Replacing an entry with the archive file itself would read the
            // file that is being written: refuse instead of self-including.
            if !exclusion.is_empty() && exclusion.is_self(source)? {
                return Err(CoreError::usage(format!(
                    "不能用正在写入的归档文件自身替换条目：{}",
                    source.display()
                ))
                .with_outcome(
                    Some(true),
                    None,
                    "归档未改动；请改选其他本地文件作为替换来源。",
                ));
            }
            let existing = self
                .entries
                .get(target)
                .ok_or_else(|| CoreError::not_found(format!("no such entry: {target}")))?;
            if existing.kind != fmt::KIND_FILE {
                return Err(CoreError::new(
                    ErrorKind::Conflict,
                    format!("cannot replace a directory: {target}"),
                ));
            }
            let meta = std::fs::metadata(source)
                .map_err(|e| CoreError::io(format!("stat {}: {e}", source.display())))?;
            if !meta.is_file() {
                return Err(CoreError::usage(format!(
                    "replacement source is not a file: {}",
                    source.display()
                )));
            }
            let n = meta.len().div_ceil(block_size) as usize;
            let mut placeholder = existing.clone();
            placeholder.blocks = vec![
                fmt::BlockRef {
                    id: [0u8; 16],
                    offset: 0,
                    frame_len: 0
                };
                n
            ];
            placeholder.size = meta.len();
            changed.push(Change {
                path: target.clone(),
                entry: placeholder,
                source: Some(source.clone()),
                reuse: Some(existing.clone()),
            });
        }
        self.commit_changed(
            changed,
            opts.force_checkpoint,
            opts.compression_level,
            progress,
            None,
            truncated,
            opts.cancel.as_deref(),
        )
    }

    /// Create a directory and every missing ancestor. Existing directories are
    /// a no-op; a file anywhere on the ancestor chain is a CONFLICT.
    pub fn mkdir_path(&mut self, path: &str) -> Result<AddReport> {
        self.require_v3_mutable()?;
        if !self.writable {
            return Err(CoreError::usage("archive is opened read-only"));
        }
        fmt::validate_path(path)?;
        let mut parts: Vec<&str> = path.split('/').collect();
        let truncated = self.truncate_uncommitted_tail()?;
        let mut changed: Vec<Change> = Vec::new();
        let mut cur = String::new();
        for part in parts.drain(..) {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(part);
            match self.entries.get(&cur) {
                Some(e) if e.kind == fmt::KIND_DIR => continue,
                Some(_) => {
                    return Err(CoreError::new(
                        ErrorKind::Conflict,
                        format!("path component is a file: {cur}"),
                    ))
                }
                None => changed.push(Change {
                    path: cur.clone(),
                    entry: Entry::dir(),
                    source: None,
                    reuse: None,
                }),
            }
        }
        if changed.is_empty() {
            return Ok(AddReport {
                commit_id: self.newest.body.commit_id,
                ..Default::default()
            });
        }
        self.commit_changed(changed, false, 3, None, None, truncated, None)
    }

    /// Copy entries inside the archive. Blocks are immutable and shared, so a
    /// copy only appends index entries; deleting either copy leaves the other
    /// intact (reachability is by block reference from live entries).
    pub fn copy_paths(&mut self, pairs: &[(String, String)]) -> Result<AddReport> {
        self.require_v3_mutable()?;
        if !self.writable {
            return Err(CoreError::usage("archive is opened read-only"));
        }
        if pairs.is_empty() {
            return Err(CoreError::usage("no copy pair given"));
        }
        for (from, to) in pairs {
            fmt::validate_path(from)?;
            fmt::validate_path(to)?;
        }
        let truncated = self.truncate_uncommitted_tail()?;
        let mut changed: Vec<Change> = Vec::new();
        let mut planned: Vec<String> = Vec::new();
        for (from, to) in pairs {
            if !self.entries.contains_key(from) {
                return Err(CoreError::not_found(format!("no such entry: {from}")));
            }
            if to == from || to.starts_with(&format!("{from}/")) {
                return Err(CoreError::usage("cannot copy an entry into itself"));
            }
            let prefix = format!("{from}/");
            for (key, e) in self.entries.iter() {
                let new = if key == from {
                    to.clone()
                } else if let Some(rest) = key.strip_prefix(&prefix) {
                    format!("{to}/{rest}")
                } else {
                    continue;
                };
                if self.entries.contains_key(&new) {
                    return Err(CoreError::new(
                        ErrorKind::Conflict,
                        format!("copy destination already exists: {new}"),
                    ));
                }
                if let Some(other) = self.entries.keys().find(|p| path_eq_ci(p, &new)) {
                    return Err(CoreError::new(
                        ErrorKind::Conflict,
                        format!("case-insensitive copy collision: {new} vs {other}"),
                    ));
                }
                if planned.iter().any(|p| path_eq_ci(p, &new)) {
                    return Err(CoreError::new(
                        ErrorKind::Conflict,
                        format!("duplicate copy destination: {new}"),
                    ));
                }
                planned.push(new.clone());
                changed.push(Change {
                    path: new,
                    entry: e.clone(),
                    source: None,
                    reuse: None,
                });
            }
        }
        if changed.is_empty() {
            return Err(CoreError::usage("copy produced no entries"));
        }
        self.commit_changed(changed, false, 3, None, None, truncated, None)
    }

    /// Restore files/directories from an earlier commit by appending a new
    /// commit. History is never rewritten. Every restored block is read and
    /// authenticated before the commit, so a block removed by compaction makes
    /// the restore fail cleanly instead of creating dangling references.
    pub fn restore_paths(&mut self, paths: &[String], from_commit: u64) -> Result<AddReport> {
        self.require_v3_mutable()?;
        if !self.writable {
            return Err(CoreError::usage("archive is opened read-only"));
        }
        if paths.is_empty() {
            return Err(CoreError::usage("no path to restore"));
        }
        for p in paths {
            fmt::validate_path(p)?;
        }
        let state = self.state_at(from_commit)?;
        let mut selected: Vec<String> = Vec::new();
        for p in paths {
            if !state.contains_key(p) {
                return Err(CoreError::not_found(format!(
                    "path {p} did not exist at commit {from_commit}"
                )));
            }
            let prefix = format!("{p}/");
            for key in state.keys() {
                if key == p || key.starts_with(&prefix) {
                    selected.push(key.clone());
                }
            }
        }
        selected.sort();
        selected.dedup();
        // Parent chain must resolve to a directory after the restore.
        let selected_set: std::collections::BTreeSet<&str> =
            selected.iter().map(|s| s.as_str()).collect();
        for p in &selected {
            if let Some((parent, _)) = p.rsplit_once('/') {
                if selected_set.contains(parent) {
                    continue;
                }
                match self.entries.get(parent) {
                    Some(e) if e.kind == fmt::KIND_DIR => {}
                    _ => {
                        return Err(CoreError::new(
                            ErrorKind::Conflict,
                            format!("restore would orphan {p}: parent {parent} is not a directory"),
                        ))
                    }
                }
            }
        }
        let file_len = self.file_len()?;
        for p in &selected {
            let e = &state[p];
            for b in &e.blocks {
                crate::record::read_block(
                    &mut self.file,
                    &self.header,
                    &self.keys,
                    &b.id,
                    b.offset,
                    b.frame_len,
                    file_len,
                )?;
            }
        }
        let truncated = self.truncate_uncommitted_tail()?;
        let changed: Vec<Change> = selected
            .into_iter()
            .map(|p| Change {
                entry: state[&p].clone(),
                path: p,
                source: None,
                reuse: None,
            })
            .collect();
        self.commit_changed(changed, false, 3, None, None, truncated, None)
    }

    /// Append an authenticated no-op commit whose only purpose is to anchor the
    /// current v4 key-table generation and digest. No file data is re-encrypted.
    pub(crate) fn append_key_state_commit(&mut self) -> Result<()> {
        self.require_v3_mutable()?;
        if !self.writable {
            return Err(CoreError::usage("archive is opened read-only"));
        }
        let commit_id = self.newest.body.commit_id + 1;
        let data_start = self.file_len()?;
        let payload = IndexPayload {
            commit_id,
            kind: IndexKind::Delta,
            entries: Vec::new(),
        };
        let (idx_off, idx_len, idx_tag) = append_record(
            &mut self.file,
            &self.header,
            &self.keys,
            fmt::R_INDEX_DELTA,
            0,
            &[0u8; 16],
            &payload.encode(self.header.archive_id()),
        )?;
        sync(&mut self.file)?;
        let body = CommitBody {
            commit_id,
            prev_offset: self.newest.offset,
            prev_tag: self.newest.tag,
            data_start,
            data_end: data_start,
            index_kind: IndexKind::Delta,
            segments: vec![Segment {
                offset: idx_off,
                frame_len: idx_len,
                tag: idx_tag,
            }],
            entry_count: self.entries.len() as u64,
            flags: 0,
            slot_generation: self.header.slot_generation,
            slot_table_digest: self.header.table_digest(self.header.active_table),
        };
        let (cmt_off, cmt_len, cmt_tag) = append_record(
            &mut self.file,
            &self.header,
            &self.keys,
            fmt::R_COMMIT,
            0,
            &[0u8; 16],
            &body.encode(self.header.archive_id()),
        )?;
        sync(&mut self.file)?;
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&cmt_tag[0..8]);
        let trailer = fmt::Trailer::encode(cmt_off, prefix, cmt_off + cmt_len + 48, commit_id);
        self.file
            .seek(SeekFrom::Start(cmt_off + cmt_len))
            .map_err(|e| CoreError::io(format!("seek key-state trailer: {e}")))?;
        self.file
            .write_all(&trailer)
            .map_err(|e| CoreError::io(format!("write key-state trailer: {e}")))?;
        sync(&mut self.file)?;
        let meta = CommitMeta {
            body,
            offset: cmt_off,
            frame_len: cmt_len,
            tag: cmt_tag,
            trailer_end: cmt_off + cmt_len + fmt::TRAILER_LEN as u64,
        };
        self.newest = meta.clone();
        self.chain.insert(0, meta);
        let max_walk = self.header.checkpoint_interval as usize * 2 + 16;
        if self.chain.len() > max_walk {
            self.chain.truncate(max_walk);
        }
        self.key_state_pending = false;
        self.recovery = None;
        Ok(())
    }

    fn commit_changed(
        &mut self,
        mut changed: Vec<Change>,
        force_checkpoint: bool,
        level: i32,
        mut progress: Option<ProgressFn<'_>>,
        progress_total: Option<u64>,
        truncated: u64,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<AddReport> {
        let started = Instant::now();
        let commit_id = self.newest.body.commit_id + 1;
        let data_start = self.file_len()?;
        let block_size = self.header.block_size as usize;
        let window = self.header.shuffle_window.max(1) as usize;
        let mut counters = Counters::default();
        let mut pending: Vec<Pending> = Vec::new();
        let mut blocks_written = 0usize;
        let files_total = changed.iter().filter(|c| c.source.is_some()).count();
        let mut files_done = 0usize;
        let mut bytes_done = 0u64;
        let mut blocks_done: u64 = 0;
        let mut blocks_reused = 0usize;
        let mut bytes_reused = 0u64;
        let file_len_at_start = self.file_len()?;
        // Total input bytes of this batch. A caller-provided total wins (it may
        // cover a batch wider than `changed`), otherwise the scanned sizes are
        // already exact - no second directory walk, no full-file hash pass.
        let scanned_total: u64 = changed
            .iter()
            .filter(|c| c.source.is_some())
            .map(|c| c.entry.size)
            .sum();
        let bytes_total = progress_total.filter(|t| *t > 0).unwrap_or(scanned_total);
        let blocks_total: u64 = changed
            .iter()
            .filter(|c| c.source.is_some())
            .map(|c| c.entry.size.div_ceil(block_size as u64))
            .sum();
        let mut emitter = Emitter::new(progress.take());
        if emitter.active() {
            emitter.force(Progress {
                phase: "data",
                files_done: 0,
                files_total,
                bytes_done: 0,
                bytes_total,
                blocks_done: 0,
                blocks_total,
                written_bytes: 0,
                ..Default::default()
            });
        }

        for ei in 0..changed.len() {
            check_cancel(cancel)?;
            let source = changed[ei].source.clone();
            let Some(path) = source else { continue };
            let size = changed[ei].entry.size;
            let display = changed[ei].path.clone();
            let reuse = changed[ei].reuse.clone();
            emitter.tick(Progress {
                phase: "data",
                files_done,
                files_total,
                bytes_done,
                bytes_total,
                current_file: display.clone(),
                current_file_bytes: 0,
                current_file_size: size,
                blocks_done,
                blocks_total,
                written_bytes: counters.data,
            });
            let mut input = File::open(&path)
                .map_err(|e| CoreError::io(format!("open {}: {e}", path.display())))?;
            let mut buf = vec![0u8; block_size];
            let mut bi = 0usize;
            let mut actual: u64 = 0;
            loop {
                let mut filled = 0usize;
                while filled < block_size {
                    let n = input
                        .read(&mut buf[filled..])
                        .map_err(|e| CoreError::io(format!("read {}: {e}", path.display())))?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                // Cancellation is checked per block, not only per file: a single
                // 10 GiB file must still stop within one 1 MiB block instead of
                // running to completion after the user pressed 取消. The load is a
                // relaxed atomic read on the writer thread - no measurable cost.
                check_cancel(cancel)?;
                // Block-aligned replacement: if the old block at this index has
                // identical plaintext, keep its immutable frame (same id, same
                // offset) instead of writing and re-encrypting a new one.
                if let Some(old) = reuse.as_ref().and_then(|e| e.blocks.get(bi)).cloned() {
                    let old_plain = crate::record::read_block(
                        &mut self.file,
                        &self.header,
                        &self.keys,
                        &old.id,
                        old.offset,
                        old.frame_len,
                        file_len_at_start,
                    )?;
                    if old_plain == &buf[..filled] {
                        if changed[ei].entry.blocks.len() <= bi {
                            changed[ei].entry.blocks.resize(
                                bi + 1,
                                fmt::BlockRef {
                                    id: [0u8; 16],
                                    offset: 0,
                                    frame_len: 0,
                                },
                            );
                        }
                        changed[ei].entry.blocks[bi] = old;
                        blocks_reused += 1;
                        bytes_reused += filled as u64;
                        bi += 1;
                        actual += filled as u64;
                        bytes_done += filled as u64;
                        blocks_done += 1;
                        emitter.tick(Progress {
                            phase: "data",
                            files_done,
                            files_total,
                            bytes_done,
                            bytes_total,
                            current_file: display.clone(),
                            current_file_bytes: actual,
                            current_file_size: size,
                            blocks_done,
                            blocks_total,
                            written_bytes: counters.data,
                        });
                        if filled < block_size {
                            break;
                        }
                        continue;
                    }
                }
                let (flags, payload) =
                    arkps_compression::compress_block(&buf[..filled], level).map_err(|e| {
                        CoreError::io(format!("compress {}: {e}", path.display()))
                    })?;
                let id = arkps_crypto::random_array::<16>()?;
                pending.push(Pending {
                    entry_idx: ei,
                    block_idx: bi,
                    id,
                    flags,
                    payload,
                });
                bi += 1;
                actual += filled as u64;
                bytes_done += filled as u64;
                blocks_done += 1;
                if pending.len() >= window {
                    flush_window(
                        &mut self.file,
                        &self.header,
                        &self.keys,
                        &mut pending,
                        &mut changed,
                        &mut counters,
                        &mut blocks_written,
                    )?;
                }
                // One block is at most `block_size` of work, so this is the
                // finest granularity a single large file can honestly report.
                emitter.tick(Progress {
                    phase: "data",
                    files_done,
                    files_total,
                    bytes_done,
                    bytes_total,
                    current_file: display.clone(),
                    current_file_bytes: actual,
                    current_file_size: size,
                    blocks_done,
                    blocks_total,
                    written_bytes: counters.data,
                });
                if filled < block_size {
                    break;
                }
            }
            changed[ei].entry.size = actual;
            changed[ei].entry.blocks.truncate(bi);
            files_done += 1;
            emitter.tick(Progress {
                phase: "data",
                files_done,
                files_total,
                bytes_done,
                bytes_total,
                current_file: display,
                current_file_bytes: actual,
                current_file_size: actual,
                blocks_done,
                blocks_total,
                written_bytes: counters.data,
            });
        }
        flush_window(
            &mut self.file,
            &self.header,
            &self.keys,
            &mut pending,
            &mut changed,
            &mut counters,
            &mut blocks_written,
        )?;

        let data_end = self.file_len()?;
        // Data is fully written but nothing is committed yet: say so instead of
        // letting the bar sit at 100 % while the commit is still pending.
        emitter.force(Progress {
            phase: "index",
            files_done,
            files_total,
            bytes_done,
            bytes_total,
            blocks_done,
            blocks_total,
            written_bytes: counters.data,
            ..Default::default()
        });
        // Cancellation is only safe before the live map is mutated / the index
        // record is written. Uncommitted DATA bytes are truncated by the next
        // writer, so a pre-commit cancel leaves the last commit authoritative.
        check_cancel(cancel)?;
        let checkpoint = force_checkpoint
            || commit_id % self.header.checkpoint_interval as u64 == 0
            || self.index_bytes_since_checkpoint >= 4 * 1024 * 1024;

        // Apply to the live map before encoding so a Full checkpoint contains
        // the complete post-commit state.
        for c in &changed {
            let path = &c.path;
            let entry = &c.entry;
            if entry.is_live() {
                self.entries.insert(path.clone(), entry.clone());
            } else {
                self.entries.remove(path);
            }
        }
        if self.entries.len() > fmt::MAX_INDEX_ENTRIES as usize {
            return Err(CoreError::structure("live entry count exceeds format limit"));
        }

        let index_entries: Vec<(String, Entry)> = if checkpoint {
            self.entries
                .iter()
                .filter(|(_, e)| e.is_live())
                .map(|(p, e)| (p.clone(), e.clone()))
                .collect()
        } else {
            changed
                .iter()
                .map(|c| {
                    (
                        c.path.clone(),
                        self.entries
                            .get(&c.path)
                            .cloned()
                            .unwrap_or_else(Entry::tombstone),
                    )
                })
                .collect()
        };
        let index_payload = IndexPayload {
            commit_id,
            kind: if checkpoint {
                IndexKind::Full
            } else {
                IndexKind::Delta
            },
            entries: index_entries,
        };
        let index_plain = index_payload.encode(self.header.archive_id());
        let index_type = if checkpoint {
            fmt::R_INDEX_FULL
        } else {
            fmt::R_INDEX_DELTA
        };
        let (idx_off, idx_len, idx_tag) = append_record(
            &mut self.file,
            &self.header,
            &self.keys,
            index_type,
            0,
            &[0u8; 16],
            &index_plain,
        )?;
        counters.index = idx_len;
        sync(&mut self.file)?;
        arkps_storage::fault("after_index_sync");
        emitter.force(Progress {
            phase: "commit",
            files_done,
            files_total,
            bytes_done,
            bytes_total,
            blocks_done,
            blocks_total,
            written_bytes: counters.data + counters.index,
            ..Default::default()
        });

        let body = CommitBody {
            commit_id,
            prev_offset: self.newest.offset,
            prev_tag: self.newest.tag,
            data_start,
            data_end,
            index_kind: if checkpoint {
                IndexKind::Full
            } else {
                IndexKind::Delta
            },
            segments: vec![Segment {
                offset: idx_off,
                frame_len: idx_len,
                tag: idx_tag,
            }],
            entry_count: index_payload.entries.len() as u64,
            flags: 0,
            slot_generation: self.header.slot_generation,
            slot_table_digest: self.header.table_digest(self.header.active_table),
        };
        let commit_plain = body.encode(self.header.archive_id());
        let (cmt_off, cmt_len, cmt_tag) = append_record(
            &mut self.file,
            &self.header,
            &self.keys,
            fmt::R_COMMIT,
            0,
            &[0u8; 16],
            &commit_plain,
        )?;
        counters.commit = cmt_len;
        sync(&mut self.file)?;
        arkps_storage::fault("after_commit_sync");

        let mut prefix: [u8; 8] = [0u8; 8];
        prefix.copy_from_slice(&cmt_tag[0..8]);
        let trailer = fmt::Trailer::encode(cmt_off, prefix, cmt_off + cmt_len + 48, commit_id);

        if std::env::var("ARKPS_FAULT").as_deref() == Ok("torn_trailer") {
            self.file
                .seek(SeekFrom::Start(cmt_off + cmt_len))
                .map_err(|e| CoreError::io(format!("seek trailer: {e}")))?;
            self.file
                .write_all(&trailer[0..16])
                .map_err(|e| CoreError::io(format!("write torn trailer: {e}")))?;
            self.file
                .flush()
                .map_err(|e| CoreError::io(format!("flush torn trailer: {e}")))?;
            arkps_storage::fault("torn_trailer");
        }
        self.file
            .seek(SeekFrom::Start(cmt_off + cmt_len))
            .map_err(|e| CoreError::io(format!("seek trailer: {e}")))?;
        self.file
            .write_all(&trailer)
            .map_err(|e| CoreError::io(format!("write trailer: {e}")))?;
        counters.trailer = fmt::TRAILER_LEN as u64;
        sync(&mut self.file)?;
        arkps_storage::fault("after_trailer_sync");

        let meta = CommitMeta {
            body,
            offset: cmt_off,
            frame_len: cmt_len,
            tag: cmt_tag,
            trailer_end: cmt_off + cmt_len + fmt::TRAILER_LEN as u64,
        };
        self.newest = meta.clone();
        if checkpoint {
            self.chain = vec![meta];
            self.index_bytes_since_checkpoint = 0;
        } else {
            self.chain.insert(0, meta);
            self.index_bytes_since_checkpoint += idx_len;
            let max_walk = self.header.checkpoint_interval as usize * 2 + 16;
            if self.chain.len() > max_walk {
                self.chain.truncate(max_walk);
            }
        }
        self.recovery = None;
        let archive_bytes = self.file_len()?;
        let total = counters.data + counters.index + counters.commit + counters.trailer;
        emitter.force(Progress {
            phase: "done",
            files_done,
            files_total,
            bytes_done: bytes_total.max(bytes_done),
            bytes_total: bytes_total.max(bytes_done),
            blocks_done,
            blocks_total,
            written_bytes: archive_bytes.saturating_sub(file_len_at_start),
            ..Default::default()
        });

        Ok(AddReport {
            commit_id,
            entries: changed.len(),
            blocks: blocks_written + blocks_reused,
            blocks_reused,
            bytes_reused,
            data_bytes: counters.data,
            index_bytes: counters.index,
            commit_bytes: counters.commit,
            trailer_bytes: counters.trailer,
            total_bytes: total,
            archive_bytes,
            checkpoint,
            recovery_truncated: truncated,
            skipped: Vec::new(),
            excluded: Vec::new(),
            duration_ms: started.elapsed().as_millis(),
        })
    }
}

fn flush_window(
    file: &mut File,
    header: &Header,
    keys: &KeySet,
    pending: &mut Vec<Pending>,
    changed: &mut [Change],
    counters: &mut Counters,
    blocks_written: &mut usize,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut order: Vec<usize> = (0..pending.len()).collect();
    if order.len() > 1 {
        for i in (1..order.len()).rev() {
            let r = arkps_crypto::random_array::<8>()?;
            let j = (u64::from_le_bytes(r) % (i as u64 + 1)) as usize;
            order.swap(i, j);
        }
    }
    let mut refs: Vec<(usize, usize, fmt::BlockRef)> = Vec::with_capacity(pending.len());
    for idx in order {
        let p = &pending[idx];
        let (off, len, _tag) =
            append_record(file, header, keys, fmt::R_DATA, p.flags, &p.id, &p.payload)?;
        counters.data += len;
        refs.push((
            p.entry_idx,
            p.block_idx,
            fmt::BlockRef {
                id: p.id,
                offset: off,
                frame_len: len,
            },
        ));
    }
    for (ei, bi, r) in refs {
        let e = &mut changed[ei].entry;
        if e.blocks.len() <= bi {
            e.blocks.resize(
                bi + 1,
                fmt::BlockRef {
                    id: [0u8; 16],
                    offset: 0,
                    frame_len: 0,
                },
            );
        }
        e.blocks[bi] = r;
        *blocks_written += 1;
    }
    pending.clear();
    sync(file)?;
    arkps_storage::fault("after_data_window");
    Ok(())
}

/// Sorted live index (used by compaction).
pub(crate) fn live_index(entries: &BTreeMap<String, Entry>) -> Vec<(String, Entry)> {
    entries
        .iter()
        .filter(|(_, e)| e.is_live())
        .map(|(p, e)| (p.clone(), e.clone()))
        .collect()
}




fn check_cancel(cancel: Option<&std::sync::atomic::AtomicBool>) -> Result<()> {
    use std::sync::atomic::Ordering;
    if let Some(c) = cancel {
        if c.load(Ordering::Relaxed) {
            return Err(CoreError::new(
                ErrorKind::Cancelled,
                "operation cancelled before commit",
            ));
        }
    }
    Ok(())
}
