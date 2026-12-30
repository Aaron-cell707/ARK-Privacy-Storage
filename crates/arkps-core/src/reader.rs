//! Read-side operations: list/extract/verify/inspect.
//!
//! Extraction never publishes unauthenticated bytes: each file is written to a
//! temporary file in the destination directory, fsynced, size-checked and only
//! then renamed into place. A failure removes the temporary file, so a failed
//! extract cannot be mistaken for a complete restore.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use arkps_format::{self as fmt, Entry};

use crate::archive::{Archive, RecoveryInfo};
use crate::error::{CoreError, ErrorKind, Result};
use crate::record::{get_file_len, read_block};
use crate::writer::Progress;

/// Minimum gap between two block-level extraction callbacks.
const EXTRACT_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_millis(120);

#[derive(Debug, Clone, Default)]
pub struct ExtractOptions {
    pub output: PathBuf,
    pub include: Option<String>,
    pub paths: Vec<String>,
    pub progress: bool,
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

#[derive(Debug, Clone, Default)]
pub struct ExtractReport {
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
    pub selected: usize,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    pub commits_checked: usize,
    pub entries: usize,
    pub blocks_checked: usize,
    pub bytes_checked: u64,
    pub full: bool,
    pub recovery: Option<RecoveryInfo>,
}

#[derive(Debug, Clone, Default)]
pub struct InspectReport {
    pub archive_id: String,
    pub format_version: u16,
    pub suite: u16,
    pub block_size: u32,
    pub shuffle_window: u32,
    pub checkpoint_interval: u32,
    pub kdf_m_cost_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
    pub key_slots: usize,
    pub active_slot: u8,
    pub file_bytes: u64,
    pub entries: usize,
    pub live_bytes: u64,
    pub commits_in_memory: usize,
    pub newest_commit_id: u64,
    pub newest_offset: u64,
    pub checkpoint_used: bool,
    pub recovery: Option<RecoveryInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntrySort {
    Path,
    Size,
    Blocks,
}

#[derive(Debug, Clone)]
pub struct EntryInfo {
    pub path: String,
    pub kind: u8,
    pub is_dir: bool,
    pub size: u64,
    pub blocks: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ArchiveStatistics {
    pub entries: usize,
    pub files: usize,
    pub directories: usize,
    pub live_bytes: u64,
    pub archive_bytes: u64,
    pub data_blocks: usize,
    pub newest_commit: u64,
    pub commits_in_memory: usize,
}

impl Archive {
    pub fn entry_infos(
        &self,
        prefix: Option<&str>,
        sort: EntrySort,
        descending: bool,
    ) -> Vec<EntryInfo> {
        let mut out: Vec<EntryInfo> = self
            .entries
            .iter()
            .filter(|(p, e)| {
                e.is_live()
                    && prefix
                        .map(|pre| p.as_str() == pre || p.starts_with(&format!("{pre}/")))
                        .unwrap_or(true)
            })
            .map(|(p, e)| EntryInfo {
                path: p.clone(),
                kind: e.kind,
                is_dir: e.kind == fmt::KIND_DIR,
                size: e.size,
                blocks: e.blocks.len(),
            })
            .collect();
        match sort {
            EntrySort::Path => out.sort_by(|a, b| a.path.cmp(&b.path)),
            EntrySort::Size => out.sort_by(|a, b| a.size.cmp(&b.size).then(a.path.cmp(&b.path))),
            EntrySort::Blocks => {
                out.sort_by(|a, b| a.blocks.cmp(&b.blocks).then(a.path.cmp(&b.path)))
            }
        }
        if descending {
            out.reverse();
        }
        out
    }

    /// Metadata-only search: never decrypts file contents. `*` / `?` switch to
    /// glob matching; otherwise a case-insensitive substring match is used.
    pub fn search_entries(&self, query: &str, limit: usize) -> Vec<EntryInfo> {
        let q = query.to_ascii_lowercase();
        let glob = query.contains('*') || query.contains('?');
        let mut out = Vec::new();
        for (p, e) in self.entries.iter() {
            if !e.is_live() {
                continue;
            }
            let lower = p.to_ascii_lowercase();
            let hit = if glob {
                glob_match(&q, &lower)
            } else {
                lower.contains(&q)
            };
            if hit {
                out.push(EntryInfo {
                    path: p.clone(),
                    kind: e.kind,
                    is_dir: e.kind == fmt::KIND_DIR,
                    size: e.size,
                    blocks: e.blocks.len(),
                });
                if limit > 0 && out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    pub fn statistics(&self) -> ArchiveStatistics {
        let mut s = ArchiveStatistics {
            entries: self.entries.len(),
            newest_commit: self.newest.body.commit_id,
            commits_in_memory: self.chain.len(),
            ..Default::default()
        };
        for e in self.entries.values().filter(|e| e.is_live()) {
            if e.kind == fmt::KIND_DIR {
                s.directories += 1;
            } else {
                s.files += 1;
                s.live_bytes += e.size;
                s.data_blocks += e.blocks.len();
            }
        }
        s.archive_bytes = self.file_len().unwrap_or(0);
        s
    }
}

impl Archive {
    pub fn inspect(&mut self) -> Result<InspectReport> {
        let kdf = self.primary_kdf();
        Ok(InspectReport {
            archive_id: fmt::hex16(self.header.archive_id()),
            format_version: self.header.version,
            suite: self.header.suite,
            block_size: self.header.block_size,
            shuffle_window: self.header.shuffle_window,
            checkpoint_interval: self.header.checkpoint_interval,
            kdf_m_cost_kib: kdf.map(|k| k.m_cost_kib).unwrap_or(0),
            kdf_t_cost: kdf.map(|k| k.t_cost).unwrap_or(0),
            kdf_p_cost: kdf.map(|k| k.p_cost).unwrap_or(0),
            key_slots: self.header.active_slots().len(),
            active_slot: self.slot_index.unwrap_or(self.header.active_slot as usize) as u8,
            file_bytes: self.file_len()?,
            entries: self.entries.len(),
            live_bytes: self.live_bytes(),
            commits_in_memory: self.chain.len(),
            newest_commit_id: self.newest.body.commit_id,
            newest_offset: self.newest.offset,
            checkpoint_used: self.stats.checkpoint_used,
            recovery: self.recovery.clone(),
        })
    }

    pub fn verify(&mut self, full: bool) -> Result<VerifyReport> {
        self.verify_with_progress(full, None)
    }

    /// Full / sampled verification with real progress. `full` reads every live
    /// block; the sampled mode stops after 64 blocks, so the reported total is
    /// adjusted to what will actually be read.
    pub fn verify_with_progress(
        &mut self,
        full: bool,
        mut progress: Option<&mut dyn FnMut(Progress)>,
    ) -> Result<VerifyReport> {
        let file_len = get_file_len(&self.file)?;
        let mut blocks = 0usize;
        let mut bytes = 0u64;
        let entries: Vec<(String, Entry)> = self
            .entries
            .iter()
            .map(|(p, e)| (p.clone(), e.clone()))
            .collect();
        let mut blocks_total: u64 = 0;
        let mut counted = 0usize;
        for (_, e) in &entries {
            if e.kind != fmt::KIND_FILE {
                continue;
            }
            let take = if full {
                e.blocks.len()
            } else {
                e.blocks.len().min(64usize.saturating_sub(counted))
            };
            blocks_total += take as u64;
            counted += take;
            if !full && counted >= 64 {
                break;
            }
        }
        let mut bytes_total: u64 = entries
            .iter()
            .filter(|(_, e)| e.kind == fmt::KIND_FILE)
            .map(|(_, e)| e.size)
            .sum();
        if !full {
            bytes_total = bytes_total.min(64 * self.header.block_size as u64);
        }
        let mut last_emit = std::time::Instant::now()
            .checked_sub(EXTRACT_PROGRESS_INTERVAL)
            .unwrap_or_else(std::time::Instant::now);
        for (path, entry) in &entries {
            if entry.kind != fmt::KIND_FILE {
                continue;
            }
            let mut size = 0u64;
            for b in &entry.blocks {
                let data = read_block(
                    &mut self.file,
                    &self.header,
                    &self.keys,
                    &b.id,
                    b.offset,
                    b.frame_len,
                    file_len,
                )?;
                size += data.len() as u64;
                blocks += 1;
                bytes += data.len() as u64;
                if let Some(cb) = progress.as_deref_mut() {
                    if last_emit.elapsed() >= EXTRACT_PROGRESS_INTERVAL {
                        last_emit = std::time::Instant::now();
                        cb(Progress {
                            phase: "verify",
                            files_done: 0,
                            files_total: 0,
                            bytes_done: bytes,
                            bytes_total,
                            current_file: path.clone(),
                            current_file_bytes: size,
                            current_file_size: entry.size,
                            blocks_done: blocks as u64,
                            blocks_total: if full { blocks_total } else { blocks_total.max(blocks as u64) },
                            ..Default::default()
                        });
                    }
                }
                if !full && blocks >= 64 {
                    break;
                }
            }
            if full && size != entry.size {
                return Err(CoreError::structure(format!(
                    "size mismatch for {path}: blocks contain {size} B, index says {} B",
                    entry.size
                )));
            }
            if !full && blocks >= 64 {
                break;
            }
        }
        if let Some(cb) = progress.as_deref_mut() {
            cb(Progress {
                phase: "verify",
                bytes_done: bytes,
                bytes_total: bytes_total.max(bytes),
                blocks_done: blocks as u64,
                blocks_total: blocks_total.max(blocks as u64),
                ..Default::default()
            });
        }
        Ok(VerifyReport {
            commits_checked: self.chain.len(),
            entries: self.entries.len(),
            blocks_checked: blocks,
            bytes_checked: bytes,
            full,
            recovery: self.recovery.clone(),
        })
    }

    pub fn extract(
        &mut self,
        opts: &ExtractOptions,
        mut progress: Option<&mut dyn FnMut(Progress)>,
    ) -> Result<ExtractReport> {
        if opts.output.as_os_str().is_empty() {
            return Err(CoreError::usage("missing output directory"));
        }
        std::fs::create_dir_all(&opts.output)
            .map_err(|e| CoreError::io(format!("create output dir: {e}")))?;
        let root = std::fs::canonicalize(&opts.output)
            .map_err(|e| CoreError::io(format!("canonicalize output: {e}")))?;

        let selection = select_entries(self, opts)?;
        // Different archive paths can collapse to the same Windows name after
        // sanitization (`a:b` vs `a?b` -> `a_b`) or differ only by case. Never
        // let one selected entry silently replace another on disk.
        let mut mapped: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for (path, _) in &selection {
            let key = dest_key(&relative_dest(&root, path));
            if let Some(prev) = mapped.insert(key, path.clone()) {
                return Err(CoreError::structure(format!(
                    "archive entries map to the same output name: {prev} vs {path}"
                )));
            }
        }
        let files_total = selection
            .iter()
            .filter(|(_, e)| e.kind == fmt::KIND_FILE)
            .count();
        let bytes_total: u64 = selection
            .iter()
            .filter(|(_, e)| e.kind == fmt::KIND_FILE)
            .map(|(_, e)| e.size)
            .sum();
        let file_len = get_file_len(&self.file)?;
        let mut report = ExtractReport::default();
        let mut seq = 0u64;
        let mut last_emit = std::time::Instant::now()
            .checked_sub(EXTRACT_PROGRESS_INTERVAL)
            .unwrap_or_else(std::time::Instant::now);

        for (path, entry) in &selection {
            if let Some(c) = &opts.cancel {
                if c.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(CoreError::new(
                        ErrorKind::Cancelled,
                        "extraction cancelled; already published files are intact",
                    ));
                }
            }
            let dest = relative_dest(&root, path);
            if !dest.starts_with(&root) {
                return Err(CoreError::structure(format!(
                    "path escapes output directory: {path}"
                )));
            }
            if entry.kind == fmt::KIND_DIR {
                ensure_no_reparse(&root, &dest)?;
                std::fs::create_dir_all(&dest)
                    .map_err(|e| CoreError::io(format!("create dir {}: {e}", dest.display())))?;
                let real = std::fs::canonicalize(&dest).map_err(|e| {
                    CoreError::io(format!("canonicalize dir {}: {e}", dest.display()))
                })?;
                if !real.starts_with(&root) {
                    return Err(CoreError::structure(format!(
                        "directory escaped output directory: {path}"
                    )));
                }
                report.dirs += 1;
                continue;
            }
            report.selected += 1;
            ensure_no_reparse(&root, &dest)?;
            let parent = dest
                .parent()
                .ok_or_else(|| CoreError::usage("output path has no parent"))?;
            ensure_no_reparse(&root, parent)?;
            std::fs::create_dir_all(parent)
                .map_err(|e| CoreError::io(format!("create parent {}: {e}", parent.display())))?;
            let real_parent = std::fs::canonicalize(parent).map_err(|e| {
                CoreError::io(format!("canonicalize parent {}: {e}", parent.display()))
            })?;
            if !real_parent.starts_with(&root) {
                return Err(CoreError::structure(format!(
                    "parent escaped output directory: {path}"
                )));
            }
            let tmp = parent.join(format!(
                ".arkps-part-{}-{}.tmp",
                std::process::id(),
                seq
            ));
            seq += 1;
            let write_result = (|| -> Result<u64> {
                let mut w = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)
                    .map_err(|e| CoreError::io(format!("create {}: {e}", tmp.display())))?;
                let mut size = 0u64;
                for b in &entry.blocks {
                    let data = read_block(
                        &mut self.file,
                        &self.header,
                        &self.keys,
                        &b.id,
                        b.offset,
                        b.frame_len,
                        file_len,
                    )?;
                    crate::fault::check_output_write(data.len() as u64)?;
                    w.write_all(&data)
                        .map_err(|e| CoreError::io(format!("write {}: {e}", tmp.display())))?;
                    size += data.len() as u64;
                    // One block per callback is too noisy for a multi-GiB
                    // entry; 120 ms is the same cadence the writer uses.
                    if let Some(cb) = progress.as_mut() {
                        if last_emit.elapsed() >= EXTRACT_PROGRESS_INTERVAL {
                            last_emit = std::time::Instant::now();
                            cb(Progress {
                                phase: "extract",
                                files_done: report.files,
                                files_total,
                                bytes_done: report.bytes + size,
                                bytes_total,
                                current_file: path.clone(),
                                current_file_bytes: size,
                                current_file_size: entry.size,
                                ..Default::default()
                            });
                        }
                    }
                }
                if size != entry.size {
                    return Err(CoreError::structure(format!(
                        "extracted size mismatch for {path}: {size} != {}",
                        entry.size
                    )));
                }
                arkps_storage::sync_all(&mut w)
                    .map_err(|e| CoreError::io(format!("fsync {}: {e}", tmp.display())))?;
                Ok(size)
            })();
            let size = match write_result {
                Ok(s) => s,
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
            };
            // The temp file is already fsynced. Re-check the final leaf so a
            // pre-existing symlink/junction is never replaced or followed.
            ensure_no_reparse(&root, &dest)?;
            if std::fs::symlink_metadata(&dest).is_ok() {
                let _ = std::fs::remove_file(&tmp);
                return Err(CoreError::new(
                    ErrorKind::Conflict,
                    format!(
                        "refusing to overwrite existing file at extraction target: {}",
                        dest.display()
                    ),
                ));
            }
            let real_parent = std::fs::canonicalize(parent).map_err(|e| {
                CoreError::io(format!("canonicalize parent {}: {e}", parent.display()))
            })?;
            if !real_parent.starts_with(&root) {
                let _ = std::fs::remove_file(&tmp);
                return Err(CoreError::structure(format!(
                    "parent escaped output directory before publish: {path}"
                )));
            }
            publish_no_replace(&tmp, &dest).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    CoreError::new(
                        ErrorKind::Conflict,
                        format!(
                            "refusing to overwrite existing file at extraction target: {}",
                            dest.display()
                        ),
                    )
                } else {
                    CoreError::io(format!("publish {}: {e}", dest.display()))
                }
            })?;
            report.files += 1;
            report.bytes += size;
            if let Some(cb) = progress.as_mut() {
                cb(Progress {
                    phase: "extract",
                    files_done: report.files,
                    files_total,
                    bytes_done: report.bytes,
                    bytes_total,
                    current_file: path.clone(),
                    current_file_bytes: size,
                    current_file_size: size,
                    ..Default::default()
                });
            }
        }
        Ok(report)
    }
    /// Extract entries as they existed at an earlier commit without modifying
    /// the archive. The current entry map is temporarily swapped for the
    /// replayed historical one; every block is still authenticated on read.
    pub fn extract_at(
        &mut self,
        commit: u64,
        opts: &ExtractOptions,
        progress: Option<&mut dyn FnMut(Progress)>,
    ) -> Result<ExtractReport> {
        let state = self.state_at(commit)?;
        let current = std::mem::replace(&mut self.entries, state);
        let result = self.extract(opts, progress);
        self.entries = current;
        result
    }
}

fn select_entries(archive: &Archive, opts: &ExtractOptions) -> Result<Vec<(String, Entry)>> {
    let mut out: Vec<(String, Entry)> = Vec::new();
    if !opts.paths.is_empty() {
        for want in &opts.paths {
            fmt::validate_path(want)?;
            let exact = archive
                .entries
                .get(want)
                .ok_or_else(|| CoreError::not_found(format!("no such entry: {want}")))?;
            out.push((want.clone(), exact.clone()));
            if exact.kind == fmt::KIND_DIR {
                let prefix = format!("{want}/");
                for (p, e) in &archive.entries {
                    if p.starts_with(&prefix) {
                        out.push((p.clone(), e.clone()));
                    }
                }
            }
        }
    } else {
        for (p, e) in &archive.entries {
            let base = p.rsplit('/').next().unwrap_or(p);
            let keep = match &opts.include {
                Some(pat) => glob_match(pat, base) || glob_match(pat, p),
                None => true,
            };
            if keep {
                out.push((p.clone(), e.clone()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    Ok(out)
}

/// Small wildcard matcher: `*` = any sequence, `?` = one character.
pub fn glob_match(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Read a single entry to memory (tests and recovery tooling).
pub fn extract_one_to_vec(archive: &mut Archive, path: &str) -> Result<Vec<u8>> {
    fmt::validate_path(path)?;
    let entry = archive
        .entries
        .get(path)
        .ok_or_else(|| CoreError::not_found(format!("no such entry: {path}")))?
        .clone();
    if entry.kind != fmt::KIND_FILE {
        return Err(CoreError::usage(format!("not a file: {path}")));
    }
    let file_len = get_file_len(&archive.file)?;
    let mut out = Vec::with_capacity(entry.size as usize);
    for b in &entry.blocks {
        out.extend_from_slice(&read_block(
            &mut archive.file,
            &archive.header,
            &archive.keys,
            &b.id,
            b.offset,
            b.frame_len,
            file_len,
        )?);
    }
    if out.len() as u64 != entry.size {
        return Err(CoreError::structure(format!(
            "size mismatch for {path}: {} != {}",
            out.len(),
            entry.size
        )));
    }
    Ok(out)
}

/// Copy an archive byte-for-byte (tests: "archive copied alone still restores").
pub fn copy_archive(source: &Path, dest: &Path) -> Result<u64> {
    std::fs::copy(source, dest)
        .map_err(|e| CoreError::io(format!("copy archive: {e}")))
}

pub fn ensure_file(path: &Path) -> Result<File> {
    File::open(path).map_err(|e| CoreError::new(ErrorKind::Io, format!("open {}: {e}", path.display())))
}

/// Live entries helper for reporting.
pub fn entry_kind_label(e: &Entry) -> &'static str {
    match e.kind {
        fmt::KIND_DIR => "dir",
        fmt::KIND_FILE => "file",
        _ => "deleted",
    }
}

pub fn relative_dest(root: &Path, archive_path: &str) -> PathBuf {
    let mut dest = root.to_path_buf();
    for comp in archive_path.split('/') {
        dest.push(sanitize_windows_component(comp));
    }
    dest
}

/// Windows reinterprets device names even with an extension (`CON.txt`) and
/// strips trailing dots/spaces. Archives from other systems may legitimately
/// contain such names, so extraction renames them with a leading `_` instead of
/// refusing the whole file. Validated paths never contain `.`/`..` or separators.
pub fn sanitize_windows_component(comp: &str) -> String {
    // P5: ':' is not a normal filename character on Windows; it addresses an
    // alternate data stream. Other Win32-invalid characters make extraction
    // fail late with os error 123. Map them to '_' here so a cross-platform
    // archive cannot create hidden streams or fail only at publish time.
    let cleaned: String = comp
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            _ => c,
        })
        .collect();
    let trimmed = cleaned.trim_end_matches([' ', '.']);
    let base = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = base.to_ascii_uppercase();
    let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0');
    let mut out = if reserved {
        format!("_{comp}")
    } else {
        cleaned
    };
    while out.ends_with(' ') || out.ends_with('.') {
        out.pop();
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

/// Comparison key for a destination path. Windows compares names
/// case-insensitively and ignores trailing spaces/dots, which
/// `sanitize_windows_component` already strips.
fn dest_key(path: &Path) -> String {
    let s = path.to_string_lossy();
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s.into_owned()
    }
}

/// Publish a fully written and synced temp file without ever replacing an
/// existing destination. `hard_link` is atomic and fails with `AlreadyExists`,
/// unlike `rename`, which silently replaces on Windows and POSIX.
fn publish_no_replace(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::hard_link(tmp, dest)?;
    // `dest` now owns the data; a leftover temp name is harmless.
    let _ = std::fs::remove_file(tmp);
    Ok(())
}

/// Refuse to follow any existing reparse point (junction / symlink / mount
/// point) between the canonical output root and an extraction destination.
/// `dest` is built from validated archive components and is lexically inside
/// `root`; this check closes the Windows junction escape that a lexical
/// `starts_with` cannot see. A concurrent directory swap remains a TOCTOU
/// window and is documented as a local-attacker limitation.
fn ensure_no_reparse(root: &Path, dest: &Path) -> Result<()> {
    let rel = dest.strip_prefix(root).map_err(|_| {
        CoreError::structure(format!(
            "path escapes output directory: {}",
            dest.display()
        ))
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if is_reparse_point(&meta) => {
                return Err(CoreError::structure(format!(
                    "refusing to extract through reparse point: {}",
                    cur.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CoreError::io(format!(
                    "inspect extraction path {}: {e}",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(test)]
mod p5_tests {
    use super::*;

    #[test]
    fn windows_invalid_and_ads_characters_are_sanitized() {
        assert_eq!(sanitize_windows_component("foo.txt:evil"), "foo.txt_evil");
        assert_eq!(sanitize_windows_component("a<b>c|d?e*f"), "a_b_c_d_e_f");
        assert_eq!(sanitize_windows_component("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_windows_component("normal-中文.txt"), "normal-中文.txt");
    }
}
