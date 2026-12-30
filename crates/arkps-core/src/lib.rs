//! ARK-PS core: archive lifecycle, transactions, index checkpoints, compaction.
//!
//! Public surface is intentionally small; the CLI and the recovery tool are the
//! only consumers. Every error carries a stable [`ErrorKind`] so callers can map
//! it to an exit code without matching on message text.

mod api;
mod archive;
mod compact;
mod error;
mod fault;
mod keylife;
mod keys;
mod reader;
mod record;
mod writer;

pub use api::{
    create_session, create_session_with_progress, ApiError, ApiResult, ArchiveEntry, ArchiveHandle,
    ArchiveMetadata, ArchiveSession, CancellationToken, EntryKind, ErrorCode, OperationOutcome,
    OperationProgress, OperationResult, ProgressCallback,
};
pub use archive::{
    inspect_kdf_cost, verify_full_chain, verify_full_chain_file, Archive, CommitInfo, CommitMeta,
    KdfCostInfo, OpenStats, RecoveryInfo,
};
pub use compact::{compact, compact_with_progress, CompactOptions, CompactReport};
pub use error::{CoreError, ErrorKind, Result};
pub use keylife::{
    change_password, migrate, rotate_dek, rotate_dek_with, validate_new_password,
    ChangePasswordOptions, ChangePasswordReport, MigrateOptions, MigrateReport, RotateDekOptions,
    RotateDekReport,
};
pub use reader::{
    extract_one_to_vec, glob_match, ArchiveStatistics, EntryInfo, EntrySort, ExtractOptions,
    ExtractReport, InspectReport, VerifyReport, relative_dest, sanitize_windows_component,
};
pub use writer::{
    collect_inputs, collect_inputs_excluding, collect_inputs_excluding_with, create_archive,
    create_archive_with_progress, AddOptions, AddReport, ConflictPolicy, CreateOptions, InputItem,
    Progress, ProgressFn, ScanStats,
};

use std::path::Path;

use crate::error::CoreError as CE;

#[derive(Debug, Clone, Default)]
pub struct RecoverReport {
    pub commit_id: u64,
    pub recovery: Option<RecoveryInfo>,
    pub truncated_bytes: u64,
    pub archive_bytes: u64,
    pub entries: usize,
    pub verified_blocks: usize,
}

/// Offline recovery entry point: opens with the writer lock, reports the newest
/// authenticated commit, optionally truncates uncommitted trailing bytes, and
/// verifies every live block before claiming the archive is usable.
pub fn recover(
    path: &Path,
    password: &[u8],
    scan_mib: u64,
    truncate: bool,
) -> Result<RecoverReport> {
    let writer = arkps_storage::open_writer(path)?;
    let (file, lock) = writer.split();
    let mut archive = Archive::open_shared_writer(path, file, lock, password, scan_mib)?;
    let recovery = archive.recovery.clone();
    let truncated_bytes = if truncate {
        archive.truncate_uncommitted_tail()?
    } else {
        0
    };
    if truncate && truncated_bytes > 0 {
        // Refresh in place: the archive still owns the exclusive handle and the
        // path lock, so we must not reopen the path (that would self-deadlock on
        // the path lock) and must not hand a window to another writer.
        archive.refresh()?;
    }
    let verify = archive.verify(true)?;
    Ok(RecoverReport {
        commit_id: archive.newest.body.commit_id,
        recovery,
        truncated_bytes,
        archive_bytes: archive.file_len()?,
        entries: archive.entries.len(),
        verified_blocks: verify.blocks_checked,
    })
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn ensure_writable(path: &Path) -> Result<()> {
    if !path.exists() {
        return Err(CE::not_found(format!("no such archive: {}", path.display())));
    }
    Ok(())
}
