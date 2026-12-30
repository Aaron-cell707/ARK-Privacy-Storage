//! Deterministic I/O fault injection for P3-M12 tests.
//!
//! Enabled only by the `ARKPS_FAULT_IO` environment variable so normal
//! operation is byte-for-byte unchanged. This is a test seam, not a user
//! feature:
//!
//! * `disk_full:<bytes>`  — fail before crossing the byte budget with
//!   `ErrorKind::DiskFull`.
//! * `short_write:<bytes>` — write a prefix and then return an I/O error,
//!   leaving an uncommitted tail exactly like a real short write.
//! * `fsync_fail:<n>`     — make the n-th `fsync` call fail.
//!
//! Counters are per process. Each CLI/GUI job is a separate process, so tests
//! get a fresh budget without any global reset hook.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{CoreError, ErrorKind, Result};

static WRITTEN: AtomicU64 = AtomicU64::new(0);
static SYNCS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WritePlan {
    Full,
    DiskFull,
    Short(usize),
}

pub(crate) fn plan_write(len: u64) -> WritePlan {
    let Ok(spec) = std::env::var("ARKPS_FAULT_IO") else {
        return WritePlan::Full;
    };
    let mut parts = spec.split(':');
    let kind = parts.next().unwrap_or("");
    let limit: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let written = WRITTEN.load(Ordering::Relaxed);
    let would_end = written.saturating_add(len);
    match kind {
        "disk_full" if would_end > limit => WritePlan::DiskFull,
        "short_write" if would_end > limit => {
            WritePlan::Short(limit.saturating_sub(written) as usize)
        }
        _ => WritePlan::Full,
    }
}

pub(crate) fn account_write(len: u64) {
    WRITTEN.fetch_add(len, Ordering::Relaxed);
}

pub(crate) fn disk_full_error() -> CoreError {
    CoreError::new(
        ErrorKind::DiskFull,
        "injected disk-full condition (ARKPS_FAULT_IO=disk_full)".to_string(),
    )
}

pub(crate) fn short_write_error() -> CoreError {
    CoreError::io("injected short write (ARKPS_FAULT_IO=short_write)")
}

/// Guard for extract output. Reuses the same byte budget so a test can model
/// the target volume filling while writing.
pub(crate) fn check_output_write(len: u64) -> Result<()> {
    match plan_write(len) {
        WritePlan::Full => Ok(()),
        WritePlan::DiskFull => Err(disk_full_error()),
        WritePlan::Short(_) => Err(CoreError::new(
            ErrorKind::DiskFull,
            "injected output short write (ARKPS_FAULT_IO=short_write)".to_string(),
        )),
    }
}

pub(crate) fn before_fsync() -> Result<()> {
    let n = SYNCS.fetch_add(1, Ordering::Relaxed) + 1;
    let Ok(spec) = std::env::var("ARKPS_FAULT_IO") else {
        return Ok(());
    };
    let mut parts = spec.split(':');
    if parts.next() == Some("fsync_fail") {
        let target: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
        if n == target {
            return Err(CoreError::io(format!(
                "injected fsync failure at call {n} (ARKPS_FAULT_IO=fsync_fail)"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_plan_are_bounded() {
        // No environment variable in unit tests: writes are always full.
        assert_eq!(plan_write(u64::MAX), WritePlan::Full);
        account_write(1);
        assert_eq!(plan_write(1), WritePlan::Full);
    }
}
