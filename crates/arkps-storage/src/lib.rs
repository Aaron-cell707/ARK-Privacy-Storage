//! Local file, locking and replacement primitives.
//!
//! ## Writer exclusion (single-writer contract)
//!
//! Two locks are taken, in this order:
//!  1. a **path lock**: a small file under `%TEMP%\arkps-locks\` keyed by the
//!     canonical archive path. It survives archive replacement, so compaction
//!     cannot open a TOCTOU window between "close old file" and "rename new
//!     file" for cooperating writers.
//!  2. an **archive handle with `share_mode(0)`**: on Windows this denies every
//!     other open of the same file object, including opens through a hardlink,
//!     which is exactly what the single-writer contract needs.
//!
//! Readers open with `share_mode(READ|WRITE|DELETE)`. If a writer holds the
//! archive, the open fails with `ERROR_SHARING_VIOLATION` and is surfaced as
//! `BUSY` instead of a generic I/O error. Readers that already hold a handle
//! keep a stable snapshot even if the path is later replaced.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    Busy(String),
    Io(String),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Busy(s) => write!(f, "BUSY: {s}"),
            LockError::Io(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for LockError {}

fn is_sharing_violation(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32) | Some(33))
}

pub fn is_busy_io(e: &io::Error) -> bool {
    is_sharing_violation(e)
}

fn canonical_key(path: &Path) -> String {
    let canon = std::fs::canonicalize(path).or_else(|_| {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path has no file name")
        })?;
        let cp = std::fs::canonicalize(parent)?;
        Ok::<PathBuf, io::Error>(cp.join(name))
    });
    let s = canon
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| path.to_string_lossy().to_string());
    s.to_lowercase()
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn lock_dir() -> PathBuf {
    std::env::temp_dir().join("arkps-locks")
}

/// Held for the whole duration of a mutating operation.
pub struct PathLock {
    _file: File,
}

impl PathLock {
    pub fn acquire(path: &Path) -> Result<PathLock, LockError> {
        let dir = lock_dir();
        std::fs::create_dir_all(&dir)
            .map_err(|e| LockError::Io(format!("create lock dir {}: {e}", dir.display())))?;
        let key = fnv1a64(canonical_key(path).as_bytes());
        let lock_path = dir.join(format!("{key:016x}.lock"));
        let open = || -> io::Result<File> {
            let mut o = OpenOptions::new();
            o.read(true).write(true).create(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                o.share_mode(0);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            o.open(&lock_path)
        };
        match open() {
            Ok(f) => {
                #[cfg(unix)]
                {
                    use std::os::unix::io::AsRawFd;
                    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                    if rc != 0 {
                        return Err(LockError::Busy(
                            "another arkps writer holds the path lock".into(),
                        ));
                    }
                }
                Ok(PathLock { _file: f })
            }
            Err(e) if is_sharing_violation(&e) => Err(LockError::Busy(
                "another arkps writer holds the path lock".into(),
            )),
            Err(e) => Err(LockError::Io(format!(
                "open lock {}: {e}",
                lock_path.display()
            ))),
        }
    }
}

/// Writer guard: exclusive path lock + exclusive archive handle (same handle is
/// used for all I/O, because on Windows the lock is the handle's share mode).
pub struct Writer {
    file: File,
    _path_lock: PathLock,
}

impl Writer {
    pub fn file(&self) -> &File {
        &self.file
    }
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
    pub fn into_file(self) -> File {
        self.file
    }

    /// Split into the exclusive I/O handle and the path lock. The caller must
    /// keep both alive for the whole mutation; dropping the lock while still
    /// writing would break the single-writer contract.
    pub fn split(self) -> (File, PathLock) {
        (self.file, self._path_lock)
    }
}

pub fn create_writer(path: &Path) -> Result<Writer, LockError> {
    let path_lock = PathLock::acquire(path)?;
    let mut o = OpenOptions::new();
    o.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(0);
    }
    let file = o
        .open(path)
        .map_err(|e| LockError::Io(format!("create {}: {e}", path.display())))?;
    Ok(Writer {
        file,
        _path_lock: path_lock,
    })
}

pub fn open_writer(path: &Path) -> Result<Writer, LockError> {
    let path_lock = PathLock::acquire(path)?;
    let mut o = OpenOptions::new();
    o.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(0);
    }
    match o.open(path) {
        Ok(file) => Ok(Writer {
            file,
            _path_lock: path_lock,
        }),
        Err(e) if is_sharing_violation(&e) => Err(LockError::Busy(
            "archive handle is held exclusively by another process".into(),
        )),
        Err(e) => Err(LockError::Io(format!("open {}: {e}", path.display()))),
    }
}

/// Reader handle. Shares read/write/delete so that a later compaction may
/// replace the path while this snapshot stays readable.
pub fn open_reader(path: &Path) -> Result<File, LockError> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(0x1 | 0x2 | 0x4);
    }
    o.open(path).map_err(|e| {
        if is_sharing_violation(&e) {
            LockError::Busy("archive is locked by a writer".into())
        } else {
            LockError::Io(format!("open {}: {e}", path.display()))
        }
    })
}

pub fn open_rw_shared(path: &Path) -> Result<File, LockError> {
    let mut o = OpenOptions::new();
    o.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(0x1 | 0x2 | 0x4);
    }
    o.open(path).map_err(|e| {
        if is_sharing_violation(&e) {
            LockError::Busy("archive is locked by a writer".into())
        } else {
            LockError::Io(format!("open {}: {e}", path.display()))
        }
    })
}

pub fn sync_all(file: &mut File) -> io::Result<()> {
    use std::io::Write;
    file.flush()?;
    file.sync_all()
}

// ---------------------------------------------------------------------------
// File identity
// ---------------------------------------------------------------------------
//
// Comparing two paths as strings cannot tell that `a\b.arkps`, `A\B.ARKPS`,
// `..\input\out.arkps`, a junction target and a hardlink are *the same file*.
// The identity below comes from the filesystem itself, so callers can exclude
// "this exact file object" from a recursive input walk without guessing.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    /// Volume serial number (Windows) / device id (Unix).
    pub volume: u64,
    /// File index inside the volume (Windows) / inode number (Unix).
    pub index: u64,
}

#[cfg(windows)]
mod identity {
    use super::FileId;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time_low: u32,
        creation_time_high: u32,
        last_access_low: u32,
        last_access_high: u32,
        last_write_low: u32,
        last_write_high: u32,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut core::ffi::c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn GetFileInformationByHandle(
            file: *mut core::ffi::c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    const INVALID_HANDLE_VALUE: *mut core::ffi::c_void = -1isize as *mut core::ffi::c_void;

    struct RawHandle(*mut core::ffi::c_void);

    impl Drop for RawHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn id_from_raw(raw: *mut core::ffi::c_void) -> io::Result<FileId> {
        let mut info = ByHandleFileInformation::default();
        let ok = unsafe { GetFileInformationByHandle(raw, &mut info) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(FileId {
            volume: info.volume_serial_number as u64,
            index: ((info.file_index_high as u64) << 32) | info.file_index_low as u64,
        })
    }

    /// Identity of an already open handle (works even while the file is held
    /// with `share_mode(0)` by the same process).
    pub fn handle_id(file: &File) -> io::Result<FileId> {
        id_from_raw(file.as_raw_handle() as *mut core::ffi::c_void)
    }

    /// Identity of a path. Opens with *no* access rights (attributes only) and
    /// full sharing, so it does not conflict with readers and does not require
    /// read permission. Fails with a sharing violation if another handle holds
    /// the file exclusively.
    pub fn path_id(path: &Path) -> io::Result<FileId> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
        }
        wide.push(0);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_ALL,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let guard = RawHandle(raw);
        id_from_raw(guard.0)
    }
}

#[cfg(unix)]
mod identity {
    use super::FileId;
    use std::fs::File;
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    pub fn handle_id(file: &File) -> io::Result<FileId> {
        let _ = file.as_raw_fd();
        let md = file.metadata()?;
        Ok(FileId {
            volume: md.dev(),
            index: md.ino(),
        })
    }

    pub fn path_id(path: &Path) -> io::Result<FileId> {
        let md = std::fs::metadata(path)?;
        Ok(FileId {
            volume: md.dev(),
            index: md.ino(),
        })
    }
}

pub use identity::{handle_id, path_id};

/// Canonical, case-folded path key used as a cheap pre-filter before the
/// filesystem identity check. Never used on its own to decide identity.
pub fn canonical_key_public(path: &Path) -> String {
    canonical_key(path)
}

/// Replace `target` with `source` (same directory / same volume).
///
/// Windows uses `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`
/// so the rename is journaled and the call does not return before the metadata
/// update has been flushed as far as the volume allows. `WRITE_THROUGH` is not
/// a physical power-loss guarantee; see P5-R1-DURABILITY.md.
#[cfg(windows)]
pub fn replace_file(source: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            existing: *const u16,
            new_name: *const u16,
            flags: u32,
        ) -> i32;
    }
    let wide = |p: &Path| -> Vec<u16> {
        let mut v: Vec<u16> = p.as_os_str().encode_wide().collect();
        v.push(0);
        v
    };
    let src = wide(source);
    let dst = wide(target);
    let ok = unsafe {
        MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn replace_file(source: &Path, target: &Path) -> io::Result<()> {
    std::fs::rename(source, target)
}

/// Flush the directory entry that names `path`.
///
/// POSIX opens and fsyncs the parent directory. Windows has no supported
/// Win32 way to flush a directory: `FlushFileBuffers` on a directory handle
/// returns `ERROR_ACCESS_DENIED` (verified on Windows 11 26100). This function
/// is therefore a documented no-op on Windows; `replace_file` still uses
/// `MOVEFILE_WRITE_THROUGH`. See P5-R1-DURABILITY.md.
pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            let f = File::open(parent)?;
            f.sync_all()?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

pub fn file_len(file: &File) -> io::Result<u64> {
    Ok(file.metadata()?.len())
}

/// Free bytes on the volume containing `path`, when the platform exposes it.
/// This is a preflight hint, not a reservation: another process can consume
/// the space between this check and the first write.
#[cfg(windows)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_bytes_available: *mut u64,
            total_bytes: *mut u64,
            total_free_bytes: *mut u64,
        ) -> i32;
    }
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut free = 0u64;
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
pub fn free_space(_path: &Path) -> Option<u64> {
    None
}

/// Deterministic fault injection for crash tests. Points are documented in
/// `reports/P1/P1-TRANSACTION-DESIGN.md`; any other value is inert.
pub fn fault(point: &str) -> bool {
    if std::env::var("ARKPS_FAULT").as_deref() == Ok(point) {
        eprintln!("ARKPS_FAULT_INJECTED={point}");
        std::process::abort();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_lock_is_exclusive_on_windows() {
        let p = std::env::temp_dir().join("arkps-lock-test.bin");
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, b"x").unwrap();
        let a = PathLock::acquire(&p).unwrap();
        let second = PathLock::acquire(&p);
        #[cfg(windows)]
        assert!(matches!(second, Err(LockError::Busy(_))));
        #[cfg(not(windows))]
        let _ = second;
        drop(a);
        let _ = std::fs::remove_file(&p);
    }
}
