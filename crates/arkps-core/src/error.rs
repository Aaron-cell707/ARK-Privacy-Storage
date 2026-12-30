//! Unified error model.
//!
//! The exit codes are part of the CLI contract (`P1-CLI-SPEC.md`):
//! wrong password / authentication failure, structural corruption, BUSY and
//! "no commit" must be distinguishable, because callers must never confuse a
//! locked archive with a damaged one, or a tampered commit with a wrong password.

use arkps_crypto::CryptoError;
use arkps_format::FormatError;
use arkps_storage::LockError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Usage,
    Auth,
    Struct,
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

impl ErrorKind {
    pub fn exit_code(self) -> i32 {
        match self {
            ErrorKind::Usage => 1,
            ErrorKind::Auth => 2,
            ErrorKind::Struct => 3,
            ErrorKind::NoCommit => 4,
            ErrorKind::Io => 5,
            ErrorKind::Busy => 6,
            ErrorKind::NotFound => 7,
            ErrorKind::Unsupported => 8,
            ErrorKind::Conflict => 9,
            ErrorKind::Cancelled => 10,
            ErrorKind::KeySlotsFull => 11,
            ErrorKind::DiskFull => 12,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::Usage => "USAGE",
            ErrorKind::Auth => "AUTH",
            ErrorKind::Struct => "STRUCT",
            ErrorKind::NoCommit => "NOCOMMIT",
            ErrorKind::Io => "IO",
            ErrorKind::Busy => "BUSY",
            ErrorKind::NotFound => "NOTFOUND",
            ErrorKind::Unsupported => "UNSUPPORTED",
            ErrorKind::Conflict => "CONFLICT",
            ErrorKind::Cancelled => "CANCELLED",
            ErrorKind::KeySlotsFull => "KEYSLOTSFULL",
            ErrorKind::DiskFull => "DISKFULL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CoreError {
    pub kind: ErrorKind,
    pub message: String,
    /// True when the failure is an authentication failure that might equally be
    /// a wrong password: the message must not claim tampering with certainty.
    pub ambiguous_password: bool,
    /// For a failed archive creation: `Some(false)` means the target definitely
    /// holds no valid commit; `Some(true)` means a committed archive exists;
    /// `None` means unresolved.
    pub archive_created: Option<bool>,
    /// A file the caller must inspect because it could not be proven safe to
    /// delete (uncommitted tail, uncertain commit, or not owned by this task).
    pub leftover_path: Option<String>,
    /// One-line, user-facing next step for the GUI.
    pub guidance: Option<String>,
}

impl CoreError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        CoreError {
            kind,
            message: message.into(),
            ambiguous_password: false,
            archive_created: None,
            leftover_path: None,
            guidance: None,
        }
    }
    /// Attach the post-failure state of an archive creation attempt.
    pub fn with_outcome(
        mut self,
        archive_created: Option<bool>,
        leftover_path: Option<String>,
        guidance: impl Into<String>,
    ) -> Self {
        self.archive_created = archive_created;
        self.leftover_path = leftover_path;
        self.guidance = Some(guidance.into());
        self
    }
    pub fn usage(m: impl Into<String>) -> Self {
        Self::new(ErrorKind::Usage, m)
    }
    pub fn auth(m: impl Into<String>) -> Self {
        let mut e = Self::new(ErrorKind::Auth, m);
        e.ambiguous_password = true;
        e
    }
    pub fn structure(m: impl Into<String>) -> Self {
        Self::new(ErrorKind::Struct, m)
    }
    pub fn io(m: impl Into<String>) -> Self {
        Self::new(ErrorKind::Io, m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, m)
    }
    pub fn unsupported(m: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported, m)
    }
    pub fn with_detail(mut self, d: impl AsRef<str>) -> Self {
        self.message = format!("{}: {}", self.message, d.as_ref());
        self
    }
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.kind.as_str(), self.message)
    }
}

impl std::error::Error for CoreError {}

impl From<FormatError> for CoreError {
    fn from(e: FormatError) -> Self {
        CoreError::structure(e.to_string())
    }
}

impl From<CryptoError> for CoreError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Open | CryptoError::Seal => CoreError::auth(e.to_string()),
            CryptoError::BadParams(_) | CryptoError::Kdf(_) => {
                CoreError::structure(format!("key derivation: {e}"))
            }
            CryptoError::Random(_) => CoreError::io(e.to_string()),
        }
    }
}

impl From<LockError> for CoreError {
    fn from(e: LockError) -> Self {
        match e {
            LockError::Busy(m) => CoreError::new(ErrorKind::Busy, m),
            LockError::Io(m) => CoreError::io(m),
        }
    }
}

impl From<std::io::Error> for CoreError {
    fn from(e: std::io::Error) -> Self {
        if arkps_storage::is_busy_io(&e) {
            CoreError::new(
                ErrorKind::Busy,
                "archive is locked by another process (sharing violation)",
            )
        } else if e.raw_os_error() == Some(112) {
            CoreError::new(
                ErrorKind::DiskFull,
                "no space left on device (Windows error 112)",
            )
        } else {
            CoreError::io(e.to_string())
        }
    }
}

pub type Result<T> = std::result::Result<T, CoreError>;
