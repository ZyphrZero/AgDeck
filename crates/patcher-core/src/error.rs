use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Permission denied modifying {path}: {detail}")]
    PermissionDenied { path: PathBuf, detail: String },
    #[error("Target file is locked by a running process: {0}")]
    FileLocked(PathBuf),
    #[error("Target not found: {0}")]
    TargetNotFound(String),
    #[error("Gate signature not found (unsupported build?): {0}")]
    GateNotFound(String),
    #[error("Ambiguous signature match: {0}")]
    AmbiguousMatch(String),
    #[error("Unsupported or corrupted format: {0}")]
    UnsupportedFormat(String),
    #[error("Backup error: {0}")]
    BackupError(String),
    #[error("Binary integrity check failed: {0}")]
    IntegrityViolation(String),
    #[error("Refusing to modify symlink: {0}")]
    SymlinkRejected(PathBuf),
}

impl PatchError {
    pub fn is_permission_denied(&self) -> bool {
        match self {
            Self::PermissionDenied { .. } => true,
            Self::Io(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, PatchError>;
