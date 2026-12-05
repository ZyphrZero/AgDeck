use thiserror::Error;

#[derive(Debug, Error)]
pub enum AccountError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("App core error: {0}")]
    Core(#[from] app_core::AppError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Windows Credential Manager error: {0}")]
    Keyring(String),
    #[error("OAuth error: {0}")]
    OAuth(String),
    #[error("Quota error: {0}")]
    Quota(String),
    #[error("SQLite/state.vscdb error: {0}")]
    Db(String),
    #[error("Device profile error: {0}")]
    Device(String),
    #[error("Account error: {0}")]
    Account(String),
}

pub type Result<T> = std::result::Result<T, AccountError>;
