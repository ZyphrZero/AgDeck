use thiserror::Error;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("App core error: {0}")]
    Core(#[from] app_core::AppError),
    #[error("Proxy error: {0}")]
    Proxy(#[from] proxy_core::ProxyError),
    #[error("Account error: {0}")]
    Account(#[from] account_core::AccountError),
    #[error("Patcher error: {0}")]
    Patcher(#[from] patcher_core::PatchError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Fail-Closed launch guard blocked: {0}")]
    FailClosedBlocked(String),
    #[error("Target executable not found: {0}")]
    NotFound(String),
    #[error("Process still running: {0}")]
    ProcessRunning(String),
    #[error("Shortcut error: {0}")]
    Shortcut(String),
    #[error("Powertools config error: {0}")]
    Powertools(String),
    #[error("UAC elevation error: {0}")]
    Uac(String),
    #[error("Tray error: {0}")]
    Tray(String),
    #[error("Update check error: {0}")]
    Update(String),
}

pub type Result<T> = std::result::Result<T, RuntimeError>;
