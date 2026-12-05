use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("App core error: {0}")]
    Core(#[from] app_core::AppError),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Exit configuration error: {0}")]
    ExitConfig(String),
    #[error("Port {port} is occupied by another process: {detail}")]
    PortOccupied { port: u16, detail: String },
    #[error("Proxy client error: {0}")]
    Client(String),
    #[error("Route verification failed (rolled back): {0}")]
    RouteRollback(String),
    #[error("Tunnel error: {0}")]
    Tunnel(String),
    #[error("Probe error: {0}")]
    Probe(String),
}

pub type Result<T> = std::result::Result<T, ProxyError>;
