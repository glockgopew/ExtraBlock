use std::io;
use std::path::PathBuf;
use thiserror::Error;

/// Crate-wide error type for blocklist combining, parsing, network, and DNS operations.
#[derive(Debug, Error)]
pub enum CombinerError {
    #[error("Config file not found: {0}")]
    ConfigNotFound(PathBuf),

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("Path escapes the application directory ({label}): {path}")]
    PathEscape { label: String, path: String },

    #[error("File not found: {0}")]
    FileNotFound(PathBuf),

    #[error("Payload exceeds {limit} byte safety limit")]
    SizeLimitExceeded { limit: usize },

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("URL parse error: {0}")]
    Url(#[from] url::ParseError),

    #[error("Malformed DNS packet: {0}")]
    DnsPacket(String),

    #[error("{0}")]
    Runtime(String),

    #[error("Interrupted by user")]
    Interrupted,
}

/// Convenience result alias used across the crate.
pub type Result<T> = std::result::Result<T, CombinerError>;
