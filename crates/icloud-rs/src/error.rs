use thiserror::Error;

/// Unified error type for `icloud-rs`.
#[derive(Debug, Error)]
pub enum IcloudError {
    #[error("authentication required: {0}")]
    AuthRequired(String),

    #[error("login failed (code={code:?}): {message}")]
    FailedLogin {
        message: String,
        code: Option<i64>,
    },

    #[error("two-factor authentication required (delivery={delivery})")]
    TwoFactorRequired { delivery: String },

    #[error("account locked: {0}")]
    AccountLocked(String),

    #[error("updated iCloud terms must be accepted before continuing")]
    AcceptTermsRequired,

    #[error("service '{0}' is not advertised by Apple for this account")]
    ServiceNotAvailable(String),

    #[error("CloudKit zone not found: {0}")]
    ZoneNotFound(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("Apple API error (HTTP {status}): {message}")]
    Api { status: u16, message: String },

    #[error("HTTP / network error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SRP protocol error: {0}")]
    Srp(String),

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, IcloudError>;
