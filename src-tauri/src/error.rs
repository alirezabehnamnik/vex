//! The error the web side gets: a code it translates, and at times a detail.

use serde::Serialize;
use vex_core::config::BuildError;
use vex_core::engine::EngineError;
use vex_core::import::ImportError;
use vex_core::store::StoreError;
use vex_core::sysproxy::ProxyError;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AppError {
    pub code: &'static str,
    /// Never holds a secret: engine text is redacted before it gets here.
    pub detail: Option<String>,
}

impl AppError {
    pub fn new(code: &'static str) -> Self {
        Self { code, detail: None }
    }

    pub fn with(code: &'static str, detail: impl ToString) -> Self {
        Self {
            code,
            detail: Some(detail.to_string()),
        }
    }
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        Self::with("store", e)
    }
}

impl From<ProxyError> for AppError {
    fn from(e: ProxyError) -> Self {
        let code = match e {
            ProxyError::Corrupt => "proxyBackup",
            _ => "proxy",
        };
        Self::with(code, e)
    }
}

impl From<ImportError> for AppError {
    fn from(e: ImportError) -> Self {
        match e {
            ImportError::NothingFound => Self::new("nothingFound"),
            ImportError::InvalidUrl => Self::new("invalidUrl"),
            ImportError::Network => Self::new("network"),
            ImportError::Status(status) => Self::with("httpStatus", status),
            ImportError::TooLarge => Self::new("tooLarge"),
            ImportError::BadImage => Self::new("badImage"),
            ImportError::NoQrCode => Self::new("noQrCode"),
            ImportError::Folder => Self::new("folder"),
        }
    }
}

impl From<BuildError> for AppError {
    fn from(e: BuildError) -> Self {
        match e {
            BuildError::InsecureNotConfirmed => Self::new("insecureNotConfirmed"),
            BuildError::XrayCannotSkipCert => Self::new("xrayCannotSkipCert"),
            BuildError::Unsupported(what) => Self::with("unsupported", what),
        }
    }
}

/// The detail of an engine error is as the engine printed it: redact it.
impl From<EngineError> for AppError {
    fn from(e: EngineError) -> Self {
        match e {
            EngineError::PortInUse(port) => Self::with("portInUse", port),
            EngineError::Exited { last_log, .. } => Self::with("engineExited", last_log),
            EngineError::Timeout => Self::new("engineTimeout"),
            // Only a TUN plan is refused, and only the service builds one.
            EngineError::TunRefused => Self::with("engineSpawn", e),
            EngineError::Spawn { message, .. } => Self::with("engineSpawn", message),
        }
    }
}
