//! Domain errors are projected by the owning door; they are not wire envelopes.
use http::StatusCode;
use std::{borrow::Cow, error::Error, fmt, sync::Arc};

#[derive(Clone, Debug)]
pub enum CaduceusError {
    BadRequest(Refusal),
    Unauthorized(Refusal),
    Forbidden(Refusal),
    NotFound(Refusal),
    Conflict(Refusal),
    BadGateway(Refusal),
    Unavailable(Refusal),
    Internal(Refusal),
    HttpRefusal(StatusCode, Refusal),
}

#[derive(Clone, Debug)]
pub struct Refusal {
    signal: Cow<'static, str>,
    // Some older projections used the diagnostic itself as their signal.
    wire_message: Option<String>,
    source: Option<Arc<dyn Error + Send + Sync>>,
}

impl CaduceusError {
    pub fn bad_request(signal: &'static str) -> Self {
        Self::refusal(StatusCode::BAD_REQUEST, signal)
    }

    pub fn unauthorized(signal: &'static str) -> Self {
        Self::refusal(StatusCode::UNAUTHORIZED, signal)
    }

    pub fn forbidden(signal: &'static str) -> Self {
        Self::refusal(StatusCode::FORBIDDEN, signal)
    }

    pub fn bad_gateway(signal: impl Into<Cow<'static, str>>) -> Self {
        Self::refusal(StatusCode::BAD_GATEWAY, signal)
    }

    pub fn unavailable(signal: impl Into<Cow<'static, str>>) -> Self {
        Self::refusal(StatusCode::SERVICE_UNAVAILABLE, signal)
    }

    pub fn internal(signal: &'static str) -> Self {
        Self::refusal(StatusCode::INTERNAL_SERVER_ERROR, signal)
    }

    pub fn refusal(status: StatusCode, signal: impl Into<Cow<'static, str>>) -> Self {
        let refusal = Refusal {
            signal: signal.into(),
            wire_message: None,
            source: None,
        };
        Self::from_context(status, refusal)
    }

    fn from_context(status: StatusCode, refusal: Refusal) -> Self {
        match status {
            StatusCode::BAD_REQUEST => Self::BadRequest(refusal),
            StatusCode::UNAUTHORIZED => Self::Unauthorized(refusal),
            StatusCode::FORBIDDEN => Self::Forbidden(refusal),
            StatusCode::NOT_FOUND => Self::NotFound(refusal),
            StatusCode::CONFLICT => Self::Conflict(refusal),
            StatusCode::BAD_GATEWAY => Self::BadGateway(refusal),
            StatusCode::SERVICE_UNAVAILABLE => Self::Unavailable(refusal),
            StatusCode::INTERNAL_SERVER_ERROR => Self::Internal(refusal),
            _ => Self::HttpRefusal(status, refusal),
        }
    }

    /// Apply the boundary's status policy without changing the diagnostic or cause.
    pub fn with_status(self, status: StatusCode) -> Self {
        let refusal = match self {
            Self::BadRequest(r)
            | Self::Unauthorized(r)
            | Self::Forbidden(r)
            | Self::NotFound(r)
            | Self::Conflict(r)
            | Self::BadGateway(r)
            | Self::Unavailable(r)
            | Self::Internal(r)
            | Self::HttpRefusal(_, r) => r,
        };
        Self::from_context(status, refusal)
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::BadGateway(_) => StatusCode::BAD_GATEWAY,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::HttpRefusal(status, _) => *status,
        }
    }

    fn context(&self) -> &Refusal {
        match self {
            Self::BadRequest(r)
            | Self::Unauthorized(r)
            | Self::Forbidden(r)
            | Self::NotFound(r)
            | Self::Conflict(r)
            | Self::BadGateway(r)
            | Self::Unavailable(r)
            | Self::Internal(r)
            | Self::HttpRefusal(_, r) => r,
        }
    }

    fn context_mut(&mut self) -> &mut Refusal {
        match self {
            Self::BadRequest(r)
            | Self::Unauthorized(r)
            | Self::Forbidden(r)
            | Self::NotFound(r)
            | Self::Conflict(r)
            | Self::BadGateway(r)
            | Self::Unavailable(r)
            | Self::Internal(r)
            | Self::HttpRefusal(_, r) => r,
        }
    }

    pub fn signal(&self) -> &str {
        &self.context().signal
    }

    /// Preserve the exact diagnostic on a legacy wire that exposed it verbatim.
    pub fn wire_message(&self) -> &str {
        self.context()
            .wire_message
            .as_deref()
            .unwrap_or_else(|| self.signal())
    }

    /// Legacy boundary projection for callers that still split diagnostics.
    pub fn split(&self, delimiter: char) -> std::str::Split<'_, char> {
        self.wire_message().split(delimiter)
    }

    pub fn with_wire_message(mut self, message: impl Into<String>) -> Self {
        self.context_mut().wire_message = Some(message.into());
        self
    }

    pub fn caused_by(mut self, source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        self.context_mut().source = Some(Arc::from(source.into()));
        self
    }
}

impl fmt::Display for CaduceusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.wire_message())
    }
}

impl Error for CaduceusError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.context()
            .source
            .as_deref()
            .map(|cause| cause as &dyn Error)
    }
}

// Unmigrated routes still expose their original diagnostic strings.
impl From<CaduceusError> for String {
    fn from(error: CaduceusError) -> Self {
        error.to_string()
    }
}
