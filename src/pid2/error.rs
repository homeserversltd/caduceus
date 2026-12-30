use std::{borrow::Cow, fmt};

/// A PID 2 failure's disposition is independent of its historical wire text.
#[derive(Clone, Debug)]
pub enum Pid2Error {
    BadRequest(Cow<'static, str>),
    QuietHold(Cow<'static, str>),
    SubscriptionReset(SubscriptionReset),
    Storage(Cow<'static, str>),
    Runtime(Cow<'static, str>),
}

#[derive(Clone, Copy, Debug)]
pub enum SubscriptionReset {
    StateInvalidated,
    Reconfigured,
    OwnerChanged,
    OwnerChildChanged,
}

impl Pid2Error {
    pub(crate) fn bad_request(signal: impl Into<Cow<'static, str>>) -> Self {
        Self::BadRequest(signal.into())
    }

    pub(crate) fn hold(signal: impl Into<Cow<'static, str>>) -> Self {
        Self::QuietHold(signal.into())
    }

    pub(crate) fn storage(signal: impl Into<Cow<'static, str>>) -> Self {
        Self::Storage(signal.into())
    }

    pub(crate) fn runtime(signal: impl Into<Cow<'static, str>>) -> Self {
        Self::Runtime(signal.into())
    }

    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::BadRequest(signal)
            | Self::QuietHold(signal)
            | Self::Storage(signal)
            | Self::Runtime(signal) => signal,
            Self::SubscriptionReset(reset) => match reset {
                SubscriptionReset::StateInvalidated => "pid2-unit-state-invalidated",
                SubscriptionReset::Reconfigured => "pid2-unit-watch-reconfigured",
                SubscriptionReset::OwnerChanged => "pid2-systemd-owner-changed",
                SubscriptionReset::OwnerChildChanged => "pid2-owner-changed",
            },
        }
    }
}

impl fmt::Display for Pid2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Pid2Error {}

impl From<Pid2Error> for String {
    fn from(error: Pid2Error) -> Self {
        match error {
            Pid2Error::BadRequest(signal)
            | Pid2Error::QuietHold(signal)
            | Pid2Error::Storage(signal)
            | Pid2Error::Runtime(signal) => signal.into_owned(),
            Pid2Error::SubscriptionReset(_) => error.to_string(),
        }
    }
}

impl From<SubscriptionReset> for Pid2Error {
    fn from(reset: SubscriptionReset) -> Self {
        Self::SubscriptionReset(reset)
    }
}

impl From<rusqlite::Error> for Pid2Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::storage(error.to_string())
    }
}

impl From<std::io::Error> for Pid2Error {
    fn from(error: std::io::Error) -> Self {
        Self::runtime(error.to_string())
    }
}

impl From<zbus::Error> for Pid2Error {
    fn from(error: zbus::Error) -> Self { Self::runtime(error.to_string()) }
}

impl From<zbus::zvariant::Error> for Pid2Error {
    fn from(error: zbus::zvariant::Error) -> Self { Self::runtime(error.to_string()) }
}
