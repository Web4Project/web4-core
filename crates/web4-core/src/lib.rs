//! Web4 core: identities, device certificates, events, storage and sync.
//!
//! Spec: `Web4Project/Control-Center` → `docs/spec-v2.md`.

pub mod cbor;
pub mod event;
pub mod identity;
pub mod keylog;
pub mod link;
pub mod renew;
pub mod revocation;
pub mod store;

pub use event::{Event, SignedEvent};
pub use identity::{DeviceCert, IdentityId, Inception};
pub use keylog::{KeyLog, Rotation};
pub use revocation::Revocation;
pub use web4_crypto as crypto;

/// Record kinds (spec 4.3). Milestone 1 uses 0, 2 and 100.
pub mod kind {
    /// Identity key event (inception / rotate / recover).
    pub const KEY_EVENT: u64 = 0;
    /// Profile.
    pub const PROFILE: u64 = 1;
    /// Text note (a post).
    pub const TEXT_NOTE: u64 = 2;
    /// Reaction.
    pub const REACTION: u64 = 3;
    /// Follow list.
    pub const FOLLOW_LIST: u64 = 4;
    /// Deletion request.
    pub const DELETION: u64 = 5;
    /// Device certificate.
    pub const DEVICE_CERT: u64 = 100;
    /// Device revocation.
    pub const DEVICE_REVOCATION: u64 = 101;
    /// First app-specific kind.
    pub const APP_SPECIFIC: u64 = 1000;
}

/// Errors from the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Bytes were not valid canonical CBOR, or had the wrong shape.
    Encoding(cbor::Error),
    /// A key or signature failed.
    Crypto(crypto::Error),
    /// A record broke a validity rule.
    Invalid(&'static str),
    /// A record that this one depends on is not known yet.
    Missing(&'static str),
    /// The identity's key event log is forked: its next keys leaked, and no
    /// key event from the fork onwards is authoritative.
    Compromised,
    /// The device was revoked by its identity before this was created.
    Revoked,
    /// Signed with identity keys that had already been replaced by then.
    Superseded,
    /// The database failed.
    Storage(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Encoding(e) => write!(f, "encoding: {e}"),
            Error::Crypto(e) => write!(f, "crypto: {e}"),
            Error::Invalid(s) => f.write_str(s),
            Error::Missing(s) => write!(f, "missing {s}"),
            Error::Compromised => f.write_str("identity compromised: conflicting key rotations"),
            Error::Revoked => f.write_str("device revoked"),
            Error::Superseded => f.write_str("signed with identity keys that were replaced"),
            Error::Storage(s) => write!(f, "storage: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<cbor::Error> for Error {
    fn from(e: cbor::Error) -> Self {
        Error::Encoding(e)
    }
}

impl From<crypto::Error> for Error {
    fn from(e: crypto::Error) -> Self {
        Error::Crypto(e)
    }
}
