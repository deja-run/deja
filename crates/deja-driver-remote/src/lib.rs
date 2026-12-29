//! [`PlatformDriver`](deja_flow::PlatformDriver) for a device on another machine, over the versioned
//! HTTP/JSON protocol of `docs/REMOTE_DRIVER.md`.

pub mod config;
pub mod driver;
pub mod protocol;
mod transport;

pub use config::{
    DEFAULT_REQUEST_TIMEOUT, RedactedToken, RemoteConfigError, RemoteDriverConfig,
    validate_remote_url, validate_web_destination,
};
pub use driver::{ObservationSink, RemoteDriver, RemoteObservation};
pub use protocol::PROTOCOL_VERSION;

/// Canonical crate identifier used by workspace smoke checks.
pub const CRATE_NAME: &str = "deja-driver-remote";

/// Direct upstream workspace crates linked by `deja-driver-remote`.
pub const UPSTREAM_CRATES: &[&str] = &[deja_core::CRATE_NAME, deja_flow::CRATE_NAME];
