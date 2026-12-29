//! Where the runner is, how to authenticate, and the limits of every request.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use reqwest::Url;
use thiserror::Error;

pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_JSON_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_SCREENSHOT_BYTES: usize = 32 * 1024 * 1024;
const REDACTED: &str = "[REDACTED]";

/// Why a remote runner cannot be used as configured. Never contains the URL or the token, since both
/// can hold a secret that was put in the wrong place.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteConfigError {
    #[error("the remote URL is not a valid absolute URL")]
    InvalidUrl,
    #[error("the remote URL must use https:// (or http:// on this machine)")]
    UnsupportedScheme,
    #[error("the remote URL must not contain a user name, password, query or fragment")]
    UrlHoldsMore,
    #[error(
        "plain http:// is only allowed for 127.0.0.1, localhost and [::1], because the token and the screen would cross the network unencrypted; use https://"
    )]
    InsecureHttp,
    #[error("unsupported remote platform: expected \"ios\", \"android\" or \"web\"")]
    UnsupportedPlatform,
    #[error(
        "the bearer token is empty or has characters that a bearer token cannot have (allowed: letters, digits and -._~+/=)"
    )]
    InvalidToken,
    #[error("cannot set up the HTTP client: {0}")]
    Client(String),
}

/// A bearer token that no `Debug` or `Display` output shows.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedToken(String);

impl RedactedToken {
    /// Accepts the characters of RFC 6750, which need no escaping in a header or in JSON.
    pub fn new(token: impl Into<String>) -> Result<Self, RemoteConfigError> {
        let token = token.into();
        let is_allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b);
        if token.is_empty() || !token.bytes().all(is_allowed) {
            return Err(RemoteConfigError::InvalidToken);
        }
        Ok(Self(token))
    }

    /// The secret itself, for the `Authorization` header and for redaction.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// `text` without this token, also where it was percent-encoded.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        let encoded = self
            .0
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        text.replace(&self.0, REDACTED)
            .replace(&encoded, REDACTED)
            .replace(
                &encoded
                    .replace("%2B", "%2b")
                    .replace("%2F", "%2f")
                    .replace("%3D", "%3d"),
                REDACTED,
            )
    }
}

impl fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Parses the base URL of a runner. `http://` to another machine needs `allow_insecure_http`.
pub fn validate_remote_url(raw: &str, allow_insecure_http: bool) -> Result<Url, RemoteConfigError> {
    let url = Url::parse(raw.trim()).map_err(|_| RemoteConfigError::InvalidUrl)?;
    let host = url.host_str().ok_or(RemoteConfigError::InvalidUrl)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(RemoteConfigError::UrlHoldsMore);
    }
    let is_loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback || allow_insecure_http => Ok(url),
        "http" => Err(RemoteConfigError::InsecureHttp),
        _ => Err(RemoteConfigError::UnsupportedScheme),
    }
}

pub(crate) fn known_platform(name: &str) -> Option<&'static str> {
    ["ios", "android", "web"]
        .into_iter()
        .find(|known| *known == name)
}

/// Settings of a [`RemoteDriver`](crate::RemoteDriver).
#[derive(Debug, Clone)]
pub struct RemoteDriverConfig {
    /// Endpoints are below this URL, also if it has a path.
    pub url: String,
    /// The platform that the runner must report.
    pub platform: String,
    pub token: Option<RedactedToken>,
    /// Limit of one request, including its response body. A wait or a slow gesture gets its own time on top.
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub max_json_bytes: usize,
    pub max_screenshot_bytes: usize,
    pub allow_insecure_http: bool,
}

impl RemoteDriverConfig {
    #[must_use]
    pub fn new(url: impl Into<String>, platform: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            platform: platform.into(),
            token: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_json_bytes: DEFAULT_MAX_JSON_BYTES,
            max_screenshot_bytes: DEFAULT_MAX_SCREENSHOT_BYTES,
            allow_insecure_http: false,
        }
    }

    #[must_use]
    pub fn with_token(mut self, token: Option<RedactedToken>) -> Self {
        self.token = token;
        self
    }

    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_is_only_for_this_machine() {
        for url in [
            "https://runner.example.com",
            "https://runner.example.com:8443/devices/1",
            "http://127.0.0.1:9000",
            "http://localhost:9000",
            "http://[::1]:9000",
        ] {
            assert!(validate_remote_url(url, false).is_ok(), "{url}");
        }
        for url in [
            "http://runner.example.com",
            "http://10.0.0.5:9000",
            "http://0.0.0.0:9000",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
        ] {
            assert_eq!(
                validate_remote_url(url, false),
                Err(RemoteConfigError::InsecureHttp),
                "{url}"
            );
            assert!(validate_remote_url(url, true).is_ok(), "{url}");
        }
    }

    #[test]
    fn a_url_cannot_hold_secrets_or_other_schemes() {
        for (url, expected) in [
            (
                "https://me:pw@runner.example.com",
                RemoteConfigError::UrlHoldsMore,
            ),
            (
                "https://runner.example.com/?token=abc",
                RemoteConfigError::UrlHoldsMore,
            ),
            (
                "https://runner.example.com/#abc",
                RemoteConfigError::UrlHoldsMore,
            ),
            (
                "ws://runner.example.com",
                RemoteConfigError::UnsupportedScheme,
            ),
            ("runner.example.com", RemoteConfigError::InvalidUrl),
        ] {
            assert_eq!(validate_remote_url(url, true), Err(expected), "{url}");
        }
    }

    #[test]
    fn a_token_is_never_printed() {
        let token = RedactedToken::new("abc/def+123=").unwrap();
        assert_eq!(format!("{token} {token:?}"), "[REDACTED] [REDACTED]");
        assert_eq!(
            token.scrub("a abc/def+123= b abc%2Fdef%2B123%3D c abc%2fdef%2b123%3d"),
            "a [REDACTED] b [REDACTED] c [REDACTED]"
        );
        for invalid in ["", "has space", "line\nbreak", "é"] {
            assert_eq!(
                RedactedToken::new(invalid),
                Err(RemoteConfigError::InvalidToken)
            );
        }
    }
}
