//! One bounded, cancellable HTTP exchange, and what its failures mean.

use std::time::{Duration, Instant};

use deja_core::CrashSignalSource;
use deja_flow::{DriverCrashSignal, DriverError, UnsupportedCapability};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode, Url};
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;

use crate::config::{RedactedToken, RemoteConfigError, RemoteDriverConfig, validate_remote_url};
use crate::protocol::{WireError, millis, parse_capability};

const MAX_ERROR_BYTES: usize = 64 * 1024;
const MAX_DETAIL_CHARS: usize = 1_000;

pub(crate) struct Transport {
    http: reqwest::Client,
    base: Url,
    token: Option<RedactedToken>,
    platform: &'static str,
}

/// One request. `operation` names it in errors.
pub(crate) struct Call {
    pub operation: &'static str,
    pub method: Method,
    pub path: &'static str,
    pub query: Vec<(&'static str, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
    pub max_bytes: usize,
}

pub(crate) struct Answer {
    pub is_json: bool,
    pub body: Vec<u8>,
}

enum Failure {
    Http(reqwest::Error),
    TooLarge,
    Status(StatusCode, Vec<u8>),
}

impl Transport {
    pub fn new(
        config: &RemoteDriverConfig,
        platform: &'static str,
    ) -> Result<Self, RemoteConfigError> {
        let mut base = validate_remote_url(&config.url, config.allow_insecure_http)?;
        // Otherwise joining a path would replace the last part of this one.
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        let mut headers = HeaderMap::new();
        if let Some(token) = &config.token {
            let mut value = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
                .map_err(|_| RemoteConfigError::InvalidToken)?;
            value.set_sensitive(true);
            headers.insert(AUTHORIZATION, value);
        }
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            // An action that was sent may have run, so nothing is ever sent twice.
            .retry(reqwest::retry::never())
            .referer(false)
            .connect_timeout(config.connect_timeout)
            .default_headers(headers)
            .build()
            .map_err(|err| RemoteConfigError::Client(err.without_url().to_string()))?;
        Ok(Self {
            http,
            base,
            token: config.token.clone(),
            platform,
        })
    }

    /// Text from the other side, or from the HTTP client, that is safe to show: without the token, on
    /// one line, and not too long.
    pub fn clean(&self, text: &str) -> String {
        // Before cutting, since a part of the token would not be found.
        let text = match &self.token {
            Some(token) => token.scrub(text),
            None => text.to_string(),
        };
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(MAX_DETAIL_CHARS)
            .collect()
    }

    pub fn broken(&self, operation: &str, detail: impl AsRef<str>) -> DriverError {
        DriverError::Transport {
            operation: operation.to_string(),
            detail: self.clean(detail.as_ref()),
            transient: false,
        }
    }

    pub fn decode<T: DeserializeOwned>(
        &self,
        operation: &str,
        body: &[u8],
    ) -> Result<T, DriverError> {
        serde_json::from_slice(body).map_err(|err| {
            // The message of serde can quote the screen, so only the place is named.
            let detail = format!(
                "the runner sent an answer that does not fit the protocol (line {}, column {})",
                err.line(),
                err.column()
            );
            self.broken(operation, detail)
        })
    }

    pub async fn call(
        &self,
        mut call: Call,
        cancel: &CancellationToken,
    ) -> Result<Answer, DriverError> {
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }
        let started = Instant::now();
        let body = call.body.take();
        let timed_out = || DriverError::Timeout {
            operation: call.operation.to_string(),
            elapsed_ms: millis(started.elapsed()),
            detail: format!(
                "the remote runner did not answer within {}ms",
                millis(call.timeout)
            ),
        };
        let exchange = tokio::time::timeout(call.timeout, self.exchange(&call, body));
        let failure = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(DriverError::Cancelled),
            result = exchange => match result {
                Err(_) => return Err(timed_out()),
                Ok(Ok(answer)) => return Ok(answer),
                Ok(Err(failure)) => failure,
            },
        };
        Err(match failure {
            Failure::Http(err) if err.is_timeout() => timed_out(),
            Failure::Http(err) => {
                let mut detail = if err.is_connect() {
                    "cannot connect to the remote runner".to_string()
                } else {
                    "the connection to the remote runner failed".to_string()
                };
                let err = err.without_url();
                let mut source = std::error::Error::source(&err);
                while let Some(cause) = source {
                    detail = format!("{detail}: {cause}");
                    source = cause.source();
                }
                self.broken(call.operation, detail)
            }
            Failure::TooLarge => self.broken(
                call.operation,
                format!("the answer is larger than {} bytes", call.max_bytes),
            ),
            Failure::Status(status, body) => {
                self.status_error(call.operation, status, &body, started.elapsed())
            }
        })
    }

    async fn exchange(&self, call: &Call, body: Option<Vec<u8>>) -> Result<Answer, Failure> {
        let mut url = self.base.clone();
        url.set_path(&format!("{}{}", self.base.path(), call.path));
        if !call.query.is_empty() {
            url.query_pairs_mut().extend_pairs(&call.query);
        }
        let mut request = self.http.request(call.method.clone(), url);
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, "application/json").body(body);
        }
        let accept = if call.path == "screenshot" {
            "image/png, application/json"
        } else {
            "application/json"
        };
        let response = request
            .header(ACCEPT, accept)
            .send()
            .await
            .map_err(Failure::Http)?;
        let status = response.status();
        if !status.is_success() {
            // Without a readable body, the status alone still says enough.
            let body = read_bounded(response, MAX_ERROR_BYTES).await;
            return Err(Failure::Status(status, body.unwrap_or_default()));
        }
        let is_json = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.to_ascii_lowercase().starts_with("application/json"));
        let body = read_bounded(response, call.max_bytes).await?;
        Ok(Answer { is_json, body })
    }

    fn status_error(
        &self,
        operation: &'static str,
        status: StatusCode,
        body: &[u8],
        elapsed: Duration,
    ) -> DriverError {
        let Ok(error) = serde_json::from_slice::<WireError>(body) else {
            let hint = match status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    " (check the bearer token of the runner)"
                }
                _ if status.is_redirection() => " (redirects are not followed)",
                _ => "",
            };
            let detail = format!("the remote runner answered HTTP {}{hint}", status.as_u16());
            return self.broken(operation, detail);
        };
        let operation_name = operation.to_string();
        let message = self.clean(&error.message);
        match error.code.as_str() {
            "unsupported_capability" => {
                let name = error.capability.as_deref().unwrap_or(operation);
                match parse_capability(name) {
                    Some(capability) => DriverError::Unsupported(UnsupportedCapability {
                        platform: self.platform.to_string(),
                        capability,
                        reason: message,
                    }),
                    // `DriverCapability` has no value for this one.
                    None => DriverError::InvalidArgument(format!(
                        "the remote runner does not support `{}`: {message}",
                        self.clean(name)
                    )),
                }
            }
            "timeout" => DriverError::Timeout {
                operation: operation_name,
                elapsed_ms: millis(elapsed),
                detail: message,
            },
            "invalid_argument" => DriverError::InvalidArgument(message),
            "app_crashed" => DriverError::AppCrashed(DriverCrashSignal {
                source: CrashSignalSource::CrashReport,
                report_file: None,
                process: None,
                detail: Some(message),
            }),
            code => DriverError::Transport {
                operation: operation_name,
                detail: if message.is_empty() {
                    format!("the remote runner failed with `{}`", self.clean(code))
                } else {
                    message
                },
                // The runner lost its device for a moment. Only captures are asked for again.
                transient: code == "transport"
                    && matches!(operation, "hierarchy" | "wait_for_selector"),
            },
        }
    }
}

async fn read_bounded(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, Failure> {
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if response.content_length().is_some_and(|len| len > limit) {
        return Err(Failure::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(Failure::Http)? {
        if chunk.len() > max_bytes - body.len() {
            return Err(Failure::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
