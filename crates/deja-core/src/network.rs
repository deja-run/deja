//! Network cassettes and fault rules: the pure contracts behind `deja net`.
//!
//! A cassette is recorded HTTP traffic. It is meant to be committed next to the flows, so secrets are
//! removed before anything is stored, and requests are redacted the same way before they are matched.
//! Two requests that differ only in a redacted value are therefore the same request.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::redaction::{
    ProviderKeyRedactor, Redactor, is_json_secret_key, is_key_like_name, redact_combined,
};
use crate::secret_scan::base64_encode;

/// The `schemaVersion` this build reads and writes.
pub const CASSETTE_SCHEMA_VERSION: u32 = 1;
/// Largest response body that a cassette entry may hold.
pub const MAX_CASSETTE_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Most entries that a cassette may hold.
pub const MAX_CASSETTE_ENTRIES: usize = 10_000;
/// Longest delay that a fault rule may ask for.
pub const MAX_FAULT_DELAY_MS: u64 = 120_000;

/// Replaces a secret header value.
pub const REDACTED_HEADER_VALUE: &str = "<redacted>";
/// Replaces a secret part of a URL. It has no character that a client would percent-encode.
const REDACTED_URL_PART: &str = "REDACTED";

/// Headers that are secret although [`is_key_like_name`] may not say so.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookie2",
    "set-cookie",
    "set-cookie2",
    "x-api-key",
];

/// Query parameters that are secret although [`is_key_like_name`] may not say so.
const SENSITIVE_QUERY_NAMES: &[&str] = &["sig", "signature", "x-amz-signature", "assertion"];

/// Why a cassette or a fault rule was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NetworkError(String);

fn refuse<T>(message: impl Into<String>) -> Result<T, NetworkError> {
    Err(NetworkError(message.into()))
}

/// One header. A name can occur more than once, so headers are a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CassetteHeader {
    pub name: String,
    pub value: String,
}

impl CassetteHeader {
    /// Whether the value was removed. Such a header must not be sent to a client.
    #[must_use]
    pub fn is_redacted(&self) -> bool {
        self.value == REDACTED_HEADER_VALUE
    }
}

/// One recorded request with its response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CassetteEntry {
    pub method: String,
    /// The absolute URL, redacted.
    pub url: String,
    /// The path and query of `url`.
    pub path_and_query: String,
    pub request_headers: Vec<CassetteHeader>,
    pub request_body_sha256: String,
    pub status: u16,
    pub response_headers: Vec<CassetteHeader>,
    pub response_body_base64: String,
    /// How long the server took. Only information: a replay does not wait.
    pub duration_ms: u64,
    /// When the request arrived, in milliseconds since the recording began. Only information, too.
    /// Older cassettes do not have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
}

impl CassetteEntry {
    /// The response body, or an error when it is not valid base64 or too large.
    pub fn response_body(&self) -> Result<Vec<u8>, NetworkError> {
        if self.response_body_base64.len() > MAX_CASSETTE_BODY_BYTES.div_ceil(3) * 4 {
            return refuse("the response body is too large");
        }
        base64_decode(&self.response_body_base64)
            .filter(|body| body.len() <= MAX_CASSETTE_BODY_BYTES)
            .ok_or_else(|| NetworkError("the response body is not valid base64".to_string()))
    }

    fn validate(&self) -> Result<(), NetworkError> {
        if !is_token(&self.method) {
            return refuse("the method is invalid");
        }
        if !(200..=599).contains(&self.status) {
            return refuse(format!("status {} is not in 200..=599", self.status));
        }
        if self.path_and_query != path_and_query(&self.url) {
            return refuse("`pathAndQuery` does not belong to `url`");
        }
        // A replay writes these to a socket, so a line break could forge a response.
        for header in self.request_headers.iter().chain(&self.response_headers) {
            if !is_token(&header.name) || header.value.contains(['\r', '\n', '\0']) {
                return refuse("a header is invalid");
            }
        }
        self.response_body().map(drop)
    }
}

/// Recorded traffic, in the order in which the requests arrived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkCassette {
    pub schema_version: u32,
    /// ISO 8601 time at which the recording ended.
    pub recorded_at: String,
    pub entries: Vec<CassetteEntry>,
}

impl NetworkCassette {
    #[must_use]
    pub fn new(recorded_at: String, entries: Vec<CassetteEntry>) -> Self {
        Self {
            schema_version: CASSETTE_SCHEMA_VERSION,
            recorded_at,
            entries,
        }
    }

    /// Parses and validates a cassette file.
    pub fn parse(text: &str) -> Result<Self, NetworkError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Version {
            schema_version: u32,
        }
        let invalid = |err| NetworkError(format!("not a network cassette: {err}"));
        let Version { schema_version } = serde_json::from_str(text).map_err(invalid)?;
        if schema_version != CASSETTE_SCHEMA_VERSION {
            return refuse(format!(
                "cassette `schemaVersion` {schema_version} is not supported (expected {CASSETTE_SCHEMA_VERSION})"
            ));
        }
        let cassette: Self = serde_json::from_str(text).map_err(invalid)?;
        if cassette.entries.len() > MAX_CASSETTE_ENTRIES {
            return refuse(format!(
                "the cassette has more than {MAX_CASSETTE_ENTRIES} entries"
            ));
        }
        for (index, entry) in cassette.entries.iter().enumerate() {
            entry
                .validate()
                .map_err(|err| NetworkError(format!("cassette entry {}: {err}", index + 1)))?;
        }
        Ok(cassette)
    }

    /// The file contents: pretty JSON with a final newline.
    pub fn to_json(&self) -> Result<String, NetworkError> {
        serde_json::to_string_pretty(self)
            .map(|text| text + "\n")
            .map_err(|err| NetworkError(format!("cannot serialize the cassette: {err}")))
    }

    /// Whether some request has more than one distinct answer, so that a replay depends on how many
    /// times the request was sent before.
    #[must_use]
    pub fn is_order_dependent(&self) -> bool {
        let mut answers = BTreeMap::new();
        self.entries.iter().any(|entry| {
            let answer = (
                entry.status,
                &entry.response_body_base64,
                &entry.response_headers,
            );
            // The path, not the URL: a request sent straight to the proxy matches by path only.
            let request = (
                &entry.method,
                &entry.path_and_query,
                &entry.request_body_sha256,
            );
            *answers.entry(request).or_insert(answer) != answer
        })
    }
}

/// A request to look up in a cassette.
#[derive(Debug, Clone, Copy)]
pub struct CassetteRequest<'a> {
    pub method: &'a str,
    /// The absolute URL, redacted like the recorded ones, or `None` for a request that was sent to the
    /// proxy itself and so names no other server.
    pub url: Option<&'a str>,
    pub path_and_query: &'a str,
    pub body_sha256: &'a str,
    /// [`CassetteRedactor::legacy_request_body_sha256`], for entries of older recordings.
    pub legacy_body_sha256: Option<&'a str>,
}

/// Finds the entry that answers `request`, and marks it as used.
///
/// Repeated requests get the recorded answers one after the other, and then the last one again and
/// again. The method, URL and body must all be equal: anything else is a miss, never a guess. The legacy hash
/// of the body only counts if no entry has the current one.
pub fn match_cassette_entry(
    entries: &[CassetteEntry],
    used: &mut BTreeSet<usize>,
    request: &CassetteRequest<'_>,
) -> Option<usize> {
    let hashes = [Some(request.body_sha256), request.legacy_body_sha256];
    hashes
        .into_iter()
        .flatten()
        .find_map(|body_sha256| match_body(entries, used, request, body_sha256))
}

fn match_body(
    entries: &[CassetteEntry],
    used: &mut BTreeSet<usize>,
    request: &CassetteRequest<'_>,
    body_sha256: &str,
) -> Option<usize> {
    let mut last = None;
    for (index, entry) in entries.iter().enumerate() {
        let same_target = match request.url {
            Some(url) => entry.url == url,
            None => entry.path_and_query == request.path_and_query,
        };
        if same_target && entry.method == request.method && entry.request_body_sha256 == body_sha256
        {
            if used.insert(index) {
                return Some(index);
            }
            last = Some(index);
        }
    }
    last
}

/// What a fault rule does to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultAction {
    /// Answer with this status and never ask the server.
    Status(u16),
    /// Wait this many milliseconds, then go on as usual.
    Delay(u64),
    /// Fail like a missing network.
    Offline,
}

/// A rule such as `POST:/api/checkout=503`, `GET:/api/*=delay:400` or `*=offline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultRule {
    /// `None` matches every method.
    method: Option<String>,
    /// `*` matches any characters, also `/`. A glob with a `?` is compared with the path and query,
    /// any other with only the path.
    path_glob: String,
    action: FaultAction,
}

impl FaultRule {
    /// The rule behind `--offline`.
    #[must_use]
    pub fn offline() -> Self {
        Self {
            method: None,
            path_glob: "*".to_string(),
            action: FaultAction::Offline,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, NetworkError> {
        let invalid = |reason: &str| {
            NetworkError(format!(
                "invalid fault rule {raw:?}: {reason}; use METHOD:PATH_GLOB=STATUS, =delay:MS or =offline"
            ))
        };
        // The glob can hold a query with `=`, but the action cannot.
        let (target, action) = raw
            .rsplit_once('=')
            .ok_or_else(|| invalid("there is no `=`"))?;
        let (method, path_glob) = match target {
            "*" => ("*", "*"),
            _ => target
                .split_once(':')
                .ok_or_else(|| invalid("there is no `:` after the method"))?,
        };
        let method = match method {
            "*" => None,
            _ if !method.is_empty() && method.bytes().all(|b| b.is_ascii_alphabetic()) => {
                Some(method.to_ascii_uppercase())
            }
            _ => return Err(invalid("the method must be a name or `*`")),
        };
        if !path_glob.starts_with(['/', '*'])
            || path_glob
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid("the path must start with `/` or `*`"));
        }
        let action = if action == "offline" {
            FaultAction::Offline
        } else if let Some(ms) = action.strip_prefix("delay:") {
            let ms = parse_digits(ms)
                .filter(|ms| *ms <= MAX_FAULT_DELAY_MS)
                .ok_or_else(|| invalid("the delay must be 0 to 120000 ms"))?;
            FaultAction::Delay(ms)
        } else {
            let status = parse_digits(action)
                .and_then(|status| u16::try_from(status).ok())
                .filter(|status| (200..=599).contains(status))
                .ok_or_else(|| invalid("the status must be 200 to 599"))?;
            FaultAction::Status(status)
        };
        Ok(Self {
            method,
            path_glob: path_glob.to_string(),
            action,
        })
    }

    #[must_use]
    pub const fn action(&self) -> FaultAction {
        self.action
    }

    /// Whether the rule applies to every request, whatever its path is.
    #[must_use]
    pub fn matches_everything(&self) -> bool {
        self.method.is_none() && self.path_glob.bytes().all(|b| b == b'*')
    }

    #[must_use]
    pub fn matches(&self, method: &str, path_and_query: &str) -> bool {
        let subject = if self.path_glob.contains('?') {
            path_and_query
        } else {
            path_and_query.split('?').next().unwrap_or_default()
        };
        self.method.as_deref().is_none_or(|m| m == method)
            && glob_matches(self.path_glob.as_bytes(), subject.as_bytes())
    }
}

/// The spelling that [`FaultRule::parse`] reads.
impl fmt::Display for FaultRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let method = self.method.as_deref().unwrap_or("*");
        write!(f, "{method}:{}=", self.path_glob)?;
        match self.action {
            FaultAction::Status(status) => write!(f, "{status}"),
            FaultAction::Delay(ms) => write!(f, "delay:{ms}"),
            FaultAction::Offline => f.write_str("offline"),
        }
    }
}

/// The first rule that applies to a request.
#[must_use]
pub fn match_fault_rule<'a>(
    rules: &'a [FaultRule],
    method: &str,
    path_and_query: &str,
) -> Option<&'a FaultRule> {
    rules
        .iter()
        .find(|rule| rule.matches(method, path_and_query))
}

fn parse_digits(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

/// `*` matches any bytes. Going back only to the last `*` keeps this at `pattern * text` steps.
fn glob_matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut last_star = None;
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            last_star = Some((p, t));
            p += 1;
        } else if pattern.get(p) == Some(&text[t]) {
            p += 1;
            t += 1;
        } else if let Some((star, from)) = last_star {
            last_star = Some((star, from + 1));
            p = star + 1;
            t = from + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|b| *b == b'*')
}

/// Removes secrets from everything that goes into a cassette.
#[derive(Debug, Clone, Copy)]
pub struct CassetteRedactor<'a> {
    pub redactor: &'a Redactor,
    pub provider: &'a ProviderKeyRedactor,
}

impl CassetteRedactor<'_> {
    fn text(&self, text: &str) -> String {
        redact_combined(self.redactor, self.provider, text)
    }

    /// Redacts an absolute or relative URL: user and password, the values of secret-like query
    /// parameters, known secrets anywhere, and the fragment. Doing it twice changes nothing.
    #[must_use]
    pub fn url(&self, url: &str) -> String {
        self.url_without_fragment(url.split('#').next().unwrap_or_default())
    }

    /// Like [`Self::url`], but keeps the fragment, because a client that follows a redirect uses it as
    /// a route, for example `/app#/checkout`. A fragment can also be a list of parameters, as in
    /// `#access_token=...`, or a route with a query, so secret-like parameters are hidden there too.
    #[must_use]
    pub fn redirect_url(&self, url: &str) -> String {
        let Some((head, fragment)) = url.split_once('#') else {
            return self.url(url);
        };
        format!("{}#{}", self.url(head), self.fragment(fragment))
    }

    /// Redacts a fragment as it is written, and then looks at what it says when decoded. Encoded secrets
    /// cannot be cut out without changing the rest, so if decoding shows any that are still there, nothing
    /// of the fragment is kept.
    fn fragment(&self, raw: &str) -> String {
        /// More layers of encoding than this have no honest use.
        const MAX_LAYERS: usize = 4;
        let redact = |text: &str| {
            let text = redact_fragment(text).unwrap_or_else(|| text.to_string());
            replace_placeholders(&self.text(&text))
        };
        let shown = redact(raw);
        let (mut original, mut kept) = (raw.to_string(), shown.clone());
        for _ in 0..MAX_LAYERS {
            let decoded = percent_decode(&original);
            if decoded == original {
                return shown;
            }
            kept = percent_decode(&kept);
            if replace_placeholders(&kept) != redact(&decoded) {
                break;
            }
            original = decoded;
        }
        REDACTED_URL_PART.to_string()
    }

    fn url_without_fragment(&self, url: &str) -> String {
        let (head, query) = match url.split_once('?') {
            Some((head, query)) => (head, Some(query)),
            None => (url, None),
        };
        // `//user:password@host/path` keeps the scheme of the page. Look for it first: its path can hold
        // another URL. Browsers read `\` like `/`.
        let is_slash = |c: char| matches!(c, '/' | '\\');
        let authority_start = if head.starts_with(is_slash) && head[1..].starts_with(is_slash) {
            Some(2)
        } else {
            head.find("://").map(|colon| colon + 3)
        };
        let mut out = match authority_start {
            Some(start) => {
                let (prefix, rest) = head.split_at(start);
                let (authority, path) = rest.split_at(rest.find(is_slash).unwrap_or(rest.len()));
                let host = authority.rsplit('@').next().unwrap_or_default();
                format!("{prefix}{host}{path}")
            }
            None => head.to_string(),
        };
        if let Some(query) = query {
            out = format!("{out}?{}", redact_params(query));
        }
        replace_placeholders(&self.text(&out))
    }

    /// Redacts headers. A secret header keeps its name, so that a reader can see it was there.
    #[must_use]
    pub fn headers<'h>(
        &self,
        headers: impl IntoIterator<Item = (&'h str, &'h str)>,
    ) -> Vec<CassetteHeader> {
        headers
            .into_iter()
            .map(|(name, value)| {
                let name = name.to_ascii_lowercase();
                let value = if is_sensitive_header(&name) {
                    REDACTED_HEADER_VALUE.to_string()
                } else if name == "location" {
                    self.redirect_url(value)
                } else if matches!(name.as_str(), "content-location" | "referer" | "origin") {
                    self.url(value)
                } else {
                    self.text(value)
                };
                CassetteHeader { name, value }
            })
            .collect()
    }

    /// Hides known secrets in a text body. Binary bodies stay as they are.
    #[must_use]
    pub fn body(&self, body: &[u8]) -> Vec<u8> {
        match std::str::from_utf8(body) {
            Ok(text) => self.text(text).into_bytes(),
            Err(_) => body.to_vec(),
        }
    }

    /// The value for `requestBodySha256`. Known secrets are hidden first, because a short password
    /// could be guessed from the hash of the body it is in. A file in a form must not keep the texts next to
    /// it from being redacted, or another password would not match either.
    #[must_use]
    pub fn request_body_sha256(&self, body: &[u8]) -> String {
        let has_file = std::str::from_utf8(body).is_err();
        match has_file.then(|| multipart_pieces(body)).flatten() {
            Some(pieces) => {
                let mut hash = Sha256::new();
                for piece in pieces {
                    hash.update(self.body(piece));
                }
                hex::encode(hash.finalize())
            }
            None => hex::encode(Sha256::digest(self.body(body))),
        }
    }

    /// What older versions recorded for a form with a binary file: the hash of the body as it was sent, with its
    /// secrets. Only to find such entries, never to record it. `None` if [`Self::request_body_sha256`] gives
    /// the same.
    #[must_use]
    pub fn legacy_request_body_sha256(&self, body: &[u8]) -> Option<String> {
        if std::str::from_utf8(body).is_ok() {
            return None;
        }
        let legacy = hex::encode(Sha256::digest(body));
        (legacy != self.request_body_sha256(body)).then_some(legacy)
    }

    /// Builds the redacted entry for one exchange.
    #[must_use]
    pub fn entry(&self, exchange: &Exchange<'_>) -> CassetteEntry {
        let url = self.url(exchange.url);
        CassetteEntry {
            method: exchange.method.to_string(),
            path_and_query: path_and_query(&url).to_string(),
            url,
            request_headers: self.headers(exchange.request_headers.iter().copied()),
            request_body_sha256: self.request_body_sha256(exchange.request_body),
            status: exchange.status,
            response_headers: self.headers(exchange.response_headers.iter().copied()),
            response_body_base64: base64_encode(&self.body(exchange.response_body)),
            duration_ms: exchange.duration_ms,
            started_at_ms: exchange.started_at_ms,
        }
    }
}

/// One HTTP exchange as it was seen on the wire.
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub request_headers: &'a [(&'a str, &'a str)],
    pub request_body: &'a [u8],
    pub status: u16,
    pub response_headers: &'a [(&'a str, &'a str)],
    pub response_body: &'a [u8],
    pub duration_ms: u64,
    /// See [`CassetteEntry::started_at_ms`].
    pub started_at_ms: Option<u64>,
}

/// `schemaVersion` of [`NetworkTimeline`].
pub const NETWORK_TIMELINE_SCHEMA_VERSION: u32 = 1;
/// `kind` of [`NetworkTimeline`].
pub const NETWORK_TIMELINE_KIND: &str = "deja-network";

/// What the proxy did with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkEventMode {
    /// Sent to the server, for a recording.
    Record,
    /// Answered from a cassette, or refused because it is not in there.
    Replay,
    /// Sent to the server.
    Passthrough,
    /// Answered or delayed by a fault rule.
    Fault,
}

/// One request that went through the proxy: when, and what became of it. Never a header or a body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkEvent {
    /// 1-based, in the order in which the requests arrived.
    pub seq: u64,
    /// Milliseconds from the start of the trace, like `startedAtMs` of its steps.
    pub started_at_ms: u64,
    pub duration_ms: u64,
    pub method: String,
    /// Redacted.
    pub url: String,
    /// `None` if there was no answer yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub mode: NetworkEventMode,
}

/// `network.json` of a trace: the requests during a run, next to its steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkTimeline {
    pub schema_version: u32,
    pub kind: String,
    /// Whether flows on other devices used the same proxy at the same time. Their requests are in here
    /// too, since nobody can tell them apart.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    /// Requests that were left out because there were too many.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped: u64,
    pub events: Vec<NetworkEvent>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // Signature required by serde.
fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl NetworkTimeline {
    #[must_use]
    pub fn new(events: Vec<NetworkEvent>, dropped: u64, shared: bool) -> Self {
        Self {
            schema_version: NETWORK_TIMELINE_SCHEMA_VERSION,
            kind: NETWORK_TIMELINE_KIND.to_string(),
            shared,
            dropped,
            events,
        }
    }

    /// Whether this build can read it.
    #[must_use]
    pub fn is_supported(&self) -> bool {
        self.schema_version == NETWORK_TIMELINE_SCHEMA_VERSION && self.kind == NETWORK_TIMELINE_KIND
    }
}

/// Whether the value of this header must never be stored.
#[must_use]
pub fn is_sensitive_header(name: &str) -> bool {
    // `Access-Control-Allow-Credentials` only sounds secret, and browsers need these to replay.
    let is_cors = name
        .get(..15)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("access-control-"));
    if is_cors {
        return false;
    }
    SENSITIVE_HEADERS
        .iter()
        .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
        || is_key_like_name(name)
        || is_json_secret_key(name)
}

/// A `multipart` body in pieces, in order and without gaps: the head of each part, with the boundary, and its
/// content. `None` if it is no complete one.
fn multipart_pieces(body: &[u8]) -> Option<Vec<&[u8]>> {
    const LINE_END: &[u8] = b"\r\n";
    const HEAD_END: &[u8] = b"\r\n\r\n";
    let find = |text: &[u8], what: &[u8]| text.windows(what.len()).position(|part| part == what);
    // `--` and at most 70 characters.
    let first_line = find(&body[..body.len().min(74)], LINE_END)?;
    let boundary = &body[..first_line];
    if boundary.len() < 3 || !boundary.starts_with(b"--") {
        return None;
    }
    let part_end = [LINE_END, boundary].concat();
    let mut pieces = Vec::new();
    let mut rest = body;
    loop {
        let content = find(rest, HEAD_END)? + HEAD_END.len();
        // The end of the head can also start the next boundary, if the content is empty.
        let length =
            find(&rest[content - LINE_END.len()..], &part_end)?.saturating_sub(LINE_END.len());
        let (head, after) = rest.split_at(content);
        let (text, after) = after.split_at(length);
        pieces.extend([head, text]);
        let next = after.strip_prefix(LINE_END).unwrap_or(after);
        if next.get(boundary.len()..)?.starts_with(b"--") {
            pieces.push(after);
            return Some(pieces);
        }
        rest = after;
    }
}

/// Hides the values of secret-like parameters in `a=1&b=2`.
fn redact_params(params: &str) -> String {
    let params: Vec<Cow<'_, str>> = params
        .split('&')
        .map(|param| match param.split_once('=') {
            Some((name, value)) if !value.is_empty() && is_secret_query_name(name) => {
                Cow::Owned(format!("{name}={REDACTED_URL_PART}"))
            }
            _ => Cow::Borrowed(param),
        })
        .collect();
    params.join("&")
}

/// Hides secret-like parameters and long random-looking parts of a URL fragment, such as the token of a
/// sign-in link. `None` when there are none.
fn redact_fragment(fragment: &str) -> Option<String> {
    let mut out = String::with_capacity(fragment.len());
    let mut has_secret = false;
    for piece in fragment.split_inclusive(['/', '?', '&', ';', '#', '!']) {
        let (part, end) = match piece.char_indices().next_back() {
            Some((at, '/' | '?' | '&' | ';' | '#' | '!')) => piece.split_at(at),
            _ => (piece, ""),
        };
        let (name, value) = part
            .split_once('=')
            .map_or(("", part), |(name, value)| (&part[..=name.len()], value));
        let is_secret = !value.is_empty()
            && value != REDACTED_URL_PART
            && (is_secret_query_name(name.trim_end_matches('=')) || is_opaque(value));
        has_secret |= is_secret;
        out.push_str(name);
        out.push_str(if is_secret { REDACTED_URL_PART } else { value });
        out.push_str(end);
    }
    has_secret.then_some(out)
}

/// Whether `text` looks like a token rather than a word or a number.
fn is_opaque(text: &str) -> bool {
    text.len() >= 20
        && text.bytes().any(|b| b.is_ascii_digit())
        && text.bytes().any(|b| b.is_ascii_alphabetic())
}

fn is_secret_query_name(name: &str) -> bool {
    let name = percent_decode(name);
    SENSITIVE_QUERY_NAMES
        .iter()
        .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
        || is_key_like_name(&name)
        || is_json_secret_key(&name)
}

/// The path and query of an absolute URL. An empty path is `/`.
#[must_use]
pub fn path_and_query(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.find(['/', '?']).map_or("/", |start| &rest[start..])
}

/// The redactors write placeholders in `<...>`, which a client would percent-encode in a URL.
fn replace_placeholders(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    let mut rest = url;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        match rest[start..].find('>') {
            Some(end) => {
                out.push_str(REDACTED_URL_PART);
                rest = &rest[start + end + 1..];
            }
            None => {
                rest = &rest[start..];
                break;
            }
        }
    }
    out + rest
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let digit = |offset: usize| {
            bytes
                .get(index + offset)
                .and_then(|b| char::from(*b).to_digit(16))
        };
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (digit(1), digit(2))
        {
            out.push((high * 16 + low) as u8);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `text` is an HTTP token, such as a method or a header name.
#[must_use]
pub fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Strict RFC 4648 base64 with padding.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let quads = bytes.len() / 4;
    for (index, quad) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let padding = quad.iter().rev().take_while(|b| **b == b'=').count();
        if padding > 2 || (padding > 0 && index + 1 != quads) {
            return None;
        }
        let mut bits = 0_u32;
        for byte in &quad[..4 - padding] {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            bits = bits << 6 | u32::from(value);
        }
        bits <<= 6 * padding;
        let decoded = bits.to_be_bytes();
        let kept = 3 - padding;
        if decoded[1 + kept..].iter().any(|b| *b != 0) {
            return None;
        }
        out.extend_from_slice(&decoded[1..=kept]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redaction::{create_redactor, provider_key_redactor};

    fn with_redactor<T>(check: impl FnOnce(CassetteRedactor<'_>) -> T) -> T {
        let redactor = create_redactor("/work/app", None, &["fixture-pass".to_string()]);
        let provider = provider_key_redactor([("SHOP_TOKEN", "live-secret-value")]);
        check(CassetteRedactor {
            redactor: &redactor,
            provider: &provider,
        })
    }

    fn entry(method: &str, url: &str, request: &[u8], response: &[u8]) -> CassetteEntry {
        with_redactor(|redactor| {
            redactor.entry(&Exchange {
                method,
                url,
                request_headers: &[],
                request_body: request,
                status: 200,
                response_headers: &[],
                response_body: response,
                duration_ms: 1,
                started_at_ms: None,
            })
        })
    }

    fn find(
        entries: &[CassetteEntry],
        used: &mut BTreeSet<usize>,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Option<usize> {
        let (body_sha256, legacy) = with_redactor(|redactor| {
            (
                redactor.request_body_sha256(body),
                redactor.legacy_request_body_sha256(body),
            )
        });
        let request = CassetteRequest {
            method,
            url: Some(url),
            path_and_query: path_and_query(url),
            body_sha256: &body_sha256,
            legacy_body_sha256: legacy.as_deref(),
        };
        match_cassette_entry(entries, used, &request)
    }

    #[test]
    fn urls_lose_credentials_secret_parameters_and_known_values() {
        with_redactor(|redactor| {
            for (raw, expected) in [
                (
                    "http://me:pw@h:80/a?q=1&access_token=x#frag",
                    "http://h:80/a?q=1&access_token=REDACTED",
                ),
                (
                    "http://h/a?api%5Fkey=x&sig=y&page=2",
                    "http://h/a?api%5Fkey=REDACTED&sig=REDACTED&page=2",
                ),
                (
                    "http://h/u/fixture-pass/x?v=live-secret-value",
                    "http://h/u/REDACTED/x?v=REDACTED",
                ),
                (
                    "/next?token=abc&keyboard=1",
                    "/next?token=REDACTED&keyboard=1",
                ),
                ("http://h?token=x", "http://h?token=REDACTED"),
                ("//me:pw@h/a?token=x", "//h/a?token=REDACTED"),
                ("//me@h", "//h"),
                ("//me:pw@h/go/http://x/a@b", "//h/go/http://x/a@b"),
                (r"/\me:pw@h\a", r"/\h\a"),
                ("/a/me@h", "/a/me@h"),
            ] {
                let once = redactor.url(raw);
                assert_eq!(once, expected);
                assert_eq!(redactor.url(&once), once, "must not change again");
            }
        });
    }

    #[test]
    fn forms_in_old_recordings_with_the_hash_of_the_whole_body_are_still_found() {
        let form = |password: &str| {
            let text =
                format!("--b0\r\nContent-Disposition: form-data; name=\"p\"\r\n\r\n{password}");
            let file =
                b"\r\n--b0\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n\xff\r\n--b0--\r\n";
            [text.as_bytes(), file].concat()
        };
        let url = "http://h/upload";
        let body = form("fixture-pass");
        let raw = hex::encode(Sha256::digest(&body));
        let new = entry("POST", url, &body, b"new");
        assert_ne!(
            new.request_body_sha256, raw,
            "the secret is never recorded again"
        );
        let old = CassetteEntry {
            request_body_sha256: raw,
            ..new.clone()
        };

        let mut used = BTreeSet::new();
        let only_old = [old.clone()];
        for _ in 0..2 {
            assert_eq!(find(&only_old, &mut used, "POST", url, &body), Some(0));
        }
        assert_eq!(
            find(&only_old, &mut used, "POST", url, &form("other")),
            None
        );
        // A current entry comes first, wherever it is.
        let mut used = BTreeSet::new();
        assert_eq!(find(&[old, new], &mut used, "POST", url, &body), Some(1));

        with_redactor(|redactor| {
            for same in [&b"password=fixture-pass"[..], b"\xff", &form("other")] {
                assert_eq!(redactor.legacy_request_body_sha256(same), None);
            }
        });
    }

    #[test]
    fn a_form_with_a_file_matches_whatever_its_password_is() {
        let form = |password: &str, file: &[u8]| {
            let head = "--b0\r\nContent-Disposition: form-data; name=";
            let text =
                format!("{head}\"password\"\r\n\r\n{password}\r\n{head}\"empty\"\r\n\r\n\r\n");
            let file_head = format!("{head}\"f\"; filename=\"a.png\"\r\n\r\n");
            [
                text.as_bytes(),
                file_head.as_bytes(),
                file,
                b"\r\n--b0--\r\n",
            ]
            .concat()
        };
        let picture = b"\x89PNG\xff\r\n\r\n--b";
        let body = form("fixture-pass", picture);
        assert_eq!(multipart_pieces(&body).unwrap().concat(), body);
        with_redactor(|redactor| {
            let hash = |body: &[u8]| redactor.request_body_sha256(body);
            // As if the redacted text had been sent, so an old recording without secrets still matches.
            for secret in ["fixture-pass", "live-secret-value"] {
                let expected = form(&redactor.text(secret), picture);
                assert!(
                    !expected
                        .windows(secret.len())
                        .any(|at| at == secret.as_bytes())
                );
                assert_eq!(
                    hash(&form(secret, picture)),
                    hex::encode(Sha256::digest(&expected))
                );
            }
            assert_ne!(hash(&body), hash(&form("other", picture)));
            assert_ne!(hash(&body), hash(&form("fixture-pass", b"\x89PNG\xfe")));
            // Something else that is binary stays as it is.
            for other in [&body[..body.len() - 8], b"\xff--b0\r\n", b"--\xff\r\n\r\n"] {
                assert_eq!(hash(other), hex::encode(Sha256::digest(other)));
            }
        });
    }

    #[test]
    fn redirects_keep_their_fragment_without_secrets() {
        with_redactor(|redactor| {
            for (raw, expected) in [
                ("/app#/checkout", "/app#/checkout"),
                (
                    "http://me:pw@h/app?token=x#top",
                    "http://h/app?token=REDACTED#top",
                ),
                (
                    "/cb#access_token=abc&state=1",
                    "/cb#access_token=REDACTED&state=1",
                ),
                (
                    "/app#/reset?token=abc&step=2",
                    "/app#/reset?token=REDACTED&step=2",
                ),
                ("/app#/reset;token=abc", "/app#/reset;token=REDACTED"),
                ("/app#/reset%3Ftoken%3Dabc", "/app#REDACTED"),
                ("/app#/u/fixture%2Dpass", "/app#REDACTED"),
                ("/app#eyJhbGciOiJIUzI1NiJ9.e30.abc", "/app#REDACTED"),
                ("/app#/u/fixture-pass", "/app#/u/REDACTED"),
                ("/app", "/app"),
            ] {
                let headers = redactor.headers([("Location", raw)]);
                assert_eq!(headers[0].value, expected);
                assert_eq!(redactor.redirect_url(expected), expected);
            }
            assert_eq!(
                redactor.headers([("Referer", "http://h/a#b")])[0].value,
                "http://h/a"
            );
        });
    }

    #[test]
    fn a_plain_secret_in_a_fragment_does_not_hide_an_encoded_one() {
        with_redactor(|redactor| {
            for (raw, expected) in [
                // A plain parameter or known secret, and an encoded parameter or known secret.
                ("/cb#access_token=abc&next=%3Ftoken%3Dxyz", "/cb#REDACTED"),
                ("/cb#access_token=abc&user=fixture%2Dpass", "/cb#REDACTED"),
                ("/app#/u/fixture-pass/fixture%2Dpass", "/app#REDACTED"),
                ("/app#/u/fixture-pass?next=%3Ftoken%3Dxyz", "/app#REDACTED"),
                // Encoded twice, and too often to look at.
                ("/cb#access_token=abc&user=fixture%252Dpass", "/cb#REDACTED"),
                ("/app#/a%2525252525252Db", "/app#REDACTED"),
                // Encoded text that is not secret, or whose secret is already gone, stays.
                (
                    "/cb#access_token=abc&next=%2Fhome%20page",
                    "/cb#access_token=REDACTED&next=%2Fhome%20page",
                ),
                (
                    "/app#/u/fixture-pass/live%2Dsecret%2Dvalue",
                    "/app#/u/REDACTED/REDACTED",
                ),
                ("/cb#token=a%20b&state=1", "/cb#token=REDACTED&state=1"),
                ("/app#/say/%3Chello%3E", "/app#/say/%3Chello%3E"),
            ] {
                assert_eq!(redactor.redirect_url(raw), expected, "{raw}");
                assert_eq!(redactor.redirect_url(expected), expected);
            }
        });
    }

    #[test]
    fn entries_hold_no_secret_header_or_value() {
        let entry = with_redactor(|redactor| {
            redactor.entry(&Exchange {
                method: "POST",
                url: "http://h/login",
                request_headers: &[
                    ("Authorization", "Basic hunter2"),
                    ("Cookie", "hunter2"),
                    ("X-Api-Key", "hunter2"),
                    ("Proxy-Authorization", "hunter2"),
                    ("X-Auth-Token", "hunter2"),
                    ("Accept", "text/html"),
                    ("X-Note", "live-secret-value"),
                ],
                request_body: b"hunter2",
                status: 302,
                response_headers: &[
                    ("Set-Cookie", "sid=hunter2"),
                    ("Location", "http://h/home?session=hunter2"),
                    ("Location", "//me:hunter2@h/home"),
                ],
                response_body: b"{\"name\":\"fixture-pass\"}",
                duration_ms: 3,
                started_at_ms: Some(17),
            })
        });
        let body = String::from_utf8(entry.response_body().unwrap()).unwrap();
        let json = NetworkCassette::new("t".into(), vec![entry.clone()])
            .to_json()
            .unwrap();
        for secret in ["hunter2", "live-secret-value", "fixture-pass"] {
            assert!(!json.contains(secret), "{secret} leaked: {json}");
            assert!(!body.contains(secret), "{secret} leaked: {body}");
        }
        assert!(!is_sensitive_header("Access-Control-Allow-Credentials"));
        assert!(entry.request_headers[..5].iter().all(|h| h.is_redacted()));
        assert_eq!(entry.request_headers[5].value, "text/html");
        assert_eq!(
            entry.response_headers[1].value,
            "http://h/home?session=REDACTED"
        );
        assert_eq!(entry.response_headers[2].value, "//h/home");
        assert_eq!(NetworkCassette::parse(&json).unwrap().entries, [entry]);
    }

    #[test]
    fn the_start_of_a_request_is_optional() {
        let old = entry("GET", "http://h/feed", b"", b"one");
        let cassette = |entry: &CassetteEntry| {
            NetworkCassette::new("t".into(), vec![entry.clone()])
                .to_json()
                .unwrap()
        };
        let json = cassette(&old);
        assert!(!json.contains("startedAtMs"), "{json}");
        assert_eq!(
            NetworkCassette::parse(&json).unwrap().entries,
            std::slice::from_ref(&old)
        );
        let new = CassetteEntry {
            started_at_ms: Some(1500),
            ..old
        };
        let json = cassette(&new);
        assert!(json.contains("\"startedAtMs\": 1500"), "{json}");
        assert_eq!(NetworkCassette::parse(&json).unwrap().entries, [new]);
    }

    #[test]
    fn a_timeline_round_trips_and_knows_its_version() {
        let json = r#"{"schemaVersion":1,"kind":"deja-network","events":[
            {"seq":1,"startedAtMs":5,"durationMs":2,"method":"GET","url":"http://h/","status":200,"mode":"replay"},
            {"seq":2,"startedAtMs":6,"durationMs":1,"method":"GET","url":"http://h/x","mode":"passthrough"}]}"#;
        let timeline: NetworkTimeline = serde_json::from_str(json).unwrap();
        assert!(timeline.is_supported());
        assert_eq!(timeline.events[1].status, None);
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_value(&timeline).unwrap(), value);
        let other = NetworkTimeline {
            schema_version: 2,
            ..timeline
        };
        assert!(!other.is_supported());
    }

    #[test]
    fn repeated_requests_get_the_recorded_answers_in_order() {
        let entries = [
            entry("GET", "http://h/feed", b"", b"one"),
            entry("GET", "http://h/other", b"", b"x"),
            entry("GET", "http://h/feed", b"", b"two"),
            entry("POST", "http://h/feed", b"a", b"posted"),
        ];
        let mut used = BTreeSet::new();
        let mut get = |url: &str| find(&entries, &mut used, "GET", url, b"");
        assert_eq!(get("http://h/feed"), Some(0));
        assert_eq!(get("http://h/feed"), Some(2));
        assert_eq!(get("http://h/feed"), Some(2), "the last answer repeats");
        assert_eq!(get("http://h/other"), Some(1));
        assert_eq!(get("http://h/feed?page=2"), None);
        assert_eq!(get("http://other/feed"), None);
        assert_eq!(
            find(&entries, &mut used, "POST", "http://h/feed", b"b"),
            None
        );
        assert_eq!(
            find(&entries, &mut used, "POST", "http://h/feed", b"a"),
            Some(3)
        );

        assert!(NetworkCassette::new("t".into(), entries.to_vec()).is_order_dependent());
        let same = vec![entries[0].clone(), entries[1].clone(), entries[0].clone()];
        assert!(!NetworkCassette::new("t".into(), same).is_order_dependent());
    }

    #[test]
    fn broken_cassettes_are_refused() {
        let good = NetworkCassette::new("t".into(), vec![entry("GET", "http://h/", b"", b"ok")]);
        assert!(NetworkCassette::parse(&good.to_json().unwrap()).is_ok());
        let refused = |change: fn(&mut NetworkCassette)| {
            let mut bad = good.clone();
            change(&mut bad);
            NetworkCassette::parse(&bad.to_json().unwrap())
                .unwrap_err()
                .to_string()
        };
        assert!(refused(|c| c.schema_version = 2).contains("schemaVersion"));
        assert!(refused(|c| c.entries[0].status = 101).contains("entry 1"));
        assert!(refused(|c| c.entries[0].method = "GE T".into()).contains("method"));
        assert!(refused(|c| c.entries[0].path_and_query = "/x".into()).contains("pathAndQuery"));
        assert!(refused(|c| c.entries[0].response_body_base64 = "a===".into()).contains("base64"));
        assert!(
            refused(|c| c.entries[0].response_headers.push(CassetteHeader {
                name: "x".into(),
                value: "a\r\nset-cookie: b".into(),
            }))
            .contains("header")
        );
        assert!(NetworkCassette::parse("[]").is_err());
    }

    #[test]
    fn base64_round_trips_every_length() {
        for length in 0..70_u8 {
            let bytes: Vec<u8> = (0..length).map(|b| b.wrapping_mul(37)).collect();
            assert_eq!(base64_decode(&base64_encode(&bytes)), Some(bytes));
        }
        for bad in ["A", "AB=C", "A===", "AA==AAAA", "AB==", "A*AA"] {
            assert_eq!(base64_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn fault_rules_parse_and_print() {
        for (raw, printed, action) in [
            (
                "POST:/api/checkout=503",
                "POST:/api/checkout=503",
                FaultAction::Status(503),
            ),
            (
                "*:/api/feed=429",
                "*:/api/feed=429",
                FaultAction::Status(429),
            ),
            (
                "get:/api/*=delay:400",
                "GET:/api/*=delay:400",
                FaultAction::Delay(400),
            ),
            (
                "GET:/a?b=c=offline",
                "GET:/a?b=c=offline",
                FaultAction::Offline,
            ),
            ("*=offline", "*:*=offline", FaultAction::Offline),
        ] {
            let rule = FaultRule::parse(raw).unwrap();
            assert_eq!(rule.action(), action);
            assert_eq!(rule.to_string(), printed);
            assert_eq!(FaultRule::parse(printed).unwrap(), rule);
        }
        for bad in [
            "",
            "GET",
            "GET:/a",
            "/a=503",
            "GET:a=503",
            "GET:/a=99",
            "GET:/a=600",
            "GET:/a=+503",
            "GET:/a=delay:",
            "GET:/a=delay:120001",
            "GET:/a=down",
            ":/a=503",
            "GET:/a b=503",
        ] {
            assert!(FaultRule::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_first_matching_fault_rule_wins() {
        let rules: Vec<FaultRule> = ["GET:/api/*/x=500", "*:/api/*=delay:1", "GET:/q?a=*=404"]
            .into_iter()
            .map(|raw| FaultRule::parse(raw).unwrap())
            .collect();
        let action = |method: &str, path: &str| {
            match_fault_rule(&rules, method, path).map(FaultRule::action)
        };
        assert_eq!(action("GET", "/api/1/2/x"), Some(FaultAction::Status(500)));
        assert_eq!(action("PUT", "/api/1/x"), Some(FaultAction::Delay(1)));
        assert_eq!(
            action("GET", "/api/1/x?y=1"),
            Some(FaultAction::Status(500))
        );
        assert_eq!(action("GET", "/api"), None);
        assert_eq!(action("GET", "/q?a=1"), Some(FaultAction::Status(404)));
        assert_eq!(action("GET", "/q"), None);
        assert!(FaultRule::offline().matches_everything());
        assert!(!rules[1].matches_everything());
    }
}
