//! `deja_net`: what is in recorded network cassettes. Reads files only: it starts no proxy, and returns
//! no body, header value or query value.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use deja_core::{CassetteEntry, CassetteHeader, CassetteRedactor, NetworkCassette};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::agent::{flow_redaction, respond};
use super::args::{optional_non_empty_string, optional_u64_in_range, parse_arguments_object};
use super::{ToolContext, ToolDispatchResult, tool_response_as_is};
use crate::fs_safe::{
    parse_safe_relative_segments, read_bytes_nofollow_bounded, verify_no_symlink_components,
    workspace_relative_display,
};
use crate::redaction::RedactionContext;

const ACTIONS: [&str; 2] = ["list", "inspect"];
const DEFAULT_LIMIT: u64 = 100;
const MAX_LIMIT: u64 = 1_000;
/// The most that `deja run --replay-net` reads.
const MAX_CASSETTE_BYTES: u64 = 128 * 1024 * 1024;
/// `list` opens every JSON file it finds, so it leaves out very large ones.
const MAX_LISTED_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LISTED_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Files and directories that `list` looks at.
const MAX_VISITED: usize = 20_000;
const MAX_DEPTH: usize = 12;
const REDACTED: &str = "<redacted>";
const IGNORED_DIRS: [&str; 4] = [".git", ".deja", "target", "node_modules"];

/// Every key of an answer that is a word of its schema. A host name is a key too, but data, so it is redacted
/// before it becomes one.
const SCHEMA_KEYS: &[&str] = &[
    "action",
    "bytes",
    "cassette",
    "cassettes",
    "durationMs",
    "entries",
    "host",
    "hosts",
    "method",
    "orderDependent",
    "path",
    "queryParameters",
    "recordedAt",
    "requestHeaders",
    "requests",
    "responseBytes",
    "responseHeaders",
    "status",
    "statuses",
    "truncated",
];

type Stopped = (&'static str, String);

fn invalid(message: impl Into<String>) -> Stopped {
    ("INVALID_INPUT", message.into())
}

pub(super) fn definition() -> Value {
    json!({
        "name": "deja_net",
        "description": "Read recorded network cassettes of the workspace without a device or a proxy. `list` finds them; `inspect` summarizes the requests of one: method, host, path, names of query parameters and headers, status, size and time. Never returns bodies, header values or query values.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ACTIONS,
                    "description": "What to return."
                },
                "cassette": {
                    "type": "string",
                    "description": "Required for `inspect`: workspace-relative `.json` cassette."
                },
                "directory": {
                    "type": "string",
                    "description": "`list` only: workspace-relative directory to search (default: the whole workspace without `.deja/`)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_LIMIT,
                    "description": "Most cassettes or requests to return (default: 100)."
                }
            },
            "required": ["action"],
            "additionalProperties": false
        }
    })
}

enum Request {
    List { directory: Option<String> },
    Inspect { cassette: String },
}

fn parse(raw_args: &Value) -> Result<(Request, usize), String> {
    let map = parse_arguments_object(raw_args, &["action", "cassette", "directory", "limit"])?;
    let action = optional_non_empty_string(map, "action")?;
    let cassette = optional_non_empty_string(map, "cassette")?;
    let directory = optional_non_empty_string(map, "directory")?;
    let limit = optional_u64_in_range(map, "limit", 1, MAX_LIMIT)?.unwrap_or(DEFAULT_LIMIT);
    let request = match action.as_deref() {
        Some("list") if cassette.is_some() => {
            return Err("`cassette` is only for `inspect`".to_string());
        }
        Some("list") => Request::List { directory },
        Some("inspect") if directory.is_some() => {
            return Err("`directory` is only for `list`".to_string());
        }
        Some("inspect") => Request::Inspect {
            cassette: cassette.ok_or("`inspect` needs `cassette`")?,
        },
        Some(_) => return Err("`action` must be `list` or `inspect`".to_string()),
        None => return Err("missing required field `action`".to_string()),
    };
    Ok((request, limit as usize))
}

pub(super) async fn handle_net(
    ctx: &ToolContext,
    raw_args: &Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    // Requests can hold what a flow typed or sent, such as a secret variable of the configuration.
    let redaction = flow_redaction(&ctx.config);
    let (request, limit) = match parse(raw_args) {
        Ok(parsed) => parsed,
        Err(message) => return respond(&redaction, Err(invalid(message))),
    };
    let reader = Reader {
        root: ctx.config.canonical_workspace_root.clone(),
        redaction: redaction.clone(),
        limit,
        cancel: cancel.clone(),
    };
    let task = tokio::task::spawn_blocking(move || match request {
        Request::List { directory } => reader.list(directory.as_deref()),
        Request::Inspect { cassette } => reader.inspect(&cassette),
    });
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => return ToolDispatchResult::Cancelled,
        result = task => result,
    };
    let result = result.unwrap_or_else(|err| Err(("INTERNAL_ERROR", err.to_string())));
    match result {
        Ok(payload) => {
            let shown = redaction.redact_json_keeping_keys(&payload, SCHEMA_KEYS);
            ToolDispatchResult::Response(tool_response_as_is(shown, false))
        }
        Err(stopped) => respond(&redaction, Err(stopped)),
    }
}

/// How a part of a URL is encoded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// `%20` is a space, and `+` is a `+`.
    Percent,
    /// In a query, where `+` can also be a space.
    Form,
}

struct Reader {
    root: PathBuf,
    redaction: RedactionContext,
    limit: usize,
    cancel: CancellationToken,
}

impl Reader {
    fn resolve(&self, relative: &str) -> Result<PathBuf, Stopped> {
        let refused = |message| ("PATH_CONFINEMENT", message);
        let segments = parse_safe_relative_segments(relative).map_err(refused)?;
        verify_no_symlink_components(&self.root, &segments).map_err(|err| match err.kind() {
            ErrorKind::NotFound => ("PATH_NOT_FOUND", format!("`{relative}` does not exist")),
            _ => refused(format!("`{relative}`: {err}")),
        })
    }

    fn inspect(&self, relative: &str) -> Result<Value, Stopped> {
        let path = self.resolve(relative)?;
        if !is_json(&path) {
            return Err(invalid(format!("`{relative}` is not a `.json` file")));
        }
        let bytes = read_bytes_nofollow_bounded(&path, MAX_CASSETTE_BYTES, true)
            .map_err(|err| ("CASSETTE_UNREADABLE", format!("`{relative}`: {err}")))?;
        // The reason can quote the file, which may be any JSON file with anything in it.
        let cassette = parse_cassette(&bytes).ok_or_else(|| {
            (
                "INVALID_CASSETTE",
                format!("`{relative}` is not a network cassette that this version can read"),
            )
        })?;
        let mut summary = self.summary(&path, &cassette, bytes.len());
        let entries: Vec<Value> = cassette
            .entries
            .iter()
            .take(self.limit)
            .map(|entry| self.request(entry))
            .collect();
        summary["action"] = json!("inspect");
        summary["orderDependent"] = json!(cassette.is_order_dependent());
        summary["truncated"] = json!(entries.len() < cassette.entries.len());
        summary["entries"] = json!(entries);
        Ok(summary)
    }

    fn list(&self, directory: Option<&str>) -> Result<Value, Stopped> {
        let start = match directory {
            Some(relative) => self.resolve(relative)?,
            None => self.root.clone(),
        };
        if !start.is_dir() {
            return Err(invalid("`directory` is not a directory"));
        }
        let mut pending = VecDeque::from([(start, 0)]);
        let (mut visited, mut read_bytes) = (0, 0);
        let mut truncated = false;
        let mut cassettes = Vec::new();
        'search: while let Some((dir, depth)) = pending.pop_front() {
            let mut entries: Vec<_> = fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .take(MAX_VISITED + 1)
                .collect();
            entries.sort_by_key(fs::DirEntry::file_name);
            for entry in entries {
                visited += 1;
                if visited > MAX_VISITED || self.cancel.is_cancelled() {
                    truncated = true;
                    break 'search;
                }
                let path = entry.path();
                // Links are neither.
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_dir() {
                    if IGNORED_DIRS.iter().any(|name| entry.file_name() == *name) {
                        continue;
                    }
                    if depth < MAX_DEPTH {
                        pending.push_back((path, depth + 1));
                    } else {
                        truncated = true;
                    }
                    continue;
                }
                if !kind.is_file() || !is_json(&path) {
                    continue;
                }
                let size = entry.metadata().map_or(0, |metadata| metadata.len());
                if size > MAX_LISTED_BYTES || read_bytes + size > MAX_LISTED_TOTAL_BYTES {
                    truncated = true;
                    continue;
                }
                read_bytes += size;
                let Ok(bytes) = read_bytes_nofollow_bounded(&path, MAX_LISTED_BYTES, true) else {
                    continue;
                };
                let Some(cassette) = parse_cassette(&bytes) else {
                    continue;
                };
                if cassettes.len() == self.limit {
                    truncated = true;
                    break 'search;
                }
                cassettes.push(self.summary(&path, &cassette, bytes.len()));
            }
        }
        Ok(json!({ "action": "list", "cassettes": cassettes, "truncated": truncated }))
    }

    fn summary(&self, path: &Path, cassette: &NetworkCassette, bytes: usize) -> Value {
        let mut hosts: BTreeMap<String, usize> = BTreeMap::new();
        let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &cassette.entries {
            // Here already: a host can be equal to one of `SCHEMA_KEYS`.
            let host = self.redaction.redact_str(&self.location(entry).0);
            *hosts.entry(host).or_default() += 1;
            *statuses.entry(entry.status.to_string()).or_default() += 1;
        }
        json!({
            "cassette": workspace_relative_display(&self.root, path),
            "recordedAt": shown(&cassette.recorded_at),
            "bytes": bytes,
            "requests": cassette.entries.len(),
            "hosts": hosts,
            "statuses": statuses,
        })
    }

    /// Host with port, path, and the names in the query. A recorded URL is redacted already, but a
    /// cassette can also be written by hand.
    fn location(&self, entry: &CassetteEntry) -> (String, String, BTreeSet<String>) {
        let redactor = CassetteRedactor {
            redactor: &self.redaction.redactor,
            provider: &self.redaction.provider,
        };
        let url = redactor.url(&entry.url);
        let (head, query) = url.split_once('?').unwrap_or((&url, ""));
        let rest = head.split_once("://").map_or(head, |(_, rest)| rest);
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let part = |part: &str, encoding| match self.is_encoded_secret(part, encoding) {
            true => REDACTED.to_string(),
            false => without_token(part),
        };
        let segment = |segment| part(segment, Encoding::Percent);
        let mut path = path.split('/').map(segment).collect::<Vec<_>>().join("/");
        // A secret can have a `/` that is not encoded.
        if self.is_encoded_secret(&path, Encoding::Percent) {
            path = format!("/{REDACTED}");
        }
        let names = query
            .split('&')
            .map(|parameter| parameter.split('=').next().unwrap_or_default())
            .filter(|name| !name.is_empty())
            .map(|name| part(name, Encoding::Form));
        let host = match self.is_encoded_secret(host, Encoding::Percent) {
            true => REDACTED.to_string(),
            false => shown(host),
        };
        (host, path, names.collect())
    }

    /// Whether `text` holds a known secret once its encoding is undone.
    fn is_encoded_secret(&self, text: &str, encoding: Encoding) -> bool {
        /// More layers of encoding than this have no honest use.
        const MAX_LAYERS: usize = 4;
        // Nobody can tell whether a `+` in a query is a space or a `+`, so each layer is read both ways.
        let mut layer = BTreeSet::from([text.to_string()]);
        for _ in 0..MAX_LAYERS {
            let mut next = BTreeSet::new();
            for text in &layer {
                next.insert(percent_decode(text));
                if encoding == Encoding::Form {
                    next.insert(percent_decode(&text.replace('+', " ")));
                }
            }
            next.retain(|text| !layer.contains(text));
            if next.is_empty() {
                return false;
            }
            let is_secret = |text: &String| self.redaction.redact_str(text) != *text;
            if next.iter().any(is_secret) {
                return true;
            }
            layer = next;
        }
        true
    }

    fn request(&self, entry: &CassetteEntry) -> Value {
        let (host, path, query) = self.location(entry);
        json!({
            "method": entry.method,
            "host": host,
            "path": path,
            "queryParameters": query,
            "requestHeaders": header_names(&entry.request_headers),
            "status": entry.status,
            "responseHeaders": header_names(&entry.response_headers),
            "responseBytes": entry.response_body().map_or(0, |body| body.len()),
            "durationMs": entry.duration_ms,
        })
    }
}

fn is_json(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

fn parse_cassette(bytes: &[u8]) -> Option<NetworkCassette> {
    NetworkCassette::parse(std::str::from_utf8(bytes).ok()?).ok()
}

fn header_names(headers: &[CassetteHeader]) -> BTreeSet<String> {
    let names = headers.iter();
    names
        .map(|header| shown(&header.name).to_ascii_lowercase())
        .collect()
}

fn percent_decode(text: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        let digit = |at: usize| after.get(at).and_then(|b| char::from(*b).to_digit(16));
        if let (b'%', Some(high), Some(low)) = (first, digit(0), digit(1)) {
            out.push((high * 16 + low) as u8);
            rest = &after[2..];
        } else {
            out.push(first);
            rest = after;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `part` of a URL, unless it looks like a token, as in the path of a sign-in link.
fn without_token(part: &str) -> String {
    let has = |wanted: fn(&u8) -> bool| part.as_bytes().iter().any(wanted);
    if part.len() >= 20 && has(u8::is_ascii_digit) && has(u8::is_ascii_alphabetic) {
        REDACTED.to_string()
    } else {
        shown(part)
    }
}

/// Text from a file that can come from anyone, short and without control characters.
fn shown(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}
