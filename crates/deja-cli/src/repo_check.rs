//! Pure-Rust repository artifact validator and results-chart SVG generator.
//!
//! Needs no runtime besides `git`, and no external crates beyond the workspace.

use serde::{Deserialize, Serialize};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Structured validation summary emitted as JSON by `deja-repo-check`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RepoCheckReport {
    pub result: String,
    pub head: String,
    pub tracked_files: usize,
    pub text_files: usize,
    pub json_files: usize,
    pub generated_artifacts_absent: bool,
    pub markdown_links: usize,
    pub markdown_links_valid: bool,
    pub secret_and_machine_path_scan: String,
    pub checkout_unchanged: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results_chart_valid: Option<bool>,
}

/// Options controlling [`validate_repo`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RepoCheckOptions {
    pub require_clean: bool,
    pub check_chart: bool,
}

/// Finds the repository root containing `dir` via `git rev-parse --show-toplevel`.
pub fn discover_repo_root(start_dir: &Path) -> Result<PathBuf, String> {
    let out = run_git(start_dir, &["rev-parse", "--show-toplevel"])?;
    let trimmed = out.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err("git rev-parse --show-toplevel returned an empty path".to_string());
    }
    Ok(PathBuf::from(trimmed))
}

fn run_git(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|err| format!("failed to run git {}: {err}", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git {} failed: {}", args.join(" "), stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn has_path_dir_segment(path: &str, segment: &str) -> bool {
    let mut parts = path.split('/');
    // A directory segment must precede at least one trailing component.
    let mut prev = parts.next();
    for next in parts {
        if prev == Some(segment) {
            return true;
        }
        prev = Some(next);
    }
    false
}

/// Sole prebuilt APK path permitted to be tracked in git (the embedded Déjà Android
/// UiAutomator2 HTTP instrumentation agent for JDK-free execution).
pub const ALLOWED_PREBUILT_ANDROID_AGENT_APK: &str =
    "drivers/android/deja-android-agent/prebuilt/deja-android-agent.apk";

/// Maximum permitted size in bytes for [`ALLOWED_PREBUILT_ANDROID_AGENT_APK`] (256 KiB).
pub const MAX_PREBUILT_ANDROID_AGENT_APK_BYTES: usize = 256 * 1024;

fn is_forbidden_tracked_path(path: &str) -> bool {
    if has_path_dir_segment(path, ".deja")
        || has_path_dir_segment(path, ".tmp")
        || has_path_dir_segment(path, "node_modules")
        || has_path_dir_segment(path, "dist")
        || has_path_dir_segment(path, ".gradle")
        || has_path_dir_segment(path, "target")
    {
        return true;
    }

    if path.ends_with(".apk") && path != ALLOWED_PREBUILT_ANDROID_AGENT_APK {
        return true;
    }

    if path.ends_with(".aab") || path.ends_with(".class") || path.ends_with(".pyc") {
        return true;
    }

    if path.ends_with(".jar")
        && (has_path_dir_segment(path, "build")
            || has_path_dir_segment(path, "dist")
            || has_path_dir_segment(path, "out"))
    {
        return true;
    }

    false
}

fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_private_key_header(text: &str) -> bool {
    let prefix = concat!("BEGIN", " ");
    let suffix = concat!("PRIVATE", " KEY");
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(prefix) {
        let start = offset + pos + prefix.len();
        let bytes = text.as_bytes();
        let mut cursor = start;
        while cursor < bytes.len() && (bytes[cursor].is_ascii_uppercase() || bytes[cursor] == b' ')
        {
            if text[cursor..].starts_with(suffix) {
                return true;
            }
            cursor += 1;
        }
        offset = start;
    }
    false
}

fn contains_github_credential(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 24 <= bytes.len() {
        if bytes[i] == b'g'
            && bytes[i + 1] == b'h'
            && matches!(bytes[i + 2], b'o' | b'p' | b'u' | b's' | b'r')
            && bytes[i + 3] == b'_'
            && (i == 0 || !is_ascii_word_byte(bytes[i - 1]))
        {
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                j += 1;
            }
            if j - (i + 4) >= 20 {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_openai_credential(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 27 <= bytes.len() {
        if bytes[i] == b's'
            && bytes[i + 1] == b'k'
            && bytes[i + 2] == b'-'
            && (i == 0 || !is_ascii_word_byte(bytes[i - 1]))
        {
            let mut j = i + 3;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
            {
                j += 1;
            }
            if j - (i + 3) >= 24 {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Obvious placeholder account names that docs and tests may use in home paths.
const SYNTHETIC_HOME_USERS: &[&str] = &["example", "user"];

/// Finds `/Users/<name>` and `/home/<name>` paths whose account is not a placeholder.
///
/// `<name>` must start with a letter, digit, or `_`, so prose and patterns such as `/Users/...`,
/// `/Users/<name>/`, and `/home/$USER` do not count.
fn contains_private_home_path(text: &str) -> bool {
    ["/Users/", "/home/"].iter().any(|root| {
        // Matches and URL spans both come in order, so one pass over each is enough.
        let mut url_paths = http_url_path_spans(text).peekable();
        text.match_indices(root).any(|(pos, _)| {
            if *root == "/home/" {
                while url_paths.next_if(|span| span.end <= pos).is_some() {}
                let in_url_path = url_paths.peek().is_some_and(|span| span.contains(&pos));
                if in_url_path || continues_relative_path(&text[..pos]) {
                    return false;
                }
            }
            let rest = &text[pos + root.len()..];
            let end = rest
                .find(|c: char| !(c.is_alphanumeric() || matches!(c, '.' | '_' | '-')))
                .unwrap_or(rest.len());
            // A path that ends a sentence keeps its full stop out of the name.
            let name = rest[..end].trim_end_matches('.');
            name.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                && !SYNTHETIC_HOME_USERS.contains(&name)
        })
    })
}

/// Whether the text before `/home/` makes it part of a longer path or URL (`example.com/home/page`)
/// rather than an absolute path. A compiler flag such as `-L` is not part of the path.
fn continues_relative_path(before: &str) -> bool {
    let mut chars = before.chars().rev();
    match (chars.next(), chars.next()) {
        (Some(flag), Some('-')) if flag.is_ascii_uppercase() => false,
        (Some(last), _) => last.is_alphanumeric(),
        (None, _) => false,
    }
}

/// Byte ranges of the paths of HTTP(S) URLs in `text`, in order, as in `http://[::1]:3000/app`.
///
/// A path starts at its first `/`. It ends before a query, a fragment or a `:`-separated list,
/// because `/home/` after those can be a real path. No range or host is read more than a fixed
/// number of times, so the scan is linear even for one long unbroken token.
fn http_url_path_spans(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let is_path_char = |c: char| c.is_ascii_alphanumeric() || "-._~%/".contains(c);
    let is_authority_char =
        move |c: char| c != '/' && (is_path_char(c) || matches!(c, ':' | '[' | ']' | '@'));
    text.match_indices("://").filter_map(move |(colon, _)| {
        let ends_with_scheme = |scheme: &str| {
            colon.checked_sub(scheme.len()).is_some_and(|start| {
                text.as_bytes()[start..colon].eq_ignore_ascii_case(scheme.as_bytes())
            })
        };
        if !(ends_with_scheme("http") || ends_with_scheme("https")) {
            return None;
        }
        let authority_start = colon + "://".len();
        let rest = &text[authority_start..];
        let authority = &rest[..rest.find(|c| !is_authority_char(c))?];
        let path = &rest[authority.len()..];
        if !path.starts_with('/') || !is_url_authority(authority) {
            return None;
        }
        let path_start = authority_start + authority.len();
        let path_len = path.find(|c| !is_path_char(c)).unwrap_or(path.len());
        Some(path_start..path_start + path_len)
    })
}

/// Whether `authority` is `[user@]host[:port]` with a host name, an IPv4 or a bracketed IPv6 address.
fn is_url_authority(authority: &str) -> bool {
    let host_and_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host_is_valid, port) = match host_and_port.strip_prefix('[') {
        Some(ipv6) => match ipv6.split_once(']') {
            Some((address, port)) => (address.contains(':'), port),
            None => return false,
        },
        None => {
            let end = host_and_port.find(':').unwrap_or(host_and_port.len());
            (end > 0, &host_and_port[end..])
        }
    };
    let port_is_valid = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    host_is_valid && port_is_valid
}

fn scan_secret_leaks(contents: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    if contains_private_home_path(contents) {
        found.push("private home path");
    }
    if contains_private_key_header(contents) {
        found.push("private key");
    }
    if contains_github_credential(contents) {
        found.push("GitHub credential");
    }
    if contains_openai_credential(contents) {
        found.push("OpenAI-shaped credential");
    }
    found
}

/// Extracts Markdown link targets matching `!?\[[^\]\n]*\]\(([^)\n]+)\)` without regex crates.
fn extract_markdown_link_targets(contents: &str) -> Vec<&str> {
    let mut targets = Vec::new();
    let bytes = contents.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b']' && bytes[j] != b'\n' {
                j += 1;
            }
            if j + 1 < bytes.len() && bytes[j] == b']' && bytes[j + 1] == b'(' {
                let target_start = j + 2;
                let mut k = target_start;
                while k < bytes.len() && bytes[k] != b')' && bytes[k] != b'\n' {
                    k += 1;
                }
                if k > target_start && k < bytes.len() && bytes[k] == b')' {
                    targets.push(&contents[target_start..k]);
                    i = k + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    targets
}

fn is_external_scheme(target: &str) -> bool {
    let Some((scheme, _)) = target.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

/// Stack-safe, iterative RFC 8259 JSON syntax validator that supports arbitrary nesting depth
/// without hitting `serde_json::Value`'s 128-level recursion cap.
pub fn validate_json_syntax(input: &str) -> Result<(), String> {
    #[derive(Clone, Copy)]
    enum Container {
        Array,
        Object,
    }

    #[derive(Clone, Copy)]
    enum Expect {
        Value,
        ArrayElementOrEnd,
        ObjectKeyOrEnd,
        ObjectKey,
        ObjectColon,
        AfterValue,
    }

    let bytes = input.as_bytes();
    let mut pos = 0_usize;

    let skip_ws = |p: &mut usize| {
        while *p < bytes.len() && matches!(bytes[*p], b' ' | b'\t' | b'\r' | b'\n') {
            *p += 1;
        }
    };

    let parse_string = |p: &mut usize| -> Result<(), String> {
        if *p >= bytes.len() || bytes[*p] != b'"' {
            return Err(format!("expected '\"' at byte {}", *p));
        }
        *p += 1;
        while *p < bytes.len() {
            let b = bytes[*p];
            if b == b'"' {
                *p += 1;
                return Ok(());
            }
            if b == b'\\' {
                *p += 1;
                if *p >= bytes.len() {
                    return Err("unterminated escape sequence in string".to_string());
                }
                match bytes[*p] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        *p += 1;
                    }
                    b'u' => {
                        *p += 1;
                        if *p + 4 > bytes.len()
                            || !bytes[*p..*p + 4].iter().all(|c| c.is_ascii_hexdigit())
                        {
                            return Err(format!("invalid \\u escape at byte {}", *p));
                        }
                        *p += 4;
                    }
                    other => {
                        return Err(format!(
                            "invalid escape '\\{}' at byte {}",
                            other as char, *p
                        ));
                    }
                }
            } else if b < 0x20 {
                return Err(format!(
                    "unescaped control character 0x{b:02x} at byte {}",
                    *p
                ));
            } else {
                *p += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    };

    let parse_number = |p: &mut usize| -> Result<(), String> {
        let start = *p;
        if *p < bytes.len() && bytes[*p] == b'-' {
            *p += 1;
        }
        if *p >= bytes.len() {
            return Err(format!("incomplete number at byte {start}"));
        }
        match bytes[*p] {
            b'0' => {
                *p += 1;
            }
            b'1'..=b'9' => {
                *p += 1;
                while *p < bytes.len() && bytes[*p].is_ascii_digit() {
                    *p += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {start}")),
        }
        if *p < bytes.len() && bytes[*p] == b'.' {
            *p += 1;
            if *p >= bytes.len() || !bytes[*p].is_ascii_digit() {
                return Err(format!("expected fraction digits at byte {}", *p));
            }
            while *p < bytes.len() && bytes[*p].is_ascii_digit() {
                *p += 1;
            }
        }
        if *p < bytes.len() && matches!(bytes[*p], b'e' | b'E') {
            *p += 1;
            if *p < bytes.len() && matches!(bytes[*p], b'+' | b'-') {
                *p += 1;
            }
            if *p >= bytes.len() || !bytes[*p].is_ascii_digit() {
                return Err(format!("expected exponent digits at byte {}", *p));
            }
            while *p < bytes.len() && bytes[*p].is_ascii_digit() {
                *p += 1;
            }
        }
        Ok(())
    };

    let mut stack: Vec<Container> = Vec::new();
    let mut expect = Expect::Value;

    loop {
        skip_ws(&mut pos);
        match expect {
            Expect::Value => {
                if pos >= bytes.len() {
                    return Err("unexpected end of JSON input".to_string());
                }
                match bytes[pos] {
                    b'[' => {
                        pos += 1;
                        stack.push(Container::Array);
                        expect = Expect::ArrayElementOrEnd;
                    }
                    b'{' => {
                        pos += 1;
                        stack.push(Container::Object);
                        expect = Expect::ObjectKeyOrEnd;
                    }
                    b'"' => {
                        parse_string(&mut pos)?;
                        expect = Expect::AfterValue;
                    }
                    b'-' | b'0'..=b'9' => {
                        parse_number(&mut pos)?;
                        expect = Expect::AfterValue;
                    }
                    b't' if input[pos..].starts_with("true") => {
                        pos += 4;
                        expect = Expect::AfterValue;
                    }
                    b'f' if input[pos..].starts_with("false") => {
                        pos += 5;
                        expect = Expect::AfterValue;
                    }
                    b'n' if input[pos..].starts_with("null") => {
                        pos += 4;
                        expect = Expect::AfterValue;
                    }
                    other => {
                        return Err(format!(
                            "unexpected token '{}' at byte {pos}",
                            other as char
                        ));
                    }
                }
            }
            Expect::ArrayElementOrEnd => {
                if pos < bytes.len() && bytes[pos] == b']' {
                    pos += 1;
                    stack.pop();
                    expect = Expect::AfterValue;
                } else {
                    expect = Expect::Value;
                }
            }
            Expect::ObjectKeyOrEnd => {
                if pos < bytes.len() && bytes[pos] == b'}' {
                    pos += 1;
                    stack.pop();
                    expect = Expect::AfterValue;
                } else {
                    expect = Expect::ObjectKey;
                }
            }
            Expect::ObjectKey => {
                parse_string(&mut pos)?;
                expect = Expect::ObjectColon;
            }
            Expect::ObjectColon => {
                if pos >= bytes.len() || bytes[pos] != b':' {
                    return Err(format!("expected ':' at byte {pos}"));
                }
                pos += 1;
                expect = Expect::Value;
            }
            Expect::AfterValue => match stack.last().copied() {
                None => {
                    if pos != bytes.len() {
                        return Err(format!("trailing characters at byte {pos}"));
                    }
                    return Ok(());
                }
                Some(Container::Array) => {
                    if pos >= bytes.len() {
                        return Err("unclosed JSON array".to_string());
                    }
                    match bytes[pos] {
                        b',' => {
                            pos += 1;
                            expect = Expect::Value;
                        }
                        b']' => {
                            pos += 1;
                            stack.pop();
                        }
                        other => {
                            return Err(format!(
                                "expected ',' or ']' at byte {pos}, got '{}'",
                                other as char
                            ));
                        }
                    }
                }
                Some(Container::Object) => {
                    if pos >= bytes.len() {
                        return Err("unclosed JSON object".to_string());
                    }
                    match bytes[pos] {
                        b',' => {
                            pos += 1;
                            expect = Expect::ObjectKey;
                        }
                        b'}' => {
                            pos += 1;
                            stack.pop();
                        }
                        other => {
                            return Err(format!(
                                "expected ',' or '}}' at byte {pos}, got '{}'",
                                other as char
                            ));
                        }
                    }
                }
            },
        }
    }
}

/// Validates tracked repository artifacts, Markdown links, JSON syntax, secret leaks,
/// optional clean working tree, and optional results-chart SVG parity.
pub fn validate_repo(root: &Path, options: RepoCheckOptions) -> Result<RepoCheckReport, String> {
    let canonical_root = fs::canonicalize(root)
        .map_err(|err| format!("failed to resolve root {}: {err}", root.display()))?;
    let toplevel = discover_repo_root(&canonical_root)?;
    let canonical_toplevel = fs::canonicalize(&toplevel).map_err(|err| {
        format!(
            "failed to resolve git toplevel {}: {err}",
            toplevel.display()
        )
    })?;
    if canonical_root != canonical_toplevel {
        return Err(format!(
            "--root must point to the repository top level ({}), not a subdirectory ({})",
            canonical_toplevel.display(),
            canonical_root.display()
        ));
    }

    let raw_files = run_git(&canonical_root, &["ls-files", "-z"])?;
    let files: Vec<&str> = raw_files.split('\0').filter(|s| !s.is_empty()).collect();

    let forbidden_tracked: Vec<&str> = files
        .iter()
        .copied()
        .filter(|path| is_forbidden_tracked_path(path))
        .collect();
    if !forbidden_tracked.is_empty() {
        return Err(format!(
            "Generated or ignored artifacts are tracked: {}",
            forbidden_tracked.join(", ")
        ));
    }

    let mut text_files = 0_usize;
    let mut json_files = 0_usize;
    let mut markdown_links = 0_usize;
    let mut leaks: Vec<String> = Vec::new();
    let mut broken_markdown_links: Vec<String> = Vec::new();

    for rel_path in &files {
        let full_path = canonical_root.join(rel_path);
        let bytes = fs::read(&full_path)
            .map_err(|err| format!("failed to read tracked file {rel_path}: {err}"))?;
        if *rel_path == ALLOWED_PREBUILT_ANDROID_AGENT_APK
            && bytes.len() > MAX_PREBUILT_ANDROID_AGENT_APK_BYTES
        {
            return Err(format!(
                "Allowlisted prebuilt Android agent APK {rel_path} ({} bytes) exceeds {MAX_PREBUILT_ANDROID_AGENT_APK_BYTES}-byte limit",
                bytes.len()
            ));
        }
        if bytes.contains(&0) {
            continue;
        }
        let contents = String::from_utf8_lossy(&bytes);
        text_files += 1;

        if rel_path.ends_with(".md") {
            let parent_dir = Path::new(rel_path)
                .parent()
                .map(|p| canonical_root.join(p))
                .unwrap_or_else(|| canonical_root.clone());
            for raw_target in extract_markdown_link_targets(&contents) {
                let target = raw_target
                    .trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if target.is_empty()
                    || is_external_scheme(target)
                    || target.starts_with('#')
                    || target.contains("${")
                    || target.contains('*')
                {
                    continue;
                }
                let local_path = target.split('#').next().unwrap_or("");
                if local_path.is_empty() {
                    continue;
                }
                markdown_links += 1;
                let resolved = if let Some(stripped) = local_path.strip_prefix('/') {
                    canonical_root.join(stripped)
                } else {
                    parent_dir.join(local_path)
                };
                if !resolved.exists() {
                    broken_markdown_links.push(format!("{rel_path}: {target}"));
                }
            }
        }

        // Legacy TypeScript tsconfig files are JSONC (comments/trailing commas).
        if rel_path.ends_with(".json") && !rel_path.starts_with("tsconfig") {
            validate_json_syntax(&contents)
                .map_err(|err| format!("Invalid JSON in {rel_path}: {err}"))?;
            json_files += 1;
        }

        for label in scan_secret_leaks(&contents) {
            leaks.push(format!("{rel_path}: {label}"));
        }
    }

    if !leaks.is_empty() {
        return Err(format!(
            "Potential secret/machine leaks:\n{}",
            leaks.join("\n")
        ));
    }
    if !broken_markdown_links.is_empty() {
        return Err(format!(
            "Broken local Markdown links:\n{}",
            broken_markdown_links.join("\n")
        ));
    }

    let results_chart_valid = if options.check_chart {
        let expected = render_results_chart_svg(&canonical_root)?;
        let chart_path = canonical_root.join("docs/results-chart.svg");
        let current = fs::read_to_string(&chart_path).unwrap_or_default();
        if current != expected {
            return Err(
                "docs/results-chart.svg is out of date; run `cargo run --bin deja-repo-check -- --render-chart`"
                    .to_string(),
            );
        }
        Some(true)
    } else {
        None
    };

    let dirty = run_git(
        &canonical_root,
        &["status", "--porcelain", "--untracked-files=normal"],
    )?;
    let checkout_unchanged = dirty.trim().is_empty();
    if options.require_clean && !checkout_unchanged {
        return Err(format!(
            "Release checkout changed during validation:\n{}",
            dirty.trim()
        ));
    }

    let head = run_git(&canonical_root, &["rev-parse", "HEAD"])?
        .trim()
        .to_string();
    Ok(RepoCheckReport {
        result: "pass".to_string(),
        head,
        tracked_files: files.len(),
        text_files,
        json_files,
        generated_artifacts_absent: true,
        markdown_links,
        markdown_links_valid: true,
        secret_and_machine_path_scan: "pass".to_string(),
        checkout_unchanged,
        results_chart_valid,
    })
}

/// Benchmark data behind `docs/results-chart.svg`, relative to the repository root.
const BENCHMARK_PATH: &str = "docs/benchmarks/ios-maestro-vs-deja.json";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Benchmark {
    environment: String,
    deja_version: String,
    flows: Vec<BenchmarkFlow>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BenchmarkFlow {
    name: String,
    maestro_seconds: f64,
    deja_seconds: f64,
}

/// One flow of the results chart.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartRow {
    pub label: String,
    pub maestro_seconds: f64,
    pub deja_seconds: f64,
}

impl ChartRow {
    fn speedup(&self) -> f64 {
        self.maestro_seconds / self.deja_seconds
    }
}

/// A bar that is square at the baseline and rounded at its data end.
fn bar_path(x: f64, y: f64, w: f64, h: f64) -> String {
    let r = 4.0_f64.min(w / 2.0).min(h / 2.0);
    format!(
        "M{x:.1},{y:.1}H{x_r:.1}Q{x_w:.1},{y:.1} {x_w:.1},{y_r:.1}V{y_h_r:.1}Q{x_w:.1},{y_h:.1} {x_r:.1},{y_h:.1}H{x:.1}Z",
        x_r = x + w - r,
        x_w = x + w,
        y_r = y + r,
        y_h_r = y + h - r,
        y_h = y + h,
    )
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;")
}

fn load_benchmark(root: &Path) -> Result<Benchmark, String> {
    let path = root.join(BENCHMARK_PATH);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let benchmark: Benchmark = serde_json::from_str(&raw)
        .map_err(|err| format!("failed to parse {}: {err}", path.display()))?;
    if benchmark.flows.is_empty() {
        return Err(format!("{BENCHMARK_PATH} lists no flows"));
    }
    for flow in &benchmark.flows {
        if flow.maestro_seconds <= 0.0 || flow.deja_seconds <= 0.0 {
            return Err(format!(
                "{BENCHMARK_PATH}: durations of `{}` must be positive",
                flow.name
            ));
        }
    }
    Ok(benchmark)
}

fn chart_rows(benchmark: &Benchmark) -> Vec<ChartRow> {
    benchmark
        .flows
        .iter()
        .map(|flow| ChartRow {
            label: flow.name.clone(),
            maestro_seconds: flow.maestro_seconds,
            deja_seconds: flow.deja_seconds,
        })
        .collect()
}

/// Loads the benchmark flows shown in `docs/results-chart.svg`.
pub fn load_chart_rows(root: &Path) -> Result<Vec<ChartRow>, String> {
    Ok(chart_rows(&load_benchmark(root)?))
}

const CHART_STYLE: &str = r#"<style>
  .ink { fill: #15131a } .muted { fill: #5b5a57 } .axis { stroke: #c9c8c2 } .maestro { fill: #8a8984 } .deja { fill: #e8553a }
  text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif }
  @media (prefers-color-scheme: dark) {
    .ink { fill: #f4f1ea } .muted { fill: #b0aea6 } .axis { stroke: #45444a } .maestro { fill: #6f6e69 } .deja { fill: #f0694f }
  }
</style>"#;

/// Renders the deterministic `docs/results-chart.svg` markup from the benchmark data.
pub fn render_results_chart_svg(root: &Path) -> Result<String, String> {
    const WIDTH: f64 = 820.0;
    const TOP: f64 = 104.0;
    const ROW_HEIGHT: f64 = 46.0;
    const BAR_HEIGHT: f64 = 14.0;
    const BAR_GAP: f64 = 2.0;
    const PLOT_X: f64 = 130.0;
    const PLOT_WIDTH: f64 = 560.0;

    let benchmark = load_benchmark(root)?;
    let rows = chart_rows(&benchmark);
    let version = xml_escape(&benchmark.deja_version);
    let maestro_total: f64 = rows.iter().map(|r| r.maestro_seconds).sum();
    let deja_total: f64 = rows.iter().map(|r| r.deja_seconds).sum();
    let total_speedup = maestro_total / deja_total;
    let longest = rows
        .iter()
        .map(|r| r.maestro_seconds.max(r.deja_seconds))
        .fold(0.0, f64::max);
    let plot_bottom = TOP + (rows.len() as f64) * ROW_HEIGHT;
    let height = plot_bottom + 34.0;

    let desc_rows: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{}: Maestro {:.1} s, Déjà {:.1} s, {:.1}x",
                xml_escape(&r.label),
                r.maestro_seconds,
                r.deja_seconds,
                r.speedup()
            )
        })
        .collect();

    let mut parts: Vec<String> = vec![
        format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" role="img" aria-labelledby="t d">"#
        ),
        format!(r#"<title id="t">Plain Maestro vs Déjà {version}: seconds per iOS flow</title>"#),
        format!(
            r#"<desc id="d">{}. Total: Déjà {deja_total:.1} s, Maestro {maestro_total:.1} s, {total_speedup:.1}x faster.</desc>"#,
            desc_rows.join(". ")
        ),
        CHART_STYLE.to_string(),
        format!(
            r#"<text class="ink" x="0" y="22" font-size="18" font-weight="600">{deja_total:.1} s vs {maestro_total:.1} s — {total_speedup:.1}x faster, 0 JVM</text>"#
        ),
        format!(
            r#"<text class="muted" x="0" y="45" font-size="13">Total time for {} iOS end-to-end flows. Shorter is better.</text>"#,
            rows.len()
        ),
        // Legend, in the same order as the bars of each row.
        format!(
            r#"<rect class="maestro" x="{PLOT_X}" y="69" width="12" height="12" rx="2"/><text class="ink" x="{}" y="79.5" font-size="13">Plain Maestro</text>"#,
            PLOT_X + 18.0
        ),
        format!(
            r#"<rect class="deja" x="{}" y="69" width="12" height="12" rx="2"/><text class="ink" x="{}" y="79.5" font-size="13">Déjà {version}</text>"#,
            PLOT_X + 126.0,
            PLOT_X + 144.0
        ),
        format!(
            r#"<text class="muted" x="{WIDTH}" y="79.5" font-size="13" text-anchor="end">Speedup</text>"#
        ),
    ];

    for (i, row) in rows.iter().enumerate() {
        let middle = TOP + (i as f64) * ROW_HEIGHT + ROW_HEIGHT / 2.0;
        parts.push(format!(
            r#"<text class="ink" x="{}" y="{}" font-size="13" text-anchor="end">{}</text>"#,
            PLOT_X - 12.0,
            middle + 4.5,
            xml_escape(&row.label)
        ));
        let bars = [
            (
                "maestro",
                "muted",
                "400",
                row.maestro_seconds,
                middle - BAR_GAP / 2.0 - BAR_HEIGHT,
            ),
            (
                "deja",
                "ink",
                "600",
                row.deja_seconds,
                middle + BAR_GAP / 2.0,
            ),
        ];
        for (bar_class, text_class, weight, seconds, y) in bars {
            let w = seconds / longest * PLOT_WIDTH;
            parts.push(format!(
                r#"<path class="{bar_class}" d="{}"/><text class="{text_class}" x="{:.1}" y="{}" font-size="12" font-weight="{weight}">{seconds:.1} s</text>"#,
                bar_path(PLOT_X, y, w, BAR_HEIGHT),
                PLOT_X + w + 7.0,
                y + BAR_HEIGHT / 2.0 + 4.0
            ));
        }
        parts.push(format!(
            r#"<text class="ink" x="{WIDTH}" y="{}" font-size="15" font-weight="600" text-anchor="end">{:.1}x</text>"#,
            middle + 5.0,
            row.speedup()
        ));
    }

    parts.push(format!(
        r#"<line class="axis" x1="{PLOT_X}" x2="{PLOT_X}" y1="{TOP}" y2="{plot_bottom}" stroke-width="1"/>"#
    ));
    parts.push(format!(
        r#"<text class="muted" x="0" y="{}" font-size="12">{}. Same app build and simulators.</text>"#,
        height - 8.0,
        xml_escape(&benchmark.environment)
    ));
    parts.push("</svg>".to_string());
    Ok(format!("{}\n", parts.join("\n")))
}

/// Regenerates `docs/results-chart.svg` on disk and returns the parsed chart rows.
pub fn write_results_chart_svg(root: &Path) -> Result<Vec<ChartRow>, String> {
    let rows = load_chart_rows(root)?;
    let svg = render_results_chart_svg(root)?;
    let output = root.join("docs/results-chart.svg");
    fs::write(&output, svg)
        .map_err(|err| format!("failed to write {}: {err}", output.display()))?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::scan_secret_leaks;

    // The paths are assembled at run time so that this file passes its own scan.
    fn home(root: &str, rest: &str) -> String {
        format!("/{root}/{rest}")
    }

    #[test]
    fn flags_real_home_paths() {
        for path in [
            home("Users", "alice/project"),
            home("home", "bob/work"),
            home("Users", "alice"),
            home("Users", "example-corp/app"),
            home("home", "username/app"),
            home("Users", "jos\u{e9}/app"),
        ] {
            for text in [
                path.clone(),
                format!("-I{path}"),
                format!("see file://{path}."),
                format!("{} then {path}", home("Users", "example/app")),
            ] {
                assert_eq!(scan_secret_leaks(&text), ["private home path"], "{text}");
            }
        }
    }

    #[test]
    fn allows_home_segments_of_http_urls() {
        for (origin, page) in [
            ("http://[::1]", "dashboard"),
            ("http://[::1]:3000", "dashboard"),
            ("https://[::1]:8443", "app"),
            ("http://127.0.0.1:3000", "dashboard"),
            ("HTTPS://example.com/app-", "page"),
        ] {
            let url = format!("{origin}{}", home("home", page));
            for text in [
                url.clone(),
                format!("[link]({url})"),
                format!("url=\"{url}\""),
            ] {
                assert!(scan_secret_leaks(&text).is_empty(), "{text}");
            }
        }
    }

    #[test]
    fn flags_home_paths_near_urls() {
        let linux = home("home", "alice/project");
        for text in [
            format!("http://[::1]{} {linux}", home("home", "dashboard")),
            format!("http://[::1]:3000/?file={linux}"),
            format!("http://[::1]:3000/#{linux}"),
            format!("http://[::1]:{linux}"),
            format!("https://example.com/a:{linux}"),
            format!("file://{linux}"),
            format!("http://{linux}"),
            format!("[::1]{linux}"),
            format!("http://[::1]:3000 {}", home("Users", "alice/project")),
        ] {
            assert_eq!(scan_secret_leaks(&text), ["private home path"], "{text}");
        }
    }

    #[test]
    fn scans_long_tokens_with_many_home_segments_in_linear_time() {
        const SEGMENTS: usize = 200_000;
        let leak = home("home", "alice/project");
        // `-` before each segment keeps the cheaper relative-path rule from settling it.
        let segment = home("home", "dashboard-");
        let one_url = format!("http://[::1]:3000{}", segment.repeat(SEGMENTS));
        let many_urls = format!("http://[::1]{segment}").repeat(SEGMENTS);

        let started = std::time::Instant::now();
        for token in [one_url, many_urls] {
            assert!(scan_secret_leaks(&token).is_empty());
            for text in [format!("{token} {leak}"), format!("{token}:{leak}")] {
                assert_eq!(scan_secret_leaks(&text), ["private home path"]);
            }
        }
        // Takes well under a second in a debug build. A scan back from each match takes hours.
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
    }

    #[test]
    fn allows_placeholder_home_paths() {
        for text in [
            home("Users", "example/app"),
            home("home", "example/app"),
            home("Users", "user/project"),
            home("home", "user/project"),
            home("Users", "<name>/project"),
            home("home", "<name>/project"),
            home("Users", "..."),
            home("home", "$USER/project"),
            format!("https://example.com{}", home("home", "page")),
            format!("Do not commit {}.", home("Users", "example")),
        ] {
            assert!(scan_secret_leaks(&text).is_empty(), "{text}");
        }
    }
}
