//! Linear-time path, fixture, JSON-field, environment secret, URL password, and provider key redaction.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::iter;
use std::sync::OnceLock;

use regex::{Match, Regex};
use serde_json::{Map, Value};

use crate::contracts::is_js_whitespace;

/// Shortest value hidden for password-like environment variable names.
pub const PASSWORD_FLOOR: usize = 4;

/// Shortest value hidden for key/token/session-like environment variable names.
pub const KEY_FLOOR: usize = 8;

const FIXTURE_PLACEHOLDER: &str = "<redacted-fixture-value>";
const SECRET_PLACEHOLDER: &str = "<redacted-secret>";

/// Stands for each byte of a hidden part while [`replace_secrets`] looks for more. No pattern takes it
/// for a part of a word or for whitespace.
const BLANK: char = '\0';

const SECRET_WORDS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "APIKEY",
    "CREDENTIAL",
    "PRIVATEKEY",
    "ACCESSKEY",
];

const SECRET_PARTS: &[&str] = &[
    "KEY", "PASS", "PWD", "AUTH", "SESSION", "COOKIE", "PAT", "JWT", "PRIVATE", "SK",
];

const SECRET_PREFIXES: &[&str] = &[
    "API",
    "SECRET",
    "ACCESS",
    "PRIVATE",
    "DB",
    "SSH",
    "AUTH",
    "SIGNING",
    "ENCRYPTION",
    "MASTER",
    "PG",
];

fn camel_split_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([a-z0-9])([A-Z])").expect("valid camel split regex"))
}

fn name_sep_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[_.-]+").expect("valid separator regex"))
}

fn json_secret_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:password|secret|token|credential)").expect("valid secret key regex")
    })
}

fn sk_pk_rk_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}").expect("valid sk/pk/rk regex")
    })
}

fn gh_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"gh[pousr]_[A-Za-z0-9]{20,}").expect("valid gh token regex"))
}

fn github_pat_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").expect("valid github pat regex"))
}

fn aws_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:AKIA|ASIA)[A-Z0-9]{16}").expect("valid aws key regex"))
}

fn slack_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"xox[abeprs]-[A-Za-z0-9-]{10,}").expect("valid slack token regex")
    })
}

fn bearer_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)Bearer[\t\n\x0B\x0C\r \u{00A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]+[A-Za-z0-9._~+/=-]{20,}",
        )
        .expect("valid bearer regex")
    })
}

/// Minimum value length to hide for an environment variable name, or `None` for non-secret names.
///
/// Mirrors TypeScript `secretFloor`: splits on `_`, `-`, `.`, and camelCase; strips trailing digits;
/// ignores shell `PWD`/`OLDPWD` and ordinary words like `KEYBOARD`, `MONKEY`, `COMPASS`, `AUTHOR`.
#[must_use]
pub fn secret_floor(name: &str) -> Option<usize> {
    if name == "PWD" || name == "OLDPWD" {
        return None;
    }
    let camel_expanded = camel_split_regex().replace_all(name, "${1}_${2}");
    let parts: Vec<String> = name_sep_regex()
        .split(&camel_expanded)
        .map(|part| {
            let upper = part.to_ascii_uppercase();
            upper
                .trim_end_matches(|c: char| c.is_ascii_digit())
                .to_string()
        })
        .filter(|part| !part.is_empty())
        .collect();

    let joined = parts.concat();
    let mut found: Option<usize> = None;
    let mut note = |floor: usize| {
        found = Some(match found {
            Some(prev) => prev.min(floor),
            None => floor,
        });
    };

    for &word in SECRET_WORDS {
        if joined.contains(word) {
            note(if word == "PASSWORD" || word == "PASSWD" {
                PASSWORD_FLOOR
            } else {
                KEY_FLOOR
            });
        }
    }

    for part in &parts {
        if SECRET_PARTS.contains(&part.as_str()) {
            note(if part == "PASS" || part == "PWD" {
                PASSWORD_FLOOR
            } else {
                KEY_FLOOR
            });
        }
        for suffix in ["KEY", "PASS"] {
            if part.len() > suffix.len()
                && let Some(prefix) = part.strip_suffix(suffix)
                && SECRET_PREFIXES.contains(&prefix)
            {
                note(if suffix == "PASS" {
                    PASSWORD_FLOOR
                } else {
                    KEY_FLOOR
                });
            }
        }
    }

    found
}

/// Returns `true` when an environment variable name looks like a secret or credential.
#[must_use]
pub fn is_key_like_name(name: &str) -> bool {
    secret_floor(name).is_some()
}

/// Deterministic substring redactor for workspace roots, home directories, and fixture values.
#[derive(Debug, Clone)]
pub struct Redactor {
    /// Workspace and home paths with their placeholders, replaced in order.
    paths: Vec<(String, &'static str)>,
    fixture_values: Vec<Literal>,
}

impl Redactor {
    /// Replace the paths in `text`, then every part of it that belongs to a fixture value.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let text = self.replace_paths(text);
        replace_spans(&text, literal_sources(&self.fixture_values)).unwrap_or(text)
    }

    /// Hides what either of the two hides. One after the other would not do: what the first one replaces can
    /// be a part of what the second one looks for.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let mut paths = self.paths.clone();
        for path in &other.paths {
            if !paths.iter().any(|(known, _)| *known == path.0) {
                paths.push(path.clone());
            }
        }
        // A directory goes before the one that it is in.
        paths.sort_by_key(|(path, _)| std::cmp::Reverse(path.len()));
        let fixtures = self.fixture_values.iter().chain(&other.fixture_values);
        Self {
            paths,
            fixture_values: Literal::all(
                fixtures.map(|literal| literal.value.clone()).collect(),
                SpanKind::Fixture,
            ),
        }
    }

    fn replace_paths(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (search, replacement) in &self.paths {
            out = out.replace(search.as_str(), replacement);
        }
        out
    }
}

/// Redact `text` with both redactors, like one after the other, but without one hiding from the other
/// what it needs to find.
///
/// A fixture value can overlap an environment secret, or cover the scheme of a URL with a password. So
/// everything is looked up in the same text, and overlapping finds are hidden together.
#[must_use]
pub fn redact_combined(redactor: &Redactor, provider: &ProviderKeyRedactor, text: &str) -> String {
    let text = redactor.replace_paths(text);
    replace_secrets(&text, &redactor.fixture_values, &provider.env_values).unwrap_or(text)
}

/// What a [`Span`] hides, which decides its placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SpanKind {
    Fixture,
    Secret,
    /// The token after `Bearer`, which starts at `keyword_start`.
    Bearer {
        keyword_start: usize,
    },
}

/// A byte range of a text to hide. The order is by `start` first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Span {
    start: usize,
    end: usize,
    kind: SpanKind,
}

type Spans<'a> = Box<dyn Iterator<Item = Span> + 'a>;

/// A non-empty value to hide.
#[derive(Debug, Clone)]
struct Literal {
    value: String,
    kind: SpanKind,
    /// The Knuth-Morris-Pratt table: for each prefix of `value`, the length of the longest shorter
    /// prefix that it ends with.
    borders: Vec<usize>,
}

impl Literal {
    /// Literals for all non-empty `values`, without duplicates.
    fn all(mut values: Vec<String>, kind: SpanKind) -> Vec<Self> {
        values.retain(|value| !value.is_empty());
        values.sort_unstable();
        values.dedup();
        let new = |value: String| {
            let mut borders = vec![0; value.len()];
            for index in 1..value.len() {
                borders[index] = next_match_len(
                    value.as_bytes(),
                    &borders,
                    borders[index - 1],
                    value.as_bytes()[index],
                );
            }
            Self {
                value,
                kind,
                borders,
            }
        };
        values.into_iter().map(new).collect()
    }
}

/// How much of `value` matches up to and including `byte`, if `matched` bytes, but not all, matched
/// before it.
fn next_match_len(value: &[u8], borders: &[usize], mut matched: usize, byte: u8) -> usize {
    while matched > 0 && value[matched] != byte {
        matched = borders[matched - 1];
    }
    matched + usize::from(value[matched] == byte)
}

/// Finds every occurrence of a literal in a text, also those that overlap, in linear time.
struct LiteralSearch<'a> {
    literal: &'a Literal,
    /// The text before this byte is done.
    position: usize,
    /// How much of the value the text before `position` ends with. An occurrence can start there.
    matched: usize,
}

impl LiteralSearch<'_> {
    /// The next span in `text`: an occurrence, together with all that overlap it. Occurrences that end
    /// at or before `covered` are left out.
    fn next(&mut self, text: &str, covered: usize) -> Option<Span> {
        let Literal {
            value,
            kind,
            borders,
        } = self.literal;
        // The first place where an occurrence can start that ends after `covered`. Only jump over text that
        // was not read yet, so that no byte is read twice.
        let first_start = (covered + 1).saturating_sub(value.len());
        if first_start > self.position {
            self.position = first_start;
            self.matched = 0;
        }
        let mut span: Option<Span> = None;
        loop {
            if span.is_some_and(|span| self.position - self.matched >= span.end) {
                return span;
            }
            if self.matched == 0 {
                // Nothing to continue. This runs at most once per occurrence, so it stays linear.
                while !text.is_char_boundary(self.position) {
                    self.position += 1;
                }
                self.position += text[self.position..].find(value.as_str())? + value.len();
                self.matched = value.len();
            } else {
                let Some(&byte) = text.as_bytes().get(self.position) else {
                    return span;
                };
                self.matched = next_match_len(value.as_bytes(), borders, self.matched, byte);
                self.position += 1;
            }
            if self.matched == value.len() {
                self.matched = borders[value.len() - 1];
                if self.position <= covered {
                    continue;
                }
                let start = span.map_or(self.position - value.len(), |span| span.start);
                span = Some(Span {
                    start,
                    end: self.position,
                    kind: *kind,
                });
            }
        }
    }
}

/// Finds spans in a text, one at a time and ordered by start.
enum SpanSource<'a> {
    Literal(LiteralSearch<'a>),
    /// Spans that are already in order.
    Pattern(Spans<'a>),
}

impl SpanSource<'_> {
    /// The next span. `current` is the one that it would become a part of if they overlap: a literal
    /// inside of it that would not change it is left out.
    fn next(&mut self, text: &str, current: Option<Span>) -> Option<Span> {
        match self {
            Self::Literal(search) => {
                let kind = search.literal.kind;
                let covered = current
                    .filter(|current| merged_kind(current.kind, kind) == current.kind)
                    .map_or(0, |current| current.end);
                search.next(text, covered)
            }
            Self::Pattern(spans) => spans.next(),
        }
    }
}

/// What two different spans that overlap hide together.
fn merged_kind(one: SpanKind, other: SpanKind) -> SpanKind {
    match (one, other) {
        (SpanKind::Fixture, SpanKind::Fixture) => SpanKind::Fixture,
        _ => SpanKind::Secret,
    }
}

fn literal_sources<'a>(literals: impl IntoIterator<Item = &'a Literal>) -> Vec<SpanSource<'a>> {
    literals
        .into_iter()
        .map(|literal| {
            SpanSource::Literal(LiteralSearch {
                literal,
                position: 0,
                matched: 0,
            })
        })
        .collect()
}

/// Calls `each` in order for everything that `sources` find in `text`.
///
/// Overlapping spans become one, so no part of them stays visible; spans that only touch stay separate.
/// Only the next span of each source is kept in memory, however many there are.
fn for_each_merged(text: &str, mut sources: Vec<SpanSource<'_>>, mut each: impl FnMut(Span)) {
    let mut upcoming: BinaryHeap<Reverse<(Span, usize)>> = sources
        .iter_mut()
        .enumerate()
        .filter_map(|(index, source)| Some(Reverse((source.next(text, None)?, index))))
        .collect();
    let Some(&Reverse((mut current, _))) = upcoming.peek() else {
        return;
    };
    while let Some(Reverse((span, index))) = upcoming.pop() {
        if span.start >= current.end {
            each(current);
            current = span;
        } else if span != current {
            current.end = current.end.max(span.end);
            current.kind = merged_kind(current.kind, span.kind);
        }
        if let Some(next) = sources[index].next(text, Some(current)) {
            upcoming.push(Reverse((next, index)));
        }
    }
    each(current);
}

/// Replace everything that `sources` find in `text`, or return `None` if they find nothing.
fn replace_spans(text: &str, sources: Vec<SpanSource<'_>>) -> Option<String> {
    let mut out = String::new();
    let mut last_emit = 0_usize;
    for_each_merged(text, sources, |span| {
        match span.kind {
            SpanKind::Bearer { keyword_start } if last_emit <= keyword_start => {
                out.push_str(&text[last_emit..keyword_start]);
                out.push_str("Bearer ");
            }
            _ => out.push_str(&text[last_emit..span.start]),
        }
        out.push_str(match span.kind {
            SpanKind::Fixture => FIXTURE_PLACEHOLDER,
            SpanKind::Secret | SpanKind::Bearer { .. } => SECRET_PLACEHOLDER,
        });
        last_emit = span.end;
    });
    if last_emit == 0 {
        return None;
    }
    out.push_str(&text[last_emit..]);
    Some(out)
}

/// Fill everything that `sources` find in `text` with [`BLANK`], which keeps all other bytes in place.
/// Returns `None` if they find nothing.
fn blank_spans(text: &str, sources: Vec<SpanSource<'_>>) -> Option<String> {
    let mut out = String::new();
    for_each_merged(text, sources, |span| {
        out.push_str(&text[out.len()..span.start]);
        out.extend(iter::repeat_n(BLANK, span.end - span.start));
    });
    if out.is_empty() {
        return None;
    }
    out.push_str(&text[out.len()..]);
    Some(out)
}

/// Replace the literals and what the provider patterns find in `text`, or return `None` if there is
/// nothing to hide.
fn replace_secrets(text: &str, fixtures: &[Literal], secrets: &[Literal]) -> Option<String> {
    let literals = || literal_sources(fixtures.iter().chain(secrets));
    // Some patterns match only once their neighbor is hidden, such as a key glued to a value, or a URL
    // password with a `/` in a hidden part. So each pattern also gets the text without the finds so far.
    let without_literals = blank_spans(text, literals());
    let mut blanked = without_literals.clone();
    let mut found: Vec<Span> = Vec::new();
    for pattern in PROVIDER_PATTERNS {
        let rest = blanked.as_deref().unwrap_or(text);
        let first = found.len();
        found.extend(pattern(rest));
        let new = found[first..].iter().copied();
        if let Some(next) = blank_spans(rest, vec![SpanSource::Pattern(Box::new(new))]) {
            blanked = Some(next);
        }
    }
    blanked?;
    found.sort_unstable();

    // The other way round, a hidden part can keep a pattern from matching. So the patterns also get the
    // text as it is, and with only the fixture values or only the environment secrets hidden: one can
    // be glued to the scheme of a URL while the other covers its `://`.
    let without_one_kind: Vec<String> = match (
        blank_spans(text, literal_sources(fixtures)),
        blank_spans(text, literal_sources(secrets)),
    ) {
        (Some(without_fixtures), Some(without_secrets)) => vec![without_fixtures, without_secrets],
        // Same as `without_literals`.
        _ => Vec::new(),
    };
    let mut sources = literals();
    sources.push(SpanSource::Pattern(Box::new(found.into_iter())));
    for view in iter::once(text).chain(without_one_kind.iter().map(String::as_str)) {
        sources.extend(PROVIDER_PATTERNS.map(|pattern| SpanSource::Pattern(pattern(view))));
    }
    if let Some(ref blanked) = without_literals {
        let masked = Masked {
            blanked,
            literals: [fixtures, secrets],
        };
        sources.push(SpanSource::Pattern(url_passwords(text, Some(masked))));
    }
    replace_spans(text, sources)
}

/// Whether `path` is absolute and names something below the root. Replacing a relative path such as
/// `.`, or a bare root such as `/` or `C:\`, would hit unrelated text everywhere.
fn is_specific_absolute_path(path: &str) -> bool {
    let below_root = match path.as_bytes() {
        [b'/', ..] | [b'\\', b'\\', ..] => &path[1..],
        [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic() => &path[3..],
        _ => return false,
    };
    below_root
        .split(['/', '\\'])
        .any(|part| !matches!(part, "" | "." | ".."))
}

/// Build a [`Redactor`] replacing `workspace_root`, optional `home_dir`, and non-empty `fixture_values`.
///
/// A `workspace_root` or `home_dir` that is relative or a bare root (`.`, `..`, `/`) is not replaced.
///
/// The order of `fixture_values` does not matter: values that overlap in a text are hidden together.
#[must_use]
pub fn create_redactor(
    workspace_root: &str,
    home_dir: Option<&str>,
    fixture_values: &[String],
) -> Redactor {
    let mut paths: Vec<(String, &'static str)> = Vec::new();
    if is_specific_absolute_path(workspace_root) {
        paths.push((workspace_root.to_string(), "<workspace>"));
    }
    if let Some(home) = home_dir
        && is_specific_absolute_path(home)
    {
        paths.push((home.to_string(), "<home>"));
    }
    Redactor {
        paths,
        fixture_values: Literal::all(fixture_values.to_vec(), SpanKind::Fixture),
    }
}

/// Whether [`redact_json`] hides the value of a JSON object field with this name.
#[must_use]
pub fn is_json_secret_key(key: &str) -> bool {
    json_secret_key_regex().is_match(key)
}

/// Recursively redact strings and secret-named object fields in a JSON [`Value`].
#[must_use]
pub fn redact_json(value: &Value, redactor: &Redactor) -> Value {
    redact_json_strings(value, &|text| redactor.redact(text))
}

/// [`redact_json`] with [`redact_combined`] for the strings.
#[must_use]
pub fn redact_json_combined(
    value: &Value,
    redactor: &Redactor,
    provider: &ProviderKeyRedactor,
) -> Value {
    redact_json_strings(value, &|text| redact_combined(redactor, provider, text))
}

fn redact_json_strings(value: &Value, redact: &impl Fn(&str) -> String) -> Value {
    match value {
        Value::String(s) => Value::String(redact(s)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_json_strings(item, redact))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (key, entry) in map {
                if is_json_secret_key(key) && entry.is_string() {
                    out.insert(key.clone(), Value::String("<redacted>".to_string()));
                } else {
                    out.insert(key.clone(), redact_json_strings(entry, redact));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn is_scheme_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-')
}

fn is_token_word_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn is_upper_alnum(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit()
}

fn is_ascii_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Longest scheme of a URL whose password is hidden.
const MAX_SCHEME_LEN: usize = 32;

/// Whether `run`, which has only scheme characters, is short enough and starts with a letter.
fn is_scheme(run: &[u8]) -> bool {
    run.len() <= MAX_SCHEME_LEN && run.first().is_some_and(u8::is_ascii_alphabetic)
}

/// A text with literals in it that will be hidden.
#[derive(Clone, Copy)]
struct Masked<'a> {
    /// The text with [`BLANK`]s in place of the literals.
    blanked: &'a str,
    literals: [&'a [Literal]; 2],
}

impl Masked<'_> {
    /// Whether a literal hides where the scheme in `text[start..sep]`, all scheme characters before a
    /// `://`, starts or ends.
    ///
    /// A value can be glued to a valid scheme, or cover a part of it. But a value somewhere inside of
    /// something that is no scheme, such as `test` in `1-test-42://`, does not make it one.
    fn obscures_scheme(self, text: &str, start: usize, sep: usize) -> bool {
        let is_blank = |index: usize| self.blanked.as_bytes()[index] == BLANK as u8;
        let Some(last) = (start..sep).rfind(|&index| is_blank(index)) else {
            return false;
        };
        if is_blank(start) || last + 1 == sep {
            return true;
        }
        // The scheme can start after any literal, also when the next one covers it: `test-` and `postgres`
        // in `1-test-postgres+ssh://`. Where the blanks go on, only the literals know where one ends.
        let first = (start + 1).max(sep.saturating_sub(MAX_SCHEME_LEN));
        (first..=last + 1).any(|from| {
            is_blank(from - 1)
                && is_scheme(&text.as_bytes()[from..sep])
                && (!is_blank(from) || self.has_literal_before(text, from))
        })
    }

    /// Whether a literal ends right before `end`.
    fn has_literal_before(self, text: &str, end: usize) -> bool {
        let before = &text.as_bytes()[..end];
        let mut literals = self.literals.into_iter().flatten();
        literals.any(|literal| before.ends_with(literal.value.as_bytes()))
    }
}

/// The first URL password in `input` from `search_from` on, found in linear time. Matches:
/// `/(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/[^\s:/?#@]{0,256}:)[^\s/?#]{1,1024}(?=@)/g`
///
/// The limits for a scheme do not apply where `masked`, which belongs to `input`, hides its start or its
/// end, see [`Masked::obscures_scheme`].
fn next_url_password(
    input: &str,
    masked: Option<Masked<'_>>,
    mut search_from: usize,
) -> Option<Span> {
    let bytes = input.as_bytes();

    while let Some(rel_sep) = input[search_from..].find("://") {
        let sep = search_from + rel_sep;

        // Walk backward over contiguous scheme characters; cannot cross the previous `://` because `:` stops it.
        let mut scheme_start = sep;
        while scheme_start > 0 && is_scheme_char(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        if !is_scheme(&bytes[scheme_start..sep])
            && !input[..sep].ends_with(BLANK)
            && !masked.is_some_and(|masked| masked.obscures_scheme(input, scheme_start, sep))
        {
            search_from = sep + 3;
            continue;
        }

        // Scan up to 256 user characters stopping at whitespace or `:/?#@`. Hidden bytes do not count.
        let user_start = sep + 3;
        let mut colon_pos: Option<usize> = None;
        let mut user_chars = 0_usize;
        for (rel_idx, ch) in input[user_start..].char_indices() {
            if ch == ':' {
                colon_pos = Some(user_start + rel_idx);
                break;
            }
            if user_chars >= 256 || is_js_whitespace(ch) || matches!(ch, '/' | '?' | '#' | '@') {
                break;
            }
            user_chars += usize::from(ch != BLANK);
        }

        let Some(colon) = colon_pos else {
            search_from = sep + 3;
            continue;
        };

        // Scan up to 1024 password characters for the last `@` before whitespace or `/?#`.
        let pw_start = colon + 1;
        let mut last_at: Option<usize> = None;
        let mut pw_chars = 0_usize;
        for (rel_idx, ch) in input[pw_start..].char_indices() {
            if ch == '@' && rel_idx > 0 && pw_chars <= 1024 {
                last_at = Some(pw_start + rel_idx);
            }
            if pw_chars >= 1024 || is_js_whitespace(ch) || matches!(ch, '/' | '?' | '#') {
                break;
            }
            pw_chars += usize::from(ch != BLANK);
        }

        if let Some(at_pos) = last_at {
            return Some(Span {
                start: pw_start,
                end: at_pos,
                kind: SpanKind::Secret,
            });
        }
        search_from = sep + 3;
    }
    None
}

/// Looks for one kind of secret in a text.
type Pattern = fn(&str) -> Spans<'_>;

const PROVIDER_PATTERNS: [Pattern; 7] = [
    |text| url_passwords(text, None),
    |text| keys(text, sk_pk_rk_regex(), is_token_word_char, None),
    |text| keys(text, gh_token_regex(), is_token_word_char, None),
    |text| keys(text, github_pat_regex(), is_token_word_char, None),
    |text| keys(text, aws_key_regex(), is_upper_alnum, Some(is_upper_alnum)),
    |text| keys(text, slack_token_regex(), is_token_word_char, None),
    |text| {
        let bearers = bounded_matches(text, bearer_regex(), is_ascii_word_byte, None);
        Box::new(bearers.map(|m| {
            let token = m.as_str()["Bearer".len()..].trim_start_matches(is_js_whitespace);
            Span {
                start: m.end() - token.len(),
                end: m.end(),
                kind: SpanKind::Bearer {
                    keyword_start: m.start(),
                },
            }
        }))
    },
];

fn url_passwords<'a>(text: &'a str, masked: Option<Masked<'a>>) -> Spans<'a> {
    let first = next_url_password(text, masked, 0);
    Box::new(iter::successors(first, move |password| {
        next_url_password(text, masked, password.end)
    }))
}

fn keys<'a>(
    text: &'a str,
    regex: &'static Regex,
    disallow_before: BytePredicate,
    disallow_after: Option<BytePredicate>,
) -> Spans<'a> {
    let matches = bounded_matches(text, regex, disallow_before, disallow_after);
    Box::new(matches.map(|m| Span {
        start: m.start(),
        end: m.end(),
        kind: SpanKind::Secret,
    }))
}

type BytePredicate = fn(u8) -> bool;

/// The matches of `regex` whose neighboring bytes are allowed.
fn bounded_matches<'a>(
    input: &'a str,
    regex: &'static Regex,
    disallow_before: BytePredicate,
    disallow_after: Option<BytePredicate>,
) -> impl Iterator<Item = Match<'a>> {
    let bytes = input.as_bytes();
    regex.find_iter(input).filter(move |matched| {
        let (start, end) = (matched.start(), matched.end());
        let blocked_before = start > 0 && disallow_before(bytes[start - 1]);
        let blocked_after =
            disallow_after.is_some_and(|pred| end < bytes.len() && pred(bytes[end]));
        !blocked_before && !blocked_after
    })
}

/// Redacts values of key-like environment variables plus URL passwords and provider token shapes.
#[derive(Debug, Clone)]
pub struct ProviderKeyRedactor {
    env_values: Vec<Literal>,
}

impl ProviderKeyRedactor {
    /// Redact environment secret values, URL passwords, and provider key shapes in linear time.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        replace_secrets(text, &[], &self.env_values).unwrap_or_else(|| text.to_string())
    }

    /// This redactor, which also hides `secrets`, such as tokens that a script got while running.
    #[must_use]
    pub fn with_secrets<'a>(&self, secrets: impl IntoIterator<Item = &'a str>) -> Self {
        let mut values: Vec<String> = self.env_values.iter().map(|l| l.value.clone()).collect();
        values.extend(secrets.into_iter().map(str::to_string));
        Self {
            env_values: Literal::all(values, SpanKind::Secret),
        }
    }

    /// Hides what either of the two hides, like [`Redactor::union`].
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        self.with_secrets(
            other
                .env_values
                .iter()
                .map(|literal| literal.value.as_str()),
        )
    }
}

/// Construct a [`ProviderKeyRedactor`] from an iterator of `(name, value)` environment pairs.
#[must_use]
pub fn provider_key_redactor<I, K, V>(env: I) -> ProviderKeyRedactor
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let env_values: Vec<String> = env
        .into_iter()
        .filter_map(|(name, value)| {
            let floor = secret_floor(name.as_ref())?;
            let val = value.as_ref();
            if val.encode_utf16().count() >= floor {
                Some(val.to_string())
            } else {
                None
            }
        })
        .collect();
    ProviderKeyRedactor {
        env_values: Literal::all(env_values, SpanKind::Secret),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_search_skips_what_is_already_covered() {
        const COUNT: usize = 1000;
        let literals = Literal::all(vec!["aba".to_string()], SpanKind::Fixture);
        let text = format!("{}é aba", "aba-".repeat(COUNT));
        let last = text.len() - 3;
        for (covered, start) in [
            (0, 0),
            (2, 0),
            (3, 4),
            (4 * COUNT - 2, 4 * COUNT - 4),
            (4 * COUNT - 1, last),
            // In the middle of `é`.
            (4 * COUNT + 3, last),
            (text.len() - 1, last),
        ] {
            let mut search = LiteralSearch {
                literal: &literals[0],
                position: 0,
                matched: 0,
            };
            let span = search.next(&text, covered).unwrap();
            assert_eq!((span.start, span.end), (start, start + 3), "{covered}");
        }

        let mut search = LiteralSearch {
            literal: &literals[0],
            position: 0,
            matched: 0,
        };
        assert_eq!(search.next(&text, text.len()), None);
        // A search that is already further does not go back.
        search.position = 3;
        search.matched = 1;
        assert_eq!(search.next(&text, 4).map(|span| span.start), Some(4));
    }

    #[test]
    fn only_a_hidden_boundary_obscures_a_scheme() {
        let obscures = |values: &[&str], run: &str| {
            let values = values.iter().map(ToString::to_string).collect();
            let literals = Literal::all(values, SpanKind::Fixture);
            let blanked = blank_spans(run, literal_sources(&literals));
            let masked = Masked {
                blanked: blanked.as_deref().unwrap_or(run),
                literals: [&literals, &[]],
            };
            masked.obscures_scheme(run, 0, run.len())
        };
        for (values, run, obscured) in [
            // A value before, at the start of, and at the end of a scheme, or all of it.
            (&["blue-"][..], "blue-postgres", true),
            (&["blue-"], "1-blue-postgres", true),
            (&["1-h"], "1-h2", true),
            (&["gres"], "1-postgres", true),
            (&["postgres"], "postgres", true),
            // The next value covers the start of the scheme, and can overlap the one before.
            (&["test-", "postgres"], "1-test-postgres+ssh", true),
            (&["test-p", "postgres"], "1-test-postgres+ssh", true),
            (&["test-", "gres"], "1-test-postgres+ssh", true),
            // Values inside of something that is no scheme.
            (&["test"], "1-test-42", false),
            (&["test-"], "1-test-42", false),
            (&["test-", "4"], "1-test-42", false),
            (&["test-postgres"], "1-test-postgres+ssh", false),
            (&["blue", "test"], "1-blue-x-test-42", false),
            (&["other"], "1-test-42", false),
            (&["other"], "", false),
        ] {
            assert_eq!(obscures(values, run), obscured, "{values:?} {run:?}");
        }
        for (len, obscured) in [(MAX_SCHEME_LEN, true), (MAX_SCHEME_LEN + 1, false)] {
            let scheme = format!("ab{}", "1".repeat(len - 2));
            for values in [&["-"][..], &["-", "ab"]] {
                assert_eq!(obscures(values, &format!("1-{scheme}")), obscured);
            }
        }
    }
}
