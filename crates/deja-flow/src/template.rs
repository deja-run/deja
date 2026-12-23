//! Scanner for `${...}` in `maestro/v1` strings, shared by static and runtime interpolation.

/// A part of a string that may contain `${...}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Segment<'a> {
    Literal(&'a str),
    /// `${NAME}`. `raw` is the whole text, including `${` and `}`.
    Identifier {
        name: &'a str,
        raw: &'a str,
    },
    /// `${<JavaScript>}`. `raw` is the whole text, including `${` and `}`.
    Expression {
        source: &'a str,
        raw: &'a str,
    },
}

/// Splits `input` into literal text, simple variables, and JavaScript expressions.
///
/// Like in Maestro, `\${...}` is an escape for the literal text `${...}`. A `${` that is never closed
/// is literal text too.
pub(crate) fn segments(input: &str) -> Vec<Segment<'_>> {
    let mut expressions = Expressions::new(input);
    let mut out = Vec::new();
    let mut literal_start = 0;
    let mut from = 0;
    while let Some(found) = input[from..].find("${") {
        let open = from + found;
        let source_start = open + 2;
        let Some(close) = expressions.end(open + 1) else {
            from = source_start;
            continue;
        };
        let end = close + 1;
        let escaped = input[literal_start..open].ends_with('\\');
        let before = &input[literal_start..open - usize::from(escaped)];
        if !before.is_empty() {
            out.push(Segment::Literal(before));
        }
        let raw = &input[open..end];
        let source = &input[source_start..close];
        out.push(if escaped {
            Segment::Literal(raw)
        } else if is_identifier(source) {
            Segment::Identifier { name: source, raw }
        } else {
            Segment::Expression { source, raw }
        });
        literal_start = end;
        from = end;
    }
    if literal_start < input.len() {
        out.push(Segment::Literal(&input[literal_start..]));
    }
    out
}

/// Whether `input` has a part that only JavaScript can resolve.
pub(crate) fn has_expression(input: &str) -> bool {
    input.contains("${")
        && segments(input)
            .iter()
            .any(|segment| matches!(segment, Segment::Expression { .. }))
}

/// The JavaScript inside `script` when all of it is one `${...}`, otherwise `script` itself.
pub(crate) fn strip_wrapper(script: &str) -> &str {
    let trimmed = script.trim();
    let Some(inner) = trimmed
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
    else {
        return script;
    };
    match Expressions::new(trimmed).end(1) {
        Some(close) if close + 1 != trimmed.len() => script,
        _ => inner,
    }
}

pub(crate) fn is_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Expressions of one text that may turn out to have no end before only braces count.
///
/// Every such expression costs a scan to the end of the text, so without a limit a text full of them
/// would take quadratic time.
const MAX_FAILED_SCANS: usize = 4;

/// Finds the `}` that closes an expression, in linear time for all expressions of `input` together.
struct Expressions<'a> {
    input: &'a str,
    last_brace: Option<usize>,
    /// Known in advance, so that many expressions or `//` do not each search the rest of the text.
    last_line_break: Option<usize>,
    failed_scans: usize,
    /// For every `{`, the index of its `}` when only the braces count. Empty until it is needed.
    braces: Vec<Option<usize>>,
}

impl<'a> Expressions<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            last_brace: input.rfind('}'),
            last_line_break: input.rfind('\n'),
            failed_scans: 0,
            braces: Vec::new(),
        }
    }

    /// The end of the expression whose `{` is at `open`.
    fn end(&mut self, open: usize) -> Option<usize> {
        if self.last_brace.is_none_or(|last| last < open) {
            return None;
        }
        if self.failed_scans < MAX_FAILED_SCANS {
            if let Some(end) = expression_end(self.input.as_bytes(), open + 1, self.last_line_break)
            {
                return Some(end);
            }
            self.failed_scans += 1;
        }
        // Broken JavaScript, for example with an open string. The error should still name all of it.
        if self.braces.is_empty() {
            self.braces = matching_braces(self.input.as_bytes());
        }
        self.braces[open]
    }
}

fn matching_braces(bytes: &[u8]) -> Vec<Option<usize>> {
    let mut ends = vec![None; bytes.len()];
    let mut open = Vec::new();
    for (i, byte) in bytes.iter().enumerate() {
        match byte {
            b'{' => open.push(i),
            b'}' => {
                if let Some(start) = open.pop() {
                    ends[start] = Some(i);
                }
            }
            _ => {}
        }
    }
    ends
}

/// The index of the `}` that closes the JavaScript starting at `start`, past the braces in strings,
/// templates, comments, and regular expressions. `last_line_break` is the last one in all of `bytes`.
fn expression_end(bytes: &[u8], start: usize, last_line_break: Option<usize>) -> Option<usize> {
    #[derive(PartialEq)]
    enum Scope {
        Braces,
        Template,
    }
    let mut scopes = vec![Scope::Braces];
    // Whether a `/` would start a regular expression here instead of dividing the value before it.
    let mut regex_allowed = true;
    let mut after_dot = false;
    let mut i = start;
    while i < bytes.len() {
        let byte = bytes[i];
        if scopes.last() == Some(&Scope::Template) {
            match byte {
                b'\\' => i += 1,
                b'`' => {
                    scopes.pop();
                    regex_allowed = false;
                }
                b'$' if bytes.get(i + 1) == Some(&b'{') => {
                    scopes.push(Scope::Braces);
                    regex_allowed = true;
                    i += 1;
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        if byte.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if is_word_byte(byte) {
            let len = bytes[i..].iter().take_while(|b| is_word_byte(**b)).count();
            regex_allowed = !after_dot && is_operator_word(&bytes[i..i + len]);
            after_dot = false;
            i += len;
            continue;
        }
        let next = bytes.get(i + 1);
        match byte {
            b'\\' => i += 1,
            b'{' => {
                scopes.push(Scope::Braces);
                regex_allowed = true;
            }
            b'}' => {
                scopes.pop();
                if scopes.is_empty() {
                    return Some(i);
                }
                regex_allowed = false;
            }
            b'`' => scopes.push(Scope::Template),
            b'\'' | b'"' => {
                i = quoted_end(bytes, i)?;
                regex_allowed = false;
            }
            b'/' if next == Some(&b'*') => {
                let body = i + 2;
                i = body + bytes[body..].windows(2).position(|w| w == b"*/")? + 1;
                // A comment is like a space.
                i += 1;
                continue;
            }
            b'/' if next == Some(&b'/') => {
                // Without a line break this cannot be a comment that ends before the `}`.
                i += if last_line_break.is_some_and(|last| last > i) {
                    bytes[i..].iter().take_while(|b| **b != b'\n').count()
                } else {
                    2
                };
                continue;
            }
            b'/' if regex_allowed => {
                i = regex_end(bytes, i)?;
                regex_allowed = false;
            }
            // `a++ / 2` divides, and before `++a` nothing changes.
            b'+' | b'-' if next == Some(&byte) => i += 1,
            b')' | b']' | b'.' => regex_allowed = false,
            _ => regex_allowed = true,
        }
        after_dot = byte == b'.';
        i += 1;
    }
    None
}

/// Part of a name, a keyword, or a number.
fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}

/// Keywords that a value follows.
fn is_operator_word(word: &[u8]) -> bool {
    matches!(
        word,
        b"return"
            | b"typeof"
            | b"void"
            | b"in"
            | b"of"
            | b"case"
            | b"new"
            | b"delete"
            | b"throw"
            | b"instanceof"
            | b"do"
            | b"else"
            | b"await"
            | b"yield"
    )
}

/// The index of the `/` that ends the regular expression starting at `open`. Its flags are then read
/// like a word.
fn regex_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut in_class = false;
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'\n' => return None,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// The index of the quote that ends the string literal starting at `open`.
fn quoted_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b if b == bytes[open] => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expression(input: &str) -> &str {
        match segments(input).as_slice() {
            [Segment::Expression { source, .. }] => source,
            other => panic!("expected one expression in {input}, got {other:?}"),
        }
    }

    #[test]
    fn splits_text_variables_and_expressions() {
        assert_eq!(
            segments("Hi ${NAME}, ${a + 1}!"),
            [
                Segment::Literal("Hi "),
                Segment::Identifier {
                    name: "NAME",
                    raw: "${NAME}"
                },
                Segment::Literal(", "),
                Segment::Expression {
                    source: "a + 1",
                    raw: "${a + 1}"
                },
                Segment::Literal("!"),
            ]
        );
        assert_eq!(segments(""), []);
        assert_eq!(segments("$5 {x}"), [Segment::Literal("$5 {x}")]);
    }

    #[test]
    fn finds_the_closing_brace_past_nested_braces_quotes_and_templates() {
        for source in [
            "{a: {b: 1}}.a.b",
            "A == '}' ? \"{\" : 'it\\'s'",
            "`x${`${A}}`}y`",
            "x /* } */ + 1",
            "x // don't }\n + 1",
            "x.replace(/'/g, '')",
            "((a) => { return a })(1)",
            // Regular expressions.
            r#"/}/.test("a}b")"#,
            r#"/[}]/.test("}")"#,
            r"/[/}\]}]\/}'/g.exec(a)",
            "a.split(/{/)[0] + /\"/.source",
            "[1].map((a) => { return /}/ })",
            "typeof /`}/",
            "a ? /'/ : !/}/i.test(b)",
            "`${/}/.source}`",
            "1 / /}/.source.length",
            "/* } */ /}/",
            // Divisions.
            "a / 2 + '}' + b / 2",
            "(a) / 2 + '/}'.length",
            "a[0] / 2 + '/}'",
            "a++ / 2 + '/}'",
            "a.in / 2 + '/}'",
            "`a` / 2 + '/}'",
            "/a/ / 2 + '/}'",
            "$x / 2 + '/}'",
        ] {
            assert_eq!(expression(&format!("${{{source}}}")), source);
        }
    }

    #[test]
    fn keeps_escaped_and_unclosed_parts_as_text() {
        assert_eq!(
            segments(r"a \${NAME} b"),
            [
                Segment::Literal("a "),
                Segment::Literal("${NAME}"),
                Segment::Literal(" b"),
            ]
        );
        assert_eq!(segments("a ${NAME"), [Segment::Literal("a ${NAME")]);
        assert!(!has_expression(r"\${a + b} ${NAME}"));
        assert!(has_expression("${NAME} ${a.b}"));
    }

    #[test]
    fn unusual_texts_take_linear_time() {
        const COUNT: usize = 20_000;
        for (part, end, found) in [
            ("${", "", 0),
            ("${", "}", 1),
            ("${a}", "", COUNT),
            ("${a / 1}", "\n", COUNT),
            ("${'", "}", 1),
            ("${/*", "}", 1),
            ("${/[", "}", 1),
            ("${`", "}", 1),
            ("${(/", "}", 1),
            ("${/*}", "", COUNT),
            ("${'", "", 0),
            ("//", "}", 1),
            ("//", "\n}", 1),
        ] {
            let start = if part == "//" { "${" } else { "" };
            let text = format!("{start}{}{end}", part.repeat(COUNT));
            // The fastest of three, so that a busy computer does not matter.
            let fastest = (0..3)
                .map(|_| {
                    let started = std::time::Instant::now();
                    let closed = segments(&text)
                        .iter()
                        .filter(|segment| !matches!(segment, Segment::Literal(_)))
                        .count();
                    let elapsed = started.elapsed();
                    assert!(
                        closed >= found.min(1) && closed <= found.max(1),
                        "{part}: {closed}"
                    );
                    elapsed
                })
                .min()
                .unwrap();
            // Quadratic time would be several seconds.
            let limit = if (part, end) == ("${", "") { 50 } else { 250 };
            assert!(fastest.as_millis() < limit, "{part}{end}: {fastest:?}");
        }
    }

    #[test]
    fn strips_only_a_wrapper_around_the_whole_script() {
        assert_eq!(strip_wrapper(" ${output.a = 1} "), "output.a = 1");
        assert_eq!(strip_wrapper("output.a = 1"), "output.a = 1");
        assert_eq!(strip_wrapper("${A} == ${B}"), "${A} == ${B}");
        assert_eq!(strip_wrapper("${`${A}`}"), "`${A}`");
    }
}
