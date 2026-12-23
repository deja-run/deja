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
    let mut out = Vec::new();
    let mut literal_start = 0;
    let mut from = 0;
    while let Some(found) = input[from..].find("${") {
        let open = from + found;
        let source_start = open + 2;
        let Some(close) = expression_end(input, source_start) else {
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
    match expression_end(trimmed, 2) {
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

/// The index of the `}` that closes the expression starting at `start`.
fn expression_end(input: &str, start: usize) -> Option<usize> {
    // Quotes in a regex literal can look like an open string. Then only the braces count.
    balanced_end(input.as_bytes(), start, true)
        .or_else(|| balanced_end(input.as_bytes(), start, false))
}

fn balanced_end(bytes: &[u8], start: usize, skip_quoted: bool) -> Option<usize> {
    #[derive(PartialEq)]
    enum Scope {
        Braces,
        Template,
    }
    let mut scopes = vec![Scope::Braces];
    let mut i = start;
    while i < bytes.len() {
        let byte = bytes[i];
        if skip_quoted && byte == b'\\' {
            i += 2;
            continue;
        }
        if scopes.last() == Some(&Scope::Template) {
            if byte == b'`' {
                scopes.pop();
            } else if byte == b'$' && bytes.get(i + 1) == Some(&b'{') {
                scopes.push(Scope::Braces);
                i += 1;
            }
            i += 1;
            continue;
        }
        match byte {
            b'{' => scopes.push(Scope::Braces),
            b'}' => {
                scopes.pop();
                if scopes.is_empty() {
                    return Some(i);
                }
            }
            b'`' if skip_quoted => scopes.push(Scope::Template),
            b'\'' | b'"' if skip_quoted => i = quoted_end(bytes, i)?,
            b'/' if skip_quoted && bytes.get(i + 1) == Some(&b'*') => {
                let body = i + 2;
                i = body + bytes[body..].windows(2).position(|w| w == b"*/")? + 1;
            }
            b'/' if skip_quoted && bytes.get(i + 1) == Some(&b'/') => {
                // Without a line break this cannot be a comment that ends before the `}`.
                if let Some(len) = bytes[i..].iter().position(|b| *b == b'\n') {
                    i += len;
                }
            }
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
    fn strips_only_a_wrapper_around_the_whole_script() {
        assert_eq!(strip_wrapper(" ${output.a = 1} "), "output.a = 1");
        assert_eq!(strip_wrapper("output.a = 1"), "output.a = 1");
        assert_eq!(strip_wrapper("${A} == ${B}"), "${A} == ${B}");
        assert_eq!(strip_wrapper("${`${A}`}"), "`${A}`");
    }
}
