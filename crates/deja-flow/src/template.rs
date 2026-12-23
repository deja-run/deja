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
    let expressions = Expressions::new(input);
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

/// What closes an expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Close {
    /// The `}` at this index.
    At(usize),
    /// The text ends too early.
    Missing,
    /// Never, because a string, template, comment, or regular expression in it has no end.
    Broken,
}

/// For one index of the text: what closes the expression around it, for everything that the byte
/// there could be a part of.
///
/// The indexes of the arrays are whether a `/` would start a regular expression instead of dividing
/// the value before it, and whether the last token was a `.`.
#[derive(Clone, Copy)]
struct Row {
    code: [[Close; 2]; 2],
    block_comment: [[Close; 2]; 2],
    line_comment: [[Close; 2]; 2],
    single_quoted: Close,
    double_quoted: Close,
    template: Close,
    regex: Close,
    /// Inside the `[...]` of a regular expression.
    regex_class: Close,
}

impl Row {
    const END: Self = Self {
        code: [[Close::Missing; 2]; 2],
        block_comment: [[Close::Broken; 2]; 2],
        line_comment: [[Close::Missing; 2]; 2],
        single_quoted: Close::Broken,
        double_quoted: Close::Broken,
        template: Close::Broken,
        regex: Close::Broken,
        regex_class: Close::Broken,
    };

    /// Code after a value, such as a name or `)`.
    fn after_value(&self) -> Close {
        self.code[0][0]
    }

    /// Code where a value must follow, such as after `(` or `=`.
    fn before_value(&self) -> Close {
        self.code[1][0]
    }
}

/// Finds the `}` that closes an expression, past the braces in strings, templates, comments, and
/// regular expressions.
///
/// One pass from the end of the text to its start finds it for all expressions together. Looking for
/// each one alone could read the same text again for every `${` that is never closed.
struct Expressions {
    /// The first `${`. No text before it matters.
    start: usize,
    /// For every `{` from `start` to the last `}` of the text, what closes it when it is code.
    closes: Vec<Close>,
    /// The same when only the braces count.
    braces: Vec<Option<usize>>,
    /// Every `{` of a `${` that has an end, in order.
    complete: Vec<usize>,
}

impl Expressions {
    fn new(input: &str) -> Self {
        let start = input.find("${").unwrap_or(input.len());
        // Nothing after the last `}` can be closed.
        let end = input.rfind('}').map_or(0, |last| last + 1);
        let mut expressions = Self {
            start,
            closes: Vec::new(),
            braces: Vec::new(),
            complete: Vec::new(),
        };
        if start < end {
            let last_line_break = input.rfind('\n');
            expressions.find_closes(&input.as_bytes()[..end], last_line_break);
            expressions.find_braces(&input.as_bytes()[..end]);
        }
        expressions
    }

    /// The end of the expression whose `{` is at `open`.
    fn end(&self, open: usize) -> Option<usize> {
        let index = open.checked_sub(self.start)?;
        let close = *self.closes.get(index)?;
        if let Close::At(end) = close {
            return Some(end);
        }
        // Not valid JavaScript, for example with an open string. The error should still name all of
        // it. But a `${` that is only text must not hide a complete expression after it.
        let end = self.braces[index]?;
        let next = self.complete.partition_point(|other| *other <= open);
        let hides_another = self.complete.get(next).is_some_and(|other| *other < end);
        (close == Close::Broken || !hides_another).then_some(end)
    }

    fn find_braces(&mut self, bytes: &[u8]) {
        self.braces = vec![None; bytes.len() - self.start];
        let mut open = Vec::new();
        for (i, byte) in bytes.iter().enumerate().skip(self.start) {
            match byte {
                b'{' => open.push(i),
                b'}' => {
                    if let Some(start) = open.pop() {
                        self.braces[start - self.start] = Some(i);
                    }
                }
                _ => {}
            }
        }
    }

    /// `last_line_break` is the last one of the whole text, which can be longer than `bytes`.
    fn find_closes(&mut self, bytes: &[u8], last_line_break: Option<usize>) {
        let start = self.start;
        self.closes = vec![Close::Missing; bytes.len() - start];
        // `after_value()` and `template` of every row, to go on after a nested `}`.
        let mut values = vec![Close::Missing; bytes.len() - start + 1];
        let mut templates = vec![Close::Broken; bytes.len() - start + 1];
        let go_on = |close: Close, rows: &[Close]| match close {
            Close::At(end) => rows[end + 1 - start],
            other => other,
        };
        // The rows of the next byte, of the one after it, and of the end of the word at the next byte.
        let (mut next, mut second, mut word) = (Row::END, Row::END, Row::END);
        let mut word_end = bytes.len();
        for i in (start..bytes.len()).rev() {
            let byte = bytes[i];
            let next_byte = bytes.get(i + 1).copied();
            // Most bytes change nothing: spaces in code, and most of a string or comment.
            let mut row = next;
            match byte {
                _ if is_word_byte(byte) => {
                    if !next_byte.is_some_and(is_word_byte) {
                        word = next;
                        word_end = i + 1;
                    }
                    let name = &bytes[i..word_end];
                    // Not a keyword after a `.`.
                    row.code = [false, true].map(|value_follows| {
                        let operator = is_operator_word(name, !value_follows);
                        [word.code[usize::from(operator)][0], word.after_value()]
                    });
                    if byte == b'$' && next_byte == Some(b'{') {
                        row.template = go_on(second.before_value(), &templates);
                        if matches!(self.closes[i + 1 - start], Close::At(_)) {
                            self.complete.push(i + 1);
                        }
                    }
                }
                b'\n' => {
                    row.line_comment = next.code;
                    row.regex = Close::Broken;
                    row.regex_class = Close::Broken;
                }
                _ if byte.is_ascii_whitespace() => {}
                b'\\' => {
                    row.code = second.code.map(|[code, _]| [code; 2]);
                    row.single_quoted = second.single_quoted;
                    row.double_quoted = second.double_quoted;
                    row.template = second.template;
                    row.regex = second.regex;
                    row.regex_class = second.regex_class;
                }
                b'\'' => {
                    row.code = [[next.single_quoted; 2]; 2];
                    row.single_quoted = next.after_value();
                }
                b'"' => {
                    row.code = [[next.double_quoted; 2]; 2];
                    row.double_quoted = next.after_value();
                }
                b'`' => {
                    row.code = [[next.template; 2]; 2];
                    row.template = next.after_value();
                }
                b'{' => {
                    let close = next.before_value();
                    self.closes[i - start] = close;
                    row.code = [[go_on(close, &values); 2]; 2];
                }
                b'}' => row.code = [[Close::At(i); 2]; 2],
                b'/' => {
                    row.code = match next_byte {
                        Some(b'*') => second.block_comment,
                        // Without a line break this cannot be a comment that ends before the `}`.
                        Some(b'/') if last_line_break.is_some_and(|last| last > i) => {
                            second.line_comment
                        }
                        Some(b'/') => second.code,
                        _ => [[next.before_value(); 2], [next.regex; 2]],
                    };
                    // The flags are then read like a word.
                    row.regex = next.after_value();
                }
                b'*' if next_byte == Some(b'/') => {
                    row.code = [[next.before_value(); 2]; 2];
                    // A comment is like a space.
                    row.block_comment = second.code;
                }
                // `a++ / 2` divides, and before `++a` nothing changes.
                b'+' | b'-' if next_byte == Some(byte) => {
                    row.code = second.code.map(|[code, _]| [code; 2]);
                }
                b'.' => row.code = [[next.code[0][1]; 2]; 2],
                b')' => row.code = [[next.after_value(); 2]; 2],
                b']' => {
                    row.code = [[next.after_value(); 2]; 2];
                    row.regex_class = next.regex;
                }
                b'[' => {
                    row.code = [[next.before_value(); 2]; 2];
                    row.regex = next.regex_class;
                }
                _ => row.code = [[next.before_value(); 2]; 2],
            }
            values[i - start] = row.after_value();
            templates[i - start] = row.template;
            second = next;
            next = row;
        }
        self.complete.reverse();
    }
}

/// Part of a name, a keyword, or a number.
fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}

/// Whether `word` is a keyword that a value follows. `after_value` is whether a value is before it.
fn is_operator_word(word: &[u8], after_value: bool) -> bool {
    // A name in most places. Only in `for (const a of b)` it comes directly after another name.
    if word == b"of" {
        return after_value;
    }
    matches!(
        word,
        b"return"
            | b"typeof"
            | b"void"
            | b"in"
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
            // `of` is a name, except in a loop.
            "of / 2 + '/}'.length",
            "(of) + of / 2 + '/}'.length",
            "((a) => { for (const b of /}/.exec(a)) return b })('}')",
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
    fn finds_expressions_after_many_that_are_not_closed() {
        let complete = Segment::Expression {
            source: "'}{'",
            raw: "${'}{'}",
        };
        for count in [1, 3, 4, 5, 6, 50] {
            let open = "${".repeat(count);
            let text = format!("{open}${{'}}{{'}}");
            assert_eq!(segments(&text), [Segment::Literal(&open), complete]);
        }
        // The last `}` closes the fourth `${`, which then contains the fifth.
        assert_eq!(
            segments("${${${${${'}{'}}"),
            [
                Segment::Literal("${${${"),
                Segment::Expression {
                    source: "${'}{'}",
                    raw: "${${'}{'}}",
                },
            ]
        );
        // Without the quotes, the first `${` would have an end.
        assert_eq!(
            segments("${ ${'{}}'}"),
            [
                Segment::Literal("${ "),
                Segment::Expression {
                    source: "'{}}'",
                    raw: "${'{}}'}",
                },
            ]
        );
    }

    #[test]
    fn broken_expressions_are_kept_whole_for_the_error() {
        for source in ["'", "it's ${NAME}", "a /* b", "`a", "/[/", "a // b"] {
            // The line break lets `//` hide the `}`.
            let text = format!("${{{source}}}\nb");
            let raw = &text[..text.len() - 2];
            assert_eq!(
                segments(&text),
                [Segment::Expression { source, raw }, Segment::Literal("\nb")]
            );
        }
    }

    #[test]
    fn unusual_texts_take_linear_time() {
        const COUNT: usize = 20_000;
        for (start, part, count, end, found) in [
            ("", "${", COUNT, "", 0..=0),
            ("", "${", COUNT, "}", 1..=1),
            ("", "${", COUNT, "${'}{'}", 1..=1),
            ("", "${NAME}", 2 * COUNT, "", 2 * COUNT..=2 * COUNT),
            ("", "${a / 1}", COUNT, "\n", COUNT..=COUNT),
            ("", "${'", COUNT, "}", 0..=1),
            ("", "${/*", COUNT, "}", 1..=1),
            ("", "${/*", COUNT, "*/ a", 0..=0),
            ("", "${/[", COUNT, "}", 1..=1),
            ("", "${`", COUNT, "}", 0..=1),
            ("", "${(/", COUNT, "}", 1..=1),
            ("", "${/*}", COUNT, "", COUNT..=COUNT),
            ("", "${'", COUNT, "", 0..=0),
            ("${", "//", COUNT, "}", 1..=1),
            ("${", "//", COUNT, "\n}", 1..=1),
            ("${", "a", 5 * COUNT, "}", 1..=1),
        ] {
            let text = format!("{start}{}{end}", part.repeat(count));
            // The fastest of three, so that a busy computer does not matter.
            let fastest = (0..3)
                .map(|_| {
                    let started = std::time::Instant::now();
                    let closed = segments(&text)
                        .iter()
                        .filter(|segment| !matches!(segment, Segment::Literal(_)))
                        .count();
                    let elapsed = started.elapsed();
                    assert!(found.contains(&closed), "{part}{end}: {closed}");
                    elapsed
                })
                .min()
                .unwrap();
            // Quadratic time would be several seconds.
            let limit = if part == "${" { 50 } else { 250 };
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
