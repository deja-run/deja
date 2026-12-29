//! The `--quarantine` file of `deja test`: flows whose failures do not fail the suite.

use std::path::Path;

use serde_json::Value;

use crate::config::{check_flow_name, parse_flow_list};
use crate::fs_safe::read_to_string_nofollow_bounded;

const MAX_QUARANTINE_BYTES: u64 = 1024 * 1024;

/// The flows named in the file at `path`: a JSON array, or one per line with `#` comments. The list may
/// be empty, so that removing the last flow breaks nothing.
pub(crate) fn read_quarantine(path: &Path) -> Result<Vec<String>, String> {
    read_to_string_nofollow_bounded(path, MAX_QUARANTINE_BYTES)
        .map_err(|err| err.to_string())
        .and_then(|text| parse_quarantine(&text))
        .map_err(|err| format!("cannot read --quarantine {}: {err}", path.display()))
}

fn parse_quarantine(text: &str) -> Result<Vec<String>, String> {
    if text.trim_start().starts_with(['[', '{']) {
        let value: Value =
            serde_json::from_str(text).map_err(|err| format!("invalid JSON: {err}"))?;
        return parse_flow_list(&value);
    }
    text.lines()
        .map(|line| without_comment(line).trim())
        .filter(|line| !line.is_empty())
        .map(|line| check_flow_name(line).map(|()| line.to_string()))
        .collect()
}

/// A `#` starts a comment at the start of a line or after a space, so `a#1.yaml` is a path.
fn without_comment(line: &str) -> &str {
    let is_comment = |at: usize| {
        line[..at]
            .chars()
            .next_back()
            .is_none_or(char::is_whitespace)
    };
    line.match_indices('#')
        .find(|(at, _)| is_comment(*at))
        .map_or(line, |(at, _)| &line[..at])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lines_with_comments_and_json() {
        let text =
            "# known flakes\n\nflows/a.yaml  # DEJA-12\r\n  ./flows/b c.yaml\nflows/a#1.yaml\n";
        assert_eq!(
            parse_quarantine(text).unwrap(),
            ["flows/a.yaml", "./flows/b c.yaml", "flows/a#1.yaml"]
        );
        assert_eq!(
            parse_quarantine(" [\"a # b.yaml\", \"c.yaml\"]").unwrap(),
            ["a # b.yaml", "c.yaml"]
        );
        for empty in ["", "# nothing\n", "[]"] {
            assert!(parse_quarantine(empty).unwrap().is_empty(), "{empty:?}");
        }
        for bad in [
            "[1]",
            "[\"a\"",
            "{\"quarantine\": []}",
            "[\" \"]",
            "a\u{202e}b",
        ] {
            assert!(parse_quarantine(bad).is_err(), "{bad:?}");
        }
    }
}
