//! Rows of variables that `deja test` runs a flow with: the `data` and `matrix` keys of a flow header, and
//! CSV and JSON files for `--data`.
//!
//! No error here shows a value, since it can be a secret, nor an invalid name: in a CSV file without a header
//! line, the names are values too.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use deja_core::YamlValue;
use serde_json::Value;
use thiserror::Error;

use crate::parser::yaml_scalar_to_string;

/// Most rows of one flow, unless the caller asks for more.
pub const DEFAULT_MAX_ROWS: usize = 100;

/// Most rows of one flow that a caller can ask for.
pub const MAX_ROWS: usize = 1_000;

/// Longest part of a case name in the name of a row.
const MAX_NAME_CHARS: usize = 64;

/// Integers above this are not exact as a YAML or JSON number.
const MAX_EXACT_INTEGER: f64 = 9_007_199_254_740_992.0;

/// The variables of one run of a flow.
pub type DataRow = BTreeMap<String, String>;

/// Why rows cannot be used. Never shows a value of a row.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct DataError(String);

fn error<T>(message: impl Into<String>) -> Result<T, DataError> {
    Err(DataError(message.into()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    Rows(Vec<DataRow>),
    /// Names with their values, in the order they are written.
    Matrix(Vec<(String, Vec<String>)>),
}

/// The rows of a flow. There is at least one, and each has at least one variable. Clones share them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowData(Arc<Source>);

impl FlowData {
    /// The `data` or `matrix` of a flow header.
    pub(crate) fn from_header(entries: &[(String, YamlValue)]) -> Result<Option<Self>, DataError> {
        let get = |name: &str| {
            entries
                .iter()
                .find(|(key, value)| key == name && !matches!(value, YamlValue::Null))
                .map(|(_, value)| value)
        };
        match (get("data"), get("matrix")) {
            (None, None) => Ok(None),
            (Some(_), Some(_)) => error("a flow can have `data` or `matrix`, but not both"),
            (Some(data), None) => Self::from_yaml_rows(data).map(Some),
            (None, Some(matrix)) => Self::from_yaml_matrix(matrix).map(Some),
        }
    }

    fn from_yaml_rows(data: &YamlValue) -> Result<Self, DataError> {
        let Some(items) = data.as_seq() else {
            return error("`data` must be a list of rows, such as `- EMAIL: a@example.com`");
        };
        let rows = items.iter().enumerate().map(|(i, item)| {
            let number = i + 1;
            let Some(entries) = item.as_map() else {
                return error(format!(
                    "`data` row {number} must be a mapping of names to values"
                ));
            };
            let mut row = DataRow::new();
            for (name, value) in entries {
                check_name(name, || format!("`data` row {number}"))?;
                let place = || format!("`{name}` in `data` row {number}");
                row.insert(name.clone(), yaml_text(value, place)?);
            }
            Ok(row)
        });
        Self::from_rows(rows.collect::<Result<_, _>>()?, "`data`")
    }

    fn from_yaml_matrix(matrix: &YamlValue) -> Result<Self, DataError> {
        let Some(entries) = matrix.as_map().filter(|entries| !entries.is_empty()) else {
            return error(
                "`matrix` must be a mapping of names to lists, such as `LOCALE: [en, de]`",
            );
        };
        let mut axes = Vec::with_capacity(entries.len());
        for (name, values) in entries {
            check_name(name, || "`matrix`".to_string())?;
            let Some(values) = values.as_seq().filter(|values| !values.is_empty()) else {
                return error(format!("`{name}` in `matrix` must be a list of values"));
            };
            let texts = values.iter().enumerate().map(|(i, value)| {
                yaml_text(value, || format!("value {} of `{name}` in `matrix`", i + 1))
            });
            axes.push((name.clone(), texts.collect::<Result<_, _>>()?));
        }
        Ok(Self(Arc::new(Source::Matrix(axes))))
    }

    /// A JSON list of flat objects.
    pub fn from_json(text: &str) -> Result<Self, DataError> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let parsed: Value = serde_json::from_str(text).map_err(|err| {
            DataError(format!(
                "it is not valid JSON (line {}, column {})",
                err.line(),
                err.column()
            ))
        })?;
        let Value::Array(items) = parsed else {
            return error("the JSON must be a list of objects");
        };
        let rows = items.into_iter().enumerate().map(|(i, item)| {
            let number = i + 1;
            let Value::Object(fields) = item else {
                return error(format!("row {number} must be an object"));
            };
            let mut row = DataRow::new();
            for (name, value) in fields {
                check_name(&name, || format!("row {number}"))?;
                let text = match value {
                    Value::String(text) => text,
                    Value::Bool(value) => value.to_string(),
                    Value::Number(value) => {
                        // Reading it has already rounded an integer that needs more than 64 bits.
                        if value.is_f64() && is_inexact(value.as_f64().unwrap_or_default()) {
                            return error(format!(
                                "`{name}` in row {number} is too large for a number; put it in quotes"
                            ));
                        }
                        value.to_string()
                    }
                    Value::Null | Value::Array(_) | Value::Object(_) => {
                        return error(format!(
                            "`{name}` in row {number} must be a string, a number or a boolean"
                        ));
                    }
                };
                row.insert(name, text);
            }
            Ok(row)
        });
        Self::from_rows(rows.collect::<Result<_, _>>()?, "the file")
    }

    /// CSV as in RFC 4180. The first line has the names. Empty lines are skipped.
    pub fn from_csv(text: &str) -> Result<Self, DataError> {
        let mut records = parse_csv(text)?.into_iter();
        let Some(header) = records.next() else {
            return error("the file is empty; the first line must have the column names");
        };
        let names: Vec<String> = header.iter().map(|name| name.trim().to_string()).collect();
        let mut seen = BTreeSet::new();
        for (i, name) in names.iter().enumerate() {
            let column = i + 1;
            if name.is_empty() {
                return error(format!("column {column} has no name in the first line"));
            }
            check_name(name, || format!("column {column} of the first line"))?;
            if !seen.insert(name) {
                return error(format!(
                    "column {column} has the same name as an earlier one"
                ));
            }
        }
        let rows = records.enumerate().map(|(i, record)| {
            if record.len() != names.len() {
                return error(format!(
                    "row {} has {} column(s), but the first line has {}",
                    i + 1,
                    record.len(),
                    names.len()
                ));
            }
            Ok(names.iter().cloned().zip(record).collect())
        });
        Self::from_rows(rows.collect::<Result<_, _>>()?, "the file")
    }

    fn from_rows(rows: Vec<DataRow>, place: &str) -> Result<Self, DataError> {
        if rows.is_empty() {
            return error(format!("{place} has no rows"));
        }
        if let Some(i) = rows.iter().position(BTreeMap::is_empty) {
            return error(format!("row {} of {place} has no variables", i + 1));
        }
        Ok(Self(Arc::new(Source::Rows(rows))))
    }

    /// Number of rows. Never 0.
    #[must_use]
    pub fn row_count(&self) -> usize {
        match &*self.0 {
            Source::Rows(rows) => rows.len(),
            Source::Matrix(axes) => axes
                .iter()
                .fold(1, |count, (_, values)| count.saturating_mul(values.len())),
        }
    }

    /// All rows, or an error if there are more than `max`. In a matrix, the name that is written last changes
    /// first, like in nested loops.
    pub fn rows(&self, max: usize) -> Result<Vec<DataRow>, DataError> {
        let count = self.row_count();
        if count > max {
            return error(format!(
                "{count} rows are more than the limit of {max}; raise it with `--max-rows` (at most {MAX_ROWS}), or split the data"
            ));
        }
        Ok(match &*self.0 {
            Source::Rows(rows) => rows.clone(),
            Source::Matrix(axes) => {
                axes.iter()
                    .fold(vec![DataRow::new()], |rows, (name, values)| {
                        rows.iter()
                            .flat_map(|row| {
                                values.iter().map(|value| {
                                    let mut row = row.clone();
                                    row.insert(name.clone(), value.clone());
                                    row
                                })
                            })
                            .collect()
                    })
            }
        })
    }

    /// Every name with every value it has, whatever the number of rows.
    pub fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        let (rows, axes) = match &*self.0 {
            Source::Rows(rows) => (rows.as_slice(), &[][..]),
            Source::Matrix(axes) => (&[][..], axes.as_slice()),
        };
        let in_rows = rows
            .iter()
            .flatten()
            .map(|(name, value)| (name.as_str(), value.as_str()));
        let in_axes = axes
            .iter()
            .flat_map(|(name, values)| values.iter().map(|value| (name.as_str(), value.as_str())));
        in_rows.chain(in_axes)
    }
}

fn check_name(name: &str, place: impl Fn() -> String) -> Result<(), DataError> {
    let is_valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if is_valid {
        Ok(())
    } else {
        error(format!(
            "{} has an invalid variable name; use letters, digits and `_`, not starting with a digit",
            place()
        ))
    }
}

fn is_inexact(number: f64) -> bool {
    number.fract() == 0.0 && number.abs() >= MAX_EXACT_INTEGER
}

fn yaml_text(value: &YamlValue, place: impl Fn() -> String) -> Result<String, DataError> {
    if matches!(value, YamlValue::Number(number) if is_inexact(*number)) {
        return error(format!(
            "{} is too large for a number; put it in quotes",
            place()
        ));
    }
    yaml_scalar_to_string(value, "").or_else(|_| {
        error(format!(
            "{} must be a string, a number or a boolean",
            place()
        ))
    })
}

/// The records of a CSV text, without empty lines.
fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, DataError> {
    let mut chars = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .chars()
        .peekable();
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    // The header is the first record, so the number of finished ones is that of the current row.
    let place = |records: &Vec<Vec<String>>, record: &Vec<String>| {
        let column = record.len() + 1;
        match records.len() {
            0 => format!("column {column} of the first line"),
            row => format!("column {column} of row {row}"),
        }
    };
    while chars.peek().is_some() {
        let mut field = String::new();
        let quoted = chars.next_if_eq(&'"').is_some();
        if quoted {
            loop {
                match chars.next() {
                    Some('"') if chars.next_if_eq(&'"').is_some() => field.push('"'),
                    Some('"') => break,
                    Some(c) => field.push(c),
                    None => {
                        return error(format!(
                            "{} has a quote that is never closed",
                            place(&records, &record)
                        ));
                    }
                }
            }
        } else {
            while let Some(c) = chars.next_if(|c| !matches!(c, ',' | '\n' | '\r' | '"')) {
                field.push(c);
            }
        }
        let is_line_end = match chars.next() {
            Some(',') => false,
            Some('\n') | None => true,
            Some('\r') if matches!(chars.peek(), Some('\n') | None) => {
                chars.next();
                true
            }
            Some('\r') => {
                return error(format!(
                    "{} has a carriage return without a line feed",
                    place(&records, &record)
                ));
            }
            Some(_) if quoted => {
                return error(format!(
                    "{} has text after its closing quote",
                    place(&records, &record)
                ));
            }
            Some(_) => {
                return error(format!(
                    "{} has a quote inside a value; put the whole value in quotes and double the quotes in it",
                    place(&records, &record)
                ));
            }
        };
        let is_empty_line = is_line_end && record.is_empty() && field.is_empty() && !quoted;
        if is_empty_line {
            continue;
        }
        record.push(field);
        if is_line_end {
            records.push(std::mem::take(&mut record));
        } else if chars.peek().is_none() {
            // The text ends right after a comma.
            record.push(String::new());
            records.push(std::mem::take(&mut record));
        }
    }
    Ok(records)
}

/// The variables with which a run of a flow starts: those of `row`, unless the command line sets them too.
/// Like `-e` values, they win over every `env` in the flows and in `config.yaml`.
#[must_use]
pub fn run_overrides(row: &DataRow, cli: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = row.clone();
    env.extend(cli.clone());
    env
}

/// A distinct name for every row: its `name` or `case`, or `row-<number>` without one. No other value of a row
/// gets into a name, and no `name` that `is_public` rejects.
#[must_use]
pub fn name_rows(rows: &[DataRow], is_public: impl Fn(&str) -> bool) -> Vec<String> {
    let mut used = BTreeSet::new();
    rows.iter()
        .enumerate()
        .map(|(i, row)| {
            let base = case_name(row)
                .filter(|name| is_public(name))
                .map(sanitize_name)
                .filter(|name| !name.is_empty() && is_public(name))
                .unwrap_or_else(|| format!("row-{}", i + 1));
            // Names that differ only in case would be the same in the statistics.
            let mut name = base.clone();
            let mut copy = 1;
            while !used.insert(name.to_ascii_lowercase()) {
                copy += 1;
                name = format!("{base}-{copy}");
            }
            name
        })
        .collect()
}

fn case_name(row: &DataRow) -> Option<&str> {
    ["name", "case"]
        .iter()
        .find_map(|key| row.get(*key))
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
}

fn sanitize_name(name: &str) -> String {
    let mut clean = String::new();
    for c in name.chars() {
        if clean.len() >= MAX_NAME_CHARS {
            break;
        }
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            clean.push(c);
        } else if !clean.ends_with('-') {
            clean.push('-');
        }
    }
    clean.trim_matches(['-', '.']).to_string()
}

/// One value of `--row`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowSelector {
    /// 1-based.
    Number(usize),
    /// The `name` or `case` of a row, or its name in reports.
    Name(String),
}

impl RowSelector {
    /// Digits alone are always a number.
    pub fn parse(raw: &str) -> Result<Self, DataError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return error("`--row` must not be empty");
        }
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(Self::Name(raw.to_string()));
        }
        match raw.parse() {
            Ok(number) if number > 0 => Ok(Self::Number(number)),
            _ => error("`--row` numbers start at 1"),
        }
    }

    /// The 0-based index of the row that this selects, if any. `names` are those of `rows` in reports.
    ///
    /// A name in reports is distinct, so it wins over the `name` or `case` that a row has in the data.
    pub fn find(&self, rows: &[DataRow], names: &[String]) -> Result<Option<usize>, DataError> {
        let wanted = match self {
            Self::Number(number) => return Ok((*number <= rows.len()).then(|| number - 1)),
            Self::Name(wanted) => wanted,
        };
        if let Some(index) = names.iter().position(|name| name == wanted) {
            return Ok(Some(index));
        }
        let mut same = (0..rows.len()).filter(|i| case_name(&rows[*i]) == Some(wanted));
        match (same.next(), same.next()) {
            (Some(first), Some(second)) => error(format!(
                "several rows have the `name` or `case` that `--row` asks for, such as rows {} and {}; use the number of the row, or its name in reports",
                first + 1,
                second + 1
            )),
            (found, _) => Ok(found),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pairs: &[(&str, &str)]) -> DataRow {
        pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    fn csv(text: &str) -> Vec<DataRow> {
        FlowData::from_csv(text).unwrap().rows(MAX_ROWS).unwrap()
    }

    fn header(yaml: &str) -> Result<Option<FlowData>, DataError> {
        let docs = deja_core::parse_yaml_documents(yaml).unwrap();
        FlowData::from_header(docs[0].as_map().unwrap())
    }

    #[test]
    fn csv_follows_rfc_4180() {
        assert_eq!(
            csv("\u{feff}EMAIL, NOTE\r\na@example.com,\"x, \"\"y\"\"\r\nz\"\r\n\r\n b ,\r\n"),
            [
                row(&[("EMAIL", "a@example.com"), ("NOTE", "x, \"y\"\r\nz")]),
                row(&[("EMAIL", " b "), ("NOTE", "")]),
            ]
        );
        // The last line may end without a line break, also after a comma.
        assert_eq!(csv("A,B\n1,"), [row(&[("A", "1"), ("B", "")])]);
        assert_eq!(csv("A\n\"\"\n2"), [row(&[("A", "")]), row(&[("A", "2")])]);
    }

    #[test]
    fn malformed_csv_is_refused_without_its_values() {
        for (text, expected) in [
            ("", "the file is empty"),
            ("A,B\n", "has no rows"),
            ("A,A\nhunter2,x\n", "column 2 has the same name"),
            ("A,\nhunter2,x\n", "column 2 has no name"),
            (
                "hunter2!,B\n1,2\n",
                "column 1 of the first line has an invalid",
            ),
            ("A,B\n1,2\nhunter2\n", "row 2 has 1 column(s)"),
            ("A,B\n1,2,hunter2\n", "row 1 has 3 column(s)"),
            (
                "A,B\n1,\"hunter2\n",
                "column 2 of row 1 has a quote that is never",
            ),
            ("A\n\"1\"hunter2\n", "column 1 of row 1 has text after"),
            ("A\nhunter2\"\n", "column 1 of row 1 has a quote inside"),
            ("A\nhunter2\rx\n", "carriage return"),
        ] {
            let err = FlowData::from_csv(text).unwrap_err().to_string();
            assert!(err.contains(expected), "{text:?}: {err}");
            assert!(!err.contains("hunter2"), "{text:?}: {err}");
        }
    }

    #[test]
    fn json_rows_hold_only_scalars() {
        let data = FlowData::from_json(r#"[{"A": "x", "N": 12, "F": 1.5, "B": true}]"#).unwrap();
        assert_eq!(
            data.rows(1).unwrap(),
            [row(&[("A", "x"), ("N", "12"), ("F", "1.5"), ("B", "true")])]
        );
        for (text, expected) in [
            ("[]", "has no rows"),
            ("[{}]", "row 1 of the file has no variables"),
            (r#"{"A": "hunter2"}"#, "must be a list"),
            (r#"[{"A": 1}, "hunter2"]"#, "row 2 must be an object"),
            (r#"[{"A": ["hunter2"]}]"#, "`A` in row 1 must be"),
            (r#"[{"A": {"hunter2": 1}}]"#, "`A` in row 1 must be"),
            (r#"[{"A": null}]"#, "`A` in row 1 must be"),
            (
                r#"[{"hunter2 x": 1}]"#,
                "row 1 has an invalid variable name",
            ),
            (
                r#"[{"A": 123456789012345678901234567890}]"#,
                "put it in quotes",
            ),
            (r#"[{"A": "hunter2"]"#, "not valid JSON (line 1"),
        ] {
            let err = FlowData::from_json(text).unwrap_err().to_string();
            assert!(err.contains(expected), "{text}: {err}");
            assert!(!err.contains("hunter2"), "{text}: {err}");
        }
    }

    #[test]
    fn header_rows_and_matrix() {
        assert_eq!(header("appId: a\ndata:\nmatrix:\n"), Ok(None));
        let data = header("data:\n  - EMAIL: a\n    N: 1\n  - EMAIL: b\n").unwrap();
        assert_eq!(
            data.unwrap().rows(2).unwrap(),
            [row(&[("EMAIL", "a"), ("N", "1")]), row(&[("EMAIL", "b")])]
        );

        // `Z` is written first, so it changes last.
        let matrix = header("matrix:\n  Z: [1, 2]\n  A: [x, y, true]\n").unwrap();
        let rows = matrix.unwrap().rows(6).unwrap();
        let shown: Vec<_> = rows
            .iter()
            .map(|r| format!("{}{}", r["Z"], r["A"]))
            .collect();
        assert_eq!(shown, ["1x", "1y", "1true", "2x", "2y", "2true"]);

        for (yaml, expected) in [
            ("data: hunter2\n", "`data` must be a list"),
            ("data: []\n", "has no rows"),
            ("data:\n  - hunter2\n", "`data` row 1 must be a mapping"),
            ("data:\n  - A: [hunter2]\n", "`A` in `data` row 1 must be"),
            ("data:\n  - A:\n", "`A` in `data` row 1 must be"),
            ("matrix: [hunter2]\n", "`matrix` must be a mapping"),
            ("matrix: {}\n", "`matrix` must be a mapping"),
            ("matrix:\n  A: hunter2\n", "`A` in `matrix` must be a list"),
            ("matrix:\n  A: []\n", "`A` in `matrix` must be a list"),
            ("matrix:\n  A: [1, [hunter2]]\n", "value 2 of `A`"),
            ("data:\n  - A: 1\nmatrix:\n  A: [1]\n", "not both"),
            ("data:\n  - A: 12345678901234567890\n", "put it in quotes"),
        ] {
            let err = header(yaml).unwrap_err().to_string();
            assert!(err.contains(expected), "{yaml}: {err}");
            assert!(!err.contains("hunter2"), "{yaml}: {err}");
        }
    }

    #[test]
    fn a_large_matrix_is_counted_but_not_built() {
        let axis = |name: char| format!("  {name}: [{}]\n", ["1"; 200].join(", "));
        let yaml: String = ('A'..='Z').map(axis).collect();
        let data = header(&format!("matrix:\n{yaml}")).unwrap().unwrap();
        assert_eq!(data.row_count(), usize::MAX);
        let err = data.rows(DEFAULT_MAX_ROWS).unwrap_err().to_string();
        assert!(err.contains("limit of 100"), "{err}");
        assert_eq!(data.pairs().count(), 26 * 200);
    }

    #[test]
    fn row_names_are_distinct_and_show_no_other_value() {
        let rows = [
            row(&[("EMAIL", "a@example.com")]),
            row(&[("name", "Wrong pass/word!")]),
            row(&[("case", "wrong pass word")]),
            row(&[("name", "row-5")]),
            row(&[("A", "1")]),
            row(&[("name", "hunter2")]),
            row(&[("name", "../..")]),
        ];
        assert_eq!(
            name_rows(&rows, |name| name != "hunter2"),
            [
                "row-1",
                "Wrong-pass-word",
                "wrong-pass-word-2",
                "row-5",
                "row-5-2",
                "row-6",
                "row-7"
            ]
        );
    }

    fn find(raw: &str, rows: &[DataRow]) -> Result<Option<usize>, DataError> {
        RowSelector::parse(raw)?.find(rows, &name_rows(rows, |_| true))
    }

    #[test]
    fn row_selectors_are_numbers_or_names() {
        let rows = [row(&[("A", "1")]), row(&[("name", "Bad login")])];
        for (raw, expected) in [
            ("1", Some(0)),
            ("2", Some(1)),
            ("3", None),
            ("row-1", Some(0)),
            (" Bad login ", Some(1)),
            ("Bad-login", Some(1)),
            ("bad", None),
            ("row-2", None),
        ] {
            assert_eq!(find(raw, &rows), Ok(expected), "{raw:?}");
        }
        for bad in ["", " ", "0", "99999999999999999999999"] {
            assert!(RowSelector::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_row_selector_never_selects_two_rows() {
        // Reports call them `a-b` and `a-b-2`.
        let rows = [row(&[("name", "a b")]), row(&[("name", "a-b")])];
        assert_eq!(find("a-b", &rows), Ok(Some(0)));
        assert_eq!(find("a-b-2", &rows), Ok(Some(1)));
        assert_eq!(find("a b", &rows), Ok(Some(0)));

        // No name in reports has a space, so this could be either row.
        let rows = [row(&[("name", "x y")]), row(&[("case", "x y")])];
        let err = find("x y", &rows).unwrap_err().to_string();
        assert!(
            err.contains("rows 1 and 2") && !err.contains("x y"),
            "{err}"
        );
        assert_eq!(find("x-y-2", &rows), Ok(Some(1)));
    }

    #[test]
    fn clones_share_the_rows() {
        let data = FlowData::from_csv("A\n1\n").unwrap();
        assert!(Arc::ptr_eq(&data.0, &data.clone().0));
    }

    #[test]
    fn the_command_line_wins_over_a_row() {
        let env = run_overrides(
            &row(&[("A", "row"), ("B", "row")]),
            &row(&[("B", "cli"), ("C", "cli")]),
        );
        assert_eq!(env, row(&[("A", "row"), ("B", "cli"), ("C", "cli")]));
    }
}
