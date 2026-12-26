//! Strict readers for the arguments of a tool call.

use serde_json::{Map, Value};

pub(super) fn parse_arguments_object<'a>(
    raw: &'a Value,
    allowed_keys: &[&str],
) -> Result<&'a Map<String, Value>, String> {
    static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
    let map = match raw {
        Value::Null => EMPTY.get_or_init(Map::new),
        Value::Object(m) => m,
        _ => return Err("tool `arguments` must be a JSON object".to_string()),
    };

    for key in map.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(format!(
                "unexpected argument `{key}` (confinement overrides and unknown fields are rejected)"
            ));
        }
    }
    Ok(map)
}

pub(super) fn require_non_empty_string(
    map: &Map<String, Value>,
    key: &str,
) -> Result<String, String> {
    match map.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.clone()),
        Some(Value::String(_)) => Err(format!("`{key}` must not be empty")),
        Some(_) => Err(format!("`{key}` must be a string")),
        None => Err(format!("missing required field `{key}`")),
    }
}

pub(super) fn optional_non_empty_string(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.clone())),
        Some(Value::String(_)) => Err(format!("`{key}` must not be empty when provided")),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

pub(super) fn optional_bool(
    map: &Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("`{key}` must be a boolean")),
    }
}

pub(super) fn optional_u64_in_range(
    map: &Map<String, Value>,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Option<u64>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let Some(u) = n.as_u64() else {
                return Err(format!(
                    "`{key}` must be an integer between {min} and {max}"
                ));
            };
            if u < min || u > max {
                return Err(format!("`{key}` must be between {min} and {max}"));
            }
            Ok(Some(u))
        }
        Some(_) => Err(format!(
            "`{key}` must be an integer between {min} and {max}"
        )),
    }
}

/// The distinct strings of an array, trimmed, or an empty list if it is absent.
pub(super) fn optional_strings(
    map: &Map<String, Value>,
    key: &str,
    max: usize,
) -> Result<Vec<String>, String> {
    let values = match map.get(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(values)) => values,
        Some(_) => return Err(format!("`{key}` must be an array of strings")),
    };
    if values.is_empty() || values.len() > max {
        return Err(format!("`{key}` must have 1 to {max} entries"));
    }
    let mut strings: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let Some(text) = value.as_str() else {
            return Err(format!("`{key}` must be an array of strings"));
        };
        let text = text.trim();
        if text.is_empty() || text.chars().any(char::is_control) {
            return Err(format!(
                "`{key}` entries must not be empty or contain control characters"
            ));
        }
        if !strings.iter().any(|known| known == text) {
            strings.push(text.to_string());
        }
    }
    Ok(strings)
}

/// A finite number from 0 to `max`.
pub(super) fn optional_number_up_to(
    map: &Map<String, Value>,
    key: &str,
    max: f64,
) -> Result<Option<f64>, String> {
    let error = || format!("`{key}` must be a number between 0 and {max}");
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_f64()
            .filter(|number| (0.0..=max).contains(number))
            .map(Some)
            .ok_or_else(error),
    }
}
