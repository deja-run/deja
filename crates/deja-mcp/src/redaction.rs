//! Comprehensive path, fixture, JSON-field, environment secret, and provider-key redaction
//! for every `deja-mcp` response, error, report, and diagnostic field.

use std::collections::BTreeMap;
use std::path::Path;

use deja_core::{
    ProviderKeyRedactor, Redactor, StoredWalk, create_redactor, normalize_goal,
    provider_key_redactor, redact_combined, redact_json_combined, secret_floor,
};
use deja_flow::{RuntimeSecrets, VisibleContext};
use serde_json::Value;

/// Combined path, fixture/secret literal, JSON key-name, and provider-key redactor.
#[derive(Debug, Clone)]
pub struct RedactionContext {
    pub redactor: Redactor,
    pub provider: ProviderKeyRedactor,
}

impl RedactionContext {
    /// `self`, which also hides the secrets that scripts found while a flow ran.
    #[must_use]
    pub fn with_runtime_secrets(&self, secrets: &RuntimeSecrets) -> Self {
        Self {
            redactor: self.redactor.clone(),
            provider: secrets.add_to(&self.provider),
        }
    }

    /// `self`, which also hides the values of `env` variables that look secret by their name.
    #[must_use]
    pub fn with_env_secrets(&self, env: &BTreeMap<String, String>) -> Self {
        let secrets = env
            .iter()
            .filter(|(name, value)| {
                secret_floor(name).is_some_and(|floor| value.chars().count() >= floor)
            })
            .map(|(_, value)| value.as_str());
        Self {
            redactor: self.redactor.clone(),
            provider: self.provider.with_secrets(secrets),
        }
    }

    /// Construct a [`RedactionContext`] from workspace root, optional home directory, configured
    /// forbidden secret values, and process environment variables.
    #[must_use]
    pub fn new(
        workspace_root: &Path,
        home_dir: Option<&Path>,
        forbidden_values: &[String],
        env_vars: &BTreeMap<String, String>,
    ) -> Self {
        let ws = workspace_root.to_string_lossy().into_owned();
        let home_owned = home_dir.map(|p| p.to_string_lossy().into_owned());
        let mut expanded_forbidden: Vec<String> = Vec::with_capacity(forbidden_values.len() * 3);
        for v in forbidden_values {
            expanded_forbidden.push(v.clone());
            let lower = v.to_lowercase();
            if lower != *v && lower.chars().count() >= 4 {
                expanded_forbidden.push(lower.clone());
            }
            let slug = slugify_for_redaction(&lower);
            if slug != lower && slug != *v && slug.chars().count() >= 4 {
                expanded_forbidden.push(slug);
            }
        }
        let redactor = create_redactor(&ws, home_owned.as_deref(), &expanded_forbidden);
        let provider =
            provider_key_redactor(env_vars.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        Self { redactor, provider }
    }

    /// Redact an arbitrary text string through both configured and provider-key redactors.
    #[must_use]
    pub fn redact_str(&self, text: &str) -> String {
        redact_combined(&self.redactor, &self.provider, text)
    }

    /// Derive a safe exported `goalKey` by redacting `raw_goal` BEFORE `normalize_goal` lowercasing,
    /// so mixed-case configured secrets never leak in lowercased form through exported `goalKey` fields.
    #[must_use]
    pub fn redact_goal_key(&self, raw_goal: &str) -> String {
        let redacted = self.redact_str(raw_goal);
        normalize_goal(&redacted)
            .map(|g| g.key)
            .unwrap_or_else(|_| redacted.trim().to_ascii_lowercase())
    }

    /// Redact a [`VisibleContext`] while preserving deduplication and truncation markers.
    #[must_use]
    pub fn redact_visible_context(&self, vc: &VisibleContext) -> VisibleContext {
        vc.map_items(|item| self.redact_str(item))
    }

    /// Prepare a [`StoredWalk`] for export with its `goal_key` safely redacted prior to JSON scrubbing.
    #[must_use]
    pub fn sanitize_walk_for_export(&self, walk: &StoredWalk) -> StoredWalk {
        let mut exported = walk.clone();
        exported.goal_key = self.redact_goal_key(&walk.goal);
        exported
    }

    /// Recursively redact a JSON value (secret key names + dynamic object keys + workspace/home/
    /// fixture + provider patterns).
    #[must_use]
    pub fn redact_json(&self, value: &Value) -> Value {
        self.redact_json_keeping_keys(value, &[])
    }

    /// Like [`Self::redact_json`], but leaves the keys in `fixed` as they are: they are words of a schema
    /// and not data.
    #[must_use]
    pub fn redact_json_keeping_keys(&self, value: &Value, fixed: &[&str]) -> Value {
        let redacted = redact_json_combined(value, &self.redactor, &self.provider);
        self.redact_json_keys(redacted, fixed)
    }

    fn redact_json_keys(&self, value: Value, fixed: &[&str]) -> Value {
        match value {
            Value::Array(items) => items
                .into_iter()
                .map(|item| self.redact_json_keys(item, fixed))
                .collect(),
            Value::Object(map) => map
                .into_iter()
                .map(|(key, entry)| {
                    let is_fixed = fixed.contains(&key.as_str());
                    let key = if is_fixed { key } else { self.redact_str(&key) };
                    (key, self.redact_json_keys(entry, fixed))
                })
                .collect(),
            other => other,
        }
    }
}

fn slugify_for_redaction(lower: &str) -> String {
    let mut slug = String::with_capacity(lower.len());
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_keys_stay_but_other_keys_and_all_values_are_redacted() {
        let secrets = ["verification".to_string(), "jane-secret".to_string()];
        let redaction =
            RedactionContext::new(Path::new("/tmp/ws"), None, &secrets, &BTreeMap::new());
        let value = serde_json::json!({
            "verification": [{ "verification": "verification", "jane-secret": 1 }],
        });
        assert_eq!(
            redaction.redact_json_keeping_keys(&value, &["verification"]),
            serde_json::json!({ "verification": [{
                "verification": "<redacted-fixture-value>",
                "<redacted-fixture-value>": 1,
            }] })
        );
        assert!(redaction.redact_json(&value).get("verification").is_none());
    }

    /// A fixture value covers the scheme of a URL with a password, and a fixture value overlaps an
    /// environment secret.
    #[test]
    fn redaction_hides_secrets_that_overlap_fixture_values() {
        let env = BTreeMap::from([("API_TOKEN".to_string(), "shared-right-part".to_string())]);
        let redaction = RedactionContext::new(
            Path::new("/tmp/ws"),
            None,
            &["blue-sample", "sample postgres", "left-part-shared"].map(String::from),
            &env,
        );
        for (text, expected) in [
            (
                "blue-sample postgres://user:supersecretpw@db.example.com",
                "<redacted-fixture-value>://user:<redacted-secret>@db.example.com",
            ),
            ("a left-part-shared-right-part b", "a <redacted-secret> b"),
        ] {
            assert_eq!(redaction.redact_str(text), expected);
            let json = redaction.redact_json(&serde_json::json!({"steps": [{"text": text}]}));
            assert_eq!(json, serde_json::json!({"steps": [{"text": expected}]}));
            let json = redaction.redact_json(&serde_json::json!({text: 1}));
            assert_eq!(json, serde_json::json!({expected: 1}));
        }
    }
}
