//! Read-only seam for looking up validations recorded elsewhere, such as in a shared remote cache.
//!
//! This crate defines only the key, the entry and the trait. It has no network code, and nothing here
//! can write to a remote. The default, [`NoopRemoteValidationCas`], never finds anything.

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::StoreError;
use crate::schema::{canonical_json_value, domain_sha256};

const DOMAIN_VALIDATION_CAS_KEY: &str = "deja-validation-cas-v1:key\n";

/// Everything a validation depends on: the build, the OS runtime, and what the flow does and asserts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationCasKey {
    pub build_fingerprint: String,
    /// For example `ios-27.2`.
    pub runtime: String,
    pub closure_sha256: String,
    pub assertions_sha256: String,
}

impl ValidationCasKey {
    /// Canonical JSON of the key. Equal keys always give the same text, and different keys never do.
    #[must_use]
    pub fn canonical(&self) -> String {
        canonical_json_value(&self.to_json())
    }

    /// SHA-256 (hex) that addresses this key in a cache.
    #[must_use]
    pub fn digest(&self) -> String {
        domain_sha256(DOMAIN_VALIDATION_CAS_KEY, &self.to_json())
    }

    fn to_json(&self) -> serde_json::Value {
        json!({
            "assertionsSha256": self.assertions_sha256,
            "buildFingerprint": self.build_fingerprint,
            "closureSha256": self.closure_sha256,
            "runtime": self.runtime,
        })
    }
}

/// A validation found in a cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationCasEntry {
    /// The key the validation was recorded for. Callers must check that it is the one they asked for.
    pub key: ValidationCasKey,
    pub passed: bool,
    /// ISO 8601.
    pub validated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// `deja` version that ran the validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
}

/// Looks up validations by key. Implementations must not write.
pub trait RemoteValidationCas: Send + Sync {
    /// `Ok(None)` means the cache does not have the key.
    fn lookup(&self, key: &ValidationCasKey) -> Result<Option<ValidationCasEntry>, StoreError>;
}

/// A cache that is always empty.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopRemoteValidationCas;

impl RemoteValidationCas for NoopRemoteValidationCas {
    fn lookup(&self, _key: &ValidationCasKey) -> Result<Option<ValidationCasEntry>, StoreError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn key() -> ValidationCasKey {
        ValidationCasKey {
            build_fingerprint: "a".repeat(64),
            runtime: "ios-27.2".to_string(),
            closure_sha256: "b".repeat(64),
            assertions_sha256: "c".repeat(64),
        }
    }

    #[test]
    fn canonical_form_and_digest_are_stable() {
        assert_eq!(
            key().canonical(),
            format!(
                r#"{{"assertionsSha256":"{}","buildFingerprint":"{}","closureSha256":"{}","runtime":"ios-27.2"}}"#,
                "c".repeat(64),
                "a".repeat(64),
                "b".repeat(64)
            )
        );
        // Changing this value invalidates every entry of an existing cache.
        assert_eq!(
            key().digest(),
            "d09536d1931b6af16029d638c355a118c248230a73f144aa1f331aeb53db3215"
        );
    }

    #[test]
    fn every_field_changes_the_digest() {
        let mut keys = vec![key(); 6];
        keys[1].build_fingerprint = "x".to_string();
        keys[2].runtime = "x".to_string();
        keys[3].closure_sha256 = "x".to_string();
        keys[4].assertions_sha256 = "x".to_string();
        // Swapping two values is a different key too.
        keys[5].closure_sha256 = key().assertions_sha256;
        keys[5].assertions_sha256 = key().closure_sha256;
        let digests: BTreeSet<String> = keys.iter().map(ValidationCasKey::digest).collect();
        assert_eq!(digests.len(), keys.len());
    }

    #[test]
    fn noop_never_finds_anything() {
        let cas: Box<dyn RemoteValidationCas> = Box::new(NoopRemoteValidationCas);
        assert_eq!(cas.lookup(&key()).unwrap(), None);
    }

    #[test]
    fn an_implementation_finds_only_the_exact_key() {
        struct MapCas(BTreeMap<String, String>);

        impl RemoteValidationCas for MapCas {
            fn lookup(
                &self,
                key: &ValidationCasKey,
            ) -> Result<Option<ValidationCasEntry>, StoreError> {
                self.0
                    .get(&key.digest())
                    .map(|json| {
                        serde_json::from_str(json)
                            .map_err(|err| StoreError::InvalidWalkMemory(err.to_string()))
                    })
                    .transpose()
            }
        }

        let entry = ValidationCasEntry {
            key: key(),
            passed: true,
            validated_at: "2026-01-01T00:00:00Z".to_string(),
            duration_ms: Some(1_200),
            engine_version: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        let mut cas = MapCas(BTreeMap::from([(key().digest(), json)]));
        assert_eq!(cas.lookup(&key()).unwrap(), Some(entry));

        let mut other = key();
        other.runtime = "ios-26.0".to_string();
        assert_eq!(cas.lookup(&other).unwrap(), None);

        cas.0.insert(key().digest(), "not json".to_string());
        assert!(cas.lookup(&key()).is_err());
    }
}
