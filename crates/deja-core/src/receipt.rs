//! Verification receipts (`deja verify`, `DEJA-115`): which goals ran on exactly which build, with which
//! flows and assertions, under one digest.
//!
//! The digest finds accidental or careless changes. It is not a signature: whoever can write the file
//! can also compute a new digest.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::canonical_json::canonical_json;
use crate::contracts::normalize_goal;
use crate::fix::code_span;
use crate::yaml::YamlValue;

/// Schema version of [`VerificationReceipt`].
pub const RECEIPT_SCHEMA_VERSION: u32 = 1;

/// [`ReceiptGoalEntry::outcome`] of a goal that passed.
pub const RECEIPT_OUTCOME_PASSED: &str = "passed";

/// Why a receipt cannot be trusted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReceiptError {
    #[error("the receipt is malformed: {0}")]
    Malformed(String),

    #[error("the receipt has schema version {0}; this version of Déjà reads version 1")]
    UnsupportedVersion(u32),

    #[error(
        "the receipt was changed after it was written (receiptSha256 {recorded}, contents {actual})"
    )]
    DigestMismatch { recorded: String, actual: String },

    #[error("the receipt contradicts itself: {0}")]
    Inconsistent(String),
}

/// One goal of a [`VerificationReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptGoalEntry {
    /// As shown to people, with secrets redacted.
    pub goal: String,
    /// [`goal_digest`] of the goal, if redaction changed its text. It finds the goal again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_digest: Option<String>,
    /// `passed`, or why it does not count as passed, such as `flaky` or `flow-changed`.
    pub outcome: String,
    /// `None` if the flow could not be read, so it did not run.
    pub closure_sha256: Option<String>,
    pub assertions_sha256: Option<String>,
    pub duration_ms: u64,
    pub attempts: u32,
    /// Whether this flow is the result of a self-heal.
    pub healed: bool,
}

impl ReceiptGoalEntry {
    /// What tells this goal from the others.
    fn key(&self) -> Result<String, ReceiptError> {
        match self.goal_digest {
            Some(ref digest) => Ok(digest.clone()),
            None => normalize_goal(&self.goal)
                .map(|goal| goal.key)
                .map_err(|err| ReceiptError::Inconsistent(err.to_string())),
        }
    }

    fn order(&self) -> (&str, Option<&str>) {
        (&self.goal, self.goal_digest.as_deref())
    }
}

/// A lookup key for a goal that holds a secret, so that a receipt need not show it. `None` for text that
/// is not a goal.
///
/// Hashed many times over, because parts of a goal are easy to guess. This is no protection for a secret
/// that is easy to guess as a whole.
#[must_use]
pub fn goal_digest(goal: &str) -> Option<String> {
    const ROUNDS: usize = 10_000;
    let key = normalize_goal(goal).ok()?.key;
    let mut digest = Sha256::digest(format!("deja-receipt-goal-v1\n{key}\n").as_bytes());
    for _ in 1..ROUNDS {
        digest = Sha256::digest(digest);
    }
    Some(hex::encode(digest))
}

/// Whether the contents of a file are a receipt, valid or not, which may be replaced by a new one.
#[must_use]
pub fn is_receipt_text(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .is_ok_and(|value| value.get("receiptSha256").is_some())
}

/// What `deja verify` found on one exact build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationReceipt {
    pub schema_version: u32,
    pub app_id: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<String>,
    /// Only on Web. Left out elsewhere, so it does not change the digest there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    pub build_fingerprint: String,
    /// Of the bytes of `deja.walks.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    /// Sorted by goal.
    pub goals: Vec<ReceiptGoalEntry>,
    pub all_passed: bool,
    pub passed_count: u64,
    pub failed_count: u64,
    pub healed_count: u64,
    pub generated_at: String,
    /// Over all other fields.
    pub receipt_sha256: String,
}

/// The run a receipt is about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiptSubject {
    pub app_id: String,
    pub platform: String,
    pub adapter: Option<String>,
    pub browser: Option<String>,
    pub runtime: Option<String>,
    pub build_fingerprint: String,
    pub manifest_sha256: Option<String>,
    pub generated_at: String,
}

impl VerificationReceipt {
    /// Sorts the goals, counts them, and seals the result. Fails for anything that
    /// [`verify_receipt_digest`] would refuse. Redact texts before, not after.
    pub fn seal(
        subject: ReceiptSubject,
        mut goals: Vec<ReceiptGoalEntry>,
    ) -> Result<Self, ReceiptError> {
        goals.sort_by(|left, right| left.order().cmp(&right.order()));
        let counts = Counts::of(&goals);
        let mut receipt = Self {
            schema_version: RECEIPT_SCHEMA_VERSION,
            app_id: subject.app_id,
            adapter: subject.adapter,
            browser: subject
                .browser
                .filter(|_| subject.platform.eq_ignore_ascii_case("web")),
            platform: subject.platform,
            runtime: subject.runtime,
            build_fingerprint: subject.build_fingerprint,
            manifest_sha256: subject.manifest_sha256,
            all_passed: counts.all_passed,
            passed_count: counts.passed,
            failed_count: counts.failed,
            healed_count: counts.healed,
            goals,
            generated_at: subject.generated_at,
            receipt_sha256: String::new(),
        };
        receipt.receipt_sha256 = compute_receipt_sha256(&receipt)?;
        verify_receipt_digest(&receipt)?;
        Ok(receipt)
    }

    /// Parses and verifies a receipt. Unknown fields are refused, since the digest does not cover them.
    pub fn parse(json: &str) -> Result<Self, ReceiptError> {
        let receipt: Self =
            serde_json::from_str(json).map_err(|err| ReceiptError::Malformed(err.to_string()))?;
        verify_receipt_digest(&receipt)?;
        Ok(receipt)
    }
}

struct Counts {
    all_passed: bool,
    passed: u64,
    failed: u64,
    healed: u64,
}

impl Counts {
    fn of(goals: &[ReceiptGoalEntry]) -> Self {
        let passed = goals
            .iter()
            .filter(|goal| goal.outcome == RECEIPT_OUTCOME_PASSED)
            .count();
        Self {
            all_passed: !goals.is_empty() && passed == goals.len(),
            passed: passed as u64,
            failed: (goals.len() - passed) as u64,
            healed: goals.iter().filter(|goal| goal.healed).count() as u64,
        }
    }
}

/// Canonical SHA-256 over every field except `receiptSha256`.
pub fn compute_receipt_sha256(receipt: &VerificationReceipt) -> Result<String, ReceiptError> {
    let malformed = |detail: &str| ReceiptError::Malformed(detail.to_string());
    let mut value =
        serde_json::to_value(receipt).map_err(|err| ReceiptError::Malformed(err.to_string()))?;
    value
        .as_object_mut()
        .ok_or_else(|| malformed("not an object"))?
        .remove("receiptSha256");
    let canonical = canonical_json(&canonical_value(&value)?);
    let payload = format!("deja-receipt-v{RECEIPT_SCHEMA_VERSION}\n{canonical}\n");
    Ok(hex::encode(Sha256::digest(payload.as_bytes())))
}

fn canonical_value(value: &serde_json::Value) -> Result<YamlValue, ReceiptError> {
    /// Larger integers are not exact in canonical JSON, so two receipts could share a digest.
    const MAX_EXACT: u64 = 1 << 53;
    Ok(match value {
        serde_json::Value::Null => YamlValue::Null,
        serde_json::Value::Bool(value) => YamlValue::Bool(*value),
        serde_json::Value::Number(number) => match number.as_u64() {
            Some(n) if n <= MAX_EXACT => YamlValue::Number(n as f64),
            _ => return Err(ReceiptError::Malformed(format!("number {number}"))),
        },
        serde_json::Value::String(text) => YamlValue::String(text.clone()),
        serde_json::Value::Array(items) => YamlValue::Seq(
            items
                .iter()
                .map(canonical_value)
                .collect::<Result<_, _>>()?,
        ),
        serde_json::Value::Object(fields) => YamlValue::Map(
            fields
                .iter()
                .map(|(key, value)| Ok((key.clone(), canonical_value(value)?)))
                .collect::<Result<_, ReceiptError>>()?,
        ),
    })
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks the digest of a receipt, and that its own numbers add up.
pub fn verify_receipt_digest(receipt: &VerificationReceipt) -> Result<(), ReceiptError> {
    if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
        return Err(ReceiptError::UnsupportedVersion(receipt.schema_version));
    }
    let actual = compute_receipt_sha256(receipt)?;
    if actual != receipt.receipt_sha256 {
        return Err(ReceiptError::DigestMismatch {
            recorded: receipt.receipt_sha256.clone(),
            actual,
        });
    }

    let inconsistent = |detail: String| Err(ReceiptError::Inconsistent(detail));
    if !is_sha256(&receipt.build_fingerprint) {
        return inconsistent("buildFingerprint is not a SHA-256 of a build".to_string());
    }
    if receipt
        .manifest_sha256
        .as_deref()
        .is_some_and(|sha| !is_sha256(sha))
    {
        return inconsistent("manifestSha256 is not a SHA-256".to_string());
    }
    let mut keys = BTreeSet::new();
    for goal in &receipt.goals {
        if !keys.insert(goal.key()?) {
            return inconsistent(format!("goal {:?} is listed twice", goal.goal));
        }
        let hashes = [&goal.closure_sha256, &goal.assertions_sha256];
        let all = hashes.into_iter().chain([&goal.goal_digest]);
        if all.flatten().any(|sha| !is_sha256(sha)) {
            return inconsistent(format!("a hash of goal {:?} is not a SHA-256", goal.goal));
        }
        if goal.outcome == RECEIPT_OUTCOME_PASSED
            && (hashes.into_iter().any(Option::is_none) || goal.attempts == 0)
        {
            return inconsistent(format!("goal {:?} passed without a run", goal.goal));
        }
    }
    if !receipt
        .goals
        .is_sorted_by(|left, right| left.order() < right.order())
    {
        return inconsistent("goals are not sorted".to_string());
    }
    let counts = Counts::of(&receipt.goals);
    if (
        receipt.all_passed,
        receipt.passed_count,
        receipt.failed_count,
        receipt.healed_count,
    ) != (
        counts.all_passed,
        counts.passed,
        counts.failed,
        counts.healed,
    ) {
        return inconsistent("the totals do not match the goals".to_string());
    }
    Ok(())
}

/// Markdown table for a pull request.
#[must_use]
pub fn format_receipt_markdown(receipt: &VerificationReceipt) -> String {
    let short = |sha: &str| code_span(&sha.chars().take(12).collect::<String>());
    let total = receipt.goals.len();
    let mut text = format!(
        "## {} Déjà verification: {} of {total} goals passed\n\n",
        if receipt.all_passed { "✅" } else { "❌" },
        receipt.passed_count
    );
    // Writing to a `String` cannot fail.
    let _ = write!(
        text,
        "App {} on {}",
        code_span(&receipt.app_id),
        code_span(receipt.runtime.as_deref().unwrap_or(&receipt.platform))
    );
    let _ = writeln!(text, ", build {}", short(&receipt.build_fingerprint));
    text.push_str("\n| Goal | Outcome | Time | Attempts | Flow | Assertions |\n");
    text.push_str("| --- | --- | ---: | ---: | --- | --- |\n");
    for goal in &receipt.goals {
        let hash = |sha: &Option<String>| sha.as_deref().map_or("–".to_string(), short);
        let _ = writeln!(
            text,
            "| {} | {} {}{} | {:.1} s | {} | {} | {} |",
            table_cell(&goal.goal),
            if goal.outcome == RECEIPT_OUTCOME_PASSED {
                "✅"
            } else {
                "❌"
            },
            table_cell(&goal.outcome),
            if goal.healed { " (healed)" } else { "" },
            goal.duration_ms as f64 / 1000.0,
            goal.attempts,
            hash(&goal.closure_sha256),
            hash(&goal.assertions_sha256),
        );
    }
    let _ = writeln!(
        text,
        "\nReceipt {}, {}",
        code_span(&receipt.receipt_sha256),
        table_cell(&receipt.generated_at)
    );
    text
}

/// Text that cannot end its table cell or be read as Markdown or HTML.
fn table_cell(text: &str) -> String {
    let mut cell = String::with_capacity(text.len());
    for word in text.split_whitespace() {
        if !cell.is_empty() {
            cell.push(' ');
        }
        for ch in word.chars() {
            match ch {
                '<' => cell.push_str("&lt;"),
                '>' => cell.push_str("&gt;"),
                '&' => cell.push_str("&amp;"),
                // Without this, `@name` would notify someone.
                '@' => cell.push_str("&#64;"),
                '\\' | '|' | '`' | '*' | '_' | '[' | ']' | '~' | '#' => {
                    cell.push('\\');
                    cell.push(ch);
                }
                _ => cell.push(ch),
            }
        }
    }
    cell
}

#[cfg(test)]
mod tests {
    use super::*;

    fn goal(name: &str, outcome: &str, healed: bool) -> ReceiptGoalEntry {
        ReceiptGoalEntry {
            goal: name.to_string(),
            goal_digest: None,
            outcome: outcome.to_string(),
            closure_sha256: Some("a".repeat(64)),
            assertions_sha256: Some("b".repeat(64)),
            duration_ms: 1_234,
            attempts: 1,
            healed,
        }
    }

    fn receipt(goals: Vec<ReceiptGoalEntry>) -> VerificationReceipt {
        let subject = ReceiptSubject {
            app_id: "com.example.notes".to_string(),
            platform: "ios".to_string(),
            adapter: Some("simulator".to_string()),
            browser: None,
            runtime: Some("iOS 26.0".to_string()),
            build_fingerprint: "c".repeat(64),
            manifest_sha256: None,
            generated_at: "2026-10-01T12:00:00.000Z".to_string(),
        };
        VerificationReceipt::seal(subject, goals).unwrap()
    }

    #[test]
    fn seals_sorted_goals_with_a_stable_digest() {
        let one = receipt(vec![goal("b", "passed", true), goal("a", "failed", false)]);
        let two = receipt(vec![goal("a", "failed", false), goal("b", "passed", true)]);
        assert_eq!(one, two);
        assert_eq!(one.goals[0].goal, "a");
        assert_eq!(
            (one.passed_count, one.failed_count, one.healed_count),
            (1, 1, 1)
        );
        assert!(!one.all_passed);
        assert!(receipt(vec![goal("a", "passed", false)]).all_passed);
        assert!(!receipt(Vec::new()).all_passed);
        // Changing this breaks every receipt that was ever written.
        assert_eq!(
            receipt(vec![goal("a", "passed", false)]).receipt_sha256,
            "1650c0703ed16a0f3ab39bbe24fd394f71563097cb5459c1c5232efa7015ab9d"
        );

        let json = serde_json::to_string_pretty(&one).unwrap();
        assert_eq!(VerificationReceipt::parse(&json).unwrap(), one);
        // Key order and white space do not matter.
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(VerificationReceipt::parse(&value.to_string()).unwrap(), one);
    }

    #[test]
    fn the_digest_covers_the_browser() {
        let mut chromium = receipt(vec![goal("a", "passed", false)]);
        let without = chromium.receipt_sha256.clone();
        assert!(
            !serde_json::to_string(&chromium)
                .unwrap()
                .contains("browser")
        );
        chromium.browser = Some("chromium".to_string());
        chromium.receipt_sha256 = compute_receipt_sha256(&chromium).unwrap();
        assert_ne!(chromium.receipt_sha256, without);

        let json = serde_json::to_value(&chromium).unwrap();
        assert_eq!(json["browser"], "chromium");
        assert_eq!(
            VerificationReceipt::parse(&json.to_string()).unwrap(),
            chromium
        );
        let mut firefox = json.clone();
        firefox["browser"] = "firefox".into();
        let mut dropped = json;
        dropped.as_object_mut().unwrap().remove("browser");
        for changed in [firefox, dropped] {
            assert!(matches!(
                VerificationReceipt::parse(&changed.to_string()),
                Err(ReceiptError::DigestMismatch { .. })
            ));
        }
    }

    #[test]
    fn only_web_receipts_name_a_browser() {
        for (platform, browser) in [("web", Some("chromium")), ("ios", None), ("android", None)] {
            let subject = ReceiptSubject {
                platform: platform.to_string(),
                browser: Some("chromium".to_string()),
                build_fingerprint: "c".repeat(64),
                ..ReceiptSubject::default()
            };
            let sealed = VerificationReceipt::seal(subject, Vec::new()).unwrap();
            assert_eq!(sealed.browser.as_deref(), browser, "{platform}");
            let json = serde_json::to_string(&sealed).unwrap();
            assert_eq!(json.contains("browser"), browser.is_some(), "{json}");
        }
    }

    #[test]
    fn goals_that_look_the_same_when_redacted_stay_apart() {
        let secret = |name: &str| ReceiptGoalEntry {
            goal_digest: goal_digest(name),
            ..goal("log in as <redacted-secret>", "passed", false)
        };
        let sealed = receipt(vec![secret("log in as jane-1"), secret("log in as jane-2")]);
        assert_eq!(sealed.goals.len(), 2);
        let json = serde_json::to_string(&sealed).unwrap();
        assert!(!json.contains("jane"), "{json}");
        assert_eq!(VerificationReceipt::parse(&json).unwrap(), sealed);
        // Like the goal itself, whatever its case and spaces.
        assert_eq!(
            goal_digest(" Log in  as JANE-1"),
            goal_digest("log in as jane-1")
        );

        let mut twice = sealed;
        twice.goals[1] = twice.goals[0].clone();
        twice.receipt_sha256 = compute_receipt_sha256(&twice).unwrap();
        assert!(verify_receipt_digest(&twice).is_err());
    }

    #[test]
    fn finds_every_changed_field() {
        let sealed = receipt(vec![goal("a", "failed", false), goal("b", "passed", false)]);
        let json = serde_json::to_value(&sealed).unwrap();
        let mut edits: Vec<(String, serde_json::Value)> = Vec::new();
        for (key, value) in json.as_object().unwrap() {
            if key != "goals" {
                edits.push((format!("/{key}"), value.clone()));
            }
        }
        for (key, value) in json["goals"][0].as_object().unwrap() {
            edits.push((format!("/goals/0/{key}"), value.clone()));
        }
        for (pointer, value) in edits {
            let mut changed = json.clone();
            *changed.pointer_mut(&pointer).unwrap() = match value {
                serde_json::Value::Bool(value) => (!value).into(),
                serde_json::Value::Number(n) => (n.as_u64().unwrap() + 1).into(),
                serde_json::Value::String(text) if text.len() == 64 => "d".repeat(64).into(),
                _ => "changed".into(),
            };
            assert!(
                VerificationReceipt::parse(&changed.to_string()).is_err(),
                "{pointer} is not covered"
            );
        }
        let mut dropped = json.clone();
        dropped["goals"].as_array_mut().unwrap().remove(0);
        assert!(matches!(
            VerificationReceipt::parse(&dropped.to_string()),
            Err(ReceiptError::DigestMismatch { .. })
        ));
        let mut extended = json;
        extended["note"] = "all good".into();
        assert!(matches!(
            VerificationReceipt::parse(&extended.to_string()),
            Err(ReceiptError::Malformed(_))
        ));
    }

    #[test]
    fn refuses_a_resealed_receipt_that_contradicts_itself() {
        let sealed = receipt(vec![goal("a", "failed", false), goal("b", "passed", false)]);
        let edits: [fn(&mut VerificationReceipt); 6] = [
            |r| r.all_passed = true,
            |r| r.passed_count = 2,
            |r| r.goals.reverse(),
            |r| r.goals[1].goal = " A ".to_string(),
            |r| r.goals[1].closure_sha256 = None,
            |r| r.build_fingerprint = "installed-app".to_string(),
        ];
        for (i, edit) in edits.into_iter().enumerate() {
            let mut changed = sealed.clone();
            edit(&mut changed);
            changed.receipt_sha256 = compute_receipt_sha256(&changed).unwrap();
            let result = verify_receipt_digest(&changed);
            assert!(
                matches!(result, Err(ReceiptError::Inconsistent(_))),
                "edit {i}: {result:?}"
            );
        }
        let mut newer = sealed;
        newer.schema_version = 2;
        assert_eq!(
            verify_receipt_digest(&newer),
            Err(ReceiptError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn formats_a_table() {
        let markdown = format_receipt_markdown(&receipt(vec![
            goal("save | <b>note</b> @someone", "passed", true),
            goal("sign in", "flaky", false),
        ]));
        assert!(markdown.starts_with("## ❌ Déjà verification: 1 of 2 goals passed\n"));
        assert!(markdown.contains("App `com.example.notes` on `iOS 26.0`, build `cccccccccccc`"));
        assert!(
            markdown.contains(
                "| save \\| &lt;b&gt;note&lt;/b&gt; &#64;someone | ✅ passed (healed) | 1.2 s | 1 | `aaaaaaaaaaaa` | `bbbbbbbbbbbb` |"
            ),
            "{markdown}"
        );
        assert!(markdown.contains("| sign in | ❌ flaky |"), "{markdown}");
    }
}
