//! Compares a verification receipt with the workspace, without a device (`deja verify --check`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use deja_core::{
    FlowClosure, RECEIPT_OUTCOME_PASSED, VerificationReceipt, WalkIdentity, assertions_sha256,
    goal_digest, normalize_goal, verify_receipt_digest,
};
use deja_store::{ConsumerFlows, InspectedConsumerEntry, SqliteWalkStore, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::target::{stored_closure, stored_walk};

/// Whether a receipt still says something about this workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptCheck {
    pub valid: bool,
    pub receipt_sha256: String,
    pub build_fingerprint: String,
    pub goals_checked: usize,
    /// Every reason why it is not valid.
    pub problems: Vec<String>,
}

/// What a receipt is compared with.
#[derive(Clone, Copy)]
pub struct ReceiptCheckContext<'a> {
    pub workspace_root: &'a Path,
    /// The configured app and target. Its goal and build are not used.
    pub identity: &'a WalkIdentity,
    pub store: Option<&'a SqliteWalkStore>,
    pub consumer: Option<&'a ConsumerFlows>,
    /// Goals that the receipt has to contain, or `None` if any will do.
    pub required_goals: Option<&'a [String]>,
}

/// SHA-256 of the manifest's bytes, or `None` if there is no manifest file.
pub fn manifest_sha256(consumer: &ConsumerFlows) -> std::io::Result<Option<String>> {
    match fs::read(consumer.workspace_root().join(consumer.manifest_path())) {
        Ok(bytes) => Ok(Some(hex::encode(Sha256::digest(&bytes)))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Checks the receipt's digest, that all its goals passed, and that every flow and assertion is still the
/// one that ran. Anything that cannot be checked counts as a problem.
#[must_use]
pub fn check_receipt(
    receipt: &VerificationReceipt,
    context: &ReceiptCheckContext<'_>,
) -> ReceiptCheck {
    let mut problems = Vec::new();
    if let Err(err) = verify_receipt_digest(receipt) {
        problems.push(err.to_string());
    }
    let identity = context.identity;
    // Other platforms have no browser, whatever the configuration or an older receipt says.
    let on_web = |browser: &'_ Option<String>| {
        let is_web = identity.platform.eq_ignore_ascii_case("web");
        browser.clone().filter(|_| is_web)
    };
    let (recorded_browser, browser) = (on_web(&receipt.browser), on_web(&identity.browser));
    for (what, recorded, configured) in [
        ("app", Some(&receipt.app_id), Some(&identity.app_id)),
        (
            "platform",
            Some(&receipt.platform),
            Some(&identity.platform),
        ),
        (
            "adapter",
            receipt.adapter.as_ref(),
            identity.adapter.as_ref(),
        ),
        ("browser", recorded_browser.as_ref(), browser.as_ref()),
    ] {
        if recorded != configured {
            let show = |value: Option<&String>| value.map_or("none", String::as_str).to_string();
            problems.push(format!(
                "the receipt is for {what} {}, not {}",
                show(recorded),
                show(configured)
            ));
        }
    }
    match context.consumer.map(manifest_sha256).transpose() {
        Ok(current) => {
            if current.flatten() != receipt.manifest_sha256 {
                problems
                    .push("the walk manifest changed since the receipt was written".to_string());
            }
        }
        Err(err) => problems.push(format!("cannot read the walk manifest: {}", err.kind())),
    }

    let mut keys = BTreeSet::new();
    let mut digests = BTreeSet::new();
    let mut known = None;
    for goal in &receipt.goals {
        if let Some(ref digest) = goal.goal_digest {
            digests.insert(digest.as_str());
        } else if let Ok(normalized) = normalize_goal(&goal.goal) {
            keys.insert(normalized.key);
        }
        if goal.outcome != RECEIPT_OUTCOME_PASSED {
            problems.push(format!("{:?} did not pass ({})", goal.goal, goal.outcome));
            continue;
        }
        let hashes = match goal.goal_digest {
            Some(ref digest) => known
                .get_or_insert_with(|| known_goals(context))
                .get(digest)
                .map_or_else(
                    || Err(StoreError::ConsumerFlow("it is not known here".to_string())),
                    |name| current_hashes(name, context),
                ),
            None => current_hashes(&goal.goal, context),
        };
        let (closure, assertions) = match hashes {
            Ok(hashes) => hashes,
            Err(err) => {
                problems.push(format!("{:?}: {err}", goal.goal));
                continue;
            }
        };
        if goal.assertions_sha256.as_ref() != Some(&assertions) {
            problems.push(format!("the assertions of {:?} changed", goal.goal));
        } else if goal.closure_sha256.as_ref() != Some(&closure) {
            problems.push(format!("the flow of {:?} changed", goal.goal));
        }
    }
    if receipt.goals.is_empty() {
        problems.push("the receipt has no goals".to_string());
    }
    for goal in context.required_goals.unwrap_or_default() {
        let is_listed = normalize_goal(goal).is_ok_and(|goal| keys.contains(&goal.key))
            || (!digests.is_empty()
                && goal_digest(goal).is_some_and(|digest| digests.contains(digest.as_str())));
        if !is_listed {
            problems.push(format!("{goal:?} is required, but not in the receipt"));
        }
    }
    ReceiptCheck {
        valid: problems.is_empty(),
        receipt_sha256: receipt.receipt_sha256.clone(),
        build_fingerprint: receipt.build_fingerprint.clone(),
        goals_checked: receipt.goals.len(),
        problems,
    }
}

/// All goals of the manifest or, without one, of the store, by [`goal_digest`]. Those that cannot be read
/// are missing, so that a receipt with them is not valid.
fn known_goals(context: &ReceiptCheckContext<'_>) -> BTreeMap<String, String> {
    let goals: BTreeSet<String> = match (context.consumer, context.store) {
        (Some(consumer), _) => consumer
            .load()
            .map(|manifest| manifest.walks.into_iter().map(|walk| walk.goal).collect())
            .unwrap_or_default(),
        (None, Some(store)) => store
            .list_walks()
            .map(|walks| walks.into_iter().map(|walk| walk.goal).collect())
            .unwrap_or_default(),
        (None, None) => BTreeSet::new(),
    };
    goals
        .into_iter()
        .filter_map(|goal| Some((goal_digest(&goal)?, goal)))
        .collect()
}

/// `closureSha256` and `assertionsSha256` of a goal's flow as it is on disk now.
fn current_hashes(
    goal: &str,
    context: &ReceiptCheckContext<'_>,
) -> Result<(String, String), StoreError> {
    let drifted = |what: String| Err(StoreError::ConsumerFlow(what));
    let hashes = |closure: &FlowClosure| -> Result<(String, String), StoreError> {
        Ok((closure.sha256.clone(), assertions_sha256(closure)?))
    };
    let identity = WalkIdentity {
        goal: goal.to_string(),
        ..context.identity.clone()
    };
    if let Some(consumer) = context.consumer {
        let key = normalize_goal(goal)?.key;
        let entry = consumer.load()?.walks.into_iter().find(|entry| {
            normalize_goal(&entry.goal).is_ok_and(|goal| goal.key == key)
                && entry.app_id == identity.app_id
                && entry.platform == identity.platform
                && Some(entry.adapter.as_str()) == identity.adapter.as_deref()
                && entry.browser == identity.browser
        });
        let Some(entry) = entry else {
            return drifted("it is not in the walk manifest".to_string());
        };
        return match consumer.inspect_entry(&entry)? {
            InspectedConsumerEntry::Missing { file } => drifted(format!("{file} is missing")),
            InspectedConsumerEntry::Ok { closure, .. } => {
                let (closure, assertions) = hashes(&closure)?;
                if closure != entry.closure_sha256 || assertions != entry.assertions_sha256 {
                    return drifted("its flow no longer matches the walk manifest".to_string());
                }
                Ok((closure, assertions))
            }
        };
    }
    let walk = match context.store {
        Some(store) => stored_walk(store, &identity)?,
        None => None,
    };
    match walk {
        Some(walk) => hashes(&stored_closure(context.workspace_root, &walk)?),
        None => drifted("it is not remembered here".to_string()),
    }
}
