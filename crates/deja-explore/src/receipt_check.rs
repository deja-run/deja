//! Compares a verification receipt with the workspace, without a device (`deja verify --check`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use deja_core::{
    FlowClosure, ManifestWalk, RECEIPT_OUTCOME_PASSED, VerificationReceipt, WalkIdentity,
    assertions_sha256, normalize_goal, verify_receipt_digest,
};
use deja_store::{ConsumerFlows, InspectedConsumerEntry, SqliteWalkStore, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::target::{is_stored_target, stored_closure, stored_walk};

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
    /// How this workspace hides secrets in goals. Finds the goals that the receipt does not show in full.
    pub redact: &'a dyn Fn(&str) -> String,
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
    // How many entries look like this, by text, flow and assertions.
    let mut redacted: BTreeMap<Look<'_>, usize> = BTreeMap::new();
    for goal in &receipt.goals {
        if goal.goal_redacted {
            let hashes = goal
                .closure_sha256
                .as_ref()
                .zip(goal.assertions_sha256.as_ref());
            if let Some((closure, assertions)) = hashes
                && let Ok(normalized) = normalize_goal(&goal.goal)
            {
                *redacted
                    .entry((normalized.key, closure, assertions))
                    .or_default() += 1;
            }
        } else if let Ok(normalized) = normalize_goal(&goal.goal) {
            keys.insert(normalized.key);
        }
        if goal.outcome != RECEIPT_OUTCOME_PASSED {
            problems.push(format!("{:?} did not pass ({})", goal.goal, goal.outcome));
            continue;
        }
        if goal.goal_redacted {
            continue;
        }
        let (closure, assertions) = match current_hashes(&goal.goal, context) {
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
    let known = if redacted.is_empty() {
        Vec::new()
    } else {
        known_redacted_goals(context)
    };
    for (look, listed) in &redacted {
        if let Err(problem) = find_redacted(look, *listed, &known) {
            problems.push(format!("{:?}: {problem}", look.0));
        }
    }
    if receipt.goals.is_empty() {
        problems.push("the receipt has no goals".to_string());
    }
    for goal in context.required_goals.unwrap_or_default() {
        let is_listed = normalize_goal(goal).is_ok_and(|goal| keys.contains(&goal.key))
            || (!redacted.is_empty() && is_listed_redacted(goal, &redacted, context));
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

/// What a receipt says about a goal that it does not show in full: the [`normalize_goal`] key of the text
/// that is left, the flow and the assertions.
type Look<'a> = (String, &'a str, &'a str);

/// A goal of this workspace whose text is redacted, with the hashes of its flow as it is now.
struct RedactedGoal {
    /// [`normalize_goal`] of the redacted text.
    key: String,
    hashes: Result<(String, String), StoreError>,
}

/// The key of `goal` after redaction, or `None` if there is nothing to hide in it.
fn redacted_key(goal: &str, context: &ReceiptCheckContext<'_>) -> Option<String> {
    let shown = (context.redact)(goal);
    let key = (shown != goal).then(|| normalize_goal(&shown).ok())??.key;
    Some(key)
}

/// Whether the workspace has exactly the goals behind the `listed` entries that look like this. Entries
/// that look the same ran the same flow with the same assertions, so it does not matter which is which,
/// but with more or fewer such goals here, nobody can tell which of them ran.
fn find_redacted(look: &Look<'_>, listed: usize, known: &[RedactedGoal]) -> Result<(), String> {
    let (key, closure, assertions) = look;
    let same_text: Vec<_> = known.iter().filter(|known| known.key == *key).collect();
    if same_text.is_empty() {
        return Err("it is not known here, or other secrets are configured".to_string());
    }
    let mut found = 0;
    for known in &same_text {
        match &known.hashes {
            Ok(hashes) if (hashes.0.as_str(), hashes.1.as_str()) == (*closure, *assertions) => {
                found += 1;
            }
            Ok(_) => {}
            // It could be one of them.
            Err(err) => return Err(err.to_string()),
        }
    }
    match found {
        0 => Err("its flow or assertions changed, or it is not known here".to_string()),
        _ if found == listed => Ok(()),
        _ => Err(format!(
            "{listed} goal(s) that look like this ran, but {found} are known here, so it is not clear which"
        )),
    }
}

/// Whether the receipt has an entry that looks like `goal`. That there are as many as there are such goals
/// is up to [`find_redacted`].
fn is_listed_redacted(
    goal: &str,
    listed: &BTreeMap<Look<'_>, usize>,
    context: &ReceiptCheckContext<'_>,
) -> bool {
    let Some(key) = redacted_key(goal, context) else {
        return false;
    };
    let Ok((closure, assertions)) = current_hashes(goal, context) else {
        return false;
    };
    listed.contains_key(&(key, closure.as_str(), assertions.as_str()))
}

/// The goals of the manifest or, without one, of the store that have something to hide, for this app and
/// target. There are none if they cannot be read, so that a receipt with them is not valid.
fn known_redacted_goals(context: &ReceiptCheckContext<'_>) -> Vec<RedactedGoal> {
    let identity = context.identity;
    let goals: Vec<String> = match (context.consumer, context.store) {
        (Some(consumer), _) => consumer.load().map_or_else(
            |_| Vec::new(),
            |manifest| {
                let walks = manifest.walks.into_iter();
                walks
                    .filter(|walk| is_manifest_target(walk, identity))
                    .map(|walk| walk.goal)
                    .collect()
            },
        ),
        (None, Some(store)) => store.list_walks().map_or_else(
            |_| Vec::new(),
            |walks| {
                let walks = walks.into_iter();
                walks
                    .filter(|walk| is_stored_target(walk, identity))
                    .map(|walk| walk.goal)
                    .collect()
            },
        ),
        (None, None) => Vec::new(),
    };
    // The store has a goal once for each build.
    let goals: BTreeMap<String, String> = goals
        .into_iter()
        .filter_map(|goal| Some((normalize_goal(&goal).ok()?.key, goal)))
        .collect();
    goals
        .into_values()
        .filter_map(|goal| {
            Some(RedactedGoal {
                key: redacted_key(&goal, context)?,
                hashes: current_hashes(&goal, context),
            })
        })
        .collect()
}

fn is_manifest_target(entry: &ManifestWalk, identity: &WalkIdentity) -> bool {
    entry.app_id == identity.app_id
        && entry.platform == identity.platform
        && Some(entry.adapter.as_str()) == identity.adapter.as_deref()
        && entry.browser == identity.browser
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
                && is_manifest_target(entry, &identity)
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
