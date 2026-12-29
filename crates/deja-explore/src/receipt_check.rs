//! Compares a verification receipt with the workspace, without a device (`deja verify --check`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use deja_core::{
    AssertionDigests, FlowClosure, ManifestWalk, RECEIPT_OUTCOME_PASSED, ReceiptGoalEntry,
    StoredWalk, VerificationReceipt, WalkIdentity, WalkManifest, normalize_goal,
    verify_receipt_digest,
};
use deja_store::{
    ConsumerFlows, InspectedConsumerEntry, ManifestSnapshot, SqliteWalkStore, StoreError,
};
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

/// The manifest that a receipt is compared with. It is read once, by the caller: its digest, its entries
/// and the required goals must come from the same bytes, also if the file changes during the check.
#[derive(Clone, Copy)]
pub struct ReceiptManifest<'a> {
    /// Finds the flows of the entries.
    pub consumer: &'a ConsumerFlows,
    pub snapshot: Result<&'a ManifestSnapshot, &'a StoreError>,
}

/// What a receipt is compared with.
#[derive(Clone, Copy)]
pub struct ReceiptCheckContext<'a> {
    pub workspace_root: &'a Path,
    /// The configured app and target. Its goal and build are not used.
    pub identity: &'a WalkIdentity,
    pub store: Option<&'a SqliteWalkStore>,
    pub manifest: Option<ReceiptManifest<'a>>,
    /// Goals that the receipt has to contain, or `None` if any will do.
    pub required_goals: Option<&'a [String]>,
    /// How this workspace hides secrets in goals. Finds remembered goals that the receipt does not show in
    /// full.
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
    match context
        .manifest
        .map(|manifest| manifest.snapshot)
        .transpose()
    {
        Ok(current) => {
            let current = current.and_then(|current| current.sha256.as_ref());
            if current != receipt.manifest_sha256.as_ref() {
                problems
                    .push("the walk manifest changed since the receipt was written".to_string());
            }
        }
        Err(err) => problems.push(format!("cannot read the walk manifest: {err}")),
    }

    // The goals of this workspace that the entries are about.
    let mut keys: BTreeSet<String> = receipt
        .goals
        .iter()
        .filter(|goal| !goal.goal_redacted)
        .filter_map(|goal| Some(normalize_goal(&goal.goal).ok()?.key))
        .collect();
    let shown_keys = keys.clone();
    let mut known = None;
    for goal in &receipt.goals {
        let name = if goal.goal_redacted {
            let known = known.get_or_insert_with(|| KnownGoals::load(context));
            let name = known.find(goal, &shown_keys, context).and_then(|name| {
                let key = normalize_goal(&name).map_err(|err| err.to_string())?.key;
                if keys.insert(key) {
                    Ok(name)
                } else {
                    Err("ambiguous redacted goal: another entry is about the same goal".to_string())
                }
            });
            match name {
                Ok(name) => name,
                Err(problem) => {
                    problems.push(format!("{:?}: {problem}", goal.goal));
                    continue;
                }
            }
        } else {
            goal.goal.clone()
        };
        if goal.outcome != RECEIPT_OUTCOME_PASSED {
            problems.push(format!("{:?} did not pass ({})", goal.goal, goal.outcome));
            continue;
        }
        let (closure, assertions) = match current_hashes(&name, context) {
            Ok(hashes) => hashes,
            Err(err) => {
                problems.push(format!("{:?}: {err}", goal.goal));
                continue;
            }
        };
        if !goal
            .assertions_sha256
            .as_ref()
            .is_some_and(|sha| assertions.accepts(sha))
        {
            problems.push(format!("the assertions of {:?} changed", goal.goal));
        } else if goal.closure_sha256.as_ref() != Some(&closure) {
            problems.push(format!("the flow of {:?} changed", goal.goal));
        }
    }
    if receipt.goals.is_empty() {
        problems.push("the receipt has no goals".to_string());
    }
    for goal in context.required_goals.unwrap_or_default() {
        let is_listed = normalize_goal(goal).is_ok_and(|goal| keys.contains(&goal.key));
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

/// The 0-based position of `goal` in the manifest, for the app and target of `identity`.
#[must_use]
pub fn manifest_index(
    manifest: &WalkManifest,
    goal: &str,
    identity: &WalkIdentity,
) -> Option<usize> {
    let key = normalize_goal(goal).ok()?.key;
    manifest.walks.iter().position(|entry| {
        normalize_goal(&entry.goal).is_ok_and(|goal| goal.key == key)
            && is_manifest_target(entry, identity)
    })
}

/// `closureSha256` and the accepted `assertionsSha256` of a flow.
type FlowHashes = (String, AssertionDigests);

/// Where the goals behind redacted entries are looked up.
enum KnownGoals<'a> {
    Manifest(&'a WalkManifest),
    /// Each walk with the hashes of its flow as it is now, or `None` if it cannot be read.
    Store(Vec<(StoredWalk, Option<FlowHashes>)>),
    Unreadable(String),
}

impl<'a> KnownGoals<'a> {
    fn load(context: &ReceiptCheckContext<'a>) -> Self {
        let hashes = |walk: &StoredWalk| {
            let closure = stored_closure(context.workspace_root, walk).ok()?;
            let assertions = AssertionDigests::of(&closure).ok()?;
            Some((closure.sha256, assertions))
        };
        let known = match (context.manifest, context.store) {
            (Some(manifest), _) => {
                return match manifest.snapshot {
                    Ok(snapshot) => Self::Manifest(&snapshot.manifest),
                    Err(err) => Self::Unreadable(err.to_string()),
                };
            }
            (None, Some(store)) => store.list_walks().map(|walks| {
                let walks = walks.into_iter();
                Self::Store(
                    walks
                        .filter(|walk| is_stored_target(walk, context.identity))
                        .map(|walk| {
                            let hashes = hashes(&walk);
                            (walk, hashes)
                        })
                        .collect(),
                )
            }),
            (None, None) => Ok(Self::Store(Vec::new())),
        };
        known.unwrap_or_else(|err| Self::Unreadable(err.to_string()))
    }

    /// The full text of the goal behind a redacted entry, or why nobody can tell which it is.
    /// `shown_keys` are the goals with entries of their own.
    fn find(
        &self,
        entry: &ReceiptGoalEntry,
        shown_keys: &BTreeSet<String>,
        context: &ReceiptCheckContext<'_>,
    ) -> Result<String, String> {
        match self {
            Self::Unreadable(problem) => Err(problem.clone()),
            // Never by its text: other secrets can be configured here, and then another goal can look
            // like this one.
            Self::Manifest(manifest) => {
                let index = entry.manifest_index.ok_or(
                    "ambiguous redacted goal: the receipt does not say which entry of the walk manifest it is",
                )?;
                manifest
                    .walks
                    .get(index)
                    .filter(|walk| is_manifest_target(walk, context.identity))
                    .map(|walk| walk.goal.clone())
                    .ok_or_else(|| {
                        format!("entry {index} of the walk manifest is not a goal for this target")
                    })
            }
            Self::Store(walks) => {
                if entry.manifest_index.is_some() {
                    return Err(
                        "it is from a walk manifest, but none is configured here".to_string()
                    );
                }
                find_stored(entry, shown_keys, walks, context)
            }
        }
    }
}

/// The only remembered goal that can be behind a redacted entry. Goals with the same flow count whatever
/// their text looks like, since this workspace can hide other secrets than the one that wrote the receipt.
fn find_stored(
    entry: &ReceiptGoalEntry,
    shown_keys: &BTreeSet<String>,
    walks: &[(StoredWalk, Option<FlowHashes>)],
    context: &ReceiptCheckContext<'_>,
) -> Result<String, String> {
    let (Some(closure), Some(assertions)) = (&entry.closure_sha256, &entry.assertions_sha256)
    else {
        return Err("ambiguous redacted goal: its flow did not run".to_string());
    };
    // The store has a goal once for each build.
    let candidates: BTreeMap<&str, &str> = walks
        .iter()
        .filter(|(walk, hashes)| match hashes {
            Some((sha, digests)) => sha == closure && digests.accepts(assertions),
            // Its flow is damaged, but it could be the one that ran.
            None => walk
                .closure_sha256
                .as_ref()
                .is_none_or(|sha| sha == closure),
        })
        .filter(|(walk, _)| !shown_keys.contains(&walk.goal_key))
        .map(|(walk, _)| (walk.goal_key.as_str(), walk.goal.as_str()))
        .collect();
    let mut goals = candidates.into_values();
    match (goals.next(), goals.next()) {
        (None, _) => Err("its flow or assertions changed, or it is not known here".to_string()),
        (Some(_), Some(_)) => Err(
            "ambiguous redacted goal: several goals here have this flow, and the receipt cannot say which of them ran"
                .to_string(),
        ),
        (Some(goal), None) => {
            let shown = (context.redact)(goal);
            let key = |text: &str| normalize_goal(text).map(|goal| goal.key).ok();
            if shown != goal && key(&shown) == key(&entry.goal) {
                Ok(goal.to_string())
            } else {
                Err("it is not known here, or other secrets are configured".to_string())
            }
        }
    }
}

fn is_manifest_target(entry: &ManifestWalk, identity: &WalkIdentity) -> bool {
    entry.app_id == identity.app_id
        && entry.platform == identity.platform
        && Some(entry.adapter.as_str()) == identity.adapter.as_deref()
        && entry.browser == identity.browser
}

/// `closureSha256` and `assertionsSha256` of a goal's flow as it is on disk now.
fn current_hashes(goal: &str, context: &ReceiptCheckContext<'_>) -> Result<FlowHashes, StoreError> {
    let drifted = |what: String| Err(StoreError::ConsumerFlow(what));
    let hashes = |closure: &FlowClosure| -> Result<FlowHashes, StoreError> {
        Ok((closure.sha256.clone(), AssertionDigests::of(closure)?))
    };
    let identity = WalkIdentity {
        goal: goal.to_string(),
        ..context.identity.clone()
    };
    if let Some(ReceiptManifest { consumer, snapshot }) = context.manifest {
        let manifest = match snapshot {
            Ok(snapshot) => &snapshot.manifest,
            Err(err) => return drifted(err.to_string()),
        };
        let Some(index) = manifest_index(manifest, goal, &identity) else {
            return drifted("it is not in the walk manifest".to_string());
        };
        let entry = &manifest.walks[index];
        return match consumer.inspect_entry(entry)? {
            InspectedConsumerEntry::Missing { file } => drifted(format!("{file} is missing")),
            InspectedConsumerEntry::Ok { closure, .. } => {
                let (closure, assertions) = hashes(&closure)?;
                if closure != entry.closure_sha256 || !assertions.accepts(&entry.assertions_sha256)
                {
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
