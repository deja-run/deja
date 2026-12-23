//! Which flow a heal is about, and what remembers it.

use std::path::Path;

use deja_core::{
    ClosureFile, FlowClosure, ManifestWalk, StoredWalk, WalkIdentity, collect_flow_closure,
    normalize_goal,
};
use deja_store::{ConsumerFlows, InspectedConsumerEntry, SqliteWalkStore, StoreError};

/// How the caller named the flow.
#[derive(Debug, Clone, Copy)]
pub enum FlowName<'a> {
    Goal(&'a str),
    File(&'a Path),
}

/// What remembers a flow.
#[derive(Debug, Clone, PartialEq)]
pub enum FlowOwner {
    /// An entry of `deja.walks.json`.
    Manifest(Box<ManifestWalk>),
    /// A walk with its own copy of the flow under `.deja/flows/`.
    Stored(Box<StoredWalk>),
    /// Nothing: a file for `deja test`.
    File,
}

/// A flow with every file it runs, as it is on disk.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedFlow {
    /// The path of the flow if no goal names it.
    pub goal: String,
    pub owner: FlowOwner,
    /// Workspace-relative path.
    pub flow_path: String,
    pub closure: FlowClosure,
}

fn main_source(closure: &FlowClosure) -> String {
    let main = closure.files.iter().find(|f| f.path == closure.main);
    main.map_or_else(|| closure.main.clone(), |f| f.source.clone())
}

fn refuse(message: String) -> StoreError {
    StoreError::ConsumerFlow(message)
}

/// The remembered walk with the goal, app and target of `identity`, on any build.
pub fn stored_walk(
    store: &SqliteWalkStore,
    identity: &WalkIdentity,
) -> Result<Option<StoredWalk>, StoreError> {
    let key = normalize_goal(&identity.goal)?.key;
    Ok(store
        .list_walks()?
        .into_iter()
        .find(|walk| walk.goal_key == key && is_stored_target(walk, identity)))
}

/// Whether `walk` is for the app and target of `identity`, on any build.
pub(crate) fn is_stored_target(walk: &StoredWalk, identity: &WalkIdentity) -> bool {
    walk.app_id == identity.app_id
        && walk.platform == identity.platform
        && walk.flow_schema_version == identity.flow_schema_version
        && walk.adapter == identity.adapter
        && walk.browser == identity.browser
}

/// Collects a remembered walk's own copy of the flow, if nobody has edited it.
pub fn stored_closure(workspace_root: &Path, walk: &StoredWalk) -> Result<FlowClosure, StoreError> {
    let closure = collect_flow_closure(workspace_root, Path::new(&walk.flow_path))?;
    let is_main = |file: &&ClosureFile| file.path == closure.main;
    let main_matches = closure
        .files
        .iter()
        .find(is_main)
        .is_some_and(|main| main.sha256 == walk.flow_sha256);
    let subflows_match = walk.subflow_files.as_ref().is_none_or(|stored| {
        closure.files.len() == stored.len() + 1
            && stored.iter().all(|file| {
                closure.files.iter().any(|f| {
                    (f.source == file.path || f.path == file.path) && f.sha256 == file.sha256
                })
            })
    });
    let closure_matches = walk
        .closure_sha256
        .as_ref()
        .is_none_or(|sha| *sha == closure.sha256);
    if main_matches && subflows_match && closure_matches {
        Ok(closure)
    } else {
        Err(refuse(format!(
            "the remembered flow of {:?} changed on disk; remember it again",
            walk.goal
        )))
    }
}

/// The flow of a manifest entry, if its assertions are still the ones that were reviewed.
fn manifest_flow(
    consumer: &ConsumerFlows,
    entry: ManifestWalk,
) -> Result<ResolvedFlow, StoreError> {
    match consumer.inspect_entry(&entry)? {
        InspectedConsumerEntry::Missing { file } => {
            Err(refuse(format!("consumer flow file is missing: {file}")))
        }
        InspectedConsumerEntry::Ok {
            closure,
            assertions_sha256,
            ..
        } if assertions_sha256 == entry.assertions_sha256 => Ok(ResolvedFlow {
            goal: entry.goal.clone(),
            flow_path: entry.flow.clone(),
            owner: FlowOwner::Manifest(Box::new(entry)),
            closure,
        }),
        InspectedConsumerEntry::Ok { .. } => Err(refuse(format!(
            "the assertions of {} no longer match {}; review them before healing the flow",
            entry.flow,
            consumer.manifest_path()
        ))),
    }
}

/// Finds the flow that `name` means. `identity` gives the app and the target; its goal is not used.
pub fn resolve_flow(
    workspace_root: &Path,
    name: FlowName<'_>,
    identity: &WalkIdentity,
    store: Option<&SqliteWalkStore>,
    consumer: Option<&ConsumerFlows>,
) -> Result<ResolvedFlow, StoreError> {
    let is_target = |entry: &&ManifestWalk| {
        entry.app_id == identity.app_id
            && entry.platform == identity.platform
            && Some(entry.adapter.as_str()) == identity.adapter.as_deref()
            && entry.browser == identity.browser
    };
    let goal = match name {
        FlowName::Goal(goal) => goal,
        FlowName::File(path) => {
            let closure = collect_flow_closure(workspace_root, path)?;
            let flow_path = main_source(&closure);
            if flow_path.starts_with(".deja/") {
                return Err(refuse(format!(
                    "{flow_path} is Déjà's own copy of a remembered flow; name its goal instead"
                )));
            }
            if let Some(consumer) = consumer {
                let walks = consumer.load()?.walks;
                let entry = walks
                    .into_iter()
                    .find(|entry| is_target(&entry) && entry.flow == flow_path);
                if let Some(entry) = entry {
                    return manifest_flow(consumer, entry);
                }
            }
            return Ok(ResolvedFlow {
                goal: flow_path.clone(),
                owner: FlowOwner::File,
                flow_path,
                closure,
            });
        }
    };

    let identity = WalkIdentity {
        goal: goal.to_string(),
        ..identity.clone()
    };
    if let Some(consumer) = consumer {
        let key = normalize_goal(goal)?.key;
        let entry = consumer
            .load()?
            .walks
            .into_iter()
            .find(|entry| {
                is_target(&entry) && normalize_goal(&entry.goal).is_ok_and(|g| g.key == key)
            })
            .ok_or_else(|| {
                refuse(format!(
                    "{} has no entry for {goal:?} on this target",
                    consumer.manifest_path()
                ))
            })?;
        return manifest_flow(consumer, entry);
    }
    let walk = match store {
        Some(store) => stored_walk(store, &identity)?,
        None => None,
    }
    .ok_or_else(|| {
        refuse(format!(
            "no remembered walk found for {goal:?}; name a goal from `deja list` or a flow file"
        ))
    })?;
    let closure = stored_closure(workspace_root, &walk)?;
    Ok(ResolvedFlow {
        goal: walk.goal.clone(),
        flow_path: main_source(&closure),
        owner: FlowOwner::Stored(Box::new(walk)),
        closure,
    })
}
