//! Persistent UI transition graph: which screens an app has, and which actions lead from one to the
//! next. `deja graph` and `deja explore` read it, and every run adds to it.
//!
//! Rows are kept per build, so that two builds can be compared. Reading without a build merges them.
//!
//! Like the run event tables, these are an addition to the v5 schema and do not change
//! `user_version`: read-only commands accept a store that lacks them, and older `deja` versions
//! ignore them.

use std::collections::{BTreeMap, BTreeSet};

use deja_core::{
    EdgeObservation, GraphActionKind, GraphEdge, LAUNCH_SCREEN, MAX_OBSERVED_ELEMENTS,
    ObservedElement, ProviderKeyRedactor, Redactor, ScreenNode, UiTransitionGraph, create_redactor,
    provider_key_redactor, redact_combined,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde_json::json;

use crate::error::StoreError;
use crate::lock::parse_rfc3339_utc;
use crate::run_events::to_i64;
use crate::schema::{domain_sha256, is_sha256_hex};
use crate::store::SqliteWalkStore;

/// The graph's bucket for an app that was already installed, so of no known build. Its screens are kept
/// apart from those of every build. Only the graph uses it, never a `buildFingerprint`.
pub const UNVERSIONED_GRAPH_BUILD: &str = "unversioned";

const DOMAIN_NODE: &str = "deja-sqlite-v5:ui_graph_node\n";
const DOMAIN_EDGE: &str = "deja-sqlite-v5:ui_graph_edge\n";

/// Most recently seen rows kept per app and platform, over all builds.
const MAX_NODES_PER_APP: i64 = 2_000;
const MAX_EDGES_PER_APP: i64 = 10_000;

const GRAPH_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS ui_graph_nodes (
    app_id TEXT NOT NULL,
    platform TEXT NOT NULL,
    last_build_fingerprint TEXT NOT NULL,
    screen_fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    elements_json TEXT NOT NULL,
    visit_count INTEGER NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    integrity_sha256 TEXT NOT NULL,
    PRIMARY KEY (app_id, platform, last_build_fingerprint, screen_fingerprint)
);

CREATE TABLE IF NOT EXISTS ui_graph_edges (
    app_id TEXT NOT NULL,
    platform TEXT NOT NULL,
    last_build_fingerprint TEXT NOT NULL,
    from_screen TEXT NOT NULL,
    to_screen TEXT NOT NULL,
    action_kind TEXT NOT NULL,
    selector TEXT NOT NULL,
    label TEXT NOT NULL,
    success_count INTEGER NOT NULL,
    failure_count INTEGER NOT NULL,
    total_duration_ms INTEGER NOT NULL,
    last_observed_at TEXT NOT NULL,
    integrity_sha256 TEXT NOT NULL,
    PRIMARY KEY (
        app_id, platform, last_build_fingerprint, from_screen, to_screen, action_kind, selector
    )
);
"#;

struct NodeRow {
    app_id: String,
    platform: String,
    build: String,
    screen: String,
    title: String,
    elements_json: String,
    visit_count: i64,
    first_seen_at: String,
    last_seen_at: String,
}

const NODE_COLUMNS: &str = "app_id, platform, last_build_fingerprint, screen_fingerprint, title,
    elements_json, visit_count, first_seen_at, last_seen_at, integrity_sha256";

impl NodeRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<(Self, String)> {
        Ok((
            Self {
                app_id: row.get(0)?,
                platform: row.get(1)?,
                build: row.get(2)?,
                screen: row.get(3)?,
                title: row.get(4)?,
                elements_json: row.get(5)?,
                visit_count: row.get(6)?,
                first_seen_at: row.get(7)?,
                last_seen_at: row.get(8)?,
            },
            row.get(9)?,
        ))
    }

    fn integrity(&self) -> String {
        domain_sha256(
            DOMAIN_NODE,
            &json!({
                "app_id": self.app_id,
                "elements_json": self.elements_json,
                "first_seen_at": self.first_seen_at,
                "last_build_fingerprint": self.build,
                "last_seen_at": self.last_seen_at,
                "platform": self.platform,
                "screen_fingerprint": self.screen,
                "title": self.title,
                "visit_count": self.visit_count,
            }),
        )
    }

    fn verified((row, stored): (Self, String)) -> Result<Self, StoreError> {
        if row.integrity() == stored && row.visit_count >= 0 {
            return Ok(row);
        }
        Err(StoreError::InvalidWalkMemory(format!(
            "ui_graph_nodes integrity checksum mismatch for screen {}",
            row.screen
        )))
    }

    fn into_node(self) -> Result<ScreenNode, StoreError> {
        let elements: Vec<ObservedElement> =
            serde_json::from_str(&self.elements_json).map_err(|err| {
                StoreError::InvalidWalkMemory(format!(
                    "ui_graph_nodes has invalid elements for screen {}: {err}",
                    self.screen
                ))
            })?;
        Ok(ScreenNode {
            screen_fingerprint: self.screen,
            title: self.title,
            app_id: self.app_id,
            platform: self.platform,
            elements,
            visit_count: self.visit_count.unsigned_abs(),
            first_seen_at: self.first_seen_at,
            last_seen_at: self.last_seen_at,
            last_build_fingerprint: self.build,
        })
    }
}

struct EdgeRow {
    app_id: String,
    platform: String,
    build: String,
    from: String,
    to: String,
    action: String,
    selector: String,
    label: String,
    success_count: i64,
    failure_count: i64,
    total_duration_ms: i64,
    last_observed_at: String,
}

const EDGE_COLUMNS: &str = "app_id, platform, last_build_fingerprint, from_screen, to_screen,
    action_kind, selector, label, success_count, failure_count, total_duration_ms,
    last_observed_at, integrity_sha256";

impl EdgeRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<(Self, String)> {
        Ok((
            Self {
                app_id: row.get(0)?,
                platform: row.get(1)?,
                build: row.get(2)?,
                from: row.get(3)?,
                to: row.get(4)?,
                action: row.get(5)?,
                selector: row.get(6)?,
                label: row.get(7)?,
                success_count: row.get(8)?,
                failure_count: row.get(9)?,
                total_duration_ms: row.get(10)?,
                last_observed_at: row.get(11)?,
            },
            row.get(12)?,
        ))
    }

    fn integrity(&self) -> String {
        domain_sha256(
            DOMAIN_EDGE,
            &json!({
                "action_kind": self.action,
                "app_id": self.app_id,
                "failure_count": self.failure_count,
                "from_screen": self.from,
                "label": self.label,
                "last_build_fingerprint": self.build,
                "last_observed_at": self.last_observed_at,
                "platform": self.platform,
                "selector": self.selector,
                "success_count": self.success_count,
                "to_screen": self.to,
                "total_duration_ms": self.total_duration_ms,
            }),
        )
    }

    fn verified((row, stored): (Self, String)) -> Result<Self, StoreError> {
        let counts = [row.success_count, row.failure_count, row.total_duration_ms];
        if row.integrity() == stored && counts.iter().all(|count| *count >= 0) {
            return Ok(row);
        }
        Err(StoreError::InvalidWalkMemory(format!(
            "ui_graph_edges integrity checksum mismatch for {} -> {}",
            row.from, row.to
        )))
    }

    fn absorb(&mut self, other: Self) {
        self.success_count = self.success_count.saturating_add(other.success_count);
        self.failure_count = self.failure_count.saturating_add(other.failure_count);
        self.total_duration_ms = self
            .total_duration_ms
            .saturating_add(other.total_duration_ms);
        if is_later(&other.last_observed_at, &self.last_observed_at) {
            self.last_observed_at = other.last_observed_at;
            self.build = other.build;
            self.label = other.label;
        }
    }

    fn into_edge(self) -> Result<GraphEdge, StoreError> {
        let action_kind = GraphActionKind::parse(&self.action).ok_or_else(|| {
            StoreError::InvalidWalkMemory(format!(
                "ui_graph_edges has unknown action {:?}",
                self.action
            ))
        })?;
        let runs = self.success_count.saturating_add(self.failure_count).max(1);
        Ok(GraphEdge {
            from_screen: self.from,
            to_screen: self.to,
            app_id: self.app_id,
            platform: self.platform,
            action_kind,
            selector: self.selector,
            label: self.label,
            success_count: self.success_count.unsigned_abs(),
            failure_count: self.failure_count.unsigned_abs(),
            avg_duration_ms: (self.total_duration_ms / runs).unsigned_abs(),
            last_build_fingerprint: self.build,
            last_observed_at: self.last_observed_at,
        })
    }
}

fn is_later(a: &str, b: &str) -> bool {
    parse_rfc3339_utc(a) > parse_rfc3339_utc(b)
}

fn has_graph(conn: &Connection) -> Result<bool, StoreError> {
    let tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'table' AND name IN ('ui_graph_nodes', 'ui_graph_edges')",
        [],
        |row| row.get(0),
    )?;
    Ok(tables == 2)
}

/// Adds the graph tables to a writable v5 store that lacks them.
pub(crate) fn ensure_graph_tables(conn: &mut Connection) -> Result<(), StoreError> {
    if has_graph(conn)? {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(GRAPH_DDL)?;
    tx.commit()?;
    Ok(())
}

fn check_identity(
    app_id: &str,
    platform: &str,
    build: &str,
    screens: &[&str],
    at: &str,
) -> Result<(), StoreError> {
    let is_build = is_sha256_hex(build) || build == UNVERSIONED_GRAPH_BUILD;
    if app_id.trim().is_empty() || platform.trim().is_empty() || !is_build {
        return Err(StoreError::InvalidIdentity(
            "A UI graph row needs an app, a platform, and a SHA-256 build fingerprint or `unversioned`"
                .to_string(),
        ));
    }
    if screens.iter().any(|screen| !is_sha256_hex(screen)) {
        return Err(StoreError::InvalidIdentity(
            "A screen fingerprint must be a lowercase SHA-256".to_string(),
        ));
    }
    if parse_rfc3339_utc(at).is_none() {
        return Err(StoreError::InvalidTimestamp(at.to_string()));
    }
    Ok(())
}

/// Hides the workspace path and anything that looks like a credential. Callers redact with all the
/// secrets they know before this; the store only knows the patterns.
struct TextGuard {
    redactor: Redactor,
    provider: ProviderKeyRedactor,
}

impl TextGuard {
    fn new(store: &SqliteWalkStore) -> Self {
        Self {
            redactor: create_redactor(&store.workspace_root().to_string_lossy(), None, &[]),
            provider: provider_key_redactor(std::iter::empty::<(&str, &str)>()),
        }
    }

    fn redact(&self, text: &str) -> String {
        redact_combined(&self.redactor, &self.provider, text)
    }

    fn elements_json(&self, elements: &[ObservedElement]) -> Result<String, StoreError> {
        let elements: Vec<ObservedElement> = elements
            .iter()
            .take(MAX_OBSERVED_ELEMENTS)
            .map(|el| ObservedElement {
                element_key: self.redact(&el.element_key),
                role: self.redact(&el.role),
                id: self.redact(&el.id),
                label: self.redact(&el.label),
                ..el.clone()
            })
            .collect();
        serde_json::to_string(&elements)
            .map_err(|err| StoreError::InvalidWalkMemory(format!("cannot encode elements: {err}")))
    }
}

fn upsert_node(
    tx: &Transaction<'_>,
    guard: &TextGuard,
    node: &ScreenNode,
) -> Result<(), StoreError> {
    check_identity(
        &node.app_id,
        &node.platform,
        &node.last_build_fingerprint,
        &[&node.screen_fingerprint],
        &node.last_seen_at,
    )?;
    let known = tx
        .prepare_cached(&format!(
            "SELECT {NODE_COLUMNS} FROM ui_graph_nodes
             WHERE app_id = ?1 AND platform = ?2 AND last_build_fingerprint = ?3
               AND screen_fingerprint = ?4"
        ))?
        .query_row(
            params![
                node.app_id,
                node.platform,
                node.last_build_fingerprint,
                node.screen_fingerprint,
            ],
            NodeRow::read,
        )
        .optional()?
        .map(NodeRow::verified)
        .transpose()?;
    let (visits, first_seen_at) = match known {
        Some(known) => (known.visit_count, known.first_seen_at),
        None => (0, node.last_seen_at.clone()),
    };
    let row = NodeRow {
        app_id: node.app_id.clone(),
        platform: node.platform.clone(),
        build: node.last_build_fingerprint.clone(),
        screen: node.screen_fingerprint.clone(),
        title: guard.redact(&node.title),
        elements_json: guard.elements_json(&node.elements)?,
        visit_count: visits.saturating_add(1),
        first_seen_at,
        last_seen_at: node.last_seen_at.clone(),
    };
    tx.prepare_cached(&format!(
        "INSERT OR REPLACE INTO ui_graph_nodes ({NODE_COLUMNS})
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
    ))?
    .execute(params![
        row.app_id,
        row.platform,
        row.build,
        row.screen,
        row.title,
        row.elements_json,
        row.visit_count,
        row.first_seen_at,
        row.last_seen_at,
        row.integrity(),
    ])?;
    Ok(())
}

fn upsert_edge(
    tx: &Transaction<'_>,
    guard: &TextGuard,
    observation: &EdgeObservation,
) -> Result<(), StoreError> {
    let edge = &observation.edge;
    let mut screens = vec![edge.to_screen.as_str()];
    if edge.from_screen != LAUNCH_SCREEN {
        screens.push(&edge.from_screen);
    } else if edge.to_screen == LAUNCH_SCREEN {
        // A launch that failed leads nowhere.
        screens.clear();
    }
    check_identity(
        &edge.app_id,
        &edge.platform,
        &edge.last_build_fingerprint,
        &screens,
        &edge.last_observed_at,
    )?;
    let selector = guard.redact(&edge.selector);
    let known = tx
        .prepare_cached(&format!(
            "SELECT {EDGE_COLUMNS} FROM ui_graph_edges
             WHERE app_id = ?1 AND platform = ?2 AND last_build_fingerprint = ?3
               AND from_screen = ?4 AND to_screen = ?5 AND action_kind = ?6 AND selector = ?7"
        ))?
        .query_row(
            params![
                edge.app_id,
                edge.platform,
                edge.last_build_fingerprint,
                edge.from_screen,
                edge.to_screen,
                edge.action_kind.as_str(),
                selector,
            ],
            EdgeRow::read,
        )
        .optional()?
        .map(EdgeRow::verified)
        .transpose()?;
    let mut row = EdgeRow {
        app_id: edge.app_id.clone(),
        platform: edge.platform.clone(),
        build: edge.last_build_fingerprint.clone(),
        from: edge.from_screen.clone(),
        to: edge.to_screen.clone(),
        action: edge.action_kind.as_str().to_string(),
        selector,
        label: guard.redact(&edge.label),
        success_count: i64::from(observation.succeeded),
        failure_count: i64::from(!observation.succeeded),
        total_duration_ms: to_i64("duration_ms", observation.duration_ms)?,
        last_observed_at: edge.last_observed_at.clone(),
    };
    if let Some(known) = known {
        row.absorb(known);
    }
    tx.prepare_cached(&format!(
        "INSERT OR REPLACE INTO ui_graph_edges ({EDGE_COLUMNS})
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
    ))?
    .execute(params![
        row.app_id,
        row.platform,
        row.build,
        row.from,
        row.to,
        row.action,
        row.selector,
        row.label,
        row.success_count,
        row.failure_count,
        row.total_duration_ms,
        row.last_observed_at,
        row.integrity(),
    ])?;
    Ok(())
}

fn prune(tx: &Transaction<'_>, app_id: &str, platform: &str) -> Result<(), StoreError> {
    for (table, seen_at, keep) in [
        ("ui_graph_nodes", "last_seen_at", MAX_NODES_PER_APP),
        ("ui_graph_edges", "last_observed_at", MAX_EDGES_PER_APP),
    ] {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE rowid IN (
                    SELECT rowid FROM {table} WHERE app_id = ?1 AND platform = ?2
                    ORDER BY {seen_at} DESC, rowid DESC LIMIT -1 OFFSET ?3
                )"
            ),
            params![app_id, platform, keep],
        )?;
    }
    Ok(())
}

impl SqliteWalkStore {
    /// Counts one visit of `node` and updates what is known about it. Its own `visit_count` and
    /// `first_seen_at` are ignored.
    pub fn record_screen_observation(&self, node: &ScreenNode) -> Result<(), StoreError> {
        self.record_graph_observations(std::slice::from_ref(node), &[])
    }

    /// Counts one use of `edge`. Its own counts are ignored.
    pub fn record_edge_observation(
        &self,
        edge: &GraphEdge,
        succeeded: bool,
        duration_ms: u64,
    ) -> Result<(), StoreError> {
        let observation = EdgeObservation {
            edge: edge.clone(),
            succeeded,
            duration_ms,
        };
        self.record_graph_observations(&[], &[observation])
    }

    /// Records everything one run saw in a single transaction.
    pub fn record_graph_observations(
        &self,
        screens: &[ScreenNode],
        edges: &[EdgeObservation],
    ) -> Result<(), StoreError> {
        let targets: BTreeSet<(&str, &str)> = screens
            .iter()
            .map(|node| (node.app_id.as_str(), node.platform.as_str()))
            .chain(
                edges
                    .iter()
                    .map(|seen| (seen.edge.app_id.as_str(), seen.edge.platform.as_str())),
            )
            .collect();
        if targets.is_empty() {
            return Ok(());
        }
        let guard = TextGuard::new(self);
        self.with_write_tx(|tx| {
            for node in screens {
                upsert_node(tx, &guard, node)?;
            }
            for edge in edges {
                upsert_edge(tx, &guard, edge)?;
            }
            for (app_id, platform) in &targets {
                prune(tx, app_id, platform)?;
            }
            Ok(())
        })
    }

    /// The graph of one build, or of all builds together. Empty for a store that predates graphs.
    pub fn load_graph(
        &self,
        app_id: &str,
        platform: &str,
        build_fingerprint: Option<&str>,
    ) -> Result<UiTransitionGraph, StoreError> {
        let filter = params![app_id, platform, build_fingerprint];
        let graph = self.with_read_conn(|conn| {
            let mut graph = UiTransitionGraph::new(app_id, platform);
            if !has_graph(conn)? {
                return Ok(graph);
            }

            let mut nodes: BTreeMap<String, ScreenNode> = BTreeMap::new();
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {NODE_COLUMNS} FROM ui_graph_nodes
                 WHERE app_id = ?1 AND platform = ?2
                   AND (?3 IS NULL OR last_build_fingerprint = ?3)
                 ORDER BY rowid"
            ))?;
            for row in stmt.query_map(filter, NodeRow::read)? {
                let mut node = NodeRow::verified(row?)?.into_node()?;
                if let Some(known) = nodes.remove(&node.screen_fingerprint) {
                    let visits = node.visit_count.saturating_add(known.visit_count);
                    let first = if is_later(&node.first_seen_at, &known.first_seen_at) {
                        known.first_seen_at.clone()
                    } else {
                        node.first_seen_at.clone()
                    };
                    if is_later(&known.last_seen_at, &node.last_seen_at) {
                        node = known;
                    }
                    node.visit_count = visits;
                    node.first_seen_at = first;
                }
                nodes.insert(node.screen_fingerprint.clone(), node);
            }
            graph.nodes = nodes.into_values().collect();

            let mut edges: BTreeMap<(String, String, String, String), EdgeRow> = BTreeMap::new();
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {EDGE_COLUMNS} FROM ui_graph_edges
                 WHERE app_id = ?1 AND platform = ?2
                   AND (?3 IS NULL OR last_build_fingerprint = ?3)
                 ORDER BY rowid"
            ))?;
            for row in stmt.query_map(filter, EdgeRow::read)? {
                let edge = EdgeRow::verified(row?)?;
                let key = (
                    edge.from.clone(),
                    edge.to.clone(),
                    edge.action.clone(),
                    edge.selector.clone(),
                );
                match edges.get_mut(&key) {
                    Some(known) => known.absorb(edge),
                    None => {
                        edges.insert(key, edge);
                    }
                }
            }
            graph.edges = edges
                .into_values()
                .map(EdgeRow::into_edge)
                .collect::<Result<_, _>>()?;
            Ok(graph)
        })?;
        Ok(graph.unwrap_or_else(|| UiTransitionGraph::new(app_id, platform)))
    }

    /// Builds with a recorded graph, most recently seen first.
    pub fn list_graph_builds(
        &self,
        app_id: &str,
        platform: &str,
    ) -> Result<Vec<String>, StoreError> {
        self.with_read_conn(|conn| {
            if !has_graph(conn)? {
                return Ok(Vec::new());
            }
            let builds = conn
                .prepare_cached(
                    "SELECT last_build_fingerprint FROM ui_graph_nodes
                     WHERE app_id = ?1 AND platform = ?2
                     GROUP BY last_build_fingerprint
                     ORDER BY MAX(last_seen_at) DESC, last_build_fingerprint",
                )?
                .query_map(params![app_id, platform], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            Ok(builds)
        })
        .map(Option::unwrap_or_default)
    }

    /// Deletes the graphs of an app, a platform, or everything, and returns how many rows went.
    pub fn clear_graph(
        &self,
        app_id: Option<&str>,
        platform: Option<&str>,
    ) -> Result<u64, StoreError> {
        self.with_write_tx(|tx| {
            let mut deleted = 0;
            for table in ["ui_graph_nodes", "ui_graph_edges"] {
                deleted += tx.execute(
                    &format!(
                        "DELETE FROM {table}
                         WHERE (?1 IS NULL OR app_id = ?1) AND (?2 IS NULL OR platform = ?2)"
                    ),
                    params![app_id, platform],
                )?;
            }
            Ok(deleted as u64)
        })
    }
}
