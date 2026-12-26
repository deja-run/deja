//! Persistent UI graph: upsert, merge over builds, clearing, redaction, upgrade, and tampering.

use std::path::{Path, PathBuf};

use deja_core::{
    GraphActionKind, GraphEdge, LAUNCH_SCREEN, ObservedElement, ScreenNode, UiTransitionGraph,
};
use deja_store::{SqliteStoreOptions, SqliteWalkStore, StoreError, UNVERSIONED_GRAPH_BUILD};
use rusqlite::Connection;

struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("deja-graph-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    fn open(&self) -> SqliteWalkStore {
        SqliteWalkStore::open_writable(SqliteStoreOptions::new(&self.0)).unwrap()
    }

    fn db(&self) -> PathBuf {
        self.0.join(".deja/memory/walks.sqlite")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(c: char) -> String {
    c.to_string().repeat(64)
}

fn node(screen: char, build: char, at: &str, label: &str) -> ScreenNode {
    ScreenNode {
        screen_fingerprint: hex(screen),
        title: format!("Title {label}"),
        app_id: "dev.deja.app".into(),
        platform: "ios".into(),
        elements: vec![ObservedElement {
            element_key: format!("text={label}"),
            role: "button".into(),
            id: String::new(),
            label: label.into(),
            interactive: true,
            bounds_bucket: [0, 1, 2, 3],
            source: Default::default(),
        }],
        visit_count: 40,
        first_seen_at: at.into(),
        last_seen_at: at.into(),
        last_build_fingerprint: hex(build),
    }
}

fn edge(from: &str, to: char, build: char, at: &str) -> GraphEdge {
    GraphEdge {
        from_screen: from.into(),
        to_screen: hex(to),
        app_id: "dev.deja.app".into(),
        platform: "ios".into(),
        action_kind: GraphActionKind::Tap,
        selector: "id=login".into(),
        label: "Log in".into(),
        success_count: 40,
        failure_count: 40,
        avg_duration_ms: 40,
        last_build_fingerprint: hex(build),
        last_observed_at: at.into(),
    }
}

const DAY_1: &str = "2026-12-01T00:00:00.000Z";
const DAY_2: &str = "2026-12-02T00:00:00.000Z";

fn load(store: &SqliteWalkStore, build: Option<char>) -> UiTransitionGraph {
    store
        .load_graph("dev.deja.app", "ios", build.map(hex).as_deref())
        .unwrap()
}

fn raw_text(db: &Path) -> String {
    let conn = Connection::open(db).unwrap();
    let mut text = String::new();
    for sql in [
        "SELECT title || elements_json FROM ui_graph_nodes",
        "SELECT selector || label FROM ui_graph_edges",
    ] {
        let mut stmt = conn.prepare(sql).unwrap();
        for row in stmt.query_map([], |row| row.get::<_, String>(0)).unwrap() {
            text.push_str(&row.unwrap());
        }
    }
    text
}

#[test]
fn upserts_count_and_merge_over_builds() {
    let ws = Workspace::new("upsert");
    let store = ws.open();
    store
        .record_screen_observation(&node('a', '1', DAY_1, "Old"))
        .unwrap();
    store
        .record_screen_observation(&node('a', '1', DAY_1, "Old"))
        .unwrap();
    store
        .record_screen_observation(&node('a', '2', DAY_2, "New"))
        .unwrap();
    for (ok, duration, build, at) in [
        (true, 100, '1', DAY_1),
        (true, 200, '1', DAY_1),
        (false, 600, '2', DAY_2),
    ] {
        store
            .record_edge_observation(&edge(&hex('a'), 'b', build, at), ok, duration)
            .unwrap();
    }

    let first = load(&store, Some('1'));
    assert_eq!(first.nodes[0].visit_count, 2);
    assert_eq!(first.nodes[0].elements[0].label, "Old");
    assert_eq!(first.edges[0].success_count, 2);
    assert_eq!(first.edges[0].failure_count, 0);
    assert_eq!(first.edges[0].avg_duration_ms, 150);

    let all = load(&store, None);
    assert_eq!((all.nodes.len(), all.edges.len()), (1, 1));
    assert_eq!(all.nodes[0].visit_count, 3);
    assert_eq!(all.nodes[0].title, "Title New");
    assert_eq!(all.nodes[0].first_seen_at, DAY_1);
    assert_eq!(all.nodes[0].last_seen_at, DAY_2);
    assert_eq!(all.nodes[0].last_build_fingerprint, hex('2'));
    assert_eq!(all.edges[0].success_count, 2);
    assert_eq!(all.edges[0].failure_count, 1);
    assert_eq!(all.edges[0].avg_duration_ms, 300);
    assert_eq!(all.edges[0].last_build_fingerprint, hex('2'));

    assert!(load(&store, Some('9')).nodes.is_empty());
    assert_eq!(
        store.list_graph_builds("dev.deja.app", "ios").unwrap(),
        [hex('2'), hex('1')]
    );
}

#[test]
fn clears_by_app_and_platform() {
    let ws = Workspace::new("clear");
    let store = ws.open();
    for (app, platform) in [("one", "ios"), ("one", "web"), ("two", "web")] {
        let mut screen = node('a', '1', DAY_1, "x");
        screen.app_id = app.into();
        screen.platform = platform.into();
        let mut launch = edge(LAUNCH_SCREEN, 'a', '1', DAY_1);
        launch.app_id = app.into();
        launch.platform = platform.into();
        store.record_screen_observation(&screen).unwrap();
        store.record_edge_observation(&launch, true, 1).unwrap();
    }
    assert_eq!(store.clear_graph(Some("one"), Some("ios")).unwrap(), 2);
    assert_eq!(store.load_graph("one", "web", None).unwrap().nodes.len(), 1);
    assert_eq!(store.clear_graph(None, Some("web")).unwrap(), 4);
    assert_eq!(store.clear_graph(None, None).unwrap(), 0);
}

#[test]
fn text_is_redacted_before_it_is_written() {
    let ws = Workspace::new("redact");
    let store = ws.open();
    let key = format!("sk-{}", "a1B2".repeat(8));
    let secret = format!("{key} in {}/app", ws.0.display());
    store
        .record_screen_observation(&node('a', '1', DAY_1, &secret))
        .unwrap();
    let mut leaky = edge(&hex('a'), 'b', '1', DAY_1);
    leaky.selector = format!("text={secret}");
    leaky.label = secret;
    store.record_edge_observation(&leaky, true, 1).unwrap();
    store.record_edge_observation(&leaky, true, 1).unwrap();

    let graph = load(&store, None);
    assert_eq!(
        graph.edges[0].success_count, 2,
        "the redacted key is stable"
    );
    assert_eq!(
        graph.nodes[0].title,
        "Title <redacted-secret> in <workspace>/app"
    );
    store.close();
    let text = raw_text(&ws.db());
    assert!(!text.contains(&key), "{text}");
    assert!(!text.contains(ws.0.to_str().unwrap()), "{text}");
}

#[test]
fn rejects_rows_without_a_valid_identity() {
    let ws = Workspace::new("invalid");
    let store = ws.open();
    let good = node('a', '1', DAY_1, "x");
    for bad in [
        ScreenNode {
            screen_fingerprint: "short".into(),
            ..good.clone()
        },
        ScreenNode {
            last_build_fingerprint: "installed-app".into(),
            ..good.clone()
        },
        ScreenNode {
            app_id: " ".into(),
            ..good.clone()
        },
    ] {
        assert!(matches!(
            store.record_screen_observation(&bad),
            Err(StoreError::InvalidIdentity(_))
        ));
    }
    let undated = ScreenNode {
        last_seen_at: "yesterday".into(),
        ..good
    };
    assert!(matches!(
        store.record_screen_observation(&undated),
        Err(StoreError::InvalidTimestamp(_))
    ));
    assert!(load(&store, None).nodes.is_empty());
}

#[test]
fn an_installed_app_has_its_own_bucket() {
    let ws = Workspace::new("unversioned");
    let store = ws.open();
    let at = "2026-12-01T00:00:00Z";
    store
        .record_screen_observation(&node('a', '1', at, "Built"))
        .unwrap();
    let mut installed = node('b', '1', at, "Installed");
    installed.last_build_fingerprint = UNVERSIONED_GRAPH_BUILD.to_string();
    store.record_screen_observation(&installed).unwrap();

    let screens = |build: Option<&str>| -> Vec<String> {
        let graph = store.load_graph("dev.deja.app", "ios", build).unwrap();
        let nodes = graph.nodes.into_iter();
        nodes.map(|node| node.screen_fingerprint).collect()
    };
    assert_eq!(screens(Some(UNVERSIONED_GRAPH_BUILD)), [hex('b')]);
    assert_eq!(screens(Some(&hex('1'))), [hex('a')]);
    assert_eq!(screens(None).len(), 2);
}

#[test]
fn a_store_without_graph_tables_stays_readable_and_gains_them() {
    let ws = Workspace::new("upgrade");
    ws.open().close();
    Connection::open(ws.db())
        .unwrap()
        .execute_batch("DROP TABLE ui_graph_nodes; DROP TABLE ui_graph_edges;")
        .unwrap();

    let old = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&ws.0)).unwrap();
    assert!(load(&old, None).nodes.is_empty());
    assert!(
        old.list_graph_builds("dev.deja.app", "ios")
            .unwrap()
            .is_empty()
    );
    old.close();

    let store = ws.open();
    store
        .record_screen_observation(&node('a', '1', DAY_1, "x"))
        .unwrap();
    assert_eq!(load(&store, None).nodes.len(), 1);
    store.close();
    let version: u32 = Connection::open(ws.db())
        .unwrap()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 5, "older versions must still open the store");
}

#[test]
fn detects_tampering() {
    let ws = Workspace::new("tamper");
    let store = ws.open();
    store
        .record_screen_observation(&node('a', '1', DAY_1, "x"))
        .unwrap();
    store
        .record_edge_observation(&edge(&hex('a'), 'b', '1', DAY_1), true, 1)
        .unwrap();
    store.close();
    for (tamper, undo) in [
        (
            "UPDATE ui_graph_nodes SET title = 'y'",
            "UPDATE ui_graph_nodes SET title = 'Title x'",
        ),
        (
            "UPDATE ui_graph_edges SET success_count = 9",
            "UPDATE ui_graph_edges SET success_count = 1",
        ),
    ] {
        let conn = Connection::open(ws.db()).unwrap();
        conn.execute_batch(tamper).unwrap();
        let store = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&ws.0)).unwrap();
        assert!(matches!(
            store.load_graph("dev.deja.app", "ios", None),
            Err(StoreError::InvalidWalkMemory(_))
        ));
        store.close();
        conn.execute_batch(undo).unwrap();
    }
}
