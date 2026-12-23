//! UI transition graph: fingerprint stability, path choice, frontier, diff, and rendering.

use deja_core::{
    BrokenEdgeReason, GraphActionKind, GraphEdge, LAUNCH_SCREEN, MAX_OBSERVED_ELEMENTS,
    ObservedElement, ScreenNode, UiTransitionGraph, compute_screen_fingerprint_v2, diff_graphs,
    element_key, normalize_volatile_text,
};

fn el(role: &str, id: &str, label: &str, interactive: bool) -> ObservedElement {
    ObservedElement {
        element_key: element_key(role, id, label, false),
        role: role.into(),
        id: id.into(),
        label: label.into(),
        interactive,
        bounds_bucket: [1, 2, 3, 4],
    }
}

fn screen(fingerprint: &str, title: &str, elements: Vec<ObservedElement>) -> ScreenNode {
    ScreenNode {
        screen_fingerprint: fingerprint.into(),
        title: title.into(),
        app_id: "dev.deja.app".into(),
        platform: "ios".into(),
        elements,
        visit_count: 1,
        first_seen_at: "2026-12-01T00:00:00Z".into(),
        last_seen_at: "2026-12-01T00:00:00Z".into(),
        last_build_fingerprint: "a".repeat(64),
    }
}

fn edge(from: &str, to: &str, label: &str, ok: u64, failed: u64) -> GraphEdge {
    GraphEdge {
        from_screen: from.into(),
        to_screen: to.into(),
        app_id: "dev.deja.app".into(),
        platform: "ios".into(),
        action_kind: GraphActionKind::Tap,
        selector: element_key("button", "", label, false),
        label: label.into(),
        success_count: ok,
        failure_count: failed,
        avg_duration_ms: 100,
        last_build_fingerprint: "a".repeat(64),
        last_observed_at: "2026-12-01T00:00:00Z".into(),
    }
}

fn graph(nodes: Vec<ScreenNode>, edges: Vec<GraphEdge>) -> UiTransitionGraph {
    UiTransitionGraph {
        nodes,
        edges,
        ..UiTransitionGraph::new("dev.deja.app", "ios")
    }
}

#[test]
fn fingerprint_ignores_order_position_repetition_and_data() {
    let first = vec![
        el("Button", "inbox", "Inbox (3)", true),
        el("StaticText", "", "Updated 5 minutes ago", false),
        el("Cell", "row-18420", "Total $1,234.50", true),
        el("StaticText", "", "Dec 24, 2026 at 10:42 AM", false),
    ];
    let mut second = vec![
        el("StaticText", "", "January 3 at 9:05 pm", false),
        el("cell", "row-77777", "Total  $7", true),
        el("Cell", "row-99999", "Total $8", true),
        el("StaticText", "", "Updated an hour ago", false),
        el("Button", "inbox", "Inbox", true),
    ];
    second[0].bounds_bucket = [9, 9, 9, 9];
    let fingerprint = compute_screen_fingerprint_v2(&first);
    assert_eq!(fingerprint.len(), 64);
    assert_eq!(fingerprint, compute_screen_fingerprint_v2(&second));
}

#[test]
fn fingerprint_detects_structural_changes() {
    let base = compute_screen_fingerprint_v2(&[el("button", "a", "Save", true)]);
    for changed in [
        el("link", "a", "Save", true),
        el("button", "b", "Save", true),
        el("button", "a", "Delete", true),
        el("button", "a", "Save", false),
        el("button", "aS", "ave", true),
    ] {
        assert_ne!(base, compute_screen_fingerprint_v2(&[changed]));
    }
    assert_ne!(
        compute_screen_fingerprint_v2(&[el("step", "step-1", "", false)]),
        compute_screen_fingerprint_v2(&[el("step", "step-2", "", false)]),
        "short numbers in ids tell screens apart"
    );
}

#[test]
fn volatile_text_keeps_ordinary_words() {
    for (raw, normalized) in [
        ("  Sign\n In ", "sign in"),
        ("Maybe later", "maybe later"),
        ("Summary", "summary"),
        ("2026-12-24T10:00:00.123Z", "<date>"),
        ("Thursday, 24 Dec 2026", "<date>"),
        ("Just now", "<time>"),
        ("-3.5%", "#%"),
        ("6f9619ff-8b86-4011-b42d-00c04fc964ff", "#"),
    ] {
        assert_eq!(normalize_volatile_text(raw), normalized, "{raw:?}");
    }
}

#[test]
fn shortest_path_prefers_reliable_edges_then_hops_then_proof() {
    let nodes = || {
        ["aaaa", "bbbb", "cccc", "dddd"]
            .iter()
            .zip(["Home", "Detour", "Settings", "Other"])
            .map(|(id, title)| screen(id, title, vec![]))
            .collect::<Vec<_>>()
    };
    let titles = |g: &UiTransitionGraph, from: &str, to: &str| {
        g.shortest_path(from, to).map(|path| {
            path.steps
                .iter()
                .map(|step| step.to_title.clone())
                .collect::<Vec<_>>()
        })
    };

    // The direct edge mostly fails, so the longer way wins.
    let g = graph(
        nodes(),
        vec![
            edge("aaaa", "cccc", "Shortcut", 1, 3),
            edge("aaaa", "bbbb", "More", 4, 0),
            edge("bbbb", "cccc", "Settings", 4, 0),
        ],
    );
    assert_eq!(
        titles(&g, "home", "SETT").unwrap(),
        ["Detour", "Settings"],
        "case-insensitive titles"
    );
    assert!(g.shortest_path("home", "settings").unwrap().reliable);

    // Without another way, a flaky edge is better than nothing.
    let g = graph(nodes(), vec![edge("aaaa", "cccc", "Shortcut", 1, 3)]);
    let path = g.shortest_path("aaaa", "cccc").unwrap();
    assert!(!path.reliable);
    assert_eq!(path.steps.len(), 1);

    // An edge that never worked is no way at all.
    let g = graph(nodes(), vec![edge("aaaa", "cccc", "Shortcut", 0, 3)]);
    assert!(g.shortest_path("aaaa", "cccc").is_none());

    // Equal length: the better-proven edge wins, whatever the insertion order.
    let mut edges = vec![
        edge("aaaa", "bbbb", "Via B", 2, 0),
        edge("aaaa", "dddd", "Via D", 9, 0),
        edge("bbbb", "cccc", "Go", 5, 0),
        edge("dddd", "cccc", "Go", 5, 0),
    ];
    let forward = graph(nodes(), edges.clone());
    edges.reverse();
    let backward = graph(nodes(), edges);
    assert_eq!(
        titles(&forward, "Home", "Settings").unwrap(),
        ["Other", "Settings"]
    );
    assert_eq!(
        titles(&forward, "Home", "Settings"),
        titles(&backward, "Home", "Settings")
    );
    assert!(forward.shortest_path("Settings", "Home").is_none());
    assert!(forward.shortest_path("Home", "nowhere").is_none());
}

#[test]
fn path_queries_match_elements_launch_and_the_same_screen() {
    let mut launch = edge(LAUNCH_SCREEN, "aaaa1111", "", 3, 0);
    launch.action_kind = GraphActionKind::Launch;
    let g = graph(
        vec![
            screen("aaaa1111", "Home", vec![el("button", "", "Privacy", true)]),
            screen(
                "bbbb2222",
                "Preferences",
                vec![el("switch", "privacy_mode", "", true)],
            ),
        ],
        vec![launch, edge("aaaa1111", "bbbb2222", "Privacy", 2, 0)],
    );
    // Both screens hold "privacy"; the start is not the answer when there is another.
    let path = g.shortest_path("home", "privacy").unwrap();
    assert_eq!(path.to_screen, "bbbb2222");
    let path = g.shortest_path("launch", "bbbb").unwrap();
    assert_eq!(path.from_title, "launch");
    assert_eq!(path.steps.len(), 2);
    assert!(g.shortest_path("Home", "Home").unwrap().steps.is_empty());
}

#[test]
fn frontier_lists_untried_interactive_elements_once() {
    let g = graph(
        vec![screen(
            "aaaa",
            "Home",
            vec![
                el("heading", "", "Home", false),
                el("button", "login", "Log in", true),
                el("button", "", "Help", true),
                el("button", "", "Help", true),
                el("button", "", "Messages (4)", true),
            ],
        )],
        vec![
            edge("aaaa", "aaaa", "Log in", 0, 1),
            edge("bbbb", "aaaa", "Help", 1, 0),
        ],
    );
    let keys: Vec<String> = g
        .frontier_candidates("aaaa")
        .into_iter()
        .map(|el| el.element_key)
        .collect();
    assert_eq!(keys, ["text=help", "text=messages"]);
    assert!(g.frontier_candidates("missing").is_empty());
}

#[test]
fn diff_reports_screens_and_edges_that_changed() {
    let baseline = graph(
        vec![
            screen("aaaa", "Home", vec![]),
            screen("bbbb", "Old", vec![]),
        ],
        vec![
            edge("aaaa", "bbbb", "Old", 3, 0),
            edge("aaaa", "aaaa", "Refresh", 3, 0),
            edge("bbbb", "aaaa", "Never worked", 0, 2),
        ],
    );
    let current = graph(
        vec![
            screen("aaaa", "Home", vec![]),
            screen("cccc", "New", vec![]),
        ],
        vec![
            edge("aaaa", "aaaa", "Refresh", 1, 2),
            edge("aaaa", "cccc", "New", 1, 0),
        ],
    );
    let diff = diff_graphs(&baseline, &current);
    assert_eq!(diff.added_screens[0].title, "New");
    assert_eq!(diff.missing_screens[0].title, "Old");
    let broken: Vec<_> = diff
        .broken_edges
        .iter()
        .map(|broken| (broken.edge.label.as_str(), broken.reason))
        .collect();
    assert_eq!(
        broken,
        [
            ("Refresh", BrokenEdgeReason::Failing),
            ("Old", BrokenEdgeReason::Missing)
        ]
    );
    assert_eq!(diff.new_edges.len(), 1);
    assert!(diff_graphs(&baseline, &baseline).is_empty());
}

#[test]
fn mermaid_escapes_labels() {
    let g = graph(
        vec![
            screen("aaaa", "Say \"hi\"] --> <b>#1</b>", vec![]),
            screen("bbbb", "line\nbreak | `x`;", vec![]),
        ],
        vec![
            edge("aaaa", "bbbb", "a|\"b\"", 1, 0),
            edge("bbbb", "gone", "x", 0, 1),
        ],
    );
    let text = g.to_mermaid();
    assert_eq!(
        text,
        "flowchart LR\n  \
         s0[\"Say #quot;hi#quot;#93; --#62; #60;b#62;#35;1#60;/b#62;\"]\n  \
         s1[\"line break #124; #96;x#96;#59;\"]\n  \
         s2[\"gone\"]\n  \
         s0 -->|\"tap a#124;#quot;b#quot;\"| s1\n  \
         s1 -.->|\"tap x\"| s2\n"
    );
}

#[test]
fn agent_summary_stays_small_and_names_the_frontier() {
    let small = graph(
        vec![screen(
            "aaaabbbbcccc",
            "Home",
            vec![el("button", "", "Help", true)],
        )],
        vec![edge("aaaabbbbcccc", "ddddeeeeffff", "Log in", 2, 0)],
    );
    assert_eq!(
        small.to_agent_summary(),
        "dev.deja.app/ios: 1 screens, 1 edges, 1 untested\n\
         [aaaabbbb] Home x1 | tap Log in>ddddeeee | untested 1: Help\n"
    );

    let nodes: Vec<ScreenNode> = (0..200)
        .map(|n| {
            screen(
                &format!("{n:064x}"),
                &"A very long screen title ".repeat(5),
                (0..40)
                    .map(|i| {
                        el(
                            "button",
                            "",
                            &format!("Ünïcode {}", "x".repeat(i + 1)),
                            true,
                        )
                    })
                    .collect(),
            )
        })
        .collect();
    let summary = graph(nodes, vec![]).to_agent_summary();
    assert!(summary.chars().count() <= 1_300, "{}", summary.len());
    assert!(summary.contains("200 screens"));
    assert!(summary.trim_end().ends_with("more screens"));
}

#[test]
fn observing_counts_visits_and_averages_durations() {
    let mut g = UiTransitionGraph::new("dev.deja.app", "ios");
    let many = vec![el("button", "", "x", true); MAX_OBSERVED_ELEMENTS + 5];
    g.observe_screen(&screen("aaaa", "Home", many));
    let mut again = screen("aaaa", "Home 2", vec![]);
    again.first_seen_at = "2026-12-09T00:00:00Z".into();
    assert_eq!(g.nodes[0].elements.len(), MAX_OBSERVED_ELEMENTS);
    g.observe_screen(&again);
    assert_eq!((g.nodes.len(), g.nodes[0].visit_count), (1, 2));
    assert_eq!(g.nodes[0].first_seen_at, "2026-12-01T00:00:00Z");

    let e = edge("aaaa", "bbbb", "Go", 77, 77);
    g.observe_edge(&e, true, 100);
    g.observe_edge(&e, true, 200);
    g.observe_edge(&e, false, 600);
    let known = &g.edges[0];
    assert_eq!((known.success_count, known.failure_count), (2, 1));
    assert_eq!(known.avg_duration_ms, 300);

    let json = serde_json::to_value(&g).unwrap();
    assert_eq!(json["schemaVersion"], 1);
    assert_eq!(json["edges"][0]["actionKind"], "tap");
    assert_eq!(
        serde_json::from_value::<UiTransitionGraph>(json).unwrap(),
        g
    );
}
