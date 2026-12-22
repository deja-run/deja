//! Failure diagnostics: step source lines, `FailedStepReport`, and target-aware visible context.

use deja_core::{create_redactor, provider_key_redactor};
use deja_flow::{
    FailedStepContext, FailedStepReport, Selector, StepFailureKind, StepLines, StepSource, UiNode,
    VisibleContext, build_visible_context, build_visible_context_for_target, parse_flow,
};

// ---------------------------------------------------------------- source lines

fn top(lines: &[StepLines]) -> Vec<Option<u32>> {
    lines.iter().map(|l| l.line).collect()
}

#[test]
fn one_and_two_document_flows_have_step_lines() {
    let one = parse_flow("# c\n- back\n\n- tapOn: Go\n").expect("one");
    assert_eq!(top(&one.lines.steps), [Some(2), Some(4)]);

    let two = parse_flow(
        "appId: a\nonFlowStart:\n  - back\nonFlowComplete:\n  - scroll\n  - back\n---\n- launchApp\n- tapOn:\n    id: x\n- back\n",
    )
    .expect("two");
    assert_eq!(top(&two.lines.on_flow_start), [Some(3)]);
    assert_eq!(top(&two.lines.on_flow_complete), [Some(5), Some(6)]);
    assert_eq!(top(&two.lines.steps), [Some(8), Some(9), Some(11)]);

    let empty = parse_flow("appId: a\n---\n").expect("empty");
    assert!(empty.lines.steps.is_empty());
    assert_eq!(parse_flow("").expect("none").lines, Default::default());
}

#[test]
fn crlf_flows_have_the_same_lines() {
    let unix = "appId: a\n---\n- back\n- repeat:\n    times: 1\n    commands:\n      - scroll\n";
    let dos = unix.replace('\n', "\r\n");
    assert_eq!(
        parse_flow(unix).expect("unix").lines,
        parse_flow(&dos).expect("dos").lines
    );
}

#[test]
fn inline_blocks_nest_their_lines() {
    let flow = parse_flow(
        "- runFlow:\n    commands:\n      - retry:\n          maxRetries: 1\n          commands:\n            - repeat:\n                times: 1\n                commands:\n                  - back\n                  - scroll\n- runFlow: other.yaml\n",
    )
    .expect("parse");
    let run = &flow.lines.steps[0];
    let retry = &run.children[0];
    let repeat = &retry.children[0];
    assert_eq!(
        (run.line, retry.line, repeat.line),
        (Some(1), Some(3), Some(6))
    );
    assert_eq!(top(&repeat.children), [Some(9), Some(10)]);
    assert_eq!(flow.lines.steps[1].line, Some(11));
    assert!(flow.lines.steps[1].children.is_empty());
}

#[test]
fn aliased_and_merged_blocks_keep_the_table_parallel() {
    let flow = parse_flow(
        "- runFlow: &shared\n    commands:\n      - back\n- runFlow: *shared\n- runFlow:\n    <<: *shared\n    label: merged\n",
    )
    .expect("parse");
    let lines = &flow.lines.steps;
    assert_eq!(top(lines), [Some(1), Some(4), Some(5)]);
    assert_eq!(top(&lines[0].children), [Some(3)]);
    assert_eq!(top(&lines[1].children), [Some(3)]);
    assert_eq!(
        top(&lines[2].children),
        [None],
        "merged commands have no line"
    );
}

#[test]
fn lines_are_never_serialized() {
    let a = parse_flow("- back\n- tapOn: Go\n").expect("a");
    let b = parse_flow("# moved\n\n- back\n\n- tapOn: Go\n").expect("b");
    assert_ne!(a.lines, b.lines);
    let json = serde_json::to_string(&a).expect("json");
    assert_eq!(json, serde_json::to_string(&b).expect("json"));
    assert!(!json.contains("lines"));
}

// ---------------------------------------------------------------- reports

fn failed(source: Option<StepSource>) -> FailedStepContext {
    FailedStepContext {
        step_index: 4,
        command: "inputText".to_string(),
        label: "secret label".to_string(),
        kind: StepFailureKind::NoKeyboardFocus,
        message: "secret message".to_string(),
        failed_app_id: None,
        visible_context: None,
        crash_signal: None,
        source,
    }
}

#[test]
fn report_has_only_the_documented_fields() {
    let full = failed(Some(StepSource {
        flow_file: Some("flows/a.yaml".to_string()),
        flow_line: Some(12),
    }))
    .to_report();
    let json = serde_json::to_value(&full).expect("json");
    assert_eq!(
        json,
        serde_json::json!({
            "stepIndex": 4,
            "command": "inputText",
            "kind": "no_keyboard_focus",
            "flowFile": "flows/a.yaml",
            "flowLine": 12
        })
    );
    let back: FailedStepReport = serde_json::from_value(json).expect("round trip");
    assert_eq!(back, full);
    assert_eq!(
        serde_json::to_value(failed(None).to_report()).expect("json"),
        serde_json::json!({ "stepIndex": 4, "command": "inputText", "kind": "no_keyboard_focus" })
    );
}

#[test]
fn context_without_a_source_keeps_its_old_json() {
    let json = serde_json::to_value(failed(None)).expect("json");
    assert!(json.get("source").is_none());
    let back: FailedStepContext = serde_json::from_value(json).expect("old JSON still parses");
    assert_eq!(back.source, None);
}

// ---------------------------------------------------------------- visible context

fn node(index: usize, ty: &str, id: &str, label: &str) -> UiNode {
    UiNode {
        index,
        element_type: ty.to_string(),
        identifier: id.to_string(),
        label: label.to_string(),
        is_on_screen: true,
        ..UiNode::default()
    }
}

fn by_id(id: &str) -> Selector {
    Selector {
        id: Some(id.to_string()),
        ..Selector::default()
    }
}

fn by_text(text: &str) -> Selector {
    Selector {
        text: Some(text.to_string()),
        ..Selector::default()
    }
}

fn context(nodes: &[UiNode], selector: &Selector) -> VisibleContext {
    build_visible_context_for_target(nodes, selector, None, None, VisibleContext::DEFAULT_LIMIT)
}

/// A heading, 55 feed rows, and a four-item tab bar at the very end.
fn feed_screen() -> Vec<UiNode> {
    let mut nodes = vec![node(0, "StaticText", "", "Your feed")];
    nodes.extend((1..=55).map(|i| node(i, "Button", &format!("post.{i}"), &format!("Post {i}"))));
    for (i, name) in ["home", "search", "inbox", "profile"].iter().enumerate() {
        nodes.push(node(56 + i, "Button", &format!("tab.{name}"), ""));
    }
    nodes
}

#[test]
fn tab_bar_ids_rank_first_on_a_sixty_node_screen() {
    let nodes = feed_screen();
    assert_eq!(nodes.len(), 60);
    let plain = build_visible_context(&nodes, None, None, VisibleContext::DEFAULT_LIMIT);
    assert!(!plain.items().iter().any(|i| i.starts_with("tab.")));

    for pattern in ["tab.feed", r"^tab\.feed$", r"tab\..*", r"TAB\.feed"] {
        let ctx = context(&nodes, &by_id(pattern));
        assert_eq!(
            ctx.items()[..5],
            [
                "tab.home",
                "tab.search",
                "tab.inbox",
                "tab.profile",
                "Your feed"
            ],
            "{pattern}"
        );
        assert_eq!(ctx.items().len(), VisibleContext::DEFAULT_LIMIT);
        assert!(ctx.is_truncated());
    }
}

#[test]
fn exact_beats_namespace_beats_tokens_beats_nothing() {
    let nodes = [
        node(0, "Button", "unrelated", ""),
        node(1, "StaticText", "", "The feed"),
        node(2, "StaticText", "tab.home", ""),
        node(3, "Button", "tab.inbox", ""),
        node(4, "StaticText", "TAB.FEED", ""),
    ];
    assert_eq!(
        context(&nodes, &by_id(r"^tab\.feed$")).items(),
        ["TAB.FEED", "tab.inbox", "tab.home", "The feed", "unrelated"]
    );
}

#[test]
fn tokens_split_camel_case_and_ignore_regex_classes() {
    let nodes = [
        node(0, "StaticText", "", "Welcome"),
        node(1, "StaticText", "", "Checkout"),
        node(2, "StaticText", "submitOrderURL", ""),
    ];
    assert_eq!(
        context(&nodes, &by_id(r"\bcheckout_submit\d+")).items()[..2],
        ["Checkout", "submitOrderURL"]
    );
    assert_eq!(
        context(&nodes, &by_text("(order|url) now")).items()[0],
        "submitOrderURL"
    );
}

#[test]
fn a_selector_that_says_nothing_keeps_document_order() {
    let nodes = [
        node(0, "StaticText", "", "Heading"),
        node(1, "Button", "go", ""),
        node(2, "StaticText", "", "   "),
    ];
    for selector in [
        Selector::default(),
        by_text(""),
        by_text(".*"),
        by_id("^$"),
        by_id("nothing_similar"),
    ] {
        assert_eq!(
            context(&nodes, &selector),
            build_visible_context(&nodes, None, None, VisibleContext::DEFAULT_LIMIT),
            "{selector:?}"
        );
    }
}

#[test]
fn ranked_items_leave_room_for_the_heading_and_a_late_error() {
    let mut nodes = vec![node(0, "StaticText", "", "Pick a row")];
    nodes.extend((1..=40).map(|i| node(i, "Cell", &format!("row.{i}"), "")));
    // Same namespace fills only 20 slots, so document order still gets the other 10.
    let ctx = context(&nodes, &by_id(r"row\.missing"));
    assert_eq!(ctx.items()[0], "row.1");
    assert_eq!(ctx.items()[19], "row.20");
    assert_eq!(ctx.items()[20], "Pick a row");
    assert_eq!(ctx.items()[21], "row.21");

    let short = [
        node(0, "StaticText", "", "Inbox"),
        node(1, "Button", "tab.home", ""),
        node(2, "Button", "tab.profile", ""),
        node(3, "StaticText", "", "Could not load messages"),
    ];
    assert_eq!(
        context(&short, &by_id(r"tab\.settings")).items(),
        [
            "tab.home",
            "tab.profile",
            "Inbox",
            "Could not load messages"
        ]
    );
}

#[test]
fn keyboard_subtrees_are_left_out_even_when_they_match() {
    for keyboard_type in [
        "Keyboard",
        "keyboard",
        "XCUIElementTypeKeyboard",
        "a.b.Keyboard",
    ] {
        let mut nodes = vec![
            node(0, "StaticText", "", "Sign in"),
            node(1, keyboard_type, "kb", ""),
        ];
        for i in 2..42 {
            let mut key = node(i, "Key", &format!("key.{i}"), "send");
            key.parent_index = Some(if i % 2 == 0 { 1 } else { i - 1 });
            nodes.push(key);
        }
        nodes.push(node(50, "StaticText", "", "Wrong password"));
        for selector in [by_text("send"), by_id(r"key\.9"), Selector::default()] {
            assert_eq!(
                context(&nodes, &selector).items(),
                ["Sign in", "Wrong password"],
                "{keyboard_type} {selector:?}"
            );
        }
    }
    // Only real keyboards: a similarly named app element stays.
    let nodes = [node(0, "KeyboardSettingsRow", "kb.row", "")];
    assert_eq!(context(&nodes, &Selector::default()).items(), ["kb.row"]);
}

#[test]
fn off_screen_and_system_nodes_are_left_out() {
    let mut hidden = node(0, "Button", "tab.hidden", "");
    hidden.is_on_screen = false;
    let mut clock = node(2, "StaticText", "tab.clock", "");
    clock.parent_index = Some(1);
    let nodes = [
        hidden,
        node(1, "StatusBar", "", ""),
        clock,
        node(3, "Button", "tab.home", ""),
    ];
    assert_eq!(context(&nodes, &by_id("tab.feed")).items(), ["tab.home"]);
}

#[test]
fn ranked_items_are_redacted_before_deduplication() {
    let redactor = create_redactor("/tmp/ws", None, &["hunter2  pw".to_string()]);
    let provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());
    let nodes = [
        node(0, "StaticText", "", "Hello"),
        node(1, "TextField", "login.field", "hunter2  pw"),
        node(2, "TextField", "login.other", "hunter2  pw"),
    ];
    let ctx = build_visible_context_for_target(
        &nodes,
        &by_id("login.password"),
        Some(&redactor),
        Some(&provider),
        VisibleContext::DEFAULT_LIMIT,
    );
    assert!(!ctx.format_summary().contains("hunter2"));
    assert_eq!(
        ctx.items(),
        [
            "<redacted-fixture-value>",
            "login.field",
            "login.other",
            "Hello"
        ]
    );
}
