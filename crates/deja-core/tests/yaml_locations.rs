//! Source-line tracking for sequence items (`parse_yaml_documents_located`).

use deja_core::{YamlCursor, parse_yaml_documents, parse_yaml_documents_located};

fn lines(cursor: YamlCursor<'_>) -> Vec<u32> {
    (0..).map_while(|i| cursor.item_line(i)).collect()
}

#[test]
fn block_items_report_one_based_lines_across_documents() {
    let docs = parse_yaml_documents_located(
        "appId: a\nonFlowStart:\n  - back\n\n  - scroll\n---\n# comment\n- back\n- tapOn:\n    id: x\n\n- 'scroll'\n",
    )
    .expect("parse");
    assert_eq!(docs.len(), 2);
    let hooks = docs[0].cursor().get("onFlowStart").expect("hooks");
    assert_eq!(lines(hooks), [3, 5]);
    assert_eq!(lines(docs[1].cursor()), [8, 9, 12]);
}

#[test]
fn crlf_input_and_flow_style_sequences_have_correct_lines() {
    let docs = parse_yaml_documents_located("- a\r\n\r\n- b\r\n- [c,\r\n   d]\r\n").expect("parse");
    let root = docs[0].cursor();
    assert_eq!(lines(root), [1, 3, 4]);
    assert_eq!(lines(root.item(2).expect("flow sequence")), [4, 5]);
}

#[test]
fn an_aliased_item_reports_its_own_line_and_its_target_block_lines() {
    let docs = parse_yaml_documents_located(
        "- &block\n  repeat:\n    commands:\n      - back\n      - scroll\n- *block\n",
    )
    .expect("parse");
    let root = docs[0].cursor();
    assert_eq!(root.item_line(1), Some(6));
    let commands = root
        .item(1)
        .and_then(|c| c.get("repeat"))
        .and_then(|c| c.get("commands"))
        .expect("alias resolves on demand");
    assert_eq!(lines(commands), [4, 5]);
}

#[test]
fn get_finds_explicit_keys_only() {
    let docs = parse_yaml_documents_located(
        "- &base\n  inherited: [1]\n- <<: *base\n  'own': [2]\n  7: [3]\n  true: [4]\n",
    )
    .expect("parse");
    let merged = docs[0].cursor().item(1).expect("item");
    assert!(
        docs[0].value.as_seq().expect("seq")[1]
            .get("inherited")
            .is_some()
    );
    assert!(
        merged.get("inherited").is_none(),
        "merged keys have no line"
    );
    assert!(merged.get("<<").is_none());
    for key in ["own", "7", "true"] {
        assert!(merged.get(key).is_some(), "{key}");
    }
    assert!(merged.get("missing").is_none());
}

#[test]
fn cursor_misses_return_none() {
    let docs = parse_yaml_documents_located("- a\n---\nk: v\n---\n").expect("parse");
    assert_eq!(docs[0].cursor().item_line(1), None);
    assert!(docs[0].cursor().item(1).is_none());
    assert!(docs[0].cursor().get("k").is_none());
    assert_eq!(docs[1].cursor().item_line(0), None);
    assert_eq!(docs[2].cursor().item_line(0), None);
}

#[test]
fn located_parsing_matches_plain_parsing_and_keeps_its_limits() {
    let mut bomb = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 1..8 {
        let refs = vec![format!("*a{}", i - 1); 10].join(", ");
        bomb.push_str(&format!("a{i}: &a{i} [{refs}]\n"));
    }
    for input in [
        "",
        "# only a comment\n",
        "---\n",
        "- 1\n- {a: [b, 'c']}\n---\n2: x\n1: y\n",
        "a: &a\n  b: *a\n",
        "a: 1\na: 2\n",
        "%YAML 1.1\n---\na: 1\n",
        "- !!timestamp 2024-01-02\n",
        "[unclosed\n",
        bomb.as_str(),
    ] {
        let plain = parse_yaml_documents(input).map_err(|e| e.to_string());
        let located = parse_yaml_documents_located(input)
            .map(|docs| docs.into_iter().map(|d| d.value).collect::<Vec<_>>())
            .map_err(|e| e.to_string());
        assert_eq!(plain, located, "{input:.60}");
    }
    assert!(parse_yaml_documents_located(&bomb).is_err());
}
