use super::patch::SelectorPattern;
use super::*;
use crate::flow_assertions::{
    asserting_flow_references, assertions_sha256, flow_assertions_sha256,
};
use crate::flow_closure::{ClosureFile, FlowClosure};
use crate::flow_references::FlowReferenceKind;

const FLOW: &str = r#"# Saves a note.
appId: com.example.notes
---
- launchApp
- tapOn: "New note" # opens the editor
- inputText: hello
- tapOn:
    id: save_button
- assertVisible: "Saved"
- tapOn: Back
- extendedWaitUntil:
    visible: "Notes"
    timeout: 5000
"#;

fn check(candidate: &str) -> Result<HealPatchAudit, HealGuardError> {
    validate_assertion_locked_patch(FLOW, candidate, &HealGuardConfig::default())
}

fn check_edit(from: &str, to: &str) -> Result<HealPatchAudit, HealGuardError> {
    let candidate = FLOW.replacen(from, to, 1);
    assert_ne!(candidate, FLOW, "{from:?} is in the flow");
    check(&candidate)
}

fn element(id: &str, label: &str, role: &str) -> CandidateElement {
    CandidateElement {
        id: id.to_string(),
        label: label.to_string(),
        role: role.to_string(),
        enabled: true,
        interactive: true,
        ..CandidateElement::default()
    }
}

fn by_text(text: &str) -> SelectorQuery {
    SelectorQuery {
        text: Some(text.to_string()),
        ..SelectorQuery::default()
    }
}

fn by_id(id: &str) -> SelectorQuery {
    SelectorQuery {
        id: Some(id.to_string()),
        ..SelectorQuery::default()
    }
}

fn replacement(id: Option<&str>, text: Option<&str>) -> ScoredCandidate {
    ScoredCandidate {
        id: id.map(str::to_string),
        text: text.map(str::to_string),
        role: None,
        score: 0.9,
        unique_id: true,
        unique_text: true,
        source: ObservationSource::Tree,
        point: None,
        spelling_of_id: Spelling::default(),
        spelling_of_text: Spelling::default(),
    }
}

#[test]
fn accepts_a_selector_only_fix() {
    let audit = check_edit("id: save_button", "id: save_note_button").unwrap();
    assert_eq!(audit.changed_step_count, 1);
    assert_eq!(audit.changed_steps[0].kind, StepChangeKind::Edited);
    assert_eq!(audit.changed_steps[0].line, Some(7));
    assert!(!audit.diff.auto_commit);
    assert_eq!(audit.diff.affected_files, ["flow.yaml"]);
    assert_eq!(
        audit.diff.contents,
        "--- a/flow.yaml\n+++ b/flow.yaml\n@@ -5,7 +5,7 @@\n - tapOn: \"New note\" # opens the editor\n - inputText: hello\n - tapOn:\n-    id: save_button\n+    id: save_note_button\n - assertVisible: \"Saved\"\n - tapOn: Back\n - extendedWaitUntil:\n"
    );
}

#[test]
fn accepts_an_added_navigation_step() {
    let audit = check_edit("- inputText", "- tapOn: Continue\n- inputText").unwrap();
    assert_eq!(audit.changed_steps[0].kind, StepChangeKind::Added);
}

#[test]
fn rejects_every_changed_assertion() {
    let cases = [
        ("- assertVisible: \"Saved\"\n", ""),
        ("assertVisible: \"Saved\"", "assertVisible: \".*\""),
        (
            "assertVisible: \"Saved\"",
            "assertVisible:\n    text: Saved\n    optional: true",
        ),
        ("assertVisible", "assertNotVisible"),
        ("timeout: 5000", "timeout: 60000"),
        ("- tapOn: Back", "- assertVisible: Extra\n- tapOn: Back"),
    ];
    for (from, to) in cases {
        let result = check_edit(from, to);
        assert!(
            matches!(result, Err(HealGuardError::AssertionMismatch { .. })),
            "{from:?} -> {to:?}: {result:?}"
        );
    }
}

#[test]
fn rejects_reordered_assertions() {
    let original = "- tapOn: A\n- assertVisible: One\n- assertVisible: Two\n";
    let candidate = "- tapOn: A\n- assertVisible: Two\n- assertVisible: One\n";
    let result = validate_assertion_locked_patch(original, candidate, &HealGuardConfig::default());
    assert!(
        matches!(result, Err(HealGuardError::AssertionMismatch { .. })),
        "{result:?}"
    );
}

#[test]
fn rejects_a_step_moved_across_an_assertion() {
    // The assertion hash alone does not see this.
    let candidate = FLOW.replace(
        "- assertVisible: \"Saved\"\n- tapOn: Back\n",
        "- tapOn: Back\n- assertVisible: \"Saved\"\n",
    );
    let path = "flow.yaml";
    assert_eq!(
        flow_assertions_sha256(path, FLOW).unwrap(),
        flow_assertions_sha256(path, &candidate).unwrap()
    );
    let result = check(&candidate);
    assert!(
        matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
        "{result:?}"
    );
}

#[test]
fn rejects_new_scripts() {
    for step in [
        "- evalScript: ${output.ok = true}\n- inputText",
        "- runScript: fake.js\n- inputText",
        "- tapOn: ${maestro.copiedText}\n- inputText",
    ] {
        let result = check_edit("- inputText", step);
        assert!(
            matches!(result, Err(HealGuardError::ScriptInjection { .. })),
            "{step}: {result:?}"
        );
    }
}

#[test]
fn rejects_header_changes_and_newly_optional_steps() {
    let result = check_edit("com.example.notes", "com.example.fake");
    assert!(
        matches!(result, Err(HealGuardError::HeaderChanged { ref key }) if key == "appId"),
        "{result:?}"
    );
    let result = check_edit("id: save_button", "id: save_button\n    optional: true");
    assert!(
        matches!(result, Err(HealGuardError::StepMadeOptional { .. })),
        "{result:?}"
    );
}

#[test]
fn enforces_the_edit_budget() {
    let steps = |n: usize| {
        let added = "- tapOn: More\n".repeat(n);
        FLOW.replace("- inputText", &format!("{added}- inputText"))
    };
    assert_eq!(check(&steps(6)).unwrap().changed_step_count, 6);
    assert_eq!(
        check(&steps(7)),
        Err(HealGuardError::TooManyChangedSteps { changed: 7, max: 6 })
    );
    assert!(matches!(
        check(&steps(3_000)),
        Err(HealGuardError::TooManyChangedSteps { .. })
    ));
}

#[test]
fn rejects_no_change_and_invalid_yaml() {
    assert_eq!(check(FLOW), Err(HealGuardError::NoChange));
    let only_comment = FLOW.replace("# opens the editor", "# opens it");
    assert_eq!(check(&only_comment), Err(HealGuardError::NoChange));
    for broken in [
        "",
        "- tapOn: [",
        "appId: x\n",
        "a: 1\n---\n- back\n---\n- back\n",
    ] {
        assert!(
            matches!(
                check(broken),
                Err(HealGuardError::InvalidFlow {
                    which: "candidate",
                    ..
                })
            ),
            "{broken:?}"
        );
    }
}

#[test]
fn ranks_renamed_labels_and_ids_first() {
    let screen = [
        element("cancel_button", "Cancel", "Button"),
        element("title_field", "Title", "TextField"),
        element("save_note_button", "Save note", "Button"),
        element("", "Settings", "Button"),
    ];
    for query in [by_id("save_button"), by_id("saveBtn"), by_text("Save")] {
        let ranked = rank_selector_candidates(&query, &screen);
        assert_eq!(
            ranked[0].id.as_deref(),
            Some("save_note_button"),
            "{query:?}"
        );
        assert!(ranked[0].score >= DEFAULT_MIN_CONFIDENCE, "{ranked:?}");
        assert!(ranked[1].score < DEFAULT_MIN_CONFIDENCE, "{ranked:?}");
        assert!(ranked[0].unique_id && ranked[0].unique_text);
    }
    let login = [
        element("", "Log in", "Button"),
        element("", "Sign up", "Button"),
    ];
    let ranked = rank_selector_candidates(&by_text("Sign in"), &login);
    assert_eq!(ranked[0].text.as_deref(), Some("Log in"), "{ranked:?}");
}

#[test]
fn unrelated_and_opposite_elements_stay_below_the_threshold() {
    let screen = [
        element("", "Settings", "Button"),
        element("", "Help", "Button"),
        element("", "Item 2", "Button"),
    ];
    for query in [by_text("Save"), by_id("checkout_button"), by_text("Item 1")] {
        for candidate in rank_selector_candidates(&query, &screen) {
            assert!(
                candidate.score < DEFAULT_MIN_CONFIDENCE,
                "{query:?}: {candidate:?}"
            );
        }
    }
    let out = [element("", "Sign out", "Button")];
    let ranked = rank_selector_candidates(&by_text("Sign in"), &out);
    assert!(ranked[0].score < DEFAULT_MIN_CONFIDENCE, "{ranked:?}");
}

#[test]
fn position_and_order_are_deterministic() {
    let at = |id: &str, y: f64| CandidateElement {
        bounds: Some(NormalizedBounds {
            x: 0.1,
            y,
            width: 0.8,
            height: 0.05,
        }),
        ..element(id, "Open", "Button")
    };
    let query = SelectorQuery {
        bounds: at("", 0.8).bounds,
        ..by_text("Open")
    };
    let mut screen = vec![at("b", 0.1), at("a", 0.1), at("c", 0.8)];
    screen[0].bounds.as_mut().unwrap().x = 0.95;
    let ids = |screen: &[CandidateElement], query: &SelectorQuery| -> Vec<String> {
        rank_selector_candidates(query, screen)
            .into_iter()
            .filter_map(|c| c.id)
            .collect()
    };
    assert_eq!(ids(&screen, &query)[0], "c");
    assert_eq!(ids(&screen, &by_text("Open")), ["a", "b", "c"]);
    screen.reverse();
    assert_eq!(ids(&screen, &by_text("Open")), ["a", "b", "c"]);
    let ranked = rank_selector_candidates(&by_text("Open"), &screen);
    assert!(ranked.iter().all(|c| c.unique_id && !c.unique_text));
}

#[test]
fn patches_only_the_failing_selector() {
    assert_eq!(step_index_at_line(FLOW, 7), Some(3));
    let patched = propose_deterministic_selector_patch(
        FLOW,
        3,
        &replacement(Some("save_note_button"), Some("Save note")),
    )
    .unwrap();
    assert_eq!(patched, FLOW.replace("save_button", "save_note_button"));

    let patched =
        propose_deterministic_selector_patch(FLOW, 1, &replacement(None, Some("Add \"note\"")))
            .unwrap();
    assert_eq!(
        patched,
        FLOW.replace("\"New note\" #", r#""Add \"note\"" #"#)
    );

    // No text to use, so the text becomes an id, and the other way around.
    let patched =
        propose_deterministic_selector_patch(FLOW, 1, &replacement(Some("add"), None)).unwrap();
    assert!(
        patched.contains("- tapOn: { id: \"add\" } # opens"),
        "{patched}"
    );
    let patched =
        propose_deterministic_selector_patch(FLOW, 3, &replacement(None, Some("Save note")))
            .unwrap();
    assert!(
        patched.contains("- tapOn:\n    text: Save note\n"),
        "{patched}"
    );
}

#[test]
fn patches_steps_in_blocks_and_flow_style() {
    let flow = "- repeat:\n    times: 2\n    commands:\n      - tapOn: {id: 'next', index: 0}\n      - scrollUntilVisible:\n          element: Finish\n- assertVisible: Done\n";
    let patched =
        propose_deterministic_selector_patch(flow, 0, &replacement(Some("go_on"), None)).unwrap();
    assert_eq!(patched, flow.replace("'next'", "'go_on'"));
    let patched =
        propose_deterministic_selector_patch(flow, 1, &replacement(None, Some("The end"))).unwrap();
    assert_eq!(patched, flow.replace("Finish", "The end"));
}

#[test]
fn text_from_pixels_becomes_a_point_and_never_a_selector() {
    let seen = ScoredCandidate {
        source: ObservationSource::Pixels,
        point: Some("50%,25%".to_string()),
        ..replacement(None, Some("Save note"))
    };
    let patch =
        |index, new: &ScoredCandidate| propose_deterministic_selector_patch(FLOW, index, new);
    let patched = patch(3, &seen).unwrap();
    assert!(
        patched.contains("- tapOn:\n    point: \"50%,25%\"\n"),
        "{patched}"
    );
    assert!(!patched.contains("Save note"), "{patched}");
    let patched = patch(1, &seen).unwrap();
    assert!(
        patched.contains("- tapOn: { point: \"50%,25%\" } # opens"),
        "{patched}"
    );

    let ambiguous = ScoredCandidate {
        unique_text: false,
        ..seen.clone()
    };
    let nowhere = ScoredCandidate {
        point: None,
        ..seen.clone()
    };
    for new in [ambiguous, nowhere] {
        assert!(matches!(
            patch(3, &new),
            Err(HealGuardError::UnsupportedStep { .. })
        ));
    }
    for step in [
        "tapOn: {id: a, text: b}",
        "tapOn: {text: b, index: 1}",
        "copyTextFrom: b",
        "scrollUntilVisible: {element: b}",
    ] {
        let flow = format!("- {step}\n- assertVisible: Done\n");
        let result = propose_deterministic_selector_patch(&flow, 0, &seen);
        assert!(
            matches!(result, Err(HealGuardError::UnsupportedStep { .. })),
            "{step}"
        );
    }
}

#[test]
fn refuses_steps_that_it_must_not_patch() {
    let new = replacement(Some("new"), Some("New"));
    let patch =
        |index, new: &ScoredCandidate| propose_deterministic_selector_patch(FLOW, index, new);
    // The assertion, the text input, and a step that does not exist.
    for index in [2, 4] {
        assert!(
            matches!(
                patch(index, &new),
                Err(HealGuardError::UnsupportedStep { .. })
            ),
            "{index}"
        );
    }
    assert_eq!(
        patch(99, &new),
        Err(HealGuardError::StepNotFound { index: 99 })
    );

    let weak = ScoredCandidate {
        score: 0.54,
        ..new.clone()
    };
    assert!(matches!(
        patch(3, &weak),
        Err(HealGuardError::LowConfidence { .. })
    ));
    let ambiguous = ScoredCandidate {
        unique_id: false,
        unique_text: false,
        ..new
    };
    assert!(matches!(
        patch(3, &ambiguous),
        Err(HealGuardError::UnsupportedStep { .. })
    ));
    let script = replacement(Some("${output.x}"), None);
    assert!(matches!(
        patch(3, &script),
        Err(HealGuardError::UnsupportedStep { .. })
    ));
}

/// A closure whose first file is the main flow.
fn closure(files: &[(&str, &str)]) -> FlowClosure {
    FlowClosure {
        main: files[0].0.to_string(),
        files: files
            .iter()
            .map(|(path, yaml)| ClosureFile {
                path: (*path).to_string(),
                sha256: String::new(),
                bytes: yaml.as_bytes().to_vec(),
                kind: FlowReferenceKind::Flow,
                source: (*path).to_string(),
            })
            .collect(),
        sha256: String::new(),
        legacy: None,
    }
}

#[test]
fn rejects_a_step_moved_across_a_flow_that_asserts() {
    let calls = [
        "runFlow: sub/check.yaml",
        "runFlow:\n    file: sub/check.yaml",
        "retry:\n    maxRetries: 2\n    file: sub/check.yaml",
        // Asserts only in the flow that it runs.
        "runFlow: sub/outer.yaml",
    ];
    for call in calls {
        let original = format!("- launchApp\n- tapOn: Save\n- {call}\n- tapOn: Back\n");
        let candidate = format!("- launchApp\n- {call}\n- tapOn: Save\n- tapOn: Back\n");
        let with_main = |main: &str| {
            closure(&[
                ("main.yaml", main),
                ("sub/check.yaml", "- assertVisible: Saved\n"),
                ("sub/outer.yaml", "- runFlow: ../sub/check.yaml\n"),
                ("sub/plain.yaml", "- tapOn: Menu\n"),
            ])
        };
        // Neither hash sees the move.
        assert_eq!(
            assertions_sha256(&with_main(&original)).unwrap(),
            assertions_sha256(&with_main(&candidate)).unwrap()
        );
        let known = asserting_flow_references(&with_main(&original), "main.yaml").unwrap();
        assert_eq!(known.len(), 1, "{call}");
        for asserting_files in [Some(known), None] {
            let cfg = HealGuardConfig {
                asserting_files,
                ..HealGuardConfig::default()
            };
            let result = validate_assertion_locked_patch(&original, &candidate, &cfg);
            assert!(
                matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
                "{call}: {result:?}"
            );
        }
    }
}

#[test]
fn rejects_a_moved_step_however_it_is_written() {
    let moves = [
        ("stopApp", "stopApp: c.d"),
        ("launchApp", "launchApp: {permissions: {all: allow}}"),
        ("tapOn: {point: '5%,10%'}", "tapOn: {point: '05.0%,10.0%'}"),
        (
            "scrollUntilVisible: {element: X}",
            "scrollUntilVisible: {element: X, visibilityPercentage: 101}",
        ),
        ("tapOn: Save", "tapOn: {text: Save}"),
        ("tapOn: Save", "tapOn: {text: ^Save$, optional: true}"),
        ("inputText: Foo", "inputText: {text: Foo}"),
        // Not the same step, but no selector repair needs this either.
        ("launchApp", "launchApp: {clearState: true}"),
    ];
    for (one, other) in moves {
        for (before, after) in [(one, other), (other, one)] {
            for call in ["runFlow: check.yaml", "assertVisible: Saved"] {
                let original = format!("appId: c.d\n---\n- {before}\n- {call}\n- back\n");
                let candidate = format!("appId: c.d\n---\n- {call}\n- {after}\n- back\n");
                let with_main = |main| {
                    closure(&[
                        ("main.yaml", main),
                        ("check.yaml", "- assertVisible: Saved\n"),
                    ])
                };
                assert_eq!(
                    assertions_sha256(&with_main(&original)).unwrap(),
                    assertions_sha256(&with_main(&candidate)).unwrap()
                );
                let cfg = HealGuardConfig {
                    asserting_files: Some(
                        asserting_flow_references(&with_main(&original), "main.yaml").unwrap(),
                    ),
                    ..HealGuardConfig::default()
                };
                // Both directions across the call.
                for (from, to) in [(&original, &candidate), (&candidate, &original)] {
                    let result = validate_assertion_locked_patch(from, to, &cfg);
                    assert!(
                        matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
                        "{before} -> {after}: {result:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn rejects_steps_that_trade_places_across_an_assertion() {
    let check = |first: &str, second: &str, new_first: &str, new_second: &str| {
        let flow = |one: &str, two: &str| format!("- {one}\n- assertVisible: Ready\n- {two}\n");
        validate_assertion_locked_patch(
            &flow(first, second),
            &flow(new_first, new_second),
            &HealGuardConfig::default(),
        )
    };
    let trades = [
        ["tapOn: Save", "tapOn: Back", "tapOn: Back", "tapOn: Save"],
        // The same, but written differently too.
        [
            "tapOn: Save",
            "tapOn: Back",
            "tapOn: {text: Back}",
            "tapOn: {text: Save}",
        ],
        [
            "tapOn: {text: Save, index: 1}",
            "tapOn: Back",
            "tapOn: {text: Back, label: x, timeout: 9, delay: 1}",
            "tapOn: {optional: false, index: 1, text: Save}",
        ],
        [
            "doubleTapOn: A",
            "doubleTapOn: 5",
            "doubleTapOn: {text: '5'}",
            "doubleTapOn: {text: A}",
        ],
        [
            "longPressOn: A",
            "longPressOn: B",
            "longPressOn: {text: B}",
            "longPressOn: {text: A}",
        ],
        [
            "inputText: A",
            "inputText: B",
            "inputText: {text: B}",
            "inputText: {text: A}",
        ],
        [
            "openLink: 'a:b'",
            "openLink: 'a:c'",
            "openLink: {link: 'a:c'}",
            "openLink: {link: 'a:b'}",
        ],
        [
            "launchApp",
            "launchApp: a.b",
            "launchApp: {appId: a.b}",
            "launchApp: {}",
        ],
        [
            "stopApp: a.b",
            "stopApp: c.d",
            "stopApp: {appId: c.d}",
            "stopApp: {appId: a.b}",
        ],
        [
            "clearState: a.b",
            "clearState: c.d",
            "clearState: {appId: c.d}",
            "clearState: {appId: a.b}",
        ],
        [
            "eraseText: 3",
            "eraseText: 4",
            "eraseText: {charactersToErase: 4}",
            "eraseText: {charactersToErase: 3}",
        ],
    ];
    // Selectors inside selectors, in both directions.
    let nested = [
        ("tapOn: {id: a, KEY: First}", "tapOn: {id: a, KEY: Second}"),
        (
            "tapOn: {id: a, childOf: {id: b, KEY: First}}",
            "tapOn: {id: a, childOf: {id: b, KEY: Second}}",
        ),
        (
            "scrollUntilVisible: {element: {id: a, KEY: First}}",
            "scrollUntilVisible: {element: {id: a, KEY: Second}}",
        ),
    ];
    let long = |step: &str| {
        step.replace("First", "{text: First}")
            .replace("Second", "{text: Second}")
    };
    let mut nested: Vec<[String; 4]> = [
        "above",
        "below",
        "leftOf",
        "rightOf",
        "childOf",
        "containsChild",
    ]
    .iter()
    .flat_map(|key| nested.map(|(a, b)| (a.replace("KEY", key), b.replace("KEY", key))))
    .chain(
        [
            (
                "tapOn: {id: a, containsDescendants: [First, Other]}",
                "tapOn: {id: a, containsDescendants: [Second, Other]}",
            ),
            (
                "scrollUntilVisible: {element: First}",
                "scrollUntilVisible: {element: Second}",
            ),
            (
                "swipe: {direction: UP, from: First}",
                "swipe: {direction: UP, from: Second}",
            ),
        ]
        .map(|(a, b)| (a.to_string(), b.to_string())),
    )
    .flat_map(|(a, b)| {
        [
            [a.clone(), b.clone(), long(&b), long(&a)],
            [long(&a), long(&b), b, a],
        ]
    })
    .collect();
    // For this command, the timeout is all there is to trade.
    for [first, second] in [["500", "9000"], ["'500'", "'9000'"]] {
        nested.push(
            ["500", "9000", second, first]
                .map(|ms| format!("waitForAnimationToEnd: {{timeout: {ms}}}")),
        );
    }
    let trades = trades
        .map(|trade| trade.map(str::to_string))
        .into_iter()
        .chain(nested);
    for [first, second, new_first, new_second] in trades {
        let result = check(&first, &second, &new_first, &new_second);
        assert!(
            matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
            "{first} / {second}: {result:?}"
        );
    }
    // The same steps, written differently.
    for [first, second, new_first, new_second] in [
        [
            "tapOn: {id: a, containsDescendants: [One, Two]}",
            "tapOn: {id: a, containsDescendants: [One, Three]}",
            "tapOn: {id: a, containsDescendants: [Three, {text: One}]}",
            "tapOn: {id: a, containsDescendants: [{text: Two}, One]}",
        ],
        [
            "waitForAnimationToEnd: {timeout: 500}",
            "waitForAnimationToEnd: {timeout: '09000'}",
            "waitForAnimationToEnd: {timeout: 9000}",
            "waitForAnimationToEnd: {timeout: ' 0500'}",
        ],
    ] {
        let result = check(first, second, new_first, new_second);
        assert!(
            matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
            "{first} / {second}: {result:?}"
        );
    }
    // Only the exact comparison sees this one: the action is the same without the timeouts.
    let result = check(
        "tapOn: {text: Save, timeout: 1}",
        "tapOn: {text: Save, timeout: 9}",
        "tapOn: {text: Save, timeout: 9}",
        "tapOn: {text: Save, timeout: 1}",
    );
    assert!(
        matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
        "{result:?}"
    );
    let edited = check(
        "tapOn: Save",
        "tapOn: Back",
        "tapOn: {text: Save note}",
        "tapOn: {text: Go back}",
    );
    assert!(edited.is_ok(), "{edited:?}");
}

#[test]
fn accepts_repairs_that_stay_in_their_segments() {
    let flow = "- launchApp\n- tapOn: Old\n- tapOn: Extra\n- runFlow: check.yaml\n- tapOn: Last\n- assertVisible: Done\n";
    for edits in [
        &[("Old", "New")][..],
        &[("Old", "{id: new}"), ("Last", "{text: Final, index: 1}")],
        &[("- tapOn: Old", "- scroll\n- tapOn: Old")],
        &[("- tapOn: Extra\n", "")],
        &[
            ("Old", "New"),
            ("- tapOn: Last", "- tapOn: Menu\n- tapOn: Last"),
        ],
    ] {
        let candidate = edits.iter().fold(flow.to_string(), |yaml, (from, to)| {
            assert!(yaml.contains(from), "{from}");
            yaml.replacen(from, to, 1)
        });
        let result = validate_assertion_locked_patch(flow, &candidate, &HealGuardConfig::default());
        assert!(result.is_ok(), "{edits:?}: {result:?}");
    }
}

#[test]
fn a_step_may_move_across_a_flow_without_assertions() {
    let original = "- tapOn: Save\n- runFlow: plain.yaml\n- assertVisible: Saved\n";
    let candidate = "- runFlow: plain.yaml\n- tapOn: Save\n- assertVisible: Saved\n";
    let files = [("main.yaml", original), ("plain.yaml", "- tapOn: Menu\n")];
    let known = asserting_flow_references(&closure(&files), "main.yaml").unwrap();
    assert!(known.is_empty());
    let cfg = HealGuardConfig {
        asserting_files: Some(known),
        ..HealGuardConfig::default()
    };
    assert!(validate_assertion_locked_patch(original, candidate, &cfg).is_ok());
    // A file that is not there could assert anything.
    let missing = asserting_flow_references(&closure(&files[..1]), "main.yaml").unwrap();
    assert!(missing.contains("plain.yaml"));
}

#[test]
fn a_replacement_text_is_matched_literally() {
    let screen = [
        element("", "Room (new)", "Button"),
        element("", "Room new", "Button"),
    ];
    let ranked = rank_selector_candidates(&by_text("Room (now)"), &screen);
    let replacement = ranked
        .iter()
        .find(|c| c.text.as_deref() == Some("Room (new)"))
        .unwrap();
    assert!(replacement.unique_text, "{ranked:?}");
    let flow = "- tapOn: Room (now)\n- assertVisible: Done\n";
    let patched = propose_deterministic_selector_patch(flow, 0, replacement).unwrap();
    // As a pattern, `Room (new)` would also find `Room new`.
    let (_, query) = selector_of_step(&patched, 0).unwrap();
    let text = query.unwrap().text.unwrap();
    assert_eq!(text, r"Room \(new\)");
    let pattern = SelectorPattern::new(&text);
    assert!(pattern.matches("Room (new)") && !pattern.matches("Room new"));
    assert!(SelectorPattern::new("Room (new)").matches("Room new"));

    // The step already names this text, only unescaped.
    assert_eq!(
        propose_deterministic_selector_patch("- tapOn: Room (new)\n", 0, replacement),
        Err(HealGuardError::NoChange)
    );
}

#[test]
fn an_element_named_like_the_escaped_text_is_no_obstacle() {
    let screen = [
        element("", "Room (new)", "Button"),
        element("", r"Room \(new\)", "Button"),
    ];
    let flow = "- tapOn: Room (now)\n- assertVisible: Done\n";
    let ranked = rank_selector_candidates(&by_text("Room (now)"), &screen);
    assert_eq!(ranked.len(), 2);
    for replacement in &ranked {
        assert!(replacement.unique_text, "{ranked:?}");
        let patched = propose_deterministic_selector_patch(flow, 0, replacement).unwrap();
        let (_, query) = selector_of_step(&patched, 0).unwrap();
        let text = query.unwrap().text.unwrap();
        let pattern = SelectorPattern::new(&text);
        let found: Vec<&str> = screen
            .iter()
            .map(|element| element.label.as_str())
            .filter(|label| pattern.matches(label))
            .collect();
        assert_eq!(found, [replacement.text.as_deref().unwrap()], "{text}");
    }

    // Two elements with the same text stay ambiguous.
    let twins = [screen[0].clone(), screen[0].clone()];
    let ranked = rank_selector_candidates(&by_text("Room (now)"), &twins);
    assert!(ranked.iter().all(|c| !c.unique_text), "{ranked:?}");
}

#[test]
fn an_id_is_unique_only_if_its_pattern_is() {
    let id = "com.example:id/save";
    let unique = |other: &str| {
        let screen = [element(id, "Save", "Button"), element(other, "", "Button")];
        let ranked = rank_selector_candidates(&by_id("save"), &screen);
        let found = ranked.iter().find(|c| c.id.as_deref() == Some(id));
        found.unwrap().unique_id
    };
    assert!(unique("com.example:id/cancel"));
    assert!(!unique("com_example:id/save"));

    let flow = "- tapOn:\n    id: old\n";
    let patched_id = |id| {
        let new = replacement(Some(id), None);
        let patched = propose_deterministic_selector_patch(flow, 0, &new).unwrap();
        selector_of_step(&patched, 0)
            .unwrap()
            .1
            .unwrap()
            .id
            .unwrap()
    };
    assert_eq!(patched_id(id), id);
    assert_eq!(patched_id("row[1]"), r"row\[1\]");
}

#[test]
fn a_pattern_that_still_matches_holds() {
    let flow = "- tapOn:\n    id: 'row_.*'\n    text: Old\n";
    let new = replacement(Some("row_7"), Some("New"));
    assert_eq!(
        propose_deterministic_selector_patch(flow, 0, &new).unwrap(),
        flow.replace("Old", "New")
    );
}

/// The executor counts the steps that ran, and `onFlowFailure` steps only run after the failure to repair.
#[test]
fn on_flow_failure_steps_do_not_shift_the_others() {
    let yaml =
        "appId: a\nonFlowFailure:\n  - tapOn: F\nonFlowComplete:\n  - tapOn: C\n---\n- tapOn: B\n";
    let step = |index| super::selector_of_step(yaml, index).and_then(|(_, query)| query?.text);
    assert_eq!(step(0).as_deref(), Some("B"));
    assert_eq!(step(1).as_deref(), Some("C"));
    assert_eq!(step(2).as_deref(), Some("F"));
    assert_eq!(super::step_index_at_line(yaml, 3), Some(2));
}
