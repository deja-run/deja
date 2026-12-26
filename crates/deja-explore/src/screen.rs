//! Turns a captured UI hierarchy into what the matcher and the fix packet need.

use deja_core::{CandidateElement, NormalizedBounds};
use deja_flow::{UiHierarchy, UiNode};

const MAX_LANDMARKS: usize = 12;
const MAX_LANDMARK_CHARS: usize = 60;

fn type_leaf(element_type: &str) -> &str {
    let leaf = element_type.rsplit('.').next().unwrap_or(element_type);
    leaf.strip_prefix("XCUIElementType").unwrap_or(leaf)
}

fn is_text_input(leaf: &str) -> bool {
    let leaf = leaf.to_ascii_lowercase();
    ["textfield", "searchfield", "edittext", "textarea", "input"]
        .iter()
        .any(|name| leaf.contains(name))
        || leaf == "textview"
}

fn is_interactive(leaf: &str) -> bool {
    const TYPES: &[&str] = &[
        "button", "link", "switch", "toggle", "checkbox", "slider", "menuitem", "tab", "cell",
    ];
    let lower = leaf.to_ascii_lowercase();
    TYPES.iter().any(|name| lower.ends_with(name)) || is_text_input(leaf)
}

fn texts(node: &UiNode) -> (String, String) {
    let first = |texts: [&str; 2]| {
        let text = texts.into_iter().find(|text| !text.trim().is_empty());
        text.unwrap_or("").to_string()
    };
    let label = first([&node.label, &node.title]);
    // What was typed into a field is not its name, and can be private.
    let value = if is_text_input(type_leaf(&node.element_type)) {
        ""
    } else {
        node.value.as_deref().unwrap_or("")
    };
    let text = first([node.placeholder_value.as_deref().unwrap_or(""), value]);
    let text = if text == label { String::new() } else { text };
    (label, text)
}

/// The elements a step could select on this screen.
#[must_use]
pub fn candidate_elements(hierarchy: &UiHierarchy) -> Vec<CandidateElement> {
    let viewport = hierarchy.viewport.filter(|size| size.is_positive());
    hierarchy
        .nodes
        .iter()
        .filter(|node| node.is_on_screen)
        .map(|node| {
            let (label, text) = texts(node);
            let role = type_leaf(&node.element_type);
            CandidateElement {
                id: node.identifier.clone(),
                label,
                text,
                role: role.to_string(),
                bounds: viewport.map(|size| NormalizedBounds {
                    x: node.frame.x / size.width,
                    y: node.frame.y / size.height,
                    width: node.frame.width / size.width,
                    height: node.frame.height / size.height,
                }),
                enabled: node.enabled,
                interactive: node.hittable && is_interactive(role),
                source: node.observation_source,
                point: None,
            }
        })
        .filter(|element| {
            [&element.id, &element.label, &element.text]
                .iter()
                .any(|name| !name.trim().is_empty())
        })
        .collect()
}

/// Strings that tell which screen this is: titles first, then ids, then other short texts.
#[must_use]
pub fn landmarks(hierarchy: &UiHierarchy) -> Vec<String> {
    let mut ranked: Vec<(u8, String)> = Vec::new();
    for node in hierarchy.nodes.iter().filter(|node| node.is_on_screen) {
        let leaf = type_leaf(&node.element_type).to_ascii_lowercase();
        let is_title = leaf.contains("navigationbar") || leaf.contains("heading");
        let (label, text) = texts(node);
        ranked.push((if is_title { 0 } else { 1 }, node.identifier.clone()));
        ranked.push((if is_title { 0 } else { 2 }, label));
        ranked.push((3, text));
    }
    // Stable, so the order on the screen decides between equals.
    ranked.sort_by_key(|(rank, _)| *rank);
    let mut found: Vec<String> = Vec::new();
    for (_, text) in ranked {
        let text = text.trim();
        if !text.is_empty()
            && text.chars().count() <= MAX_LANDMARK_CHARS
            && !found.iter().any(|known| known == text)
        {
            found.push(text.to_string());
        }
    }
    found.truncate(MAX_LANDMARKS);
    found
}
