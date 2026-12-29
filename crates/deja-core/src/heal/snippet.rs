//! `maestro/v1` snippets for an element of a trace: what to paste into a flow to use that element.

use std::collections::HashMap;

use serde::Serialize;

use super::patch::{MAX_SELECTOR_BYTES, Spelling, quote_double, quote_plain, selector_for};
use crate::trace::{TraceHierarchy, TraceNode};

/// What redaction leaves behind. A selector with it matches nothing in the app.
const REDACTION_MARKS: &[&str] = &["<redacted", "[REDACTED]", "<workspace>", "<home>"];

/// How to select one element of a [`TraceHierarchy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeSnippet {
    /// Position in [`TraceHierarchy::nodes`].
    pub node: usize,
    /// `id` or `text`.
    pub key: &'static str,
    /// The value of `key` as a YAML scalar, quoted where necessary. It matches only the exact value.
    pub selector: String,
    /// How many recorded elements the selector finds, this one included. With more than one, a flow
    /// also needs an `index`, or another selector.
    pub matches: usize,
    /// For a text input: what to type, as a YAML scalar.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
}

impl NodeSnippet {
    #[must_use]
    pub const fn is_unique(&self) -> bool {
        self.matches == 1
    }

    /// A step that uses the element, for example with `tapOn` or `assertVisible`.
    #[must_use]
    pub fn step(&self, command: &str) -> String {
        format!("- {command}:\n    {}: {}\n", self.key, self.selector)
    }

    /// Steps that focus the element and type into it. `None` if it is no text input.
    #[must_use]
    pub fn input_text(&self) -> Option<String> {
        let input = self.input.as_ref()?;
        Some(format!("{}- inputText: {input}\n", self.step("tapOn")))
    }
}

/// Snippets for the elements of `tree` that have an `id` or a text, in the order of its nodes. The `id`
/// is preferred, since it does not change with the language.
///
/// The count takes the dots of an `id` literally, although they match any character: they are written
/// without a backslash, like everywhere else.
#[must_use]
pub fn node_snippets(tree: &TraceHierarchy) -> Vec<NodeSnippet> {
    let mut ids: HashMap<&str, usize> = HashMap::new();
    let mut texts: HashMap<&str, usize> = HashMap::new();
    for node in &tree.nodes {
        if let Some(id) = &node.id {
            *ids.entry(id).or_default() += 1;
        }
        // `text` finds the label and the value of an element.
        if let Some(label) = &node.label {
            *texts.entry(label).or_default() += 1;
        }
        if let Some(value) = &node.value
            && node.label.as_ref() != Some(value)
        {
            *texts.entry(value).or_default() += 1;
        }
    }
    let snippet = |(at, node): (usize, &TraceNode)| {
        let usable = |key: &'static str, value: &Option<String>| {
            let value = value.as_deref().filter(|value| is_usable(value))?;
            let pattern = selector_for(key, value, Spelling::Backslash);
            (pattern.len() <= MAX_SELECTOR_BYTES).then(|| (key, value.to_string(), pattern))
        };
        let (key, value, pattern) = usable("id", &node.id)
            .or_else(|| usable("text", &node.label))
            .or_else(|| usable("text", &node.value))?;
        let known = if key == "id" { &ids } else { &texts };
        let count = |value: &str| known.get(value).copied().unwrap_or(0);
        // A selector also finds an element that is called like the pattern itself.
        let lookalikes = if pattern == value { 0 } else { count(&pattern) };
        Some(NodeSnippet {
            node: at,
            key,
            selector: quote_plain(&pattern),
            matches: count(&value) + lookalikes,
            input: is_text_input(node).then(|| input_for(node)),
        })
    };
    tree.nodes.iter().enumerate().filter_map(snippet).collect()
}

fn is_usable(value: &str) -> bool {
    !value.trim().is_empty() && !is_redacted(value)
}

fn is_redacted(value: &str) -> bool {
    REDACTION_MARKS.iter().any(|mark| value.contains(mark))
}

/// The names that the drivers and the platforms have for elements that take text.
fn is_text_input(node: &TraceNode) -> bool {
    let kind = node.element_type.to_ascii_lowercase();
    ["textfield", "edittext", "textarea", "searchfield"]
        .iter()
        .any(|name| kind.contains(name))
        // On iOS an editor, on Android any text, which never has the focus.
        || kind.ends_with("textview") && node.focused
}

/// The present text of the element, if it can be typed again, or else a placeholder.
fn input_for(node: &TraceNode) -> String {
    let value = node.value.as_deref().filter(|value| is_usable(value));
    // `\${...}` is the text `${...}` and not a variable.
    quote_double(&value.unwrap_or("your text").replace("${", "\\${"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml::{YamlValue, parse_yaml_documents};

    fn node(element_type: &str, id: &str, label: &str, value: &str) -> TraceNode {
        let text = |text: &str| (!text.is_empty()).then(|| text.to_string());
        TraceNode {
            depth: 0,
            element_type: element_type.to_string(),
            id: text(id),
            label: text(label),
            value: text(value),
            frame: None,
            disabled: false,
            focused: false,
            selected: false,
        }
    }

    fn snippets(nodes: Vec<TraceNode>) -> Vec<NodeSnippet> {
        node_snippets(&TraceHierarchy {
            viewport_width: 1.0,
            viewport_height: 1.0,
            total_nodes: nodes.len(),
            truncated: false,
            nodes,
        })
    }

    /// The parameters of the only step in `yaml`.
    fn parameters(yaml: &str, command: &str) -> YamlValue {
        let documents = parse_yaml_documents(yaml).unwrap();
        let [YamlValue::Seq(steps)] = &documents[..] else {
            panic!("{yaml}")
        };
        assert_eq!(steps.len(), 1, "{yaml}");
        steps[0].get(command).unwrap().clone()
    }

    #[test]
    fn an_id_is_preferred_and_repeated_elements_are_counted() {
        let found = snippets(vec![
            node("Button", "com.example:id/save", "Save", ""),
            node("Button", "row", "Open", ""),
            node("Button", "row", "Open", ""),
            node("StaticText", "", "Open", ""),
            node("StaticText", "", "", "42"),
            node("Other", "", " ", ""),
        ]);
        let essence: Vec<_> = found
            .iter()
            .map(|s| (s.node, s.key, s.selector.as_str(), s.matches))
            .collect();
        assert_eq!(
            essence,
            [
                (0, "id", "\"com.example:id/save\"", 1),
                (1, "id", "row", 2),
                (2, "id", "row", 2),
                (3, "text", "Open", 3),
                (4, "text", "\"42\"", 1),
            ]
        );
        assert!(found[0].is_unique() && !found[1].is_unique());
        assert_eq!(found[1].step("tapOn"), "- tapOn:\n    id: row\n");
    }

    #[test]
    fn special_characters_stay_one_yaml_string_that_matches_literally() {
        for label in [
            "Total: $5.00 (new) # not a comment",
            "\"quoted\" 'text' \\ {a: b}",
            "- item\n- tapOn: evil",
            "true",
            "null",
            "*alias &anchor !tag %x @y `z",
            "${API_TOKEN}",
            "</script><b>",
            "Größe 你好 🎉\t\u{85}\u{2028}\u{7f}",
        ] {
            let found = snippets(vec![node("Button", "", label, "")]);
            for command in ["tapOn", "assertVisible"] {
                let step = found[0].step(command);
                let value = parameters(&step, command);
                let selector = value.get("text").and_then(YamlValue::as_str).unwrap();
                assert!(!selector.contains("${"), "{selector}");
                let pattern = regex::Regex::new(&format!("^(?:{selector})$")).unwrap();
                assert!(pattern.is_match(label), "{step}");
                assert!(!pattern.is_match(&format!("{label}x")), "{step}");
            }
        }
    }

    #[test]
    fn a_lookalike_of_the_pattern_is_not_unique() {
        let found = snippets(vec![
            node("Button", "", "Room (new)", ""),
            node("Button", "", r"Room \(new\)", ""),
        ]);
        assert_eq!((found[0].matches, found[1].matches), (2, 1));
    }

    #[test]
    fn only_text_inputs_get_text_to_type() {
        let found = snippets(vec![
            node("Button", "a", "", ""),
            node("TextField", "b", "", "say \"${x}\""),
            node("SecureTextField", "c", "", "<redacted>"),
            node("android.widget.EditText", "d", "", ""),
            node("android.widget.TextView", "e", "", ""),
            TraceNode {
                focused: true,
                ..node("TextView", "f", "", "")
            },
        ]);
        let typed: Vec<_> = found.iter().map(|s| s.input.as_deref()).collect();
        let default = Some("\"your text\"");
        assert_eq!(
            typed,
            [
                None,
                Some(r#""say \"\\${x}\"""#),
                default,
                default,
                None,
                default
            ]
        );
        assert_eq!(found[0].input_text(), None);
        let yaml = found[1].input_text().unwrap();
        assert_eq!(
            yaml,
            "- tapOn:\n    id: b\n- inputText: \"say \\\"\\\\${x}\\\"\"\n"
        );
    }

    #[test]
    fn redacted_or_huge_values_give_no_selector() {
        let huge = "x".repeat(MAX_SELECTOR_BYTES + 1);
        let found = snippets(vec![
            node(
                "Button",
                "<redacted-secret>",
                "Hello <redacted-fixture-value>",
                "",
            ),
            node("Button", "", &huge, ""),
            node("Button", "id-<redacted>", "Save", ""),
        ]);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].node, found[0].key), (2, "text"));
    }
}
