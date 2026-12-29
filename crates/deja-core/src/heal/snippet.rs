//! `maestro/v1` snippets for an element of a trace: what to paste into a flow to use that element.

use std::collections::HashMap;

use serde::Serialize;

use super::patch::{MAX_SELECTOR_BYTES, Spelling, quote_double, quote_plain, selector_for};
use crate::trace::{TraceHierarchy, TraceNode};

/// What redaction leaves behind. A selector with it matches nothing in the app.
const REDACTION_MARKS: &[&str] = &["<redacted", "[REDACTED]", "<workspace>", "<home>"];

/// With how many others of the same length an `id` with dots is compared.
const MAX_COMPARED: usize = 64;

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
    /// also needs an `index`, or another selector. A flow can find more of them by `text`, see
    /// [`Self::is_only_match`].
    pub matches: usize,
    /// For a text input: what to type, as a YAML scalar.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
}

impl NodeSnippet {
    /// Whether the selector finds no other element as far as the trace knows. For a `text` that is no promise: a trace
    /// has one label for each element, but a flow also looks at its title and its placeholder.
    #[must_use]
    pub const fn is_only_match(&self) -> bool {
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
/// A selector is a pattern, so the value is escaped. Only the dots of an `id` stay as they are, like everyone
/// writes them, unless they would find another element of the screen, or there are too many to look.
///
/// `platform` is the one of the trace, for example `android`. If it is not known, the ids count as those of Android,
/// where a selector finds more.
#[must_use]
pub fn node_snippets(tree: &TraceHierarchy, platform: Option<&str>) -> Vec<NodeSnippet> {
    let may_be_android = platform.is_none_or(|platform| platform == "android");
    let ids = Values::new(tree.nodes.iter().flat_map(|node| {
        let id = node.id.as_deref();
        // There, `save` also finds `com.example:id/save`. Elsewhere, `:id/` is a normal part of an id.
        let name = id
            .filter(|_| may_be_android)
            .and_then(|id| id.split_once(":id/"))
            .map(|(_, name)| name);
        [id, name].into_iter().flatten()
    }));
    let texts = Values::new(tree.nodes.iter().flat_map(|node| {
        // `text` finds the label and the value of an element, and texts that are not in a trace.
        let label = node.label.as_deref();
        let value = node.value.as_deref().filter(|value| label != Some(value));
        [label, value].into_iter().flatten()
    }));
    let snippet = |(at, node): (usize, &TraceNode)| {
        let usable = |key: &'static str, value: &Option<String>| {
            let value = value.as_deref().filter(|value| is_usable(value))?;
            let known = if key == "id" { &ids } else { &texts };
            let (pattern, matches) = known.pattern_for(key, value);
            (pattern.len() <= MAX_SELECTOR_BYTES).then_some((key, pattern, matches))
        };
        let (key, pattern, matches) = usable("id", &node.id)
            .or_else(|| usable("text", &node.label))
            .or_else(|| usable("text", &node.value))?;
        Some(NodeSnippet {
            node: at,
            key,
            selector: quote_plain(&pattern),
            matches,
            input: is_text_input(node).then(|| input_for(node)),
        })
    };
    tree.nodes.iter().enumerate().filter_map(snippet).collect()
}

/// What a kind of selector can find on a screen.
struct Values<'a> {
    /// How many elements have each value.
    counts: HashMap<&'a str, usize>,
    /// The different values by their number of characters.
    by_length: HashMap<usize, Vec<&'a str>>,
}

impl<'a> Values<'a> {
    fn new(values: impl Iterator<Item = &'a str>) -> Self {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for value in values {
            *counts.entry(value).or_default() += 1;
        }
        let mut by_length: HashMap<usize, Vec<&str>> = HashMap::new();
        for value in counts.keys() {
            by_length
                .entry(value.chars().count())
                .or_default()
                .push(value);
        }
        Self { counts, by_length }
    }

    fn count(&self, value: &str) -> usize {
        self.counts.get(value).copied().unwrap_or(0)
    }

    /// The most readable pattern for `value` that finds nothing else, and how many elements it finds.
    fn pattern_for(&self, key: &str, value: &str) -> (String, usize) {
        let readable = selector_for(key, value, Spelling::Backslash);
        if readable == value && !self.may_find_others(value) {
            return (readable, self.count(value));
        }
        // As a text, dots are escaped too. A selector also finds an element that is called like the pattern
        // itself, but hardly both spellings.
        Spelling::ALL
            .map(|spelling| {
                let pattern = selector_for("text", value, spelling);
                let lookalikes = if pattern == value {
                    0
                } else {
                    self.count(&pattern)
                };
                (pattern, self.count(value) + lookalikes)
            })
            .into_iter()
            .min_by_key(|(_, matches)| *matches)
            .expect("there are two spellings")
    }

    /// Whether `pattern`, in which only dots are special, may find another value. This is much faster than a
    /// regular expression for each element of each step. If there are more than [`MAX_COMPARED`] values that it
    /// could find, it does not look, so that the work stays linear in the size of the screen.
    fn may_find_others(&self, pattern: &str) -> bool {
        let finds = |value: &str| {
            let mut pairs = pattern.chars().zip(value.chars());
            value != pattern && pairs.all(|(dot, ch)| dot == ch || dot == '.' && ch != '\n')
        };
        pattern.contains('.')
            && self
                .by_length
                .get(&pattern.chars().count())
                .is_some_and(|values| {
                    values.len() > MAX_COMPARED || values.iter().any(|value| finds(value))
                })
    }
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
    use super::super::patch::SelectorPattern;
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
        snippets_on("ios", nodes)
    }

    fn snippets_on(platform: &str, nodes: Vec<TraceNode>) -> Vec<NodeSnippet> {
        let tree = TraceHierarchy {
            viewport_width: 1.0,
            viewport_height: 1.0,
            total_nodes: nodes.len(),
            truncated: false,
            nodes,
        };
        node_snippets(&tree, (platform != "unknown").then_some(platform))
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
        assert!(found[0].is_only_match() && !found[1].is_only_match());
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
    fn a_lookalike_of_the_pattern_gets_another_spelling() {
        let found = snippets(vec![
            node("Button", "", "Room (new)", ""),
            node("Button", "", r"Room \(new\)", ""),
        ]);
        assert_eq!((found[0].matches, found[1].matches), (1, 1));
        assert_eq!(found[0].selector, r#""Room \\x28new\\x29""#);
    }

    #[test]
    fn the_dots_of_an_id_do_not_find_other_elements() {
        let ids = [
            "checkout.save",
            "checkoutXsave",
            "cart.save",
            "cart.save",
            "cart-save",
            "com.example:id/pay",
            "com.example:id/user.name",
            "user_name",
            "pay",
        ];
        let found = snippets_on("android", ids.map(|id| node("Button", id, "", "")).to_vec());
        let matches: Vec<_> = found.iter().map(|s| s.matches).collect();
        // The name alone finds an Android id as well.
        assert_eq!(matches, [1, 1, 2, 2, 1, 1, 1, 1, 2]);
        // A dot is only escaped where that matters.
        let step = found[0].step("tapOn");
        let value = parameters(&step, "tapOn");
        let selector = value.get("id").and_then(YamlValue::as_str).unwrap();
        assert_eq!(selector, r"checkout\.save");
        assert_eq!(found[5].selector, "\"com.example:id/pay\"");

        // The counts are what the executor's rules give.
        for snippet in &found {
            let step = snippet.step("tapOn");
            let value = parameters(&step, "tapOn");
            let raw = value.get("id").and_then(YamlValue::as_str).unwrap();
            let pattern = SelectorPattern::new(raw);
            let name = |id: &'static str| id.split_once(":id/").map(|(_, name)| name);
            let finds = |id: &&&'static str| {
                pattern.matches(id) || name(id).is_some_and(|name| pattern.matches(name))
            };
            assert_eq!(ids.iter().filter(finds).count(), snippet.matches, "{raw}");
        }
    }

    #[test]
    fn only_android_finds_an_id_by_the_name_in_it() {
        // Without a platform, it could be Android.
        let platforms = [("android", 2), ("unknown", 2), ("ios", 1), ("web", 1)];
        for (platform, matches) in platforms {
            let nodes = ["panel:id/save", "save"].map(|id| node("Button", id, "", ""));
            let found = snippets_on(platform, nodes.to_vec());
            assert_eq!(found[0].matches, 1, "{platform}");
            assert_eq!(found[1].matches, matches, "{platform}");
        }
    }

    #[test]
    fn many_ids_with_dots_are_not_compared_with_each_other() {
        let ids = |count: usize| {
            let id = |at| format!("com.example.shop.catalog.row.{at:05}");
            (0..count).map(|at| node("Cell", &id(at), "", "")).collect()
        };
        assert!(!snippets(ids(MAX_COMPARED))[0].selector.contains('\\'));

        let start = std::time::Instant::now();
        let found = snippets(ids(20_000));
        // Generous, for slow machines. Comparing all of them takes 200 million comparisons.
        assert!(start.elapsed().as_secs() < 3, "{:?}", start.elapsed());
        assert_eq!(found.len(), 20_000);
        for snippet in found {
            assert_eq!(snippet.matches, 1);
            assert!(snippet.selector.contains(r"shop\\.catalog"));
        }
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
