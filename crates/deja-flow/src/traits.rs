//! The `traits` of a selector: what kind of element it is, and in which state.

use crate::driver::UiNode;
use crate::selector::element_type_leaf;

/// A text with more characters than this is a `long-text`, as in Maestro.
const LONG_TEXT_CHARS: usize = 200;
/// The sides of a `square` differ by less than this part of the longer one, as in Maestro.
const SQUARE_TOLERANCE: f64 = 0.03;

/// One name in `traits`. `text`, `long-text` and `square` are those of Maestro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trait {
    Text,
    LongText,
    Square,
    Button,
    Link,
    Header,
    Image,
    StaticText,
    TextField,
    SecureTextField,
    SearchField,
    Switch,
    Checkbox,
    RadioButton,
    Slider,
    Tab,
    Cell,
    Selected,
    Checked,
    Focused,
    Enabled,
    Disabled,
}

const NAMES: &[(&str, Trait)] = &[
    ("text", Trait::Text),
    ("long-text", Trait::LongText),
    ("square", Trait::Square),
    ("button", Trait::Button),
    ("link", Trait::Link),
    ("header", Trait::Header),
    ("image", Trait::Image),
    ("static-text", Trait::StaticText),
    ("text-field", Trait::TextField),
    ("secure-text-field", Trait::SecureTextField),
    ("search-field", Trait::SearchField),
    ("switch", Trait::Switch),
    ("checkbox", Trait::Checkbox),
    ("radio-button", Trait::RadioButton),
    ("slider", Trait::Slider),
    ("tab", Trait::Tab),
    ("cell", Trait::Cell),
    ("selected", Trait::Selected),
    ("checked", Trait::Checked),
    ("focused", Trait::Focused),
    ("enabled", Trait::Enabled),
    ("disabled", Trait::Disabled),
];

impl Trait {
    /// Parses names that are separated by commas or spaces. Case, `-` and `_` do not matter, so
    /// `searchField` is `search-field`.
    pub(crate) fn parse_list(raw: &str) -> Result<Vec<Self>, String> {
        let plain = |name: &str| name.replace(['-', '_'], "").to_ascii_lowercase();
        let traits = raw
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|name| !name.is_empty())
            .map(|name| {
                NAMES
                    .iter()
                    .find(|(known, _)| plain(known) == plain(name))
                    .map(|(_, found)| *found)
                    .ok_or_else(|| {
                        let known: Vec<&str> = NAMES.iter().map(|(known, _)| *known).collect();
                        format!("unknown trait `{name}` (expected {})", known.join(", "))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if traits.is_empty() {
            return Err("expected at least one name".to_string());
        }
        Ok(traits)
    }

    pub(crate) fn matches(self, node: &UiNode, is_android: bool) -> bool {
        let leaf = element_type_leaf(&node.element_type).to_ascii_lowercase();
        // `AppCompatButton`, `MaterialButton` and so on are what Android calls a button of a library.
        let leaf = leaf
            .strip_prefix("appcompat")
            .or_else(|| leaf.strip_prefix("material"))
            .unwrap_or(&leaf);
        match self {
            Self::Text => texts(node).any(|text| !text.trim().is_empty()),
            Self::LongText => texts(node).any(|text| text.chars().count() > LONG_TEXT_CHARS),
            Self::Square => {
                let (width, height) = (node.frame.width, node.frame.height);
                let longer = width.max(height);
                longer > 0.0 && (width - height).abs() / longer < SQUARE_TOLERANCE
            }
            Self::Button => matches!(
                leaf,
                "button"
                    | "imagebutton"
                    | "floatingactionbutton"
                    | "popupbutton"
                    | "menubutton"
                    | "toolbarbutton"
            ),
            Self::Link => leaf == "link",
            Self::Header => leaf == "heading",
            Self::Image => matches!(leaf, "image" | "imageview" | "icon"),
            // On iOS, a `TextView` is a field for text of more than one line.
            Self::StaticText => leaf == "statictext" || is_android && leaf == "textview",
            Self::TextField => {
                matches!(
                    leaf,
                    "textfield"
                        | "securetextfield"
                        | "searchfield"
                        | "textarea"
                        | "edittext"
                        | "autocompletetextview"
                        | "multiautocompletetextview"
                        | "textinputedittext"
                ) || !is_android && leaf == "textview"
            }
            Self::SecureTextField => leaf == "securetextfield",
            Self::SearchField => {
                matches!(leaf, "searchfield" | "searchview" | "searchautocomplete")
            }
            Self::Switch => matches!(leaf, "switch" | "switchcompat" | "toggle" | "togglebutton"),
            Self::Checkbox => leaf == "checkbox",
            Self::RadioButton => leaf == "radiobutton",
            Self::Slider => matches!(leaf, "slider" | "seekbar"),
            Self::Tab => leaf == "tab",
            Self::Cell => matches!(leaf, "cell" | "listitem"),
            Self::Selected => node.selected,
            Self::Checked => node.checked,
            Self::Focused => node.has_focus,
            Self::Enabled => node.enabled,
            Self::Disabled => !node.enabled,
        }
    }
}

/// Whether the texts in `node` are the title of a screen.
pub(crate) fn is_title_bar(node: &UiNode) -> bool {
    let leaf = element_type_leaf(&node.element_type).to_ascii_lowercase();
    matches!(
        leaf.as_str(),
        "navigationbar" | "materialtoolbar" | "actionbarcontainer"
    ) || node.element_type.ends_with(".Toolbar")
}

fn texts(node: &UiNode) -> impl Iterator<Item = &str> {
    [
        Some(node.label.as_str()),
        Some(node.title.as_str()),
        node.value.as_deref(),
    ]
    .into_iter()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::UiRect;

    #[test]
    fn names_are_lenient_but_never_guessed() {
        assert_eq!(
            Trait::parse_list("button, searchField long_text").unwrap(),
            [Trait::Button, Trait::SearchField, Trait::LongText]
        );
        for wrong in ["", " , ", "buttons", "button;link"] {
            assert!(Trait::parse_list(wrong).is_err(), "{wrong:?}");
        }
        let err = Trait::parse_list("knob").unwrap_err();
        assert!(
            err.contains("`knob`") && err.contains("search-field"),
            "{err}"
        );
    }

    #[test]
    fn roles_of_every_platform_have_the_same_traits() {
        for (element_type, is_android, name) in [
            ("Button", false, "button"),
            ("android.widget.Button", true, "button"),
            ("ImageButton", true, "button"),
            ("MaterialButton", true, "button"),
            ("Link", false, "link"),
            ("Heading", false, "header"),
            ("Image", false, "image"),
            ("android.widget.ImageView", true, "image"),
            ("TextView", true, "static-text"),
            ("TextView", false, "text-field"),
            ("StaticText", false, "static-text"),
            ("EditText", true, "text-field"),
            ("AppCompatEditText", true, "text-field"),
            ("SecureTextField", false, "secure-text-field"),
            ("SearchField", false, "search-field"),
            ("SearchView", true, "search-field"),
            ("Switch", false, "switch"),
            ("CheckBox", true, "checkbox"),
            ("SeekBar", true, "slider"),
        ] {
            let node = UiNode {
                element_type: element_type.to_string(),
                ..UiNode::default()
            };
            for (other, wanted) in NAMES.iter().filter(|(_, wanted)| {
                !matches!(
                    wanted,
                    Trait::Enabled | Trait::TextField | Trait::SecureTextField
                )
            }) {
                assert_eq!(
                    wanted.matches(&node, is_android),
                    *other == name,
                    "{element_type}: {other}"
                );
            }
            let expected = Trait::parse_list(name).unwrap()[0];
            assert!(expected.matches(&node, is_android), "{element_type}");
        }
    }

    #[test]
    fn states_and_shapes_are_traits_too() {
        let node = UiNode {
            label: "x".repeat(LONG_TEXT_CHARS + 1),
            enabled: false,
            selected: true,
            frame: UiRect::new(0.0, 0.0, 100.0, 98.0),
            ..UiNode::default()
        };
        let traits = Trait::parse_list("text long-text square selected disabled").unwrap();
        assert!(traits.iter().all(|wanted| wanted.matches(&node, false)));
        let plain = UiNode {
            frame: UiRect::new(0.0, 0.0, 100.0, 97.0),
            ..UiNode::default()
        };
        assert!(!traits.iter().any(|wanted| wanted.matches(&plain, false)));
    }
}
