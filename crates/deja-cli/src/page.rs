//! What the HTML pages of Déjà share: the dashboard of `deja serve`, the trace viewer and the test report.
//! Each page is one file without any external asset, so shared code is copied into it.

use serde::Serialize;

const SCRIPT_SLOT: &str = "/*__DEJA_INSPECTOR_JS__*/";
const STYLE_SLOT: &str = "/*__DEJA_INSPECTOR_CSS__*/";
const SCRIPT: &str = include_str!("page/inspector.js");
const STYLE: &str = include_str!("page/inspector.css");

/// The page `template` with the shared script and styles in it.
#[must_use]
pub fn compose(template: &str) -> String {
    template
        .replacen(STYLE_SLOT, STYLE, 1)
        .replacen(SCRIPT_SLOT, SCRIPT, 1)
}

/// JSON that is safe inside a `<script>` element. In JSON these characters occur only in strings, so
/// escaping them does not change the value.
pub(crate) fn script_json(value: &impl Serialize) -> String {
    let json = serde_json::to_string(value).expect("page data serializes");
    let mut out = String::with_capacity(json.len());
    for ch in json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

/// Replaces each slot by its data. Only `page` is searched for slots, never the data.
pub(crate) fn fill(page: &str, slots: &[(&str, String)]) -> String {
    let mut out =
        String::with_capacity(page.len() + slots.iter().map(|(_, data)| data.len()).sum::<usize>());
    let mut rest = page;
    for (slot, data) in slots {
        let (head, tail) = rest.split_once(slot).expect("the page has the slot");
        out.push_str(head);
        out.push_str(data);
        rest = tail;
    }
    out + rest
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Fails if `page` could load anything, run text as code, or read text as markup.
    pub fn assert_self_contained(page: &str) {
        for text in [
            "http:",
            "https:",
            "//cdn",
            "src=\"",
            "href=\"",
            "@import",
            "url(",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "createContextualFragment",
            "eval(",
            "new Function",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "__DEJA_INSPECTOR",
        ] {
            assert!(!page.contains(text), "{text}");
        }
        let policy = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none';";
        assert!(page.contains(policy));
    }

    /// The JSON in the script element `id`.
    pub fn embedded(html: &str, id: &str) -> serde_json::Value {
        let start = format!("<script id=\"{id}\" type=\"application/json\">");
        let (_, rest) = html.split_once(&start).expect("script element");
        serde_json::from_str(rest.split_once("</script>").unwrap().0).unwrap()
    }
}
