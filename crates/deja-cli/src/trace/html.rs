//! Renders a trace as one HTML file that needs no network and no other file.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use deja_core::{
    NetworkTimeline, NodeSnippet, RunTraceDocument, StepTraceRecord, StepTraceStatus, node_snippets,
};

use crate::fs_safe::{confined_path, open_read_nofollow};
use crate::page::{compose, fill, script_json};

const DATA_SLOT: &str = "__DEJA_TRACE_DATA__";
const IMAGES_SLOT: &str = "__DEJA_TRACE_IMAGES__";
const SNIPPETS_SLOT: &str = "__DEJA_TRACE_SNIPPETS__";
const NETWORK_SLOT: &str = "__DEJA_TRACE_NETWORK__";

/// Limit for all embedded screenshots together, as base64 text.
pub(crate) const MAX_EMBEDDED_BYTES: usize = 32 * 1024 * 1024;
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
const PNG_DATA_URI: &str = "data:image/png;base64,";

#[must_use]
pub fn is_png(bytes: &[u8]) -> bool {
    bytes.starts_with(PNG_MAGIC)
}

/// The screenshots of a trace, by the path its steps use.
#[derive(Debug, Default)]
pub struct TraceImages {
    /// `data:` URI, or a URL relative to the HTML file.
    sources: BTreeMap<String, String>,
    pub embedded: usize,
    /// Too large to embed, so the HTML file only links to them.
    pub linked: usize,
    /// Too large to embed, and not to be linked.
    pub omitted: usize,
}

impl TraceImages {
    /// Replaces the file name in every step, and here, by a generated key. A name can hold a secret,
    /// and redacting it would separate a step from its screenshot. `names` are the original names of
    /// all steps, from before `doc` was redacted.
    pub fn use_generated_keys(&mut self, doc: &mut RunTraceDocument, names: Vec<Option<String>>) {
        let mut keys = BTreeMap::new();
        for (step, name) in doc.steps.iter_mut().zip(names) {
            step.screenshot = name.map(|name| {
                let next = keys.len() + 1;
                keys.entry(name)
                    .or_insert_with(|| format!("screenshot-{next:04}.png"))
                    .clone()
            });
        }
        self.sources = std::mem::take(&mut self.sources)
            .into_iter()
            .filter_map(|(name, source)| Some((keys.get(&name)?.clone(), source)))
            .collect();
    }
}

/// Reads the screenshots of `doc` from `bundle_dir`, which is canonical. Files that are missing, unsafe or
/// no PNG are left out. One that is too large to embed is linked if `may_link` allows its name, which only
/// works for an HTML file in `bundle_dir`.
#[must_use]
pub fn load_images(
    doc: &RunTraceDocument,
    bundle_dir: &Path,
    may_link: impl Fn(&str) -> bool,
) -> TraceImages {
    load_images_within(doc, bundle_dir, may_link, MAX_EMBEDDED_BYTES)
}

fn load_images_within(
    doc: &RunTraceDocument,
    bundle_dir: &Path,
    may_link: impl Fn(&str) -> bool,
    max_bytes: usize,
) -> TraceImages {
    let mut images = TraceImages::default();
    let mut left = max_bytes;
    let mut omitted = BTreeSet::new();
    // If not everything fits, the failed steps matter most.
    let (failed, others): (Vec<_>, Vec<_>) = doc
        .steps
        .iter()
        .partition(|step| step.status == StepTraceStatus::Failed);
    for name in failed
        .into_iter()
        .chain(others)
        .filter_map(|step| step.screenshot.as_deref())
    {
        if images.sources.contains_key(name)
            || omitted.contains(name)
            || !is_safe_screenshot_path(name)
        {
            continue;
        }
        let source = match embed_png(bundle_dir, Path::new(name), &mut left) {
            EmbeddedPng::Uri(uri) => {
                images.embedded += 1;
                uri
            }
            EmbeddedPng::TooLarge if may_link(name) => {
                images.linked += 1;
                relative_url(name)
            }
            EmbeddedPng::TooLarge => {
                omitted.insert(name);
                continue;
            }
            EmbeddedPng::Unusable => continue,
        };
        images.sources.insert(name.to_string(), source);
    }
    images.omitted = omitted.len();
    images
}

/// What became of a file that should go into a page.
#[derive(Debug)]
pub(crate) enum EmbeddedPng {
    /// A `data:` URI.
    Uri(String),
    TooLarge,
    /// Missing, a symbolic link, or no PNG.
    Unusable,
}

/// Reads `path` below `root`, which is canonical, for a page that has room for `left` more bytes, and takes
/// what it needs from `left`. A file that does not fit is not read.
pub(crate) fn embed_png(root: &Path, path: &Path, left: &mut usize) -> EmbeddedPng {
    let opened = confined_path(root, path).and_then(|path| open_read_nofollow(&path));
    let Ok(mut file) = opened else {
        return EmbeddedPng::Unusable;
    };
    let size = file.metadata().map_or(u64::MAX, |meta| meta.len());
    let fits = size
        .div_ceil(3)
        .checked_mul(4)
        .and_then(|size| usize::try_from(size).ok())
        .is_some_and(|size| size + PNG_DATA_URI.len() <= *left);
    // Never more than what `fits` was decided on, even if the file grows meanwhile.
    let limit = if fits { size } else { PNG_MAGIC.len() as u64 };
    let mut bytes = Vec::new();
    if file.by_ref().take(limit).read_to_end(&mut bytes).is_err() || !is_png(&bytes) {
        return EmbeddedPng::Unusable;
    }
    if !fits {
        return EmbeddedPng::TooLarge;
    }
    let uri = format!("{PNG_DATA_URI}{}", base64(&bytes));
    *left -= uri.len();
    EmbeddedPng::Uri(uri)
}

/// Whether a `screenshot` from a `trace.json` is a plain relative path to a PNG.
#[must_use]
pub fn is_safe_screenshot_path(path: &str) -> bool {
    !path.contains('\\')
        && Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
        && Path::new(path)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

/// URL of the file `name` for a page in the directory that `name` is relative to.
fn relative_url(name: &str) -> String {
    let mut url = String::from("./");
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"/.-_~".contains(&byte) {
            url.push(char::from(byte));
        } else {
            url.push_str(&format!("%{byte:02X}"));
        }
    }
    url
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut group = [0; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                let sextet = (bits >> (18 - 6 * i)) & 63;
                out.push(char::from(ALPHABET[sextet as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The page, without data.
#[must_use]
pub fn viewer_page() -> &'static str {
    static PAGE: LazyLock<String> = LazyLock::new(|| compose(include_str!("viewer.html")));
    &PAGE
}

/// `doc` and `network` must be redacted.
#[must_use]
pub fn render_html(
    doc: &RunTraceDocument,
    images: &TraceImages,
    network: Option<&NetworkTimeline>,
) -> String {
    let slots = [
        (DATA_SLOT, script_json(doc)),
        (IMAGES_SLOT, script_json(&images.sources)),
        (
            SNIPPETS_SLOT,
            script_json(&step_snippets(doc, doc.platform.as_deref())),
        ),
        (NETWORK_SLOT, script_json(&network)),
    ];
    fill(viewer_page(), &slots)
}

/// For each step of `doc`, which must be redacted, the snippets for the elements of its screen
/// on `platform`. Evidence that is opened without the report of its run has none.
#[must_use]
pub fn step_snippets(doc: &RunTraceDocument, platform: Option<&str>) -> Vec<Vec<NodeSnippet>> {
    let of_step = |step: &StepTraceRecord| {
        let tree = step.hierarchy.as_ref()?;
        Some(node_snippets(tree, platform))
    };
    doc.steps
        .iter()
        .map(|step| of_step(step).unwrap_or_default())
        .collect()
}

/// Canonical directory that `file` is in.
pub(crate) fn canonical_parent(file: &Path) -> std::io::Result<PathBuf> {
    fs::canonicalize(file.parent().unwrap_or(Path::new("/")))
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{TempDir, document};
    use super::*;
    use crate::page::test_support::{assert_self_contained, embedded};

    fn png(len: usize) -> Vec<u8> {
        let mut bytes = PNG_MAGIC.to_vec();
        bytes.resize(len, 7);
        bytes
    }

    #[test]
    fn hostile_text_cannot_leave_the_data_element() {
        let hostile =
            "</script><img src=x onerror=alert(1)>&\u{2028}\u{2029}<!--__DEJA_TRACE_IMAGES__";
        let mut doc = document(2);
        doc.map_text(|_| hostile.to_string());
        let empty = render_html(&document(0), &TraceImages::default(), None);
        let html = render_html(&doc, &TraceImages::default(), None);
        for text in ["<img src=x", "\u{2028}", "\u{2029}", "alert(1)>"] {
            assert!(!html.contains(text), "{text:?}");
        }
        for text in ["<img", "<script", "</script", "<!--"] {
            assert_eq!(html.matches(text).count(), empty.matches(text).count());
        }
        let data = embedded(&html, "deja-trace-data");
        assert_eq!(data["goal"], hostile);
        assert_eq!(data, serde_json::to_value(&doc).unwrap());
        assert_eq!(embedded(&html, "deja-trace-images"), serde_json::json!({}));
    }

    /// Failure evidence without the report of its run does not say which platform it is from.
    #[test]
    fn without_a_platform_an_android_name_counts_as_a_match() {
        let node = |id: &str| serde_json::json!({"depth": 0, "type": "Button", "id": id});
        let tree = serde_json::json!({
            "viewportWidth": 1.0, "viewportHeight": 1.0, "totalNodes": 2, "truncated": false,
            "nodes": [node("com.example:id/save"), node("save")],
        });
        let mut doc = document(1);
        doc.steps[0].hierarchy = Some(serde_json::from_value(tree).unwrap());
        for (platform, matches) in [(None, 2), (Some("android"), 2), (Some("ios"), 1)] {
            let snippets = step_snippets(&doc, platform);
            assert_eq!(snippets[0][1].matches, matches, "{platform:?}");
        }
    }

    #[test]
    fn the_viewer_is_self_contained_and_never_parses_markup() {
        assert_self_contained(viewer_page());
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (raw, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(raw.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn screenshots_over_the_limit_are_linked_and_failed_steps_go_first() {
        let dir = TempDir::new();
        for index in 1..=3 {
            fs::write(dir.0.join(format!("{index}.png")), png(300)).unwrap();
        }
        let doc = document(3);
        let all = load_images(&doc, &dir.0, |_| true);
        assert_eq!((all.embedded, all.linked), (3, 0));

        // Room for two of them.
        let images = load_images_within(&doc, &dir.0, |_| true, 900);
        assert_eq!((images.embedded, images.linked), (2, 1));
        assert!(images.sources["3.png"].starts_with(PNG_DATA_URI));
        assert_eq!(images.sources["2.png"], "./2.png");
        assert!(images.sources.values().map(String::len).sum::<usize>() < 920);

        let images = load_images_within(&doc, &dir.0, |_| false, 900);
        assert_eq!((images.embedded, images.linked, images.omitted), (2, 0, 1));
        assert!(!images.sources.contains_key("2.png"));
    }

    #[test]
    fn generated_keys_connect_steps_and_images_without_the_file_names() {
        let mut doc = document(4);
        let names: Vec<_> = ["secret-b.png", "a.png", "secret-b.png", "gone.png"]
            .map(|name| Some(name.to_string()))
            .into();
        let mut images = TraceImages::default();
        for name in ["secret-b.png", "a.png"] {
            images
                .sources
                .insert(name.to_string(), format!("data:{}", name.len()));
        }
        images.use_generated_keys(&mut doc, names);
        let keys: Vec<_> = doc
            .steps
            .iter()
            .map(|s| s.screenshot.as_deref().unwrap())
            .collect();
        assert_eq!(
            keys,
            [
                "screenshot-0001.png",
                "screenshot-0002.png",
                "screenshot-0001.png",
                "screenshot-0003.png"
            ]
        );
        assert_eq!(images.sources.len(), 2);
        assert_eq!(images.sources[keys[0]], "data:12");
        assert_eq!(images.sources[keys[1]], "data:5");
    }

    #[test]
    fn unsafe_screenshots_are_left_out() {
        let (dir, outside) = (TempDir::new(), TempDir::new());
        fs::write(outside.0.join("x.png"), png(20)).unwrap();
        fs::write(dir.0.join("text.png"), "not a picture").unwrap();
        let absolute = outside.0.join("x.png").to_string_lossy().into_owned();
        let mut names = vec![
            "text.png".to_string(),
            "missing.png".to_string(),
            "https://example.com/x.png".to_string(),
            format!("../{}/x.png", outside.0.file_name().unwrap().display()),
            absolute,
        ];
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.0.join("x.png"), dir.0.join("link.png")).unwrap();
            std::os::unix::fs::symlink(&outside.0, dir.0.join("linked")).unwrap();
            names.extend(["link.png".to_string(), "linked/x.png".to_string()]);
        }
        let mut doc = document(names.len() as u32);
        for (step, name) in doc.steps.iter_mut().zip(names) {
            step.screenshot = Some(name);
        }
        let images = load_images(&doc, &dir.0, |_| true);
        assert!(images.sources.is_empty(), "{images:?}");
    }

    #[test]
    fn relative_urls_are_encoded() {
        assert_eq!(relative_url("a b/#1?.png"), "./a%20b/%231%3F.png");
    }
}
