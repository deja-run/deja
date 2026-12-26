//! Where an observed UI element comes from.

use serde::{Deserialize, Serialize};

/// Provenance of observed UI text and elements, so that text guessed from pixels is never confused with
/// an exact node of the accessibility tree.
///
/// Data written before this existed has no source and reads as [`Self::Tree`]. Selectors and assertions
/// only ever match [`Self::Tree`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObservationSource {
    /// Exact OS accessibility or DOM tree node.
    #[default]
    Tree,
    /// Read from screenshot pixels by local OCR (for example Canvas, Metal, or game views).
    Pixels,
}

impl ObservationSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Pixels => "pixels",
        }
    }

    #[must_use]
    pub const fn is_pixels(self) -> bool {
        matches!(self, Self::Pixels)
    }
}

#[cfg(test)]
mod tests {
    use super::ObservationSource;

    #[test]
    fn labels_are_distinct_and_match_the_serialized_form() {
        for (source, name) in [
            (ObservationSource::Tree, "tree"),
            (ObservationSource::Pixels, "pixels"),
        ] {
            assert_eq!(source.as_str(), name);
            assert_eq!(serde_json::to_value(source).unwrap(), name);
            let read: ObservationSource = serde_json::from_value(name.into()).unwrap();
            assert_eq!(read, source);
        }
        assert_eq!(ObservationSource::default(), ObservationSource::Tree);
        assert!(serde_json::from_str::<ObservationSource>("\"ocr\"").is_err());
    }
}
