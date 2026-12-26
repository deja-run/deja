//! Feeds the screens that a flow captured anyway to the rules in [`deja_core::audit`].

use std::collections::HashMap;
use std::fmt;

use deja_core::audit::{AuditNode, AuditRect, AuditSnapshot, SnapshotAudit, SnapshotAuditor};

use crate::backoff::is_volatile_system_chrome;
use crate::driver::{UiHierarchy, UiNode};

/// Audits the screens of one attempt at a flow. Never asks the driver for anything.
pub(crate) struct ScreenAudit {
    platform: &'static str,
    auditor: SnapshotAuditor,
    /// The last screen, since most steps see the same one.
    last_screen: Option<ScreenKey>,
    /// Whether any screen was checked.
    is_checked: bool,
    /// Whether any screen was left out because its snapshot was cut off.
    is_truncated: bool,
}

/// Everything that the rules look at: the hash of the elements, and the bits of the viewport's width and
/// height and of the density.
type ScreenKey = (u64, Option<(u64, u64)>, Option<u64>);

impl fmt::Debug for ScreenAudit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenAudit").finish_non_exhaustive()
    }
}

impl ScreenAudit {
    pub(crate) fn new(platform: &'static str, auditor: SnapshotAuditor) -> Self {
        Self {
            platform,
            auditor,
            last_screen: None,
            is_checked: false,
            is_truncated: false,
        }
    }

    /// Skips truncated snapshots: a control without its children can look unlabeled.
    pub(crate) fn observe(
        &mut self,
        step_index: usize,
        app_id: Option<&str>,
        screen: &UiHierarchy,
    ) {
        self.is_truncated |= screen.truncated;
        if screen.truncated || screen.nodes.is_empty() {
            return;
        }
        self.is_checked = true;
        let viewport = screen.viewport;
        let key = (
            screen.hierarchy_hash_u64(),
            viewport.map(|size| (size.width.to_bits(), size.height.to_bits())),
            screen.density.map(f64::to_bits),
        );
        if self.last_screen.replace(key) == Some(key) {
            return;
        }
        let snapshot = AuditSnapshot {
            platform: self.platform,
            viewport: screen.viewport.map(|size| (size.width, size.height)),
            density: screen.density,
            nodes: audit_nodes(&screen.nodes, app_id),
        };
        self.auditor.observe(step_index, &snapshot);
    }

    pub(crate) fn finish(self) -> SnapshotAudit {
        let mut audit = self.auditor.finish();
        if self.is_truncated && !self.is_checked {
            audit.notes.push(
                "a11y and layout were not checked: every screen had too many elements to read in full"
                    .to_string(),
            );
        }
        audit
    }
}

/// The nodes as they are on a screen that was read without a CSS query.
fn audit_nodes<'a>(nodes: &'a [UiNode], app_id: Option<&str>) -> Vec<AuditNode<'a>> {
    let css_only: HashMap<usize, Option<usize>> = nodes
        .iter()
        .filter(|node| node.css_only)
        .map(|node| (node.index, node.parent_index))
        .collect();
    nodes
        .iter()
        .filter(|node| !node.css_only)
        .map(|node| {
            let mut audited = audit_node(node, app_id);
            // A broken tree must not loop.
            for _ in 0..css_only.len() {
                match audited
                    .parent_index
                    .and_then(|parent| css_only.get(&parent))
                {
                    Some(outer) => audited.parent_index = *outer,
                    None => break,
                }
            }
            audited
        })
        .collect()
}

fn audit_node<'a>(node: &'a UiNode, app_id: Option<&str>) -> AuditNode<'a> {
    let from_app = matches!(node.source.as_str(), "" | "app" | "web")
        || app_id.is_some_and(|id| id == node.source);
    AuditNode {
        index: node.index,
        parent_index: node.parent_index,
        in_app: from_app
            && !is_volatile_system_chrome(&node.source, &node.element_type, &node.identifier),
        element_type: &node.element_type,
        identifier: &node.identifier,
        label: &node.label,
        title: &node.title,
        placeholder: node.placeholder_value.as_deref().unwrap_or_default(),
        visible: node.is_on_screen,
        bounds: AuditRect::new(
            node.frame.x,
            node.frame.y,
            node.frame.width,
            node.frame.height,
        ),
    }
}

#[cfg(test)]
mod tests {
    use deja_core::audit::AuditCategories;

    use super::*;
    use crate::driver::{UiRect, UiSize};

    fn audit() -> ScreenAudit {
        let auditor = SnapshotAuditor::new(AuditCategories::all(), str::to_string);
        ScreenAudit::new("android", auditor)
    }

    /// A labeled button of 100 by 100 pixels.
    fn screen(viewport_width: f64, density: f64) -> UiHierarchy {
        UiHierarchy {
            viewport: Some(UiSize::new(viewport_width, 800.0)),
            density: Some(density),
            nodes: vec![UiNode {
                source: "app".to_string(),
                element_type: "Button".to_string(),
                label: "Buy".to_string(),
                is_on_screen: true,
                frame: UiRect::new(0.0, 0.0, 100.0, 100.0),
                ..UiNode::default()
            }],
            ..UiHierarchy::default()
        }
    }

    #[test]
    fn the_same_elements_on_another_display_are_checked_again() {
        let mut audit = audit();
        for screen in [screen(400.0, 1.0), screen(400.0, 3.0), screen(80.0, 3.0)] {
            audit.observe(0, None, &screen);
        }
        let findings = audit.finish().findings;
        let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rules, ["a11y.small-tap-target", "layout.offscreen-clip"]);
    }

    #[test]
    fn says_when_every_screen_was_truncated() {
        let truncated = UiHierarchy {
            truncated: true,
            ..screen(400.0, 1.0)
        };
        let mut nothing = audit();
        nothing.observe(0, None, &truncated);
        let notes = nothing.finish().notes;
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("not checked"), "{notes:?}");

        let mut some = audit();
        some.observe(0, None, &truncated);
        some.observe(1, None, &screen(400.0, 1.0));
        assert!(some.finish().notes.is_empty());
        assert!(audit().finish().notes.is_empty());
    }
}
