//! Feeds the screens that a flow captured anyway to the rules in [`deja_core::audit`].

use std::fmt;

use deja_core::audit::{AuditNode, AuditRect, AuditSnapshot, SnapshotAudit, SnapshotAuditor};

use crate::backoff::is_volatile_system_chrome;
use crate::driver::{UiHierarchy, UiNode};

/// Audits the screens of one attempt at a flow. Never asks the driver for anything.
pub(crate) struct ScreenAudit {
    platform: &'static str,
    auditor: SnapshotAuditor,
    /// Hash of the last screen, since most steps see the same one.
    last_screen: Option<u64>,
}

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
        }
    }

    /// Skips truncated snapshots: a control without its children can look unlabeled.
    pub(crate) fn observe(
        &mut self,
        step_index: usize,
        app_id: Option<&str>,
        screen: &UiHierarchy,
    ) {
        if screen.truncated || screen.nodes.is_empty() {
            return;
        }
        let hash = screen.hierarchy_hash_u64();
        if self.last_screen.replace(hash) == Some(hash) {
            return;
        }
        let snapshot = AuditSnapshot {
            platform: self.platform,
            viewport: screen.viewport.map(|size| (size.width, size.height)),
            density: screen.density,
            nodes: screen
                .nodes
                .iter()
                .map(|node| audit_node(node, app_id))
                .collect(),
        };
        self.auditor.observe(step_index, &snapshot);
    }

    pub(crate) fn finish(self) -> SnapshotAudit {
        self.auditor.finish()
    }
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
