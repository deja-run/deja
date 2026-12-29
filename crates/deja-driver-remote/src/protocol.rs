//! Wire format of `deja-remote-driver/v1`, described in `docs/REMOTE_DRIVER.md`. All field names are
//! camelCase. Fields and capabilities that a side does not know are ignored; another
//! [`PROTOCOL_VERSION`] is refused.

use std::time::Duration;

use deja_flow::{
    ActAction, DriverCapabilities, DriverCapability, DriverCrashSignal, LaunchOptions, Selector,
    UiHierarchy, UiNode, UiPoint, UiSize, WaitSelectorRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

pub const PROTOCOL_VERSION: &str = "deja-remote-driver/v1";

/// Read before the rest of an answer, because another version may have other fields.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionProbe {
    #[serde(default)]
    pub protocol_version: Option<String>,
}

/// Answer of `GET /health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub ok: bool,
    pub protocol_version: String,
    pub platform: String,
}

/// Answer of `GET /capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilitiesResponse {
    pub protocol_version: String,
    pub platform: String,
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

impl CapabilitiesResponse {
    /// The capabilities that both sides have. Leaves out names that this version does not know, and
    /// features that protocol v1 has no request for, so that a flow fails before it relies on them.
    #[must_use]
    pub fn known(&self) -> DriverCapabilities {
        self.capabilities
            .iter()
            .filter_map(|name| parse_capability(name))
            .filter(|capability| {
                matches!(
                    capability,
                    DriverCapability::AccessibilityTree
                        | DriverCapability::SystemBack
                        | DriverCapability::ClearState
                        | DriverCapability::ClearKeychain
                        | DriverCapability::CompoundAct
                        | DriverCapability::ServerSideWait
                        | DriverCapability::HierarchyHashShortCircuit
                        | DriverCapability::HoldScroll
                        | DriverCapability::DisableAnimations
                        | DriverCapability::AppCrashReports
                        | DriverCapability::PixelOcrFallback
                        | DriverCapability::CssSelectors
                )
            })
            .collect()
    }
}

pub(crate) fn parse_capability(name: &str) -> Option<DriverCapability> {
    serde_json::from_value(serde_json::Value::from(name)).ok()
}

/// What `POST /act` does. The tag is `type`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum RemoteAction {
    Tap {
        x: f64,
        y: f64,
    },
    LongPress {
        x: f64,
        y: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
    },
    DoubleTap {
        x: f64,
        y: f64,
    },
    Swipe {
        start: UiPoint,
        end: UiPoint,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hold_duration_ms: Option<u64>,
    },
    InputText {
        text: String,
    },
    EraseText {
        count: u32,
    },
    PressKey {
        key: String,
        #[serde(default)]
        modifiers: Vec<String>,
        count: u32,
    },
    HideKeyboard,
    Back,
    LaunchApp {
        options: LaunchOptions,
    },
    StopApp,
    KillApp,
    ClearState,
    ClearKeychain,
    OpenLink {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auto_verify: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        browser: Option<bool>,
    },
    AddMedia {
        files: Vec<MediaFile>,
    },
    /// Looks for a crash since `since_epoch_ms`. Both times are from the clock of the client, so the
    /// runner can use their difference if its own clock is off.
    CheckAppCrash {
        since_epoch_ms: u64,
        client_epoch_ms: u64,
    },
    Shutdown,
}

impl RemoteAction {
    /// The operation in errors, named like the method of `PlatformDriver`.
    #[must_use]
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Tap { .. } => "tap_point",
            Self::LongPress { .. } => "long_press_point",
            Self::DoubleTap { .. } => "double_tap_point",
            Self::Swipe { .. } => "swipe",
            Self::InputText { .. } => "input_text",
            Self::EraseText { .. } => "erase_text",
            Self::PressKey { .. } => "press_key",
            Self::HideKeyboard => "hide_keyboard",
            Self::Back => "back",
            Self::LaunchApp { .. } => "launch_app",
            Self::StopApp => "stop_app",
            Self::KillApp => "kill_app",
            Self::ClearState => "clear_state",
            Self::ClearKeychain => "clear_keychain",
            Self::OpenLink { .. } => "open_link",
            Self::AddMedia { .. } => "add_media",
            Self::CheckAppCrash { .. } => "check_app_crash",
            Self::Shutdown => "shutdown",
        }
    }

    /// What the runner must have advertised for this.
    #[must_use]
    pub fn required_capabilities(&self) -> Vec<DriverCapability> {
        match self {
            Self::Back => vec![DriverCapability::SystemBack],
            Self::ClearState => vec![DriverCapability::ClearState],
            Self::ClearKeychain => vec![DriverCapability::ClearKeychain],
            Self::CheckAppCrash { .. } => vec![DriverCapability::AppCrashReports],
            Self::Swipe {
                hold_duration_ms: Some(_),
                ..
            } => vec![DriverCapability::HoldScroll],
            Self::LaunchApp { options } => [
                (options.clear_state, DriverCapability::ClearState),
                (options.clear_keychain, DriverCapability::ClearKeychain),
            ]
            .into_iter()
            .filter_map(|(is_needed, capability)| is_needed.then_some(capability))
            .collect(),
            _ => Vec::new(),
        }
    }

    /// How long the action itself takes, on top of the time for the request.
    #[must_use]
    pub fn own_duration(&self) -> Duration {
        Duration::from_millis(match self {
            Self::LongPress { duration_ms, .. } => duration_ms.unwrap_or(0),
            Self::Swipe {
                duration_ms,
                hold_duration_ms,
                ..
            } => duration_ms.saturating_add(hold_duration_ms.unwrap_or(0)),
            _ => 0,
        })
    }
}

impl From<ActAction> for RemoteAction {
    fn from(action: ActAction) -> Self {
        match action {
            ActAction::Tap { x, y } => Self::Tap { x, y },
            ActAction::LongPress { x, y, duration_ms } => Self::LongPress { x, y, duration_ms },
            ActAction::DoubleTap { x, y } => Self::DoubleTap { x, y },
            ActAction::Swipe {
                start,
                end,
                duration_ms,
                hold_duration_ms,
            } => Self::Swipe {
                start,
                end,
                duration_ms,
                hold_duration_ms,
            },
            ActAction::InputText { text } => Self::InputText { text },
            ActAction::EraseText { count } => Self::EraseText { count },
            ActAction::PressKey {
                key,
                modifiers,
                count,
            } => Self::PressKey {
                key,
                modifiers,
                count,
            },
            ActAction::HideKeyboard => Self::HideKeyboard,
            ActAction::Back => Self::Back,
        }
    }
}

/// A file for the photo library. `name` has no directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaFile {
    pub name: String,
    pub content_base64: String,
}

/// Body of `POST /act`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActRequest {
    /// Missing for actions on the whole device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    pub action: RemoteAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_action_delay_ms: Option<u64>,
    /// Asks for the screen after the action. Only sent to runners with `compound_act`.
    #[serde(default)]
    pub return_hierarchy: bool,
    #[serde(default)]
    pub include_system_ui: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hash: Option<String>,
}

/// A [`UiHierarchy`] in an answer. It tells a screen without elements from an answer without `nodes`,
/// which proves nothing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireHierarchy {
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub viewport: Option<UiSize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub density: Option<f64>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub hierarchy_hash: String,
    #[serde(default)]
    pub unchanged: bool,
    /// Can only be missing if the screen is `unchanged`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<UiNode>>,
}

impl WireHierarchy {
    /// `None` if the answer has no `nodes`, although it does not say `unchanged`.
    #[must_use]
    pub fn into_hierarchy(self) -> Option<UiHierarchy> {
        let nodes = match self.nodes {
            Some(nodes) => nodes,
            None if self.unchanged => Vec::new(),
            None => return None,
        };
        Some(UiHierarchy {
            app_id: self.app_id,
            state: self.state,
            viewport: self.viewport,
            density: self.density,
            truncated: self.truncated,
            hierarchy_hash: self.hierarchy_hash,
            unchanged: self.unchanged,
            nodes,
        })
    }
}

/// Answer of `POST /act`. An action that ran but whose screen could not be read is `ok` with a
/// `hierarchy_error`, so that nobody repeats it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// A [`WireHierarchy`], kept as text and only decoded if it is needed, so that a bad one does not
    /// hide that the action ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy: Option<Box<RawValue>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy_error: Option<String>,
    /// Only for `checkAppCrash`: the crash that was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash: Option<DriverCrashSignal>,
}

/// Body of `POST /waitForSelector`. The answer always has the last hierarchy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitForSelectorRequest {
    pub app_id: String,
    pub selector: Selector,
    pub not_visible: bool,
    pub require_hittable: bool,
    pub wait_stable: bool,
    pub stable_polls: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_fast_on_settle_polls: Option<u64>,
    pub fail_fast_min_wait_ms: u64,
    /// `0` looks once.
    pub timeout_ms: u64,
    pub include_system_ui: bool,
}

impl From<&WaitSelectorRequest> for WaitForSelectorRequest {
    /// Leaves out the redactors, which hold secrets and work on this side, and the earlier hierarchy.
    fn from(req: &WaitSelectorRequest) -> Self {
        Self {
            app_id: req.app_id.clone(),
            selector: req.selector.clone(),
            not_visible: req.not_visible,
            require_hittable: req.require_hittable,
            wait_stable: req.wait_stable,
            stable_polls: req.stable_polls as u64,
            fail_fast_on_settle_polls: req.fail_fast_on_settle_polls.map(|polls| polls as u64),
            // A longer minimum means the same as the timeout, and `Duration::MAX` is no JSON integer.
            fail_fast_min_wait_ms: millis(req.fail_fast_min_wait.min(req.timeout)),
            timeout_ms: millis(req.timeout),
            include_system_ui: req.include_system_ui,
        }
    }
}

pub(crate) fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Answer of `POST /waitForSelector`. A timeout is an answer with `matched: false`, not an error.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitForSelectorResponse {
    /// Whether the condition held, so with `notVisible` that the element is gone.
    pub matched: bool,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default)]
    pub polls: u32,
    #[serde(default)]
    pub settled_early: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<UiNode>,
    /// Missing only if the screen could not be read at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy: Option<WireHierarchy>,
}

/// `GET /screenshot` as JSON. The other form is the PNG itself, as `image/png`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenshotResponse {
    pub png_base64: String,
}

/// Body of every answer whose HTTP status is not 2xx.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireError {
    pub code: String,
    #[serde(default)]
    pub message: String,
    /// The missing capability, for `unsupported_capability`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn actions_are_camel_case_down_to_their_fields() {
        let request = ActRequest {
            app_id: Some("com.example.app".to_string()),
            action: RemoteAction::Swipe {
                start: UiPoint::new(1.0, 2.0),
                end: UiPoint::new(3.0, 4.0),
                duration_ms: 300,
                hold_duration_ms: Some(50),
            },
            post_action_delay_ms: None,
            return_hierarchy: true,
            include_system_ui: false,
            known_hash: None,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(
            json,
            json!({
                "appId": "com.example.app",
                "action": {
                    "type": "swipe",
                    "start": { "x": 1.0, "y": 2.0 },
                    "end": { "x": 3.0, "y": 4.0 },
                    "durationMs": 300,
                    "holdDurationMs": 50
                },
                "returnHierarchy": true,
                "includeSystemUi": false
            })
        );
        assert_eq!(serde_json::from_value::<ActRequest>(json).unwrap(), request);
        assert_eq!(
            serde_json::to_value(RemoteAction::HideKeyboard).unwrap(),
            json!({ "type": "hideKeyboard" })
        );
    }

    #[test]
    fn a_wait_sends_no_redactor_and_only_plain_integers() {
        let mut request =
            WaitSelectorRequest::visible("app", Selector::by_text("Save"), Duration::from_secs(5));
        request.fail_fast_min_wait = Duration::MAX;
        request.redactor = Some(deja_core::create_redactor(
            "/work",
            None,
            &["hunter2-secret".to_string()],
        ));
        let wire = serde_json::to_value(WaitForSelectorRequest::from(&request)).unwrap();
        assert_eq!(wire["failFastMinWaitMs"], 5_000);
        assert_eq!(wire["timeoutMs"], 5_000);
        assert!(!wire.to_string().contains("hunter2"));
        assert!(!wire.to_string().to_lowercase().contains("redactor"));
    }

    #[test]
    fn only_capabilities_that_the_protocol_can_carry_count() {
        let response = CapabilitiesResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            platform: "ios".to_string(),
            capabilities: ["accessibility_tree", "tap_point", "clipboard", "teleport"]
                .map(str::to_string)
                .to_vec(),
            session_id: None,
        };
        assert_eq!(
            response.known(),
            DriverCapabilities::with([DriverCapability::AccessibilityTree])
        );
    }
}
