//! The device that the browser pretends to be, and the sites it may open.

use serde_json::{Map, Value, json};

use crate::error::{Result, WebDriverError};
use crate::input::ScreenSize;

const MAX_DEVICE_SCALE_FACTOR: f64 = 10.0;
const MAX_USER_AGENT_BYTES: usize = 1024;
/// What phones and tablets report.
const TOUCH_POINTS: u32 = 5;

/// How the browser differs from the one of a desktop computer.
#[derive(Debug, Clone, PartialEq)]
pub struct WebEmulation {
    /// Lays pages out as a phone does: with the `viewport` meta tag and overlay scrollbars.
    pub mobile: bool,
    /// Device pixels per CSS pixel.
    pub device_scale_factor: f64,
    /// Whether pages find a touch screen.
    pub has_touch: bool,
    pub user_agent: Option<String>,
}

impl Default for WebEmulation {
    fn default() -> Self {
        Self {
            mobile: false,
            device_scale_factor: 1.0,
            has_touch: false,
            user_agent: None,
        }
    }
}

/// The browser window of a run.
///
/// Travels as one JSON value through the `screen_size` of the config, the daemon and the driver
/// factory. A plain screen size, such as `"1280x800"`, is the short form of it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WebViewport {
    pub screen_size: ScreenSize,
    pub emulation: WebEmulation,
    /// Whether flows may open sites that are not on this computer.
    pub allow_remote_url: bool,
}

struct Profile {
    name: &'static str,
    size: (u32, u32),
    device_scale_factor: f64,
    user_agent: &'static str,
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "iphone-15",
        size: (393, 852),
        device_scale_factor: 3.0,
        user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    },
    Profile {
        name: "pixel-8",
        size: (412, 915),
        device_scale_factor: 2.625,
        user_agent: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
    },
    Profile {
        name: "ipad",
        size: (820, 1180),
        device_scale_factor: 2.0,
        user_agent: "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    },
];

impl WebViewport {
    /// The built-in device called `name`.
    pub fn profile(name: &str) -> Result<Self> {
        let Some(profile) = PROFILES
            .iter()
            .find(|profile| profile.name.eq_ignore_ascii_case(name.trim()))
        else {
            let known: Vec<&str> = PROFILES.iter().map(|profile| profile.name).collect();
            return Err(WebDriverError::InvalidArgument(format!(
                "unknown device profile {name:?} (expected {})",
                known.join(", ")
            )));
        };
        Ok(Self {
            screen_size: ScreenSize::new(profile.size.0, profile.size.1)?,
            emulation: WebEmulation {
                mobile: true,
                device_scale_factor: profile.device_scale_factor,
                has_touch: true,
                user_agent: Some(profile.user_agent.to_string()),
            },
            allow_remote_url: false,
        })
    }

    /// Reads what [`Self::to_value`] writes, or a plain screen size.
    pub fn parse(value: Option<&Value>) -> Result<Self> {
        let mut viewport = Self::default();
        match value {
            None => {}
            Some(Value::Object(fields)) => {
                let mut size = fields.clone();
                viewport.apply(&mut size)?;
                viewport.screen_size = ScreenSize::parse(&Value::Object(size))?;
            }
            Some(size) => viewport.screen_size = ScreenSize::parse(size)?,
        }
        Ok(viewport)
    }

    /// Takes `mobile`, `deviceScaleFactor`, `hasTouch`, `userAgent` and `allowRemoteUrl` out of `fields`
    /// and into this. Leaves everything else.
    pub fn apply(&mut self, fields: &mut Map<String, Value>) -> Result<()> {
        let mut take = |name: &str| fields.remove(name).filter(|value| !value.is_null());
        let invalid = |name: &str, expected: &str| {
            WebDriverError::InvalidArgument(format!("`{name}` must be {expected}"))
        };
        let flag = |name: &str, value: Value| {
            value
                .as_bool()
                .ok_or_else(|| invalid(name, "true or false"))
        };
        if let Some(value) = take("mobile") {
            self.emulation.mobile = flag("mobile", value)?;
            // A phone has a touch screen, unless `hasTouch` says otherwise.
            self.emulation.has_touch = self.emulation.mobile;
        }
        if let Some(value) = take("hasTouch") {
            self.emulation.has_touch = flag("hasTouch", value)?;
        }
        if let Some(value) = take("allowRemoteUrl") {
            self.allow_remote_url = flag("allowRemoteUrl", value)?;
        }
        if let Some(value) = take("deviceScaleFactor") {
            self.emulation.device_scale_factor = value
                .as_f64()
                .filter(|factor| *factor > 0.0 && *factor <= MAX_DEVICE_SCALE_FACTOR)
                .ok_or_else(|| invalid("deviceScaleFactor", "a number above 0 and at most 10"))?;
        }
        if let Some(value) = take("userAgent") {
            let user_agent = value
                .as_str()
                .map(str::trim)
                .filter(|text| {
                    !text.is_empty()
                        && text.len() <= MAX_USER_AGENT_BYTES
                        && text.bytes().all(|b| matches!(b, b' '..=b'~'))
                })
                .ok_or_else(|| invalid("userAgent", "a line of ASCII text"))?;
            self.emulation.user_agent = Some(user_agent.to_string());
        }
        Ok(())
    }

    #[must_use]
    pub fn to_value(&self) -> Value {
        let emulation = &self.emulation;
        json!({
            "width": self.screen_size.width,
            "height": self.screen_size.height,
            "mobile": emulation.mobile,
            "deviceScaleFactor": emulation.device_scale_factor,
            "hasTouch": emulation.has_touch,
            "userAgent": emulation.user_agent,
            "allowRemoteUrl": self.allow_remote_url,
        })
    }

    /// What is appended to the runtime identifier of a run, for example `@1280x800`,
    /// `@1280x800-headed` or `@393x852-mobile-3x-touch-ua1f2e3d4c`. An app can look and work differently
    /// with each of these, so a walk is only proven for its own. `-remote` is there if flows may open sites
    /// that are not on this computer: a flow can pass only because of that.
    #[must_use]
    pub fn runtime_suffix(&self, headless: bool) -> String {
        let emulation = &self.emulation;
        let mut suffix = format!("@{}x{}", self.screen_size.width, self.screen_size.height);
        if emulation.mobile {
            suffix.push_str("-mobile");
        }
        if emulation.device_scale_factor != 1.0 {
            suffix.push_str(&format!("-{}x", emulation.device_scale_factor));
        }
        if emulation.has_touch {
            suffix.push_str("-touch");
        }
        if let Some(user_agent) = &emulation.user_agent {
            suffix.push_str(&format!("-ua{:08x}", fnv1a(user_agent)));
        }
        if self.allow_remote_url {
            suffix.push_str("-remote");
        }
        if !headless {
            suffix.push_str("-headed");
        }
        suffix
    }
}

impl WebEmulation {
    /// The parameters of `Emulation.setDeviceMetricsOverride`.
    pub(crate) fn metrics(&self, width: u32, height: u32) -> Value {
        let mut metrics = json!({
            "width": width,
            "height": height,
            "deviceScaleFactor": self.device_scale_factor,
            "mobile": self.mobile,
        });
        if self.mobile {
            // Otherwise a phone would report the orientation of the desktop.
            let (kind, angle) = if height >= width {
                ("portraitPrimary", 0)
            } else {
                ("landscapePrimary", 90)
            };
            metrics["screenOrientation"] = json!({ "type": kind, "angle": angle });
        }
        metrics
    }

    /// The other CDP calls that a new page needs, with their parameters.
    pub(crate) fn page_calls(&self) -> Vec<(&'static str, Value)> {
        let mut calls = Vec::new();
        if self.has_touch {
            calls.push((
                "Emulation.setTouchEmulationEnabled",
                json!({ "enabled": true, "maxTouchPoints": TOUCH_POINTS }),
            ));
        }
        if let Some(user_agent) = &self.user_agent {
            let mut params = json!({ "userAgent": user_agent });
            // `navigator.platform`, which some sites also look at.
            let platform = [
                ("iPhone", "iPhone"),
                ("iPad", "iPad"),
                ("Android", "Linux armv81"),
            ]
            .iter()
            .find(|(name, _)| user_agent.contains(name));
            if let Some((_, platform)) = platform {
                params["platform"] = json!(platform);
            }
            calls.push(("Emulation.setUserAgentOverride", params));
        }
        calls
    }
}

fn fnv1a(text: &str) -> u32 {
    text.bytes().fold(0x811c_9dc5, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_screen_size_is_a_desktop_browser() {
        for value in [json!("1440x900"), json!({"width": 1440, "height": 900})] {
            let viewport = WebViewport::parse(Some(&value)).unwrap();
            assert_eq!(
                viewport,
                WebViewport {
                    screen_size: ScreenSize::new(1440, 900).unwrap(),
                    ..WebViewport::default()
                }
            );
            // Walks that were remembered before there was emulation must keep their runtime.
            assert_eq!(viewport.runtime_suffix(true), "@1440x900");
            assert_eq!(viewport.runtime_suffix(false), "@1440x900-headed");
            assert!(viewport.emulation.page_calls().is_empty());
        }
        assert_eq!(WebViewport::parse(None).unwrap(), WebViewport::default());
    }

    #[test]
    fn a_run_that_may_open_remote_sites_has_a_runtime_of_its_own() {
        let local = WebViewport::default();
        let remote = WebViewport {
            allow_remote_url: true,
            ..WebViewport::default()
        };
        for (headless, expected) in [
            (true, "@1280x720-remote"),
            (false, "@1280x720-remote-headed"),
        ] {
            assert_eq!(remote.runtime_suffix(headless), expected);
            // The gate compares the end of the runtime.
            let (local, runtime) = (
                local.runtime_suffix(headless),
                format!("chromium-1{expected}"),
            );
            assert!(!runtime.ends_with(&local), "{runtime} {local}");
        }
    }

    #[test]
    fn profiles_survive_the_way_through_json() {
        for (name, suffix) in [
            ("iphone-15", "@393x852-mobile-3x-touch-ua"),
            ("Pixel-8", "@412x915-mobile-2.625x-touch-ua"),
            ("ipad", "@820x1180-mobile-2x-touch-ua"),
        ] {
            let mut viewport = WebViewport::profile(name).unwrap();
            viewport.allow_remote_url = true;
            let parsed = WebViewport::parse(Some(&viewport.to_value())).unwrap();
            assert_eq!(parsed, viewport);
            assert!(viewport.runtime_suffix(true).starts_with(suffix));
        }
        let err = WebViewport::profile("nokia-3310").unwrap_err().to_string();
        assert!(err.contains("iphone-15, pixel-8, ipad"), "{err}");
    }

    #[test]
    fn single_settings_win_over_a_profile_and_are_checked() {
        let mut viewport = WebViewport::profile("pixel-8").unwrap();
        let Value::Object(mut fields) =
            json!({"deviceScaleFactor": 2, "hasTouch": false, "userAgent": "Test/1", "other": 1})
        else {
            unreachable!();
        };
        viewport.apply(&mut fields).unwrap();
        assert_eq!(Value::Object(fields), json!({"other": 1}));
        assert_eq!(
            viewport.emulation,
            WebEmulation {
                mobile: true,
                device_scale_factor: 2.0,
                has_touch: false,
                user_agent: Some("Test/1".to_string()),
            }
        );
        for (name, value) in [
            ("mobile", json!("yes")),
            ("hasTouch", json!(1)),
            ("allowRemoteUrl", json!("true")),
            ("deviceScaleFactor", json!(0)),
            ("deviceScaleFactor", json!(11)),
            ("userAgent", json!("")),
            ("userAgent", json!("a\r\nb")),
        ] {
            let mut fields = Map::from_iter([(name.to_string(), value)]);
            let err = WebViewport::default().apply(&mut fields).unwrap_err();
            assert!(err.to_string().contains(name), "{err}");
        }
    }

    #[test]
    fn cdp_gets_the_whole_device() {
        let phone = WebViewport::profile("iphone-15").unwrap().emulation;
        assert_eq!(
            phone.metrics(393, 852),
            json!({
                "width": 393, "height": 852, "deviceScaleFactor": 3.0, "mobile": true,
                "screenOrientation": { "type": "portraitPrimary", "angle": 0 },
            })
        );
        let calls = phone.page_calls();
        assert_eq!(calls[0].0, "Emulation.setTouchEmulationEnabled");
        assert_eq!(calls[0].1["enabled"], true);
        assert_eq!(calls[1].0, "Emulation.setUserAgentOverride");
        assert_eq!(calls[1].1["platform"], "iPhone");
    }
}
