//! Native `adb` wrapper: fail-closed binary discovery and `ro.serialno` pinning,
//! rotation-aware display bounds (`DEJA-85`), cached wake/keyguard lock guard,
//! `AnimationScaleGuard`, `AdbForwardGuard`, and Android app lifecycle commands.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use deja_core::LaunchArgumentValue;
use deja_flow::UiSize;
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::apk::extract_apk_package_id_from_path;
use crate::cache::is_executable_file;
use crate::error::{AndroidDriverError, Result};
use crate::process::{
    AGENT_PACKAGE_ID, apply_adb_env, apply_adb_env_std, run_sync_command_bounded, validate_serial,
};

/// Default timeout for control/query `adb` commands (`devices`, `getprop`, `shell`, `forward`, `screencap`).
pub const DEFAULT_ADB_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

/// Default timeout for bulk-transfer `adb` commands (`install`, `uninstall`, `push`).
pub const DEFAULT_ADB_TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const DROP_ADB_TIMEOUT: Duration = Duration::from_millis(800);
const ANIMATION_SCALE_KEYS: [&str; 3] = [
    "window_animation_scale",
    "transition_animation_scale",
    "animator_duration_scale",
];

/// Returns `true` when `serial` identifies a TCP/IP (`host:port`) or Android wireless debugging
/// mDNS transport (`._adb-tls-connect._tcp`, `._adb._tcp`) rather than a raw USB hardware serial.
#[must_use]
pub fn is_wireless_or_tcp_serial(serial: &str) -> bool {
    serial.contains(':')
        || serial.ends_with("._adb-tls-connect._tcp")
        || serial.contains("._adb-tls-connect._tcp.")
        || serial.ends_with("._adb._tcp")
        || serial.contains("._adb._tcp.")
}

/// Start of an `ADB_SERVER_SOCKET` that names a Unix socket file.
pub const ADB_SOCKET_FILE_PREFIX: &str = "localfilesystem:";

static MEDIA_NONCE: AtomicU64 = AtomicU64::new(0);

/// Parsed device line from `adb devices -l`, optionally enriched with verified `ro.serialno`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbDevice {
    pub serial: String,
    pub state: String,
    pub product: Option<String>,
    pub model: Option<String>,
    pub device: Option<String>,
    pub transport_id: Option<String>,
    /// Verified `ro.serialno` hardware serial populated by [`Adb::resolve_target_device`] for
    /// non-emulator physical devices so USB and wireless transports share one lock identity.
    pub hardware_serial: Option<String>,
}

/// Computes the canonical advisory lock identity key for an Android target.
///
/// Physical devices lock by verified `ro.serialno` (`hw-<ro.serialno>`) so concurrent sessions
/// addressing the same phone over USB and wireless/TCP ADB contend on the exact same lock file.
#[must_use]
pub fn device_lock_key(transport_serial: &str, hardware_serial: Option<&str>) -> String {
    if let Some(hw) = hardware_serial.map(str::trim).filter(|s| !s.is_empty()) {
        format!("hw-{hw}")
    } else {
        transport_serial.to_string()
    }
}

/// A shell command that runs `command` only on the device with the [`device_lock_key`] `lock_key`, and fails on
/// any other. A TCP address can belong to another phone by now, and only the device itself can check that
/// without a gap. The other keys always name the same device.
#[must_use]
pub fn only_on_device(lock_key: &str, command: &str) -> String {
    match lock_key.strip_prefix("hw-") {
        Some(hardware_serial) => format!(
            "[ \"$(getprop ro.serialno)\" = {} ] && {{ {command}; }}",
            shell_quote(hardware_serial)
        ),
        None => command.to_string(),
    }
}

/// `path` without symlinks. The socket may not exist yet, so this resolves the nearest directory that does
/// and keeps the rest of the path. A symlink to a missing file is followed too: the path must not change
/// once the server creates the socket.
fn resolve_socket_path(path: &Path) -> PathBuf {
    // As in the kernel, which gives up on a symlink loop.
    const MAX_DANGLING_LINKS: usize = 40;
    let mut path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for _ in 0..MAX_DANGLING_LINKS {
        let Some((dir, rest)) = path.ancestors().find_map(|ancestor| {
            let rest = path.strip_prefix(ancestor).ok()?;
            Some((fs::canonicalize(ancestor).ok()?, rest))
        }) else {
            break;
        };
        let mut below = rest.components();
        let Some(first) = below.next() else {
            return dir;
        };
        let Ok(target) = fs::read_link(dir.join(first)) else {
            return dir.join(rest);
        };
        let mut next = dir.join(target);
        // Joining an empty path would add a trailing slash.
        if !below.as_path().as_os_str().is_empty() {
            next.push(below.as_path());
        }
        path = next;
    }
    path
}

const DEFAULT_ADB_PORT: &str = "5037";

/// The ADB server that the variables of an environment select, as `adb` reads them.
#[derive(Debug, PartialEq, Eq)]
enum AdbServer<'a> {
    Tcp { host: &'a str, port: &'a str },
    SocketFile(&'a str),
    Other(&'a str),
}

fn selected_adb_server(env: &BTreeMap<String, String>) -> AdbServer<'_> {
    let var = |name: &str| env.get(name).map(|v| v.trim()).filter(|v| !v.is_empty());
    // Like `adb`, which ignores the other two variables if this one is set.
    let (host, port) = match var("ADB_SERVER_SOCKET") {
        Some(socket) => {
            if let Some(path) = socket.strip_prefix(ADB_SOCKET_FILE_PREFIX) {
                return AdbServer::SocketFile(path);
            }
            let Some(address) = socket.strip_prefix("tcp:") else {
                return AdbServer::Other(socket);
            };
            let is_port = |text: &str| text.parse::<u16>().is_ok();
            match address.rsplit_once(':') {
                Some((host, port)) if is_port(port) => (host, port),
                None if is_port(address) => ("localhost", address),
                _ => (address, DEFAULT_ADB_PORT),
            }
        }
        None => (
            var("ANDROID_ADB_SERVER_ADDRESS").unwrap_or("localhost"),
            var("ANDROID_ADB_SERVER_PORT").unwrap_or(DEFAULT_ADB_PORT),
        ),
    };
    AdbServer::Tcp { host, port }
}

/// Whether only an IPv6 server answers on `port` of this computer. `adb` tries IPv4 first for `localhost`,
/// and then uses that server.
fn is_ipv6_only_localhost(port: &str) -> bool {
    const TIMEOUT: Duration = Duration::from_millis(200);
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    let answers = |ip: IpAddr| TcpStream::connect_timeout(&(ip, port).into(), TIMEOUT).is_ok();
    !answers(Ipv4Addr::LOCALHOST.into()) && answers(Ipv6Addr::LOCALHOST.into())
}

/// The ADB server that `env` selects, or `None` for the default one on this computer. Different spellings
/// of one endpoint give the same result. It is made of bytes because a socket path may not be UTF-8.
fn custom_adb_server(env: &BTreeMap<String, String>) -> Option<Vec<u8>> {
    let (host, port) = match selected_adb_server(env) {
        AdbServer::SocketFile(path) => {
            let mut server = ADB_SOCKET_FILE_PREFIX.as_bytes().to_vec();
            let path = resolve_socket_path(Path::new(path));
            server.extend_from_slice(path.as_os_str().as_encoded_bytes());
            return Some(server);
        }
        AdbServer::Other(socket) => return Some(socket.as_bytes().to_vec()),
        AdbServer::Tcp { host, port } => (host.to_ascii_lowercase(), port),
    };
    // A server on `::1` is a different one than on `127.0.0.1`, even on the same port.
    let host = match host.as_str() {
        "" | "localhost" if is_ipv6_only_localhost(port) => "[::1]",
        "" | "127.0.0.1" => "localhost",
        "::1" => "[::1]",
        host => host,
    };
    (host != "localhost" || port != DEFAULT_ADB_PORT)
        .then(|| format!("tcp:{host}:{port}").into_bytes())
}

/// Whether `addr` belongs to this computer: `can_bind` tells if a socket can be bound to an address, which
/// only works for one of its own. A link-local IPv6 address needs its scope for that.
fn is_local_socket_addr(mut addr: SocketAddr, can_bind: impl Fn(SocketAddr) -> bool) -> bool {
    addr.set_port(0);
    addr.ip().is_loopback() || can_bind(addr)
}

/// Whether a host with these addresses is this computer. `adb` can connect to any of them, so a single
/// remote one is too many.
fn are_all_local(
    addrs: impl IntoIterator<Item = SocketAddr>,
    can_bind: impl Fn(SocketAddr) -> bool,
) -> bool {
    let mut addrs = addrs.into_iter().peekable();
    addrs.peek().is_some() && addrs.all(|addr| is_local_socket_addr(addr, &can_bind))
}

/// Fails if `env` selects an ADB server on another computer. `adb forward` opens its port on the loopback
/// interface of the server, so the driver could never reach the agent.
pub(crate) async fn ensure_forwards_are_reachable(env: &BTreeMap<String, String>) -> Result<()> {
    const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
    let AdbServer::Tcp { host, .. } = selected_adb_server(env) else {
        return Ok(());
    };
    let name = host.trim_start_matches('[').trim_end_matches(']');
    if name.is_empty() || name.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    // An IP address needs no lookup, and comes back as it is.
    let found = tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, 0))).await;
    if let Ok(Ok(addrs)) = found
        && are_all_local(addrs, |addr| UdpSocket::bind(addr).is_ok())
    {
        return Ok(());
    }
    Err(AndroidDriverError::InvalidArgument(format!(
        "the ADB server host `{host}` is not this computer, or has an address of another one, and Déjà \
         cannot reach the ports that a server there forwards. \
         Run Déjà on that computer, or unset ADB_SERVER_SOCKET and ANDROID_ADB_SERVER_ADDRESS and add the \
         device here with `adb connect`"
    )))
}

/// `serial` with the ADB server it belongs to, for use in locks. Every server can have its own
/// `emulator-5554`; other serials name one device wherever they are used. With the default server, the
/// result is `serial` itself.
#[must_use]
pub fn server_scoped_serial(serial: &str, env: &BTreeMap<String, String>) -> String {
    if !serial.starts_with("emulator-") {
        return serial.to_string();
    }
    match custom_adb_server(env) {
        Some(server) => {
            let digest = hex::encode(Sha256::digest(&server));
            format!("{serial}@{}", &digest[..16])
        }
        None => serial.to_string(),
    }
}

/// [`device_lock_key`] of a device that no driver exists for yet. Only a wireless transport needs `adb`
/// for this: an emulator locks by its [`server_scoped_serial`], and a USB serial is the hardware serial.
pub async fn resolve_device_lock_key(
    serial: &str,
    env: &BTreeMap<String, String>,
    cancel: &CancellationToken,
) -> Result<String> {
    let serial = validate_serial(serial)?;
    if serial.starts_with("emulator-") {
        return Ok(device_lock_key(&server_scoped_serial(&serial, env), None));
    }
    if !is_wireless_or_tcp_serial(&serial) {
        return Ok(device_lock_key(&serial, Some(&serial)));
    }
    let device = Adb::discover(env.clone())?
        .resolve_target_device(&serial, cancel)
        .await?;
    Ok(device_lock_key(&serial, device.hardware_serial.as_deref()))
}

/// Parses device wall-clock epoch milliseconds from `date +%s%3N` (12+ digits) or `date +%s`
/// (9–11 digits, converted to ms). Returns `None` when toybox/toolbox prints literal `%N`/`N`.
#[must_use]
pub fn parse_device_epoch_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = trimmed.parse::<u64>().ok()?;
    if trimmed.len() >= 12 {
        Some(val)
    } else if (9..=11).contains(&trimmed.len()) {
        val.checked_mul(1_000)
    } else {
        None
    }
}

/// Translates a host epoch timestamp (ms) into device wall-clock time using
/// `offset_ms = device_epoch_ms - host_epoch_ms`, clamping cleanly to `0..=u64::MAX`.
#[must_use]
pub fn apply_clock_offset_ms(host_epoch_ms: u64, offset_ms: i64) -> u64 {
    let shifted = i128::from(host_epoch_ms) + i128::from(offset_ms);
    if shifted <= 0 {
        0
    } else if shifted >= i128::from(u64::MAX) {
        u64::MAX
    } else {
        shifted as u64
    }
}

/// Power wakefulness parsed from `dumpsys power`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wakefulness {
    Awake,
    Dozing,
    Asleep,
    Unknown,
}

/// Discovers the `adb` executable following strict precedence:
///
/// 1. `DEJA_ADB` (if set and non-empty): resolved to an absolute path and validated as an
///    existing regular executable file — **fails closed** on error without falling back.
/// 2. `ANDROID_HOME/platform-tools/adb`
/// 3. `ANDROID_SDK_ROOT/platform-tools/adb`
/// 4. `PATH` lookup for `adb`
/// 5. Standard OS fallback (`$HOME/Library/Android/sdk/platform-tools/adb` / `$HOME/Android/Sdk/platform-tools/adb`)
pub fn discover_adb(env: &BTreeMap<String, String>) -> Result<PathBuf> {
    discover_adb_with_cwd(env, None)
}

pub(crate) fn discover_adb_with_cwd(
    env: &BTreeMap<String, String>,
    cwd_override: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(raw) = env.get("DEJA_ADB") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let raw_path = PathBuf::from(trimmed);
            let resolved = if raw_path.is_absolute() {
                raw_path
            } else {
                let base = match cwd_override {
                    Some(d) => d.to_path_buf(),
                    None => std::env::current_dir().map_err(|err| {
                        AndroidDriverError::InvalidAdbPath {
                            source_var: "DEJA_ADB".to_string(),
                            path: raw_path.clone(),
                            reason: format!("failed to resolve current working directory: {err}"),
                        }
                    })?,
                };
                base.join(raw_path)
            };
            validate_executable_override("DEJA_ADB", &resolved)?;
            return Ok(resolved);
        }
    }

    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(sdk) = env.get(var).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let cand = PathBuf::from(sdk)
                .join("platform-tools")
                .join(adb_bin_name());
            if is_executable_file(&cand) {
                return Ok(cand);
            }
        }
    }

    if let Some(path_var) = env.get("PATH").filter(|v| !v.is_empty()) {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join(adb_bin_name());
            if is_executable_file(&cand) {
                return Ok(cand);
            }
        }
    }

    if let Some(home) = env
        .get("HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
    {
        for rel in [
            "Library/Android/sdk/platform-tools",
            "Android/Sdk/platform-tools",
        ] {
            let cand = home.join(rel).join(adb_bin_name());
            if is_executable_file(&cand) {
                return Ok(cand);
            }
        }
    }

    Err(AndroidDriverError::AdbNotFound(
        "install Android Platform-Tools and add platform-tools to PATH, set ANDROID_HOME, or set DEJA_ADB"
            .to_string(),
    ))
}

fn adb_bin_name() -> &'static str {
    #[cfg(windows)]
    {
        "adb.exe"
    }
    #[cfg(not(windows))]
    {
        "adb"
    }
}

fn validate_executable_override(var: &str, path: &Path) -> Result<()> {
    let meta = fs::metadata(path).map_err(|err| AndroidDriverError::InvalidAdbPath {
        source_var: var.to_string(),
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    if !meta.is_file() {
        return Err(AndroidDriverError::InvalidAdbPath {
            source_var: var.to_string(),
            path: path.to_path_buf(),
            reason: "path is not a regular file".to_string(),
        });
    }
    if !is_executable_file(path) {
        return Err(AndroidDriverError::InvalidAdbPath {
            source_var: var.to_string(),
            path: path.to_path_buf(),
            reason: "file is not executable".to_string(),
        });
    }
    Ok(())
}

/// Validates an Android application package ID (reverse-DNS format, no shell/control chars).
pub fn validate_package_id(pkg: &str) -> Result<String> {
    if pkg.is_empty() || pkg.len() > 255 || !pkg.contains('.') {
        return Err(AndroidDriverError::InvalidPackageId(pkg.to_string()));
    }
    for segment in pkg.split('.') {
        let mut bytes = segment.bytes();
        let Some(first) = bytes.next() else {
            return Err(AndroidDriverError::InvalidPackageId(pkg.to_string()));
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return Err(AndroidDriverError::InvalidPackageId(pkg.to_string()));
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(AndroidDriverError::InvalidPackageId(pkg.to_string()));
        }
    }
    Ok(pkg.to_string())
}

/// Validates a launch argument extra key (no shell metacharacters, NUL, or whitespace).
pub fn validate_extra_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.starts_with('-')
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
    {
        return Err(AndroidDriverError::InvalidArgument(format!(
            "invalid Android launch argument key `{key}`"
        )));
    }
    Ok(())
}

/// Validates a URL for `openLink` (no NUL/CR/LF, valid RFC 3986 scheme).
pub fn validate_open_link_url(url: &str) -> Result<String> {
    if url.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err(AndroidDriverError::InvalidArgument(
            "URL must not contain NUL, CR, or LF characters".to_string(),
        ));
    }
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(AndroidDriverError::InvalidArgument(format!(
            "invalid URL `{url}`"
        )));
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|err| {
        AndroidDriverError::InvalidArgument(format!("invalid URL `{trimmed}`: {err}"))
    })?;
    if parsed.scheme().is_empty() {
        return Err(AndroidDriverError::InvalidArgument(format!(
            "URL `{trimmed}` is missing a scheme"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates media paths for `addMedia` (non-empty list of existing regular non-symlink UTF-8 files).
pub fn validate_media_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if paths.is_empty() {
        return Err(AndroidDriverError::InvalidArgument(
            "add_media requires at least one file path".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let path_str = path.to_str().ok_or_else(|| {
            AndroidDriverError::InvalidPath(format!("non-UTF-8 media path: {}", path.display()))
        })?;
        if path_str.is_empty() || path_str.starts_with('-') || path_str.contains('\0') {
            return Err(AndroidDriverError::InvalidPath(format!(
                "invalid media path: {path_str}"
            )));
        }
        let meta = fs::symlink_metadata(path).map_err(|err| {
            AndroidDriverError::InvalidPath(format!(
                "media file does not exist or cannot be stat'd ({}): {err}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(AndroidDriverError::InvalidPath(format!(
                "refusing symlink media file: {}",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Err(AndroidDriverError::InvalidPath(format!(
                "media path is not a regular file: {}",
                path.display()
            )));
        }
        out.push(path.clone());
    }
    Ok(out)
}

/// POSIX single-quote escaping for arguments concatenated by `adb shell`.
#[must_use]
pub fn shell_quote(raw: &str) -> String {
    let mut quoted = String::with_capacity(raw.len() + 2);
    quoted.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// Parses `adb devices -l` stdout into structured [`AdbDevice`] entries.
#[must_use]
pub fn parse_adb_devices_l(stdout: &str) -> Vec<AdbDevice> {
    let mut devices = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("List of devices") || line.starts_with("* daemon") {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        let mut product = None;
        let mut model = None;
        let mut device = None;
        let mut transport_id = None;
        for token in parts {
            if let Some(v) = token.strip_prefix("product:") {
                product = Some(v.to_string());
            } else if let Some(v) = token.strip_prefix("model:") {
                model = Some(v.to_string());
            } else if let Some(v) = token.strip_prefix("device:") {
                device = Some(v.to_string());
            } else if let Some(v) = token.strip_prefix("transport_id:") {
                transport_id = Some(v.to_string());
            }
        }
        devices.push(AdbDevice {
            serial: serial.to_string(),
            state: state.to_string(),
            product,
            model,
            device,
            transport_id,
            hardware_serial: None,
        });
    }
    devices
}

/// Parses rotation-aware display bounds from `dumpsys window displays` (`cur=<W>x<H>`).
#[must_use]
pub fn parse_display_bounds(dumpsys_output: &str) -> Option<UiSize> {
    for line in dumpsys_output.lines() {
        if let Some(pos) = line.find("cur=") {
            let after = &line[pos + 4..];
            let token = after.split_whitespace().next().unwrap_or("");
            if let Some(size) = parse_wxh(token) {
                return Some(size);
            }
        }
    }
    None
}

/// Parses pixels per dp from the display lines of `dumpsys window` or `dumpsys window displays`,
/// such as `init=1080x2400 420dpi base=720x1600 320dpi cur=...`. `base` is only there when the size or
/// density is overridden, and then it wins. Uses the first display, which is the default one.
#[must_use]
pub fn parse_display_density(dumpsys_output: &str) -> Option<f64> {
    let line = dumpsys_output
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("init=") && line.contains("dpi"))?;
    let dpi_after = |marker: &str| {
        let (_, rest) = line.split_once(marker)?;
        let dpi = rest.split_whitespace().nth(1)?.strip_suffix("dpi")?;
        dpi.parse::<u32>().ok().filter(|dpi| *dpi > 0)
    };
    dpi_after("base=")
        .or_else(|| dpi_after("init="))
        .map(|dpi| f64::from(dpi) / 160.0)
}

/// Parses `wm size` output, preferring `Override size:` over `Physical size:`.
#[must_use]
pub fn parse_wm_size(wm_output: &str) -> Option<UiSize> {
    let mut physical = None;
    for line in wm_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Override size:")
            && let Some(size) = parse_wxh(rest.trim())
        {
            return Some(size);
        }
        if let Some(rest) = trimmed.strip_prefix("Physical size:")
            && let Some(size) = parse_wxh(rest.trim())
        {
            physical = Some(size);
        }
    }
    physical
}

fn parse_wxh(token: &str) -> Option<UiSize> {
    let cleaned = token.trim().trim_end_matches([',', ')']);
    let (w_str, h_str) = cleaned
        .split_once('x')
        .or_else(|| cleaned.split_once('X'))?;
    let w: u32 = w_str.trim().parse().ok()?;
    let h: u32 = h_str.trim().parse().ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    Some(UiSize::new(f64::from(w), f64::from(h)))
}

/// Parses `mWakefulness=...` from `dumpsys power`.
#[must_use]
pub fn parse_wakefulness(dumpsys_power: &str) -> Wakefulness {
    for line in dumpsys_power.lines() {
        let trimmed = line.trim();
        if let Some(pos) = trimmed.find("mWakefulness=") {
            let val = trimmed[pos + "mWakefulness=".len()..]
                .split_whitespace()
                .next()
                .unwrap_or("");
            if val.eq_ignore_ascii_case("Awake") {
                return Wakefulness::Awake;
            }
            if val.eq_ignore_ascii_case("Dozing") {
                return Wakefulness::Dozing;
            }
            if val.eq_ignore_ascii_case("Asleep") {
                return Wakefulness::Asleep;
            }
        }
    }
    Wakefulness::Unknown
}

/// Parses keyguard/lock-screen visibility from `dumpsys window` (API 24..36 variations).
#[must_use]
pub fn parse_keyguard_showing(dumpsys_window: &str) -> Option<bool> {
    let mut saw_false = false;
    for line in dumpsys_window.lines() {
        let trimmed = line.trim();
        for key in [
            "isKeyguardShowing=",
            "mShowingLockscreen=",
            "mDreamingLockscreen=",
            "isStatusBarKeyguard=",
            "mKeyguardShowing=",
        ] {
            if let Some(pos) = trimmed.find(key) {
                let raw = trimmed[pos + key.len()..]
                    .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == '}')
                    .next()
                    .unwrap_or("");
                if raw.eq_ignore_ascii_case("true") {
                    return Some(true);
                }
                if raw.eq_ignore_ascii_case("false") {
                    saw_false = true;
                }
            }
        }
    }
    saw_false.then_some(false)
}

/// Parses `getprop ro.build.version.sdk` into `"android-<sdk>"` (`DEJA-55`).
pub fn parse_android_runtime_sdk(raw_sdk: &str) -> Result<String> {
    let trimmed = raw_sdk.trim();
    let sdk: u32 = trimmed.parse().map_err(|_| {
        AndroidDriverError::InvalidArgument(format!(
            "unexpected `ro.build.version.sdk` output: {raw_sdk:?}"
        ))
    })?;
    if sdk == 0 {
        return Err(AndroidDriverError::InvalidArgument(
            "`ro.build.version.sdk` reported 0".to_string(),
        ));
    }
    Ok(format!("android-{sdk}"))
}

/// Oldest Android API level that the agent APK can be installed on (its `minSdkVersion`).
pub const MIN_ANDROID_API_LEVEL: u32 = 24;

/// API level of a runtime identifier made by [`parse_android_runtime_sdk`].
#[must_use]
pub fn android_runtime_api_level(runtime: &str) -> Option<u32> {
    runtime.strip_prefix("android-")?.parse().ok()
}

/// Known platform runtime permissions (API 23–36). Used to recognize runtime entries in
/// `dumpsys package <pkg>` and as the `all` fallback when the package dump is unavailable.
const KNOWN_ANDROID_RUNTIME_PERMISSIONS: &[&str] = &[
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.RECORD_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.BODY_SENSORS",
    "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.UWB_RANGING",
    "android.permission.RANGING",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.ACCEPT_HANDOVER",
];

fn is_known_android_runtime_permission(perm: &str) -> bool {
    KNOWN_ANDROID_RUNTIME_PERMISSIONS.contains(&perm)
}

/// Extracts the runtime permissions requested by an installed package from
/// `dumpsys package <pkg>`, preserving declaration order without duplicates.
///
/// A requested permission counts as runtime when it is a known platform runtime permission or
/// when the device itself lists it under `runtime permissions:` (custom, vendor, or newer-API
/// permissions). Returns `None` when the dump has no package record.
#[must_use]
pub fn parse_requested_runtime_permissions(dumpsys_package: &str) -> Option<Vec<String>> {
    #[derive(Clone, Copy)]
    enum Section {
        Requested,
        Runtime,
    }

    let mut has_package = false;
    let mut requested: Vec<&str> = Vec::new();
    let mut device_runtime: Vec<&str> = Vec::new();
    let mut section: Option<(Section, usize)> = None;

    for line in dumpsys_package.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if section.is_some_and(|(_, section_indent)| indent <= section_indent) {
            section = None;
        }
        if let Some((kind, _)) = section {
            let name = trimmed
                .split(|c: char| c == ':' || c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            let names = match kind {
                Section::Requested => &mut requested,
                Section::Runtime => &mut device_runtime,
            };
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
            continue;
        }
        match trimmed {
            "requested permissions:" => section = Some((Section::Requested, indent)),
            "runtime permissions:" => section = Some((Section::Runtime, indent)),
            _ if trimmed.starts_with("Package [") => has_package = true,
            _ => {}
        }
    }

    has_package.then(|| {
        requested
            .into_iter()
            .filter(|perm| {
                is_known_android_runtime_permission(perm) || device_runtime.contains(perm)
            })
            .map(ToString::to_string)
            .collect()
    })
}

/// Maps Maestro/Déjà permission names onto Android runtime permissions (fail-closed).
pub fn map_android_permissions(raw_key: &str) -> Result<Vec<String>> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Err(AndroidDriverError::InvalidArgument(
            "empty Android permission key".to_string(),
        ));
    }
    if trimmed.starts_with("android.permission.") {
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        {
            return Err(AndroidDriverError::InvalidArgument(format!(
                "invalid Android permission `{trimmed}`"
            )));
        }
        return Ok(vec![trimmed.to_string()]);
    }

    let mapped: &[&str] = match trimmed.to_ascii_lowercase().as_str() {
        "all" => KNOWN_ANDROID_RUNTIME_PERMISSIONS,
        "camera" => &["android.permission.CAMERA"],
        "location" => &[
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
        ],
        // Background access can only be granted after foreground access. API levels below 29 do not know
        // it, and `set_permissions` skips it there.
        "location-always" | "location_always" => &[
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
        ],
        "contacts" | "contacts-limited" | "contacts_limited" => &[
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
        ],
        "calendar" => &[
            "android.permission.READ_CALENDAR",
            "android.permission.WRITE_CALENDAR",
        ],
        "photos" | "photos-add" | "photos_add" | "medialibrary" | "media-library"
        | "media_library" | "storage" => &[
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
        ],
        "microphone" => &["android.permission.RECORD_AUDIO"],
        "notifications" => &["android.permission.POST_NOTIFICATIONS"],
        "phone" => &[
            "android.permission.READ_PHONE_STATE",
            "android.permission.CALL_PHONE",
        ],
        "sms" => &["android.permission.READ_SMS", "android.permission.SEND_SMS"],
        "bluetooth" => &[
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH_SCAN",
        ],
        "activity_recognition" | "motion" => &["android.permission.ACTIVITY_RECOGNITION"],
        _ => {
            return Err(AndroidDriverError::InvalidArgument(format!(
                "unsupported Android permission `{raw_key}`"
            )));
        }
    };
    Ok(mapped.iter().map(|s| (*s).to_string()).collect())
}

/// Maps Maestro/Déjà permission action (`allow`/`deny`/`unset`) to `grant` or `revoke`.
pub fn map_android_permission_action(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" | "grant" => Ok("grant"),
        "deny" | "revoke" | "unset" | "reset" => Ok("revoke"),
        _ => Err(AndroidDriverError::InvalidArgument(format!(
            "unsupported Android permission action `{raw}` (expected allow, deny, or unset)"
        ))),
    }
}

fn transport_target(transport_id: &str) -> [String; 2] {
    ["-t".to_string(), transport_id.to_string()]
}

/// Wrapper around an explicit `adb` executable path and isolated environment map.
#[derive(Debug, Clone)]
pub struct Adb {
    path: PathBuf,
    env: BTreeMap<String, String>,
    command_timeout: Duration,
    transfer_timeout: Duration,
    /// Shared by all clones, see [`Self::pin_transport`].
    pin: Arc<StdMutex<Option<PinnedTransport>>>,
}

/// The connection to a wireless device that was checked to be the right one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PinnedTransport {
    serial: String,
    transport_id: String,
}

impl Adb {
    pub fn discover(env: BTreeMap<String, String>) -> Result<Self> {
        let path = discover_adb(&env)?;
        Ok(Self {
            // `apply_adb_env` can change the directory that `adb` starts in.
            path: std::path::absolute(&path).unwrap_or(path),
            env,
            command_timeout: DEFAULT_ADB_COMMAND_TIMEOUT,
            transfer_timeout: DEFAULT_ADB_TRANSFER_TIMEOUT,
            pin: Arc::default(),
        })
    }

    #[must_use]
    pub fn from_path(path: PathBuf, env: BTreeMap<String, String>) -> Self {
        Self {
            path,
            env,
            command_timeout: DEFAULT_ADB_COMMAND_TIMEOUT,
            transfer_timeout: DEFAULT_ADB_TRANSFER_TIMEOUT,
            pin: Arc::default(),
        }
    }

    #[must_use]
    pub fn with_timeouts(mut self, command_timeout: Duration, transfer_timeout: Duration) -> Self {
        self.command_timeout = command_timeout.max(Duration::from_millis(1));
        self.transfer_timeout = transfer_timeout.max(Duration::from_millis(1));
        self
    }

    /// From now on, commands for the wireless `serial` only use the connection with this id from
    /// `adb devices -l`. Once it is gone, they fail, even if another device has the same address by then.
    /// Other serials always name the same device, so they need no pin. `None` is for an `adb` that is too old
    /// to have such ids.
    pub(crate) fn pin_transport(&self, serial: &str, transport_id: Option<String>) {
        let pin = transport_id.map(|transport_id| PinnedTransport {
            serial: serial.trim().to_string(),
            transport_id,
        });
        *self.pin.lock().unwrap_or_else(|p| p.into_inner()) =
            pin.filter(|_| is_wireless_or_tcp_serial(serial));
    }

    /// This `adb` for commands that check the device themselves, such as those of [`only_on_device`]. They
    /// may use a new connection to it.
    pub(crate) fn unpinned(&self) -> Self {
        Self {
            pin: Arc::default(),
            ..self.clone()
        }
    }

    /// The options that select the device `serial`.
    pub(crate) fn target(&self, serial: &str) -> [String; 2] {
        let pin = self.pin.lock().unwrap_or_else(|p| p.into_inner());
        match pin.as_ref().filter(|pin| pin.serial == serial) {
            Some(pin) => transport_target(&pin.transport_id),
            None => ["-s".to_string(), serial.to_string()],
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    async fn run_raw_with_timeout(
        &self,
        args: &[&str],
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<std::process::Output> {
        self.run_with_io(args, Stdio::null(), Stdio::piped(), timeout, cancel)
            .await
    }

    async fn run_with_io(
        &self,
        args: &[&str],
        stdin: Stdio,
        stdout: Stdio,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<std::process::Output> {
        if cancel.is_cancelled() {
            return Err(AndroidDriverError::Cancelled);
        }
        let mut cmd = Command::new(&self.path);
        cmd.args(args)
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        apply_adb_env(&mut cmd, &self.env);

        debug!(
            program = %self.path.display(),
            subcommand = args.first().copied().unwrap_or(""),
            timeout_ms = timeout.as_millis() as u64,
            "running adb"
        );
        let child = cmd
            .spawn()
            .map_err(|source| AndroidDriverError::CommandSpawn {
                program: self.path.display().to_string(),
                source,
            })?;
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(AndroidDriverError::Cancelled),
            timed = tokio::time::timeout(timeout, child.wait_with_output()) => match timed {
                Ok(Ok(out)) => Ok(out),
                Ok(Err(source)) => Err(AndroidDriverError::Io {
                    context: format!("wait for `adb {}`", args.join(" ")),
                    source,
                }),
                Err(_) => Err(AndroidDriverError::Timeout(format!(
                    "`adb {}` timed out after {}ms",
                    args.join(" "),
                    timeout.as_millis()
                ))),
            },
        }
    }

    async fn run_raw(
        &self,
        args: &[&str],
        cancel: &CancellationToken,
    ) -> Result<std::process::Output> {
        self.run_raw_with_timeout(args, self.command_timeout, cancel)
            .await
    }

    async fn run_ok_with_timeout(
        &self,
        args: &[&str],
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<std::process::Output> {
        let out = self.run_raw_with_timeout(args, timeout, cancel).await?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if stderr.is_empty() { stdout } else { stderr };
            return Err(AndroidDriverError::CommandFailed {
                program: self.path.display().to_string(),
                args: args.join(" "),
                status: out.status.code(),
                stderr: detail,
            });
        }
        Ok(out)
    }

    async fn run_ok(
        &self,
        args: &[&str],
        cancel: &CancellationToken,
    ) -> Result<std::process::Output> {
        self.run_ok_with_timeout(args, self.command_timeout, cancel)
            .await
    }

    async fn run_ok_transfer(
        &self,
        args: &[&str],
        cancel: &CancellationToken,
    ) -> Result<std::process::Output> {
        self.run_ok_with_timeout(args, self.transfer_timeout, cancel)
            .await
    }

    pub async fn version(&self, cancel: &CancellationToken) -> Result<String> {
        let out = self.run_ok(&["version"], cancel).await?;
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("adb available")
            .trim()
            .to_string())
    }

    pub async fn list_devices(&self, cancel: &CancellationToken) -> Result<Vec<AdbDevice>> {
        let out = self.run_ok(&["devices", "-l"], cancel).await?;
        Ok(parse_adb_devices_l(&String::from_utf8_lossy(&out.stdout)))
    }

    /// Runs `adb -s <serial> shell <cmd_args...>` and returns stdout as UTF-8.
    pub async fn shell(
        &self,
        serial: &str,
        shell_args: &[&str],
        cancel: &CancellationToken,
    ) -> Result<String> {
        let canonical = validate_serial(serial)?;
        self.shell_on(&self.target(&canonical), shell_args, cancel)
            .await
    }

    async fn shell_on(
        &self,
        [option, device]: &[String; 2],
        shell_args: &[&str],
        cancel: &CancellationToken,
    ) -> Result<String> {
        let args = [&[option.as_str(), device, "shell"], shell_args].concat();
        let out = self.run_ok(&args, cancel).await?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Runs `command` on `serial` with a bulk transfer from `stdin` or to `stdout`. Errors name `what`
    /// instead of the command.
    pub(crate) async fn shell_transfer(
        &self,
        serial: &str,
        command: &str,
        what: &str,
        stdin: Stdio,
        stdout: Stdio,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let canonical = validate_serial(serial)?;
        let [option, device] = &self.target(&canonical);
        let args = [option, device, "shell", command];
        let failed = |status, stderr| AndroidDriverError::CommandFailed {
            program: "adb".to_string(),
            args: what.to_string(),
            status,
            stderr,
        };
        let out = self
            .run_with_io(&args, stdin, stdout, self.transfer_timeout, cancel)
            .await
            .map_err(|err| match err {
                AndroidDriverError::Timeout(_) => AndroidDriverError::Timeout(format!(
                    "`adb` could not {what} within {}ms",
                    self.transfer_timeout.as_millis()
                )),
                AndroidDriverError::Io { source, .. } => AndroidDriverError::Io {
                    context: what.to_string(),
                    source,
                },
                other => other,
            })?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let first_line = stderr.lines().next().unwrap_or("").trim().to_string();
        Err(failed(out.status.code(), first_line))
    }

    /// [`Self::shell`] for `Drop`: whether `command` succeeded, or `None` if it did not finish in time.
    pub(crate) fn shell_blocking(&self, serial: &str, command: &str) -> Option<bool> {
        let mut cmd = std::process::Command::new(&self.path);
        cmd.args(self.target(serial)).args(["shell", command]);
        apply_adb_env_std(&mut cmd, &self.env);
        run_sync_command_bounded(cmd, DROP_ADB_TIMEOUT).map(|status| status.success())
    }

    /// Runs a console command of the emulator `serial`. `adb` exits with 0 even if the console refuses
    /// it, so only its answer counts.
    pub(crate) async fn emu(
        &self,
        serial: &str,
        console_args: &[&str],
        cancel: &CancellationToken,
    ) -> Result<()> {
        let canonical = validate_serial(serial)?;
        let [option, device] = &self.target(&canonical);
        let mut args = vec![option.as_str(), device, "emu"];
        args.extend_from_slice(console_args);
        let out = self.run_ok(&args, cancel).await?;
        let answer = String::from_utf8_lossy(&out.stdout);
        if answer.lines().any(|line| line.trim() == "OK") {
            return Ok(());
        }
        Err(AndroidDriverError::CommandFailed {
            program: "adb".to_string(),
            args: args.join(" "),
            status: out.status.code(),
            stderr: answer.trim().to_string(),
        })
    }

    /// Queries `getprop <key>` on `serial`.
    pub async fn getprop(
        &self,
        serial: &str,
        key: &str,
        cancel: &CancellationToken,
    ) -> Result<String> {
        let out = self.shell(serial, &["getprop", key], cancel).await?;
        Ok(out.trim().to_string())
    }

    /// Resolves and pins the exact target `serial`, failing closed if missing, offline,
    /// unauthorized, or if `ro.serialno` disagrees for a non-emulator physical device.
    pub async fn resolve_target_device(
        &self,
        serial: &str,
        cancel: &CancellationToken,
    ) -> Result<AdbDevice> {
        let canonical = validate_serial(serial)?;
        let devices = self.list_devices(cancel).await?;
        let Some(found) = devices.iter().find(|d| d.serial == canonical).cloned() else {
            let available: Vec<String> = devices
                .iter()
                .map(|d| format!("{} ({})", d.serial, d.state))
                .collect();
            return Err(AndroidDriverError::DeviceNotFound {
                serial: canonical,
                available,
            });
        };

        if found.state != "device" {
            let remediation = match found.state.as_str() {
                "unauthorized" => {
                    "Unlock the Android device and accept the 'Allow USB debugging' RSA prompt"
                }
                "offline" => {
                    "Reconnect the device or restart the emulator (`adb reconnect` or restart emulator)"
                }
                "bootloader" | "recovery" => {
                    "Boot the Android device into normal Android OS mode before running Déjà"
                }
                _ => "Wait for `adb devices` to report this serial in the `device` state",
            };
            return Err(AndroidDriverError::DeviceNotReady {
                serial: canonical,
                state: found.state,
                remediation: remediation.to_string(),
            });
        }

        let mut found = found;

        // Fail-closed `ro.serialno` verification for non-emulator devices (`DEJA-85`).
        // TCP (`host:port`) and wireless debugging mDNS transports (`._adb-tls-connect._tcp`,
        // `._adb._tcp`) use transport IDs distinct from `ro.serialno`, so we still probe
        // `ro.serialno` to confirm device responsiveness and record the verified physical
        // hardware serial for unified device locking without falsely rejecting wireless transports.
        if !canonical.starts_with("emulator-") {
            let is_network_transport = is_wireless_or_tcp_serial(&canonical);
            // On the connection that is listed, since the address can belong to another device a moment later.
            let target = match &found.transport_id {
                Some(id) if is_network_transport => transport_target(id),
                _ => ["-s".to_string(), canonical.clone()],
            };
            let answer = self
                .shell_on(&target, &["getprop", "ro.serialno"], cancel)
                .await?;
            let actual_serialno = answer.trim().to_string();
            if actual_serialno.is_empty() || (!is_network_transport && actual_serialno != canonical)
            {
                return Err(AndroidDriverError::DeviceIdentityMismatch {
                    serial: canonical.clone(),
                    expected_serial: canonical,
                    actual_serialno,
                });
            }
            found.hardware_serial = Some(actual_serialno);
        }

        Ok(found)
    }

    /// Queries the device's current wall-clock epoch time in milliseconds via `date +%s%3N`
    /// (falling back to `date +%s` on older Android toybox/toolbox builds without `%N`).
    pub async fn device_epoch_ms(&self, serial: &str, cancel: &CancellationToken) -> Result<u64> {
        if let Ok(raw_ms) = self.shell(serial, &["date", "+%s%3N"], cancel).await
            && let Some(ms) = parse_device_epoch_ms(&raw_ms)
        {
            return Ok(ms);
        }
        let raw_secs = self.shell(serial, &["date", "+%s"], cancel).await?;
        parse_device_epoch_ms(&raw_secs).ok_or_else(|| {
            AndroidDriverError::InvalidArgument(format!(
                "unexpected `date +%s` output on Android device `{serial}`: {raw_secs:?}"
            ))
        })
    }

    /// Resolves the normalized runtime identifier (`"android-<sdk>"`, `DEJA-55`).
    pub async fn runtime_version(
        &self,
        serial: &str,
        cancel: &CancellationToken,
    ) -> Result<String> {
        let sdk_raw = self.getprop(serial, "ro.build.version.sdk", cancel).await?;
        parse_android_runtime_sdk(&sdk_raw)
    }

    /// Queries rotation-aware display bounds via `dumpsys window displays` (`cur=WxH`),
    /// falling back to `wm size` (`Override size` then `Physical size`).
    pub async fn display_bounds(
        &self,
        serial: &str,
        cancel: &CancellationToken,
    ) -> Result<Option<UiSize>> {
        if let Ok(displays_out) = self
            .shell(serial, &["dumpsys", "window", "displays"], cancel)
            .await
            && let Some(size) = parse_display_bounds(&displays_out)
        {
            return Ok(Some(size));
        }
        if let Ok(wm_out) = self.shell(serial, &["wm", "size"], cancel).await
            && let Some(size) = parse_wm_size(&wm_out)
        {
            return Ok(Some(size));
        }
        Ok(None)
    }

    /// Checks wakefulness and keyguard state (`DEJA-85`).
    ///
    /// - If keyguard/lock screen is showing -> **fails closed** with [`AndroidDriverError::DeviceLocked`].
    /// - If sleeping/dozing and unlocked -> sends `KEYCODE_WAKEUP` and re-verifies unlocked state.
    ///
    /// Returns the display density ([`parse_display_density`]), which the same output holds.
    pub async fn ensure_awake_and_unlocked(
        &self,
        serial: &str,
        cancel: &CancellationToken,
    ) -> Result<Option<f64>> {
        let power_out = self.shell(serial, &["dumpsys", "power"], cancel).await?;
        let window_out = self.shell(serial, &["dumpsys", "window"], cancel).await?;

        if parse_keyguard_showing(&window_out) == Some(true) {
            return Err(AndroidDriverError::DeviceLocked {
                serial: serial.to_string(),
                detail: "keyguard/lock screen is showing; unlock the Android device before running Déjà flows".to_string(),
            });
        }

        match parse_wakefulness(&power_out) {
            Wakefulness::Asleep | Wakefulness::Dozing => {
                self.shell(serial, &["input", "keyevent", "KEYCODE_WAKEUP"], cancel)
                    .await?;
                let post_window = self.shell(serial, &["dumpsys", "window"], cancel).await?;
                if parse_keyguard_showing(&post_window) == Some(true) {
                    return Err(AndroidDriverError::DeviceLocked {
                        serial: serial.to_string(),
                        detail: "device woke to a locked keyguard screen; unlock the Android device before running Déjà flows".to_string(),
                    });
                }
            }
            Wakefulness::Awake | Wakefulness::Unknown => {}
        }

        Ok(parse_display_density(&window_out))
    }

    /// Sends a non-mutating `KEYCODE_UNKNOWN` (0) event to refresh the screen stay-awake timer.
    pub async fn keep_awake_ping(&self, serial: &str, cancel: &CancellationToken) -> Result<()> {
        let _ = self
            .shell(serial, &["input", "keyevent", "0"], cancel)
            .await?;
        Ok(())
    }

    pub async fn is_package_installed(
        &self,
        serial: &str,
        pkg: &str,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        let pkg = validate_package_id(pkg)?;
        let [option, device] = &self.target(serial);
        let out = self
            .run_raw(&[option, device, "shell", "pm", "path", &pkg], cancel)
            .await?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(stdout.lines().any(|l| l.trim().starts_with("package:")))
    }

    pub async fn install_apk(
        &self,
        serial: &str,
        apk_path: &Path,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let canonical = validate_serial(serial)?;
        let apk_path = std::path::absolute(apk_path).unwrap_or_else(|_| apk_path.to_path_buf());
        let apk_str = apk_path.to_str().ok_or_else(|| {
            AndroidDriverError::InvalidPath(format!("non-UTF-8 APK path: {}", apk_path.display()))
        })?;
        let [option, device] = &self.target(&canonical);
        let out = self
            .run_ok_transfer(&[option, device, "install", "-r", "-g", apk_str], cancel)
            .await?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stdout.contains("Failure [") || stderr.contains("Failure [") {
            return Err(AndroidDriverError::CommandFailed {
                program: self.path.display().to_string(),
                args: format!("-s {canonical} install -r -g {apk_str}"),
                status: out.status.code(),
                stderr: format!("{} {}", stdout.trim(), stderr.trim())
                    .trim()
                    .to_string(),
            });
        }
        Ok(())
    }

    pub async fn uninstall_package(
        &self,
        serial: &str,
        pkg: &str,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let canonical = validate_serial(serial)?;
        let pkg = validate_package_id(pkg)?;
        let [option, device] = &self.target(&canonical);
        let out = self
            .run_ok_transfer(&[option, device, "uninstall", &pkg], cancel)
            .await?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stdout.contains("Failure [") || stderr.contains("Failure [") {
            return Err(AndroidDriverError::CommandFailed {
                program: self.path.display().to_string(),
                args: format!("-s {canonical} uninstall {pkg}"),
                status: out.status.code(),
                stderr: format!("{} {}", stdout.trim(), stderr.trim())
                    .trim()
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Installs Déjà's own `dev.deja.agent` instrumentation APK.
    ///
    /// If `adb install -r -g` fails with `INSTALL_FAILED_UPDATE_INCOMPATIBLE` (e.g. switching
    /// between the embedded prebuilt APK and a locally compiled APK signed with a different debug
    /// key), automatically uninstalls `dev.deja.agent` and retries the installation once.
    /// Strictly restricted to `dev.deja.agent` (never used for user apps under test).
    pub async fn install_agent_apk(
        &self,
        serial: &str,
        apk_path: &Path,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let actual_pkg = extract_apk_package_id_from_path(apk_path)?;
        if actual_pkg != AGENT_PACKAGE_ID {
            return Err(AndroidDriverError::InvalidPath(format!(
                "refusing to install non-agent APK ({actual_pkg:?}) as `{AGENT_PACKAGE_ID}`"
            )));
        }
        match self.install_apk(serial, apk_path, cancel).await {
            Ok(()) => Ok(()),
            Err(AndroidDriverError::CommandFailed { ref stderr, .. })
                if stderr.contains("INSTALL_FAILED_UPDATE_INCOMPATIBLE") =>
            {
                debug!(
                    serial,
                    package = AGENT_PACKAGE_ID,
                    "dev.deja.agent signature mismatch; uninstalling and reinstalling agent APK once"
                );
                self.uninstall_package(serial, AGENT_PACKAGE_ID, cancel)
                    .await?;
                self.install_apk(serial, apk_path, cancel).await
            }
            Err(err) => Err(err),
        }
    }

    pub async fn force_stop(
        &self,
        serial: &str,
        pkg: &str,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let pkg = validate_package_id(pkg)?;
        let _ = self
            .shell(serial, &["am", "force-stop", &pkg], cancel)
            .await?;
        Ok(())
    }

    pub async fn clear_state(
        &self,
        serial: &str,
        pkg: &str,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let pkg = validate_package_id(pkg)?;
        let out = self.shell(serial, &["pm", "clear", &pkg], cancel).await?;
        if out.contains("Failed") {
            return Err(AndroidDriverError::CommandFailed {
                program: self.path.display().to_string(),
                args: format!("-s {serial} shell pm clear {pkg}"),
                status: Some(1),
                stderr: out.trim().to_string(),
            });
        }
        Ok(())
    }

    pub async fn set_permissions(
        &self,
        serial: &str,
        pkg: &str,
        perms: &BTreeMap<String, String>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let pkg = validate_package_id(pkg)?;
        if perms.is_empty() {
            return Ok(());
        }

        // Validate all entries up front before mutating any device permission state.
        let mut plan: Vec<(&str, Vec<String>, bool)> = Vec::with_capacity(perms.len());
        let mut has_all = false;
        for (raw_key, raw_action) in perms {
            let action = map_android_permission_action(raw_action)?;
            let is_all = raw_key.trim().eq_ignore_ascii_case("all");
            if is_all {
                has_all = true;
            }
            let android_perms = map_android_permissions(raw_key)?;
            plan.push((action, android_perms, is_all));
        }

        // For `all`, act on the runtime permissions the installed APK requests on this device.
        // The static list is only a fallback for dumps without a package record.
        if has_all {
            let dump = self
                .shell(serial, &["dumpsys", "package", &pkg], cancel)
                .await?;
            if let Some(declared) = parse_requested_runtime_permissions(&dump) {
                for (_, android_perms, is_all) in &mut plan {
                    if *is_all {
                        android_perms.clone_from(&declared);
                    }
                }
            }
        }

        // Apply `"all"` first so specific overrides apply deterministically after.
        plan.sort_by_key(|(_, _, is_all)| if *is_all { 0u8 } else { 1u8 });

        for (action, android_perms, is_all) in plan {
            for perm in android_perms {
                let res = self
                    .shell(serial, &["pm", action, &pkg, &perm], cancel)
                    .await;
                if let Err(err) = res {
                    if is_all && matches!(err, AndroidDriverError::CommandFailed { .. }) {
                        // `pm` rejected this permission (unknown on this API level, fixed by
                        // policy, ...). Cancellation, timeouts, and spawn errors still propagate.
                        debug!(
                            pkg = %pkg,
                            permission = %perm,
                            action,
                            error = %err,
                            "skipping unapplicable runtime permission during `all`"
                        );
                        continue;
                    }
                    // On Android API variations, some compound aliases (e.g. photos -> READ_MEDIA_IMAGES
                    // on API < 33) may warn about unknown permissions; ignore only benign unknown-permission errors.
                    let msg = err.to_string();
                    if msg.contains("Unknown permission")
                        || msg.contains("has not requested permission")
                    {
                        debug!(
                            pkg = %pkg,
                            permission = %perm,
                            action,
                            "permission not requested by APK; skipping"
                        );
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// Resolves the package's launcher component and launches it via `am start -W` with typed
    /// intent extras for `arguments`.
    pub async fn launch_app(
        &self,
        serial: &str,
        pkg: &str,
        arguments: &BTreeMap<String, LaunchArgumentValue>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let pkg = validate_package_id(pkg)?;
        for (k, v) in arguments {
            validate_extra_key(k)?;
            if let LaunchArgumentValue::String(s) = v
                && s.contains('\0')
            {
                return Err(AndroidDriverError::InvalidArgument(format!(
                    "launch argument `{k}` value must not contain NUL bytes"
                )));
            }
        }

        let resolved = self
            .shell(
                serial,
                &[
                    "cmd",
                    "package",
                    "resolve-activity",
                    "--brief",
                    "-c",
                    "android.intent.category.LAUNCHER",
                    &pkg,
                ],
                cancel,
            )
            .await?;

        let component = parse_resolved_activity(&resolved).ok_or_else(|| {
            AndroidDriverError::InvalidArgument(format!(
                "no LAUNCHER activity resolved for package `{pkg}` (output: {})",
                resolved.trim()
            ))
        })?;

        let mut cmd_parts: Vec<String> = vec![
            "am".to_string(),
            "start".to_string(),
            "-W".to_string(),
            "-a".to_string(),
            "android.intent.action.MAIN".to_string(),
            "-c".to_string(),
            "android.intent.category.LAUNCHER".to_string(),
            "-n".to_string(),
            shell_quote(&component),
        ];

        for (key, value) in arguments {
            match value {
                LaunchArgumentValue::String(s) => {
                    cmd_parts.push("--es".to_string());
                    cmd_parts.push(shell_quote(key));
                    cmd_parts.push(shell_quote(s));
                }
                LaunchArgumentValue::Bool(b) => {
                    cmd_parts.push("--ez".to_string());
                    cmd_parts.push(shell_quote(key));
                    cmd_parts.push(if *b { "true" } else { "false" }.to_string());
                }
                LaunchArgumentValue::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        if i32::try_from(i).is_ok() {
                            cmd_parts.push("--ei".to_string());
                        } else {
                            cmd_parts.push("--el".to_string());
                        }
                        cmd_parts.push(shell_quote(key));
                        cmd_parts.push(i.to_string());
                    } else if let Some(u) = n.as_u64() {
                        if i32::try_from(u).is_ok() {
                            cmd_parts.push("--ei".to_string());
                            cmd_parts.push(shell_quote(key));
                            cmd_parts.push(u.to_string());
                        } else if i64::try_from(u).is_ok() {
                            cmd_parts.push("--el".to_string());
                            cmd_parts.push(shell_quote(key));
                            cmd_parts.push(u.to_string());
                        } else {
                            cmd_parts.push("--es".to_string());
                            cmd_parts.push(shell_quote(key));
                            cmd_parts.push(shell_quote(&u.to_string()));
                        }
                    } else if let Some(f) = n.as_f64() {
                        if !f.is_finite() {
                            return Err(AndroidDriverError::InvalidArgument(format!(
                                "launch argument `{key}` number must be finite"
                            )));
                        }
                        cmd_parts.push("--ef".to_string());
                        cmd_parts.push(shell_quote(key));
                        cmd_parts.push(deja_core::js_number_to_string(f));
                    }
                }
            }
        }

        let shell_line = cmd_parts.join(" ");
        let out = self.shell(serial, &[&shell_line], cancel).await?;
        if out.contains("Error:") || out.contains("Error type") {
            return Err(AndroidDriverError::CommandFailed {
                program: self.path.display().to_string(),
                args: format!("-s {serial} shell {shell_line}"),
                status: Some(1),
                stderr: out.trim().to_string(),
            });
        }
        Ok(())
    }

    pub async fn open_link(
        &self,
        serial: &str,
        app_id: Option<&str>,
        url: &str,
        browser: bool,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let validated = validate_open_link_url(url)?;
        let mut browser_component: Option<String> = None;
        if browser {
            let parsed = reqwest::Url::parse(&validated).map_err(|err| {
                AndroidDriverError::InvalidArgument(format!("invalid URL `{validated}`: {err}"))
            })?;
            let scheme = parsed.scheme();
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return Err(AndroidDriverError::InvalidArgument(format!(
                    "openLink with `browser: true` requires an http or https URL, got `{scheme}`"
                )));
            }
            let resolved = self
                .shell(
                    serial,
                    &[
                        "cmd",
                        "package",
                        "resolve-activity",
                        "--brief",
                        "-a",
                        "android.intent.action.VIEW",
                        "-c",
                        "android.intent.category.BROWSABLE",
                        "-d",
                        "http://example.invalid",
                    ],
                    cancel,
                )
                .await?;
            let is_browser = |component: &str| is_browser_component(component, app_id);
            let component = match parse_resolved_activity(&resolved).filter(|c| is_browser(c)) {
                Some(component) => component,
                None => {
                    // No usable default: Android answered with its chooser or with the app under
                    // test. Pick the first installed browser instead.
                    let candidates = self
                        .shell(
                            serial,
                            &[
                                "cmd",
                                "package",
                                "query-activities",
                                "--brief",
                                "-a",
                                "android.intent.action.VIEW",
                                "-c",
                                "android.intent.category.BROWSABLE",
                                "-d",
                                "http://example.invalid",
                            ],
                            cancel,
                        )
                        .await?;
                    parse_activity_components(&candidates)
                        .find(|c| is_browser(c))
                        .map(ToString::to_string)
                        .ok_or_else(|| {
                            AndroidDriverError::InvalidArgument(format!(
                                "openLink with `browser: true` found no installed browser (default handler: {})",
                                resolved.trim()
                            ))
                        })?
                }
            };
            browser_component = Some(component);
        }

        let mut parts = vec![
            "am".to_string(),
            "start".to_string(),
            "-W".to_string(),
            "-a".to_string(),
            "android.intent.action.VIEW".to_string(),
        ];
        if browser {
            parts.push("-c".to_string());
            parts.push("android.intent.category.BROWSABLE".to_string());
        }
        if let Some(ref component) = browser_component {
            parts.push("-n".to_string());
            parts.push(shell_quote(component));
        }
        parts.push("-d".to_string());
        parts.push(shell_quote(&validated));

        let shell_line = parts.join(" ");
        let out = self.shell(serial, &[&shell_line], cancel).await?;
        if out.contains("Error:") || out.contains("Error type") {
            return Err(AndroidDriverError::CommandFailed {
                program: self.path.display().to_string(),
                args: format!("-s {serial} shell {shell_line}"),
                status: Some(1),
                stderr: out.trim().to_string(),
            });
        }
        Ok(())
    }

    pub async fn add_media(
        &self,
        serial: &str,
        paths: &[PathBuf],
        cancel: &CancellationToken,
    ) -> Result<()> {
        let canonical = validate_serial(serial)?;
        let validated = validate_media_paths(paths)?;
        for path in validated {
            let orig_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("media.bin");
            let safe_name: String = orig_name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let nonce = MEDIA_NONCE.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let remote = format!("/sdcard/Pictures/deja-{nanos:x}-{nonce}-{safe_name}");
            let path = std::path::absolute(&path).unwrap_or(path);
            let local_str = path.to_str().ok_or_else(|| {
                AndroidDriverError::InvalidPath(format!("non-UTF-8 media path: {}", path.display()))
            })?;
            let [option, device] = &self.target(&canonical);
            let _ = self
                .run_ok_transfer(&[option, device, "push", local_str, &remote], cancel)
                .await?;
            let broadcast = format!(
                "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d {}",
                shell_quote(&format!("file://{remote}"))
            );
            let _ = self.shell(&canonical, &[&broadcast], cancel).await?;
        }
        Ok(())
    }

    pub async fn screencap(&self, serial: &str, cancel: &CancellationToken) -> Result<Vec<u8>> {
        let canonical = validate_serial(serial)?;
        let [option, device] = &self.target(&canonical);
        let out = self
            .run_ok(&[option, device, "exec-out", "screencap", "-p"], cancel)
            .await?;
        if out.stdout.len() < PNG_MAGIC.len() || &out.stdout[..PNG_MAGIC.len()] != PNG_MAGIC {
            return Err(AndroidDriverError::InvalidScreenshot(format!(
                "adb screencap returned {} bytes without PNG signature",
                out.stdout.len()
            )));
        }
        Ok(out.stdout)
    }

    pub async fn logcat_crash_epoch(
        &self,
        serial: &str,
        cancel: &CancellationToken,
    ) -> Result<String> {
        let canonical = validate_serial(serial)?;
        let [option, device] = &self.target(&canonical);
        let out = self
            .run_ok(
                &[option, device, "logcat", "-d", "-b", "crash", "-v", "epoch"],
                cancel,
            )
            .await?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// Parses `cmd package resolve-activity --brief` output to extract `<pkg>/<activity>`.
#[must_use]
pub fn parse_resolved_activity(output: &str) -> Option<String> {
    parse_activity_components(output)
        .last()
        .map(ToString::to_string)
}

/// Yields every `package/activity` line from `cmd package ... --brief` output, in order.
fn parse_activity_components(output: &str) -> impl Iterator<Item = &str> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.contains('/') && !line.starts_with("priority=") && !line.contains(' '))
}

/// Whether a component resolved for a generic web URL is a real browser rather than Android's
/// "Open with" chooser or the app under test.
fn is_browser_component(component: &str, app_id: Option<&str>) -> bool {
    component.split_once('/').is_some_and(|(pkg, activity)| {
        pkg != "android"
            && !pkg.ends_with(".intentresolver")
            && !activity.ends_with("ResolverActivity")
            && app_id.map(str::trim) != Some(pkg)
    })
}

/// RAII guard that manages `adb forward tcp:0 tcp:<device_port>` for one device and removes the
/// forward rule cleanly on both async `remove()` and synchronous `Drop`.
#[derive(Debug)]
pub struct AdbForwardGuard {
    adb_path: PathBuf,
    /// [`Adb::target`] when the rule was made.
    target: [String; 2],
    host_port: u16,
    device_port: u16,
    env: BTreeMap<String, String>,
    removed: bool,
}

impl AdbForwardGuard {
    pub async fn create(
        adb: &Adb,
        serial: &str,
        device_port: u16,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        let canonical = validate_serial(serial)?;
        let device_spec = format!("tcp:{device_port}");
        let target = adb.target(&canonical);
        let [option, device] = &target;
        let out = adb
            .run_ok(&[option, device, "forward", "tcp:0", &device_spec], cancel)
            .await?;
        let raw_port = String::from_utf8_lossy(&out.stdout);
        let host_port: u16 = raw_port
            .trim()
            .parse()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                AndroidDriverError::AgentStartupFailed(format!(
                    "`adb forward tcp:0 {device_spec}` returned invalid host port: {:?}",
                    raw_port.trim()
                ))
            })?;
        Ok(Self {
            adb_path: adb.path().to_path_buf(),
            target,
            host_port,
            device_port,
            env: adb.env().clone(),
            removed: false,
        })
    }

    #[must_use]
    pub fn host_port(&self) -> u16 {
        self.host_port
    }

    #[must_use]
    pub fn device_port(&self) -> u16 {
        self.device_port
    }

    pub async fn remove(&mut self) {
        if self.removed {
            return;
        }
        self.removed = true;
        let host_spec = format!("tcp:{}", self.host_port);
        let mut cmd = Command::new(&self.adb_path);
        cmd.args(&self.target)
            .args(["forward", "--remove", &host_spec])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        apply_adb_env(&mut cmd, &self.env);
        if let Ok(mut child) = cmd.spawn() {
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
    }
}

impl Drop for AdbForwardGuard {
    fn drop(&mut self) {
        if self.removed {
            return;
        }
        self.removed = true;
        let host_spec = format!("tcp:{}", self.host_port);
        let mut cmd = std::process::Command::new(&self.adb_path);
        cmd.args(&self.target)
            .args(["forward", "--remove", &host_spec]);
        apply_adb_env_std(&mut cmd, &self.env);
        let _ = run_sync_command_bounded(cmd, DROP_ADB_TIMEOUT);
    }
}

/// RAII guard that captures original Android global animation scale values
/// (`window_animation_scale`, `transition_animation_scale`, `animator_duration_scale`),
/// zeroes them on attach, and restores exact original values (`null` -> `settings delete global`,
/// value -> `settings put global`) on both async `restore()` and synchronous `Drop` (`DEJA-85`).
///
/// Each setting remains pending until its restoration command succeeds, so partial failure or
/// cancellation during async `restore()` leaves only the un-restored settings for `Drop`. What `Drop` cannot
/// restore either waits in [`UNRESTORED_SCALES`] for the next session on the same phone.
#[derive(Debug)]
pub struct AnimationScaleGuard {
    adb_path: PathBuf,
    serial: String,
    env: BTreeMap<String, String>,
    /// [`device_lock_key`] of the only device that this may change.
    lock_key: String,
    originals: Vec<(&'static str, Option<String>)>,
    pending: std::sync::Mutex<Scales>,
}

/// Animation scales by key. `None` is one that was not set.
type Scales = Vec<(&'static str, Option<String>)>;

/// The original scales of phones that were gone before they could be restored, by [`device_lock_key`]. Only
/// keys with a hardware serial: the others can name another device later.
static UNRESTORED_SCALES: StdMutex<BTreeMap<String, Scales>> = StdMutex::new(BTreeMap::new());

fn unrestored_scales() -> StdMutexGuard<'static, BTreeMap<String, Scales>> {
    UNRESTORED_SCALES.lock().unwrap_or_else(|p| p.into_inner())
}

impl AnimationScaleGuard {
    /// Restores what a session before could not, because the phone was gone. Otherwise the zeros of that
    /// session would count as the original values.
    async fn finish_last_restore(adb: &Adb, serial: &str, lock_key: &str) -> Result<()> {
        let Some(scales) = unrestored_scales().remove(lock_key) else {
            return Ok(());
        };
        // If this does not get to the end, `Drop` keeps the rest for the next time.
        let mut guard = Self {
            adb_path: adb.path().to_path_buf(),
            serial: serial.to_string(),
            env: adb.env().clone(),
            lock_key: lock_key.to_string(),
            originals: scales.clone(),
            pending: std::sync::Mutex::new(scales),
        };
        guard.restore().await;
        let is_restored = guard
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty();
        if is_restored {
            return Ok(());
        }
        Err(AndroidDriverError::CommandFailed {
            program: "adb".to_string(),
            args: "shell settings put global".to_string(),
            status: None,
            stderr: "could not restore the animation scales that an earlier session changed"
                .to_string(),
        })
    }

    /// `lock_key` is the [`device_lock_key`] of `serial`. If another phone has that address by now, it is
    /// not changed, neither here nor when the values are restored.
    pub async fn disable_animations(
        adb: &Adb,
        serial: &str,
        lock_key: &str,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        let canonical = validate_serial(serial)?;
        Self::finish_last_restore(adb, &canonical, lock_key).await?;
        let mut originals = Vec::with_capacity(ANIMATION_SCALE_KEYS.len());

        for key in ANIMATION_SCALE_KEYS {
            let raw = adb
                .shell(
                    &canonical,
                    &[&only_on_device(
                        lock_key,
                        &format!("settings get global {key}"),
                    )],
                    cancel,
                )
                .await?;
            let trimmed = raw.trim();
            let orig = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                None
            } else {
                Some(trimmed.to_string())
            };
            originals.push((key, orig));
        }

        let mut guard = Self {
            adb_path: adb.path().to_path_buf(),
            serial: canonical.clone(),
            env: adb.env().clone(),
            lock_key: lock_key.to_string(),
            originals: originals.clone(),
            pending: std::sync::Mutex::new(Vec::with_capacity(originals.len())),
        };

        for (key, orig) in originals {
            guard
                .pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((key, orig));
            if let Err(err) = adb
                .shell(
                    &canonical,
                    &[&only_on_device(
                        lock_key,
                        &format!("settings put global {key} 0"),
                    )],
                    cancel,
                )
                .await
            {
                guard.restore().await;
                return Err(err);
            }
        }

        Ok(guard)
    }

    fn restore_args(&self, key: &str, original: Option<&str>) -> [String; 4] {
        let command = match original {
            Some(value) => format!("settings put global {key} {value}"),
            None => format!("settings delete global {key}"),
        };
        let command = only_on_device(&self.lock_key, &command);
        ["-s", &self.serial, "shell", &command].map(str::to_string)
    }

    #[must_use]
    pub fn originals(&self) -> &[(&'static str, Option<String>)] {
        &self.originals
    }

    pub async fn restore(&mut self) {
        let snapshot = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        for (key, orig) in snapshot {
            let mut cmd = Command::new(&self.adb_path);
            cmd.args(self.restore_args(key, orig.as_deref()));
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            apply_adb_env(&mut cmd, &self.env);
            let succeeded = if let Ok(mut child) = cmd.spawn() {
                matches!(
                    tokio::time::timeout(Duration::from_secs(2), child.wait()).await,
                    Ok(Ok(status)) if status.success()
                )
            } else {
                false
            };
            if succeeded {
                self.pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .retain(|(k, _)| *k != key);
            }
        }
    }
}

impl Drop for AnimationScaleGuard {
    fn drop(&mut self) {
        let remaining = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        for (key, orig) in remaining {
            let mut cmd = std::process::Command::new(&self.adb_path);
            cmd.args(self.restore_args(key, orig.as_deref()));
            apply_adb_env_std(&mut cmd, &self.env);
            let ok = matches!(
                run_sync_command_bounded(cmd, DROP_ADB_TIMEOUT),
                Some(status) if status.success()
            );
            if ok {
                self.pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .retain(|(k, _)| *k != key);
            }
        }
        let rest = std::mem::take(&mut *self.pending.lock().unwrap_or_else(|p| p.into_inner()));
        if !rest.is_empty() && self.lock_key.starts_with("hw-") {
            let mut unrestored = unrestored_scales();
            let known = unrestored.entry(self.lock_key.clone()).or_default();
            for (key, original) in rest {
                // The first value is the one of the user.
                if !known.iter().any(|(k, _)| *k == key) {
                    known.push((key, original));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Adb, AdbForwardGuard, AnimationScaleGuard, Wakefulness, discover_adb_with_cwd,
        parse_adb_devices_l, parse_android_runtime_sdk, parse_display_bounds,
        parse_display_density, parse_keyguard_showing, parse_resolved_activity, parse_wakefulness,
        parse_wm_size, shell_quote, validate_package_id,
    };
    use crate::error::AndroidDriverError;
    use deja_flow::UiSize;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio_util::sync::CancellationToken;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "deja-adb-test-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    fn write_exec(path: &std::path::Path, script: &str) {
        fs::write(path, script).unwrap();
        crate::test_executable::make_executable(path);
    }

    /// On Linux, a script cannot run while anything has it open for writing (`ETXTBSY`). A child that
    /// another test thread forks while a script is written keeps it open like this.
    #[cfg(unix)]
    #[test]
    fn mock_executables_run_while_the_written_file_is_still_open() {
        use std::io::Write as _;
        let dir = temp_dir("busy");
        let script = dir.join("adb");
        let mut writer = fs::File::create(&script).unwrap();
        writer.write_all(b"#!/bin/sh\necho ran\n").unwrap();
        crate::test_executable::make_executable(&script);
        let output = std::process::Command::new(&script).output().unwrap();
        assert_eq!(output.stdout, b"ran\n");
        drop(writer);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The phone is replaced after the setup, or during it, once the first scale has changed. In the second
    /// case, its scale is restored once it is back.
    #[cfg(unix)]
    #[tokio::test]
    async fn animation_scales_only_change_on_the_phone_they_came_from() {
        for during_setup in [false, true] {
            let dir = temp_dir("scales");
            let bin = dir.join("adb");
            let script = r#"#!/bin/sh
D="$(dirname "$0")"
shift 3
getprop() { cat "$D/hardware"; }
settings() {
  if [ "$1" = get ]; then echo 0.5; return; fi
  echo "$(cat "$D/hardware") $*" >> "$D/log"
  if [ -f "$D/swap" ]; then echo B > "$D/hardware"; fi
}
eval "$*"
"#;
            write_exec(&bin, script);
            fs::write(dir.join("hardware"), "A").unwrap();
            if during_setup {
                fs::write(dir.join("swap"), "").unwrap();
            }
            let adb = Adb::from_path(bin, BTreeMap::new());
            let cancel = CancellationToken::new();
            let guard =
                AnimationScaleGuard::disable_animations(&adb, "10.0.0.5:5555", "hw-A", &cancel)
                    .await;
            let swap = dir.join("swap");
            let log = || fs::read_to_string(dir.join("log")).unwrap();
            if during_setup {
                assert!(guard.is_err());
                assert_eq!(log(), "A put global window_animation_scale 0\n");
                fs::remove_file(swap).unwrap();

                // The other phone gets nothing of it.
                let attach = async |hardware: &str| {
                    let key = format!("hw-{hardware}");
                    fs::write(dir.join("log"), "").unwrap();
                    AnimationScaleGuard::disable_animations(&adb, "10.0.0.6:5555", &key, &cancel)
                        .await
                };
                drop(attach("B").await.unwrap());
                assert!(!log().contains("A "), "{}", log());

                // It is away again before the restore.
                attach("A").await.unwrap_err();
                assert_eq!(log(), "");
                fs::write(dir.join("hardware"), "A").unwrap();
                let guard = attach("A").await.unwrap();
                assert!(
                    log().starts_with(
                        "A put global window_animation_scale 0.5\nA put global transition_animation_scale 0.5\nA put global window_animation_scale 0\n"
                    ),
                    "{}",
                    log()
                );
                drop(guard);
                drop(attach("A").await.unwrap());
                assert_eq!(log().matches(" 0.5").count(), 3, "only its own: {}", log());
            } else {
                let mut guard = guard.unwrap();
                fs::write(dir.join("hardware"), "B").unwrap();
                guard.restore().await;
                assert_eq!(log().matches(" 0.5").count(), 0);
                fs::write(dir.join("hardware"), "A").unwrap();
                drop(guard);
                assert_eq!(log().matches(" 0.5").count(), 3);
                assert!(!log().contains("B "), "{}", log());
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn lock_keys_without_a_driver_match_those_of_the_driver() {
        let (env, cancel) = (BTreeMap::new(), CancellationToken::new());
        for (serial, hardware) in [("emulator-5554", None), ("R5CT123", Some("R5CT123"))] {
            assert_eq!(
                super::resolve_device_lock_key(serial, &env, &cancel)
                    .await
                    .unwrap(),
                super::device_lock_key(serial, hardware)
            );
        }
    }

    #[test]
    fn emulator_locks_are_separate_per_adb_server() {
        let scoped = |serial: &str, vars: &[(&str, &str)]| {
            let env = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            super::server_scoped_serial(serial, &env)
        };
        let emulator = |vars: &[(&str, &str)]| scoped("emulator-5554", vars);
        for default in [
            &[][..],
            &[("ANDROID_ADB_SERVER_PORT", "5037")],
            &[("ANDROID_ADB_SERVER_ADDRESS", "127.0.0.1")],
            &[("ADB_SERVER_SOCKET", "tcp:5037")],
            &[
                ("ADB_SERVER_SOCKET", "tcp:localhost:5037"),
                ("ANDROID_ADB_SERVER_PORT", "5038"),
            ],
        ] {
            assert_eq!(emulator(default), "emulator-5554", "{default:?}");
        }
        let other_port = emulator(&[("ANDROID_ADB_SERVER_PORT", "5038")]);
        assert_eq!(
            other_port,
            emulator(&[("ADB_SERVER_SOCKET", "tcp:127.0.0.1:5038")])
        );
        let keys = std::collections::BTreeSet::from([
            emulator(&[]),
            other_port,
            emulator(&[("ANDROID_ADB_SERVER_ADDRESS", "build-host")]),
            emulator(&[("ADB_SERVER_SOCKET", "localfilesystem:/tmp/adb.sock")]),
        ]);
        assert_eq!(keys.len(), 4);
        for key in &keys {
            assert_eq!(crate::validate_serial(key).unwrap(), *key);
        }
        // A phone is the same one on every server.
        assert_eq!(
            scoped("R5CT123", &[("ANDROID_ADB_SERVER_PORT", "5038")]),
            "R5CT123"
        );
    }

    #[cfg(unix)]
    fn socket_test_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "deja-android-adb-socket-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[cfg(unix)]
    fn socket_key(path: &std::path::Path) -> String {
        let socket = format!("localfilesystem:{}", path.display());
        let env = [("ADB_SERVER_SOCKET".to_string(), socket)].into();
        super::server_scoped_serial("emulator-5554", &env)
    }

    #[cfg(unix)]
    #[test]
    fn aliases_of_one_adb_socket_path_share_the_emulator_lock() {
        let dir = socket_test_dir("aliases");
        let real = dir.join("real");
        let alias = dir.join("alias");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let key = socket_key;

        // Neither the socket nor its directory exists yet.
        let before = key(&real.join("run/adb.sock"));
        assert_eq!(key(&alias.join("run/adb.sock")), before);
        assert_ne!(key(&real.join("run/other.sock")), before);

        // The key stays the same after the server creates the socket.
        std::fs::create_dir(real.join("run")).unwrap();
        std::fs::write(real.join("run/adb.sock"), "").unwrap();
        assert_eq!(key(&real.join("run/adb.sock")), before);
        assert_eq!(key(&alias.join("run/adb.sock")), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn adb_socket_locks_follow_symlinks_to_a_socket_that_does_not_exist_yet() {
        use std::os::unix::fs::symlink;

        let dir = socket_test_dir("dangling");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        // The second link leads to the first one, and `later` is a directory that is missing too.
        symlink("real/adb.sock", dir.join("link")).unwrap();
        symlink(dir.join("link"), dir.join("second")).unwrap();
        symlink("real/later", dir.join("dir-link")).unwrap();
        symlink("loop", dir.join("loop")).unwrap();

        let socket = socket_key(&real.join("adb.sock"));
        let nested = socket_key(&real.join("later/adb.sock"));
        let check = || {
            assert_eq!(socket_key(&real.join("adb.sock")), socket);
            assert_eq!(socket_key(&dir.join("link")), socket);
            assert_eq!(socket_key(&dir.join("second")), socket);
            assert_eq!(socket_key(&dir.join("dir-link/adb.sock")), nested);
        };
        check();
        assert_ne!(socket, nested);
        assert_ne!(socket_key(&dir.join("loop")), socket);

        std::fs::write(real.join("adb.sock"), "").unwrap();
        std::fs::create_dir(real.join("later")).unwrap();
        std::fs::write(real.join("later/adb.sock"), "").unwrap();
        check();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn adb_socket_paths_that_are_not_utf8_have_separate_emulator_locks() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        // The names exist only as symlink targets, because macOS refuses to create such files.
        let dir = socket_test_dir("raw-bytes");
        std::fs::create_dir_all(&dir).unwrap();
        for (link, target) in [("a", &b"adb-\xfe.sock"[..]), ("b", b"adb-\xff.sock")] {
            std::os::unix::fs::symlink(OsStr::from_bytes(target), dir.join(link)).unwrap();
        }
        let resolve = |link: &str| super::resolve_socket_path(&dir.join(link));
        assert_eq!(
            resolve("a").to_string_lossy(),
            resolve("b").to_string_lossy()
        );
        assert_ne!(socket_key(&dir.join("a")), socket_key(&dir.join("b")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn localhost_names_the_ipv6_adb_server_if_there_is_no_ipv4_one() {
        use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

        let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) else {
            return; // This computer has no IPv6.
        };
        let port = v6.local_addr().unwrap().port();
        let key = |host: &str| {
            let socket = format!("tcp:{host}{port}");
            let env = [("ADB_SERVER_SOCKET".to_string(), socket)].into();
            super::server_scoped_serial("emulator-5554", &env)
        };
        let Ok(v4) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) else {
            return; // Another program has the port.
        };
        for local in ["", "localhost:"] {
            assert_eq!(key(local), key("127.0.0.1:"));
            assert_ne!(key(local), key("[::1]:"));
        }
        drop(v4);
        // A program that another test starts meanwhile can keep the closed socket open for a moment.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok()
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        for local in ["", "localhost:"] {
            assert_eq!(key(local), key("[::1]:"));
            assert_ne!(key(local), key("127.0.0.1:"));
        }
    }

    #[tokio::test]
    async fn adb_servers_on_other_computers_are_refused() {
        let check = async |name: &str, value: &str| {
            let env = [(name.to_string(), value.to_string())].into();
            super::ensure_forwards_are_reachable(&env).await
        };
        super::ensure_forwards_are_reachable(&BTreeMap::new())
            .await
            .unwrap();
        for (name, value) in [
            ("ANDROID_ADB_SERVER_ADDRESS", "localhost"),
            ("ANDROID_ADB_SERVER_ADDRESS", "127.0.0.1"),
            ("ANDROID_ADB_SERVER_ADDRESS", "::1"),
            ("ANDROID_ADB_SERVER_PORT", "5038"),
            ("ADB_SERVER_SOCKET", "tcp:5038"),
            ("ADB_SERVER_SOCKET", "tcp:[::1]:5038"),
            ("ADB_SERVER_SOCKET", "localfilesystem:/tmp/adb.sock"),
        ] {
            check(name, value).await.unwrap();
        }
        // Addresses that RFC 5737 and RFC 3849 reserve for documentation.
        for (name, value) in [
            ("ANDROID_ADB_SERVER_ADDRESS", "192.0.2.1"),
            ("ADB_SERVER_SOCKET", "tcp:192.0.2.1:5037"),
            ("ADB_SERVER_SOCKET", "tcp:[2001:db8::1]:5037"),
        ] {
            let err = check(name, value).await.unwrap_err().to_string();
            assert!(err.contains("is not this computer"), "{err}");
        }
    }

    #[test]
    fn the_locality_check_keeps_the_scope_of_an_ipv6_address() {
        use std::net::{SocketAddr, SocketAddrV6};

        let link_local = |port, scope| -> SocketAddr {
            SocketAddrV6::new("fe80::1".parse().unwrap(), port, 0, scope).into()
        };
        // As in the kernel, the address exists on interface 7 only.
        let can_bind = |addr| addr == link_local(0, 7);
        assert!(super::is_local_socket_addr(link_local(5037, 7), can_bind));
        assert!(!super::is_local_socket_addr(link_local(5037, 8), can_bind));
        assert!(!super::is_local_socket_addr(link_local(5037, 0), can_bind));
    }

    #[test]
    fn a_host_is_local_only_if_all_its_addresses_are() {
        let is_local = |ips: &[&str]| {
            let addrs = ips
                .iter()
                .map(|ip| (ip.parse::<std::net::IpAddr>().unwrap(), 0).into());
            super::are_all_local(addrs, |_| false)
        };
        assert!(is_local(&["127.0.0.1", "::1"]));
        // 203.0.113.0/24 is reserved for documentation by RFC 5737.
        assert!(!is_local(&["127.0.0.1", "203.0.113.10"]));
        assert!(!is_local(&["203.0.113.10", "127.0.0.1"]));
        assert!(!is_local(&[]));
    }

    #[test]
    fn ipv4_and_ipv6_loopback_adb_servers_have_separate_emulator_locks() {
        let key = |name: &str, value: &str| {
            let env = [(name.to_string(), value.to_string())].into();
            super::server_scoped_serial("emulator-5554", &env)
        };
        let socket = |value: &str| key("ADB_SERVER_SOCKET", value);
        for port in ["5037", "5038"] {
            let v4 = socket(&format!("tcp:127.0.0.1:{port}"));
            assert_eq!(socket(&format!("tcp:localhost:{port}")), v4);
            assert_ne!(socket(&format!("tcp:[::1]:{port}")), v4);
        }
        // With and without brackets, it is the same IPv6 server.
        let v6 = socket("tcp:[::1]:5037");
        assert_eq!(key("ANDROID_ADB_SERVER_ADDRESS", "::1"), v6);
        assert_eq!(key("ANDROID_ADB_SERVER_ADDRESS", "[::1]"), v6);
    }

    #[test]
    fn location_always_includes_background_access() {
        let last = |key: &str| super::map_android_permissions(key).unwrap().pop().unwrap();
        for key in ["location-always", "location_always"] {
            assert_eq!(last(key), "android.permission.ACCESS_BACKGROUND_LOCATION");
        }
        assert_eq!(
            last("location"),
            "android.permission.ACCESS_COARSE_LOCATION"
        );
    }

    #[test]
    fn api_levels_come_from_runtime_identifiers() {
        assert_eq!(super::android_runtime_api_level("android-24"), Some(24));
        for other in ["android-", "android-x", "ios-27.2", "24"] {
            assert_eq!(super::android_runtime_api_level(other), None);
        }
    }

    #[test]
    fn parses_adb_devices_l_and_runtime_sdk() {
        let raw = "\
* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554          device product:sdk_gphone64_arm64 model:sdk_gphone64_arm64 device:emu64a transport_id:1
R3CR10ABCDE            unauthorized usb:1-1 transport_id:2
127.0.0.1:5555         offline transport_id:3
";
        let devices = parse_adb_devices_l(raw);
        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].serial, "emulator-5554");
        assert_eq!(devices[0].state, "device");
        assert_eq!(devices[0].model.as_deref(), Some("sdk_gphone64_arm64"));
        assert_eq!(devices[1].state, "unauthorized");
        assert_eq!(devices[2].state, "offline");

        assert_eq!(parse_android_runtime_sdk("35\n").unwrap(), "android-35");
        assert!(parse_android_runtime_sdk("0").is_err());
        assert!(parse_android_runtime_sdk("not-a-number").is_err());
    }

    #[test]
    fn parses_rotated_display_bounds_wm_size_wakefulness_and_keyguard() {
        let rotated = "\
WINDOW MANAGER DISPLAY CONTENTS (dumpsys window displays)
  Display: mDisplayId=0 (organized)
    init=1080x2400 420dpi mMinSizeOfResizeableTaskDp=220 cur=2400x1080 app=2256x1080 rng=1080x960-2256x2256
";
        assert_eq!(
            parse_display_bounds(rotated),
            Some(UiSize::new(2400.0, 1080.0))
        );
        assert_eq!(parse_display_density(rotated), Some(2.625));
        assert_eq!(
            parse_display_density("    init=1080x2400 420dpi base=720x1600 320dpi cur=720x1600\n"),
            Some(2.0)
        );
        assert_eq!(parse_display_density("init=1080x2400 cur=1080x2400"), None);
        assert_eq!(parse_display_density("init=1080x2400 0dpi"), None);
        assert_eq!(
            parse_wm_size("Physical size: 1080x2400\nOverride size: 720x1600\n"),
            Some(UiSize::new(720.0, 1600.0))
        );
        assert_eq!(
            parse_wm_size("Physical size: 1080x2400\n"),
            Some(UiSize::new(1080.0, 2400.0))
        );

        assert_eq!(
            parse_wakefulness("  mWakefulness=Awake\n"),
            Wakefulness::Awake
        );
        assert_eq!(
            parse_wakefulness("  mWakefulness=Asleep\n"),
            Wakefulness::Asleep
        );
        assert_eq!(
            parse_wakefulness("  mWakefulness=Dozing\n"),
            Wakefulness::Dozing
        );
        assert_eq!(
            parse_keyguard_showing("  mShowingLockscreen=true mDreamingLockscreen=false\n"),
            Some(true)
        );
        assert_eq!(
            parse_keyguard_showing("  isKeyguardShowing=false\n"),
            Some(false)
        );
        assert_eq!(
            parse_resolved_activity("priority=0 preferredOrder=0\ncom.example.app/.MainActivity\n"),
            Some("com.example.app/.MainActivity".to_string())
        );
        assert_eq!(shell_quote("a'b c"), "'a'\\''b c'");
        assert!(validate_package_id("com.example.app_1").is_ok());
        assert!(validate_package_id("bad").is_err());
        assert!(validate_package_id("com.bad;rm").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn discover_adb_respects_precedence_and_deja_adb_fails_closed() {
        let dir = temp_dir("discover");
        let sdk = dir.join("sdk");
        fs::create_dir_all(sdk.join("platform-tools")).unwrap();
        let sdk_adb = sdk.join("platform-tools/adb");
        write_exec(&sdk_adb, "#!/bin/sh\necho sdk\n");

        let path_bin = dir.join("bin");
        fs::create_dir_all(&path_bin).unwrap();
        let path_adb = path_bin.join("adb");
        write_exec(&path_adb, "#!/bin/sh\necho path\n");

        // 1. ANDROID_HOME beats PATH.
        let mut env = BTreeMap::new();
        env.insert(
            "ANDROID_HOME".to_string(),
            sdk.to_string_lossy().into_owned(),
        );
        env.insert("PATH".to_string(), path_bin.to_string_lossy().into_owned());
        assert_eq!(discover_adb_with_cwd(&env, Some(&dir)).unwrap(), sdk_adb);

        // 2. DEJA_ADB explicit override fails closed when broken (never falls back to ANDROID_HOME).
        env.insert(
            "DEJA_ADB".to_string(),
            dir.join("missing-adb").to_string_lossy().into_owned(),
        );
        let err = discover_adb_with_cwd(&env, Some(&dir)).expect_err("broken DEJA_ADB must fail");
        assert!(matches!(err, AndroidDriverError::InvalidAdbPath { .. }));

        // 3. Relative DEJA_ADB resolves to absolute path.
        let custom_adb = dir.join("custom-adb");
        write_exec(&custom_adb, "#!/bin/sh\necho custom\n");
        env.insert("DEJA_ADB".to_string(), "custom-adb".to_string());
        assert_eq!(discover_adb_with_cwd(&env, Some(&dir)).unwrap(), custom_adb);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[cfg(unix)]
    #[tokio::test]
    async fn a_pinned_wireless_connection_is_never_replaced_by_another_one_of_the_same_address() {
        let dir = temp_dir("pin");
        let bin = dir.join("adb");
        // Connection 7 is gone, and 8 has the same address.
        let script = r#"#!/bin/sh
case "$1 $2" in
  "devices -l") echo "10.0.0.5:5555 device transport_id:$(cat "$(dirname "$0")/id")" ;;
  "-t 8") echo "phone 8: $4" ;;
  "-s "*) echo "$2: $4" ;;
  *) echo "error: no device with transport id '$2'" >&2; exit 1 ;;
esac
"#;
        write_exec(&bin, script);
        fs::write(dir.join("id"), "8").unwrap();
        let adb = Adb::from_path(bin, BTreeMap::new());
        let cancel = CancellationToken::new();
        let wireless = "10.0.0.5:5555";
        let clone = adb.clone();
        let run = async |adb: &Adb, serial| {
            let out = adb.shell(serial, &["id"], &cancel).await;
            out.map(|out| out.trim().to_string()).ok()
        };
        assert_eq!(
            run(&clone, wireless).await.as_deref(),
            Some("10.0.0.5:5555: id")
        );
        adb.pin_transport(wireless, Some("7".to_string()));
        assert_eq!(run(&clone, wireless).await, None);
        assert_eq!(clone.shell_blocking(wireless, "id"), Some(false));
        let forward = AdbForwardGuard::create(&clone, wireless, 7007, &cancel).await;
        assert!(forward.is_err());
        assert!(
            clone
                .force_stop(wireless, "com.example.app", &cancel)
                .await
                .is_err()
        );
        assert!(clone.screencap(wireless, &cancel).await.is_err());
        // Others, and commands that check the device themselves, are free.
        assert_eq!(run(&clone, "USB1").await.as_deref(), Some("USB1: id"));
        assert_eq!(
            run(&clone.unpinned(), wireless).await.as_deref(),
            Some("10.0.0.5:5555: id")
        );

        // The identity is read on the listed connection, whatever the pin is.
        let found = adb.resolve_target_device(wireless, &cancel).await.unwrap();
        assert_eq!(found.transport_id.as_deref(), Some("8"));
        assert_eq!(found.hardware_serial.as_deref(), Some("phone 8: getprop"));
        adb.pin_transport(wireless, found.transport_id);
        assert_eq!(run(&clone, wireless).await.as_deref(), Some("phone 8: id"));

        // USB and emulator serials name one device.
        for serial in ["USB1", "emulator-5554"] {
            adb.pin_transport(serial, Some("7".to_string()));
            assert_eq!(adb.target(serial), ["-s", serial]);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn mock_adb_pins_serialno_enforces_keyguard_and_restores_scales_and_forwards() {
        let dir = temp_dir("mock-adb");
        let log_file = dir.join("adb.log");
        let adb_bin = dir.join("adb");

        let script = format!(
            r#"#!/bin/sh
echo "$*" >> "{log}"
case "$*" in
  "devices -l")
    echo "List of devices attached"
    echo "emulator-5554          device product:emu model:Pixel transport_id:1"
    echo "USB12345               device product:phone model:Pixel9 transport_id:2"
    echo "WRONG999               device product:phone model:Pixel9 transport_id:3"
    echo "OFFLINE1               offline transport_id:4"
    echo "UNAUTH1                unauthorized transport_id:5"
    ;;
  "-s USB12345 shell getprop ro.serialno")
    echo "USB12345"
    ;;
  "-s WRONG999 shell getprop ro.serialno")
    echo "ACTUAL_OTHER_DEVICE"
    ;;
  "-s emulator-5554 shell getprop ro.build.version.sdk")
    echo "35"
    ;;
  "-s emulator-5554 shell dumpsys power")
    echo "  mWakefulness=Asleep"
    ;;
  "-s emulator-5554 shell dumpsys window")
    echo "  isKeyguardShowing=false"
    ;;
  "-s USB12345 shell dumpsys power")
    echo "  mWakefulness=Awake"
    ;;
  "-s USB12345 shell dumpsys window")
    echo "  mShowingLockscreen=true"
    ;;
  "-s emulator-5554 shell settings get global window_animation_scale")
    echo "1.0"
    ;;
  "-s emulator-5554 shell settings get global transition_animation_scale")
    echo "null"
    ;;
  "-s emulator-5554 shell settings get global animator_duration_scale")
    echo "0.5"
    ;;
  "-s emulator-5554 forward tcp:0 tcp:7007")
    echo "45123"
    ;;
  *)
    exit 0
    ;;
esac
"#,
            log = log_file.display()
        );
        write_exec(&adb_bin, &script);

        let adb = Adb::from_path(adb_bin, BTreeMap::new());
        let cancel = CancellationToken::new();

        // Serial pinning: emulator-5554 & matching USB12345 succeed; WRONG999 fails closed on ro.serialno;
        // OFFLINE1 / UNAUTH1 / MISSING fail closed with actionable errors.
        adb.resolve_target_device("emulator-5554", &cancel)
            .await
            .expect("emulator should resolve");
        adb.resolve_target_device("USB12345", &cancel)
            .await
            .expect("matching physical serialno should resolve");

        let mismatch = adb
            .resolve_target_device("WRONG999", &cancel)
            .await
            .expect_err("ro.serialno mismatch must fail closed");
        assert!(matches!(
            mismatch,
            AndroidDriverError::DeviceIdentityMismatch { .. }
        ));

        let offline = adb
            .resolve_target_device("OFFLINE1", &cancel)
            .await
            .expect_err("offline device must fail closed");
        assert!(matches!(offline, AndroidDriverError::DeviceNotReady { .. }));

        let unauth = adb
            .resolve_target_device("UNAUTH1", &cancel)
            .await
            .expect_err("unauthorized device must fail closed");
        assert!(matches!(unauth, AndroidDriverError::DeviceNotReady { .. }));

        let missing = adb
            .resolve_target_device("NO_SUCH_DEVICE", &cancel)
            .await
            .expect_err("missing serial must never switch devices");
        assert!(matches!(missing, AndroidDriverError::DeviceNotFound { .. }));

        // Runtime version probe (`DEJA-55`).
        assert_eq!(
            adb.runtime_version("emulator-5554", &cancel).await.unwrap(),
            "android-35"
        );

        // Wake & keyguard guard: sleeping unlocked emulator wakes cleanly; locked USB12345 fails closed!
        adb.ensure_awake_and_unlocked("emulator-5554", &cancel)
            .await
            .expect("asleep unlocked emulator should wake");
        let locked = adb
            .ensure_awake_and_unlocked("USB12345", &cancel)
            .await
            .expect_err("locked keyguard must fail closed");
        assert!(matches!(locked, AndroidDriverError::DeviceLocked { .. }));

        // Animation scale guard saves originals, zeroes, and restores exact values (including `null` -> delete).
        {
            let mut guard = AnimationScaleGuard::disable_animations(
                &adb,
                "emulator-5554",
                "emulator-5554",
                &cancel,
            )
            .await
            .expect("disable animations");
            guard.restore().await;
        }

        // AdbForwardGuard creates forward and removes it cleanly on Drop.
        {
            let fwd = AdbForwardGuard::create(&adb, "emulator-5554", 7007, &cancel)
                .await
                .expect("create forward");
            assert_eq!(fwd.host_port(), 45123);
        }

        let log = fs::read_to_string(&log_file).unwrap();
        assert!(log.contains("-s emulator-5554 shell input keyevent KEYCODE_WAKEUP"));
        assert!(
            log.contains("-s emulator-5554 shell settings put global window_animation_scale 0")
        );
        assert!(
            log.contains("-s emulator-5554 shell settings put global window_animation_scale 1.0")
        );
        assert!(
            log.contains(
                "-s emulator-5554 shell settings delete global transition_animation_scale"
            )
        );
        assert!(
            log.contains("-s emulator-5554 shell settings put global animator_duration_scale 0.5")
        );
        assert!(log.contains("-s emulator-5554 forward --remove tcp:45123"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wireless_mdns_serial_passes_serialno_check_and_hung_adb_times_out_and_agent_reinstalls_on_signature_mismatch()
     {
        use super::is_wireless_or_tcp_serial;
        use std::time::Duration;

        assert!(is_wireless_or_tcp_serial("192.168.1.42:5555"));
        assert!(is_wireless_or_tcp_serial(
            "adb-R5CT123456-aBcDeF._adb-tls-connect._tcp"
        ));
        assert!(is_wireless_or_tcp_serial(
            "adb-R5CT123456-aBcDeF._adb-tls-connect._tcp."
        ));
        assert!(is_wireless_or_tcp_serial("adb-R5CT123456._adb._tcp"));
        assert!(!is_wireless_or_tcp_serial("R5CT123456"));

        let dir = temp_dir("r1-fixes");
        let log_file = dir.join("adb.log");
        let marker_file = dir.join("uninstalled.flag");
        let adb_bin = dir.join("adb");
        let agent_apk = dir.join("deja-android-agent.apk");
        fs::write(&agent_apk, crate::embed::PREBUILT_AGENT_APK).unwrap();

        let script = format!(
            r#"#!/bin/sh
echo "$*" >> "{log}"
case "$*" in
  "devices -l")
    echo "List of devices attached"
    echo "adb-R5CT123456-aBcDeF._adb-tls-connect._tcp device product:p model:Pixel9 transport_id:7"
    echo "adb-EMPTY._adb-tls-connect._tcp.            device product:p model:Pixel9 transport_id:8"
    echo "HUNG1                                       device product:p model:Pixel9 transport_id:9"
    ;;
  "-t 7 shell getprop ro.serialno")
    echo "R5CT123456"
    ;;
  "-t 8 shell getprop ro.serialno")
    echo ""
    ;;
  "-s HUNG1 shell getprop ro.serialno")
    sleep 30
    ;;
  "-s adb-R5CT123456-aBcDeF._adb-tls-connect._tcp install -r -g "*)
    if [ ! -f "{marker}" ]; then
      echo "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: Existing package dev.deja.agent signatures do not match newer version; ignoring!]" >&2
      exit 1
    fi
    echo "Success"
    ;;
  "-s adb-R5CT123456-aBcDeF._adb-tls-connect._tcp uninstall dev.deja.agent")
    touch "{marker}"
    echo "Success"
    ;;
  *)
    exit 0
    ;;
esac
"#,
            log = log_file.display(),
            marker = marker_file.display()
        );
        write_exec(&adb_bin, &script);

        let adb = Adb::from_path(adb_bin, BTreeMap::new());
        let cancel = CancellationToken::new();

        // 1. Wireless mDNS transport ID succeeds when device responds with non-empty ro.serialno.
        adb.resolve_target_device("adb-R5CT123456-aBcDeF._adb-tls-connect._tcp", &cancel)
            .await
            .expect("wireless mDNS serial must resolve cleanly");

        // 2. Wireless mDNS device returning empty ro.serialno still fails closed.
        let empty_err = adb
            .resolve_target_device("adb-EMPTY._adb-tls-connect._tcp.", &cancel)
            .await
            .expect_err("empty ro.serialno must fail closed even for wireless mDNS");
        assert!(matches!(
            empty_err,
            AndroidDriverError::DeviceIdentityMismatch { .. }
        ));

        // 3. Hung `adb` subprocess times out promptly instead of hanging indefinitely.
        let fast_timeout_adb = adb
            .clone()
            .with_timeouts(Duration::from_millis(250), Duration::from_secs(5));
        let started = std::time::Instant::now();
        let timeout_err = fast_timeout_adb
            .getprop("HUNG1", "ro.serialno", &cancel)
            .await
            .expect_err("hung adb must time out");
        assert!(matches!(timeout_err, AndroidDriverError::Timeout(_)));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "hung adb must abort promptly on command_timeout"
        );

        // 4. `install_agent_apk` recovers from INSTALL_FAILED_UPDATE_INCOMPATIBLE by uninstalling
        //    ONLY `dev.deja.agent` and retrying once.
        adb.install_agent_apk(
            "adb-R5CT123456-aBcDeF._adb-tls-connect._tcp",
            &agent_apk,
            &cancel,
        )
        .await
        .expect("install_agent_apk should uninstall dev.deja.agent and succeed on retry");

        let log = fs::read_to_string(&log_file).unwrap();
        assert!(log.contains("uninstall dev.deja.agent"));
        let install_count = log.lines().filter(|l| l.contains("install -r -g")).count();
        assert_eq!(install_count, 2, "expected initial install + 1 retry");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn round2_launcher_intent_browser_target_declared_all_perms_clock_and_partial_anim_restore()
     {
        use super::{
            apply_clock_offset_ms, device_lock_key, parse_device_epoch_ms,
            parse_requested_runtime_permissions,
        };
        use deja_core::LaunchArgumentValue;

        // 1. Lock key parity across USB + wireless transports for the same hardware serial.
        assert_eq!(
            device_lock_key("R5CT123", Some("R5CT123")),
            device_lock_key("adb-R5CT123-abc._adb-tls-connect._tcp", Some("R5CT123"))
        );
        assert_eq!(device_lock_key("emulator-5554", None), "emulator-5554");

        // 2. Clock parsing & offset translation.
        assert_eq!(
            parse_device_epoch_ms("1700000010500\n"),
            Some(1_700_000_010_500)
        );
        assert_eq!(
            parse_device_epoch_ms("1700000010\n"),
            Some(1_700_000_010_000)
        );
        assert_eq!(parse_device_epoch_ms("17000000103N\n"), None);
        assert_eq!(
            apply_clock_offset_ms(1_700_000_000_000, -120_000),
            1_699_999_880_000
        );
        assert_eq!(
            apply_clock_offset_ms(1_700_000_000_000, 120_000),
            1_700_000_120_000
        );

        // 3. `parse_requested_runtime_permissions` extracts APK-declared runtime permissions only.
        let dumpsys_sample = "\
Packages:
  Package [com.example.app] (abc123):
    requested permissions:
      android.permission.INTERNET
      android.permission.BLUETOOTH_CONNECT
      android.permission.ACTIVITY_RECOGNITION: granted=false
      android.permission.CAMERA
      com.vendor.permission.CUSTOM_RUNTIME
    install permissions:
      android.permission.INTERNET: granted=true
    User 0: ceDataInode=1 installed=true
      runtime permissions:
        android.permission.CAMERA: granted=true, flags=[ USER_SET ]
        com.vendor.permission.CUSTOM_RUNTIME: granted=false
        android.permission.READ_CONTACTS: granted=false
";
        assert_eq!(
            parse_requested_runtime_permissions(dumpsys_sample),
            Some(vec![
                "android.permission.BLUETOOTH_CONNECT".to_string(),
                "android.permission.ACTIVITY_RECOGNITION".to_string(),
                "android.permission.CAMERA".to_string(),
                "com.vendor.permission.CUSTOM_RUNTIME".to_string(),
            ])
        );
        assert_eq!(
            parse_requested_runtime_permissions("  Package [com.example.app] (abc):\n"),
            Some(Vec::new()),
            "an app requesting nothing must not trigger the fallback list"
        );
        assert_eq!(parse_requested_runtime_permissions(""), None);

        let dir = temp_dir("r2-adb");
        let log_file = dir.join("adb.log");
        let anim_fail_once = dir.join("anim-fail-once.flag");
        let adb_bin = dir.join("adb");

        let script = format!(
            r#"#!/bin/sh
echo "$*" >> "{log}"
case "$*" in
  "-s emulator-5554 shell dumpsys package com.example.app")
    echo "  Package [com.example.app]:"
    echo "    requested permissions:"
    echo "      android.permission.INTERNET"
    echo "      android.permission.BLUETOOTH_CONNECT"
    echo "      android.permission.ACTIVITY_RECOGNITION"
    echo "      android.permission.CAMERA"
    echo "    install permissions:"
    echo "      android.permission.INTERNET: granted=true"
    ;;
  "-s emulator-5554 shell cmd package resolve-activity --brief -c android.intent.category.LAUNCHER com.example.app")
    echo "priority=0"
    echo "com.example.app/.MainActivity"
    ;;
  "-s emulator-5554 shell cmd package resolve-activity --brief -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d http://example.invalid")
    echo "priority=0"
    echo "com.android.chrome/com.google.android.apps.chrome.Main"
    ;;
  "-s emulator-5554 shell date +%s%3N")
    echo "1700000010N"
    ;;
  "-s emulator-5554 shell date +%s")
    echo "1700000010"
    ;;
  "-s emulator-5554 shell settings get global window_animation_scale")
    echo "1.0"
    ;;
  "-s emulator-5554 shell settings get global transition_animation_scale")
    echo "null"
    ;;
  "-s emulator-5554 shell settings get global animator_duration_scale")
    echo "0.5"
    ;;
  "-s emulator-5554 shell settings delete global transition_animation_scale")
    if [ ! -f "{fail_flag}" ]; then
      touch "{fail_flag}"
      exit 1
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
            log = log_file.display(),
            fail_flag = anim_fail_once.display()
        );
        write_exec(&adb_bin, &script);

        let adb = Adb::from_path(adb_bin, BTreeMap::new());
        let cancel = CancellationToken::new();

        // 4. `set_permissions` with `all: deny` revokes APK-declared BLUETOOTH_CONNECT & ACTIVITY_RECOGNITION.
        let perms = BTreeMap::from([
            ("all".to_string(), "deny".to_string()),
            ("camera".to_string(), "allow".to_string()),
        ]);
        adb.set_permissions("emulator-5554", "com.example.app", &perms, &cancel)
            .await
            .expect("set_permissions succeeds");

        // 5. `launch_app` preserves ACTION_MAIN + CATEGORY_LAUNCHER + component + extras.
        let extras = BTreeMap::from([(
            "env".to_string(),
            LaunchArgumentValue::String("staging".to_string()),
        )]);
        adb.launch_app("emulator-5554", "com.example.app", &extras, &cancel)
            .await
            .expect("launch_app succeeds");

        // 6. `open_link` with `browser=true` resolves and targets browser component explicitly,
        //    and fails closed if browser resolution matches target `app_id`.
        adb.open_link(
            "emulator-5554",
            Some("com.example.app"),
            "https://deja.run/docs",
            true,
            &cancel,
        )
        .await
        .expect("browser open_link succeeds");
        let hijack_err = adb
            .open_link(
                "emulator-5554",
                Some("com.android.chrome"),
                "https://deja.run/docs",
                true,
                &cancel,
            )
            .await
            .expect_err("browser resolution matching app_id must fail closed");
        assert!(matches!(hijack_err, AndroidDriverError::InvalidArgument(_)));

        // 7. `device_epoch_ms` falls back cleanly from `%s%3N` literal `N` to `date +%s`.
        assert_eq!(
            adb.device_epoch_ms("emulator-5554", &cancel).await.unwrap(),
            1_700_000_010_000
        );

        // 8. `AnimationScaleGuard`: 2nd setting fails during async `restore()`, so `Drop` retries
        //    ONLY the still-pending 2nd setting and does NOT re-run the already-restored 1st & 3rd!
        {
            let mut guard = AnimationScaleGuard::disable_animations(
                &adb,
                "emulator-5554",
                "emulator-5554",
                &cancel,
            )
            .await
            .expect("disable animations");
            guard.restore().await;
        }

        let log = fs::read_to_string(&log_file).unwrap();
        assert!(log.contains("pm revoke com.example.app android.permission.BLUETOOTH_CONNECT"));
        assert!(log.contains("pm revoke com.example.app android.permission.ACTIVITY_RECOGNITION"));
        assert!(log.contains("pm grant com.example.app android.permission.CAMERA"));
        assert!(log.contains(
            "am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n 'com.example.app/.MainActivity' --es 'env' 'staging'"
        ));
        assert!(log.contains(
            "am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -n 'com.android.chrome/com.google.android.apps.chrome.Main' -d 'https://deja.run/docs'"
        ));
        assert_eq!(
            log.lines()
                .filter(|l| l.ends_with("settings put global window_animation_scale 1.0"))
                .count(),
            1,
            "already-restored 1st scale must not be retried on Drop"
        );
        assert_eq!(
            log.lines()
                .filter(|l| l.ends_with("settings delete global transition_animation_scale"))
                .count(),
            2,
            "failed 2nd scale must remain pending and be retried on Drop"
        );
        assert_eq!(
            log.lines()
                .filter(|l| l.ends_with("settings put global animator_duration_scale 0.5"))
                .count(),
            1,
            "already-restored 3rd scale must not be retried on Drop"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn browser_link_skips_chooser_and_app_under_test() {
        let dir = temp_dir("r2-browser");
        let log_file = dir.join("adb.log");
        let adb_bin = dir.join("adb");
        write_exec(
            &adb_bin,
            &format!(
                r#"#!/bin/sh
echo "$*" >> "{log}"
case "$*" in
  *"resolve-activity"*)
    echo "priority=0"
    echo "android/com.android.internal.app.ResolverActivity"
    ;;
  *"query-activities"*)
    echo "2 activities found:"
    echo "  priority=0 preferredOrder=0"
    echo "    com.example.app/.WebActivity"
    echo "  priority=0 preferredOrder=0"
    echo "    org.mozilla.firefox/.App"
    ;;
esac
"#,
                log = log_file.display()
            ),
        );
        let adb = Adb::from_path(adb_bin, BTreeMap::new());
        adb.open_link(
            "emulator-5554",
            Some("com.example.app"),
            "https://deja.run/docs",
            true,
            &CancellationToken::new(),
        )
        .await
        .expect("falls back to an installed browser");

        let log = fs::read_to_string(&log_file).unwrap();
        assert!(
            log.contains("-n 'org.mozilla.firefox/.App' -d 'https://deja.run/docs'"),
            "{log}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn all_permissions_tolerates_pm_rejections_but_not_timeouts() {
        let dir = temp_dir("r2-perms");
        let adb_bin = dir.join("adb");
        write_exec(
            &adb_bin,
            r#"#!/bin/sh
case "$*" in
  *"dumpsys package"*)
    echo "  Package [com.example.app] (abc):"
    echo "    requested permissions:"
    echo "      android.permission.POST_NOTIFICATIONS"
    echo "      android.permission.CAMERA"
    ;;
  *POST_NOTIFICATIONS*)
    echo "Unknown permission: android.permission.POST_NOTIFICATIONS" >&2
    exit 255
    ;;
  *"pm revoke"*) exec sleep 10 ;;
esac
"#,
        );
        let cancel = CancellationToken::new();
        let adb = Adb::from_path(adb_bin, BTreeMap::new());
        let allow = BTreeMap::from([("all".to_string(), "allow".to_string())]);
        adb.set_permissions("emulator-5554", "com.example.app", &allow, &cancel)
            .await
            .expect("a permission unknown to this API level is skipped");

        let hung = adb.with_timeouts(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(5),
        );
        let deny = BTreeMap::from([("all".to_string(), "deny".to_string())]);
        let err = hung
            .set_permissions("emulator-5554", "com.example.app", &deny, &cancel)
            .await
            .expect_err("a hung adb must not be reported as applied permissions");
        assert!(matches!(err, AndroidDriverError::Timeout(_)), "{err:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
