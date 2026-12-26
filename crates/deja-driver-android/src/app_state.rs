//! App-state checkpoints for Android: the private data of a debuggable app, as two `tar` archives.
//!
//! Only `run-as` can read the data of an app without root, and it only works for debuggable apps. An app
//! that cannot be saved completely is refused as [`AndroidDriverError::Unsupported`] while it still runs.
//!
//! The archives hold session tokens, so only their owner can read them, and errors never quote them.
//!
//! `pm clear` comes before every restore. It also deletes the Keystore keys of the app, which cannot be
//! saved, so a snapshot ends with a restore of its own: an app that needs its old keys then shows it at
//! once, and not on a later run.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::adb::{Adb, only_on_device, shell_quote, validate_package_id};
use crate::error::{AndroidDriverError, Result};
use crate::process::open_read_nofollow;

const STATE_FILE: &str = "state.json";
const STATE_VERSION: u32 = 1;
const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;
const TAR_BLOCK: u64 = 512;

/// Entries at the top of a data directory that belong to this installation or can be made again.
const TRANSIENT: &str = "cache|code_cache|no_backup|lib";

/// The two places where Android keeps private data of an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Area {
    /// The normal data directory, in which `run-as` starts.
    Data,
    /// Data that is readable before the first unlock.
    DeviceProtected,
}

impl Area {
    const ALL: [Self; 2] = [Self::Data, Self::DeviceProtected];

    fn dir(self, pkg: &str) -> String {
        match self {
            Self::Data => ".".to_string(),
            Self::DeviceProtected => format!("/data/user_de/0/{pkg}"),
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::Data => "data.tar",
            Self::DeviceProtected => "device-protected.tar",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Archive {
    area: Area,
    /// 0 if the directory had nothing to save.
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedState {
    version: u32,
    package: String,
    archives: Vec<Archive>,
}

fn io_err(context: &str) -> impl Fn(std::io::Error) -> AndroidDriverError {
    let context = context.to_string();
    move |source| AndroidDriverError::Io {
        context: context.clone(),
        source,
    }
}

fn damaged(what: &str) -> AndroidDriverError {
    AndroidDriverError::InvalidArgument(format!("the saved app data is damaged: {what}"))
}

/// Creates a file that only its owner can read.
fn create_private(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(io_err("save the app data"))
}

/// Size and digest of the archive at `path`, which must be a complete `tar` file or empty.
async fn inspect(path: &Path) -> Result<(u64, String)> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || inspect_blocking(&path))
        .await
        .map_err(|_| damaged("an archive could not be read"))?
}

fn inspect_blocking(path: &Path) -> Result<(u64, String)> {
    let io = io_err("read the saved app data");
    let mut file = open_read_nofollow(path).map_err(&io)?;
    let bytes = file.metadata().map_err(&io)?.len();
    if bytes > 0 {
        // A connection that broke leaves an archive without its end.
        let mut magic = [0; 5];
        let mut end = [1; 2 * TAR_BLOCK as usize];
        if bytes < 3 * TAR_BLOCK || !bytes.is_multiple_of(TAR_BLOCK) {
            return Err(damaged("an archive is incomplete"));
        }
        file.seek(SeekFrom::Start(257)).map_err(&io)?;
        file.read_exact(&mut magic).map_err(&io)?;
        file.seek(SeekFrom::End(-(end.len() as i64))).map_err(&io)?;
        file.read_exact(&mut end).map_err(&io)?;
        if magic != *b"ustar" || end.iter().any(|byte| *byte != 0) {
            return Err(damaged("an archive is incomplete"));
        }
        file.rewind().map_err(&io)?;
    }
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(&io)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok((bytes, hex::encode(digest.finalize())))
}

const OTHER_USER: &str = "another Android user than the first one is active";
/// No command here exits with this status by itself.
const OTHER_USER_EXIT: i32 = 86;

/// A shell command that runs `command` only while the first user is active, and otherwise exits with
/// [`OTHER_USER_EXIT`]. The commands here are always about the app of the first user, but a flow works with
/// that of the active one.
fn as_first_user(command: &str) -> String {
    // Without `/dev/null`, `am` could read from an archive that is meant for `command`.
    format!(
        "[ \"$(am get-current-user </dev/null)\" = 0 ] || {{ echo {} >&2; exit {OTHER_USER_EXIT}; }}\n{command}",
        shell_quote(OTHER_USER)
    )
}

fn refused_for_other_user(err: AndroidDriverError) -> AndroidDriverError {
    match err {
        AndroidDriverError::CommandFailed {
            status: Some(OTHER_USER_EXIT),
            ..
        } => AndroidDriverError::Unsupported(OTHER_USER.to_string()),
        other => other,
    }
}

/// `err` for an app that was already changed or stopped. "Unsupported" would mean that it was not, so that
/// a run can go on.
fn touched(err: AndroidDriverError) -> AndroidDriverError {
    match err {
        AndroidDriverError::Unsupported(reason) => AndroidDriverError::CommandFailed {
            program: "adb".to_string(),
            args: "restore the app data".to_string(),
            status: None,
            stderr: reason,
        },
        other => other,
    }
}

/// Stopped apps do not get broadcasts, so nothing starts the app while its data comes back.
fn clear_command(pkg: &str) -> String {
    format!("pm clear --user 0 {pkg} && am force-stop --user 0 {pkg}")
}

/// A [`clear_command`] whose start can be checked later, by a name that only this one uses.
struct TrackedClear {
    /// This directory exists on the device from right before `pm clear` until its success.
    marker: String,
}

impl TrackedClear {
    fn new() -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
        let marker = format!(
            "/data/local/tmp/deja-clear-{}-{}-{}",
            std::process::id(),
            since_epoch.map_or(0, |time| time.as_nanos()),
            COUNT.fetch_add(1, Ordering::Relaxed)
        );
        Self { marker }
    }

    /// Checks the user in the same command, because the user can switch at any time.
    fn command(&self, pkg: &str) -> String {
        let marker = &self.marker;
        as_first_user(&format!(
            "mkdir {marker} || exit 1\n\
             answer=$(pm clear --user 0 {pkg}); status=$?; echo \"$answer\"\n\
             case \"$answer\" in *Success*) am force-stop --user 0 {pkg} && rmdir {marker} ;; \
             *) exit $status ;; esac"
        ))
    }

    /// Clears the app again if [`Self::command`] may have deleted only a part, whoever is active now: that
    /// part belonged to the first user. If it has not come that far, it never will, since only one of both
    /// can create the marker.
    fn cleanup(&self, pkg: &str) -> String {
        let marker = &self.marker;
        format!(
            "mkdir {marker} 2>/dev/null && exit 0\n[ -d {marker} ] || exit 1\n{} && rmdir {marker}",
            clear_command(pkg)
        )
    }
}

/// Runs `script` as the app of the first user, in its data directory, no matter who is active.
fn run_as(pkg: &str, script: &str) -> String {
    format!("run-as {pkg} --user 0 sh -c {}", shell_quote(script))
}

/// The locked device. Every command checks that it runs there.
pub(crate) struct AppStateDevice<'a> {
    adb: &'a Adb,
    serial: &'a str,
    lock_key: &'a str,
}

impl<'a> AppStateDevice<'a> {
    pub(crate) fn new(adb: &'a Adb, serial: &'a str, lock_key: &'a str) -> Self {
        Self {
            adb,
            serial,
            lock_key,
        }
    }

    async fn shell(&self, command: &str, cancel: &CancellationToken) -> Result<String> {
        let command = self.locked(command);
        self.adb.shell(self.serial, &[&command], cancel).await
    }

    /// [`Self::shell`] that does nothing but fail as unsupported if [`as_first_user`] refuses `command`.
    async fn shell_as_first_user(
        &self,
        command: &str,
        cancel: &CancellationToken,
    ) -> Result<String> {
        let result = self.shell(&as_first_user(command), cancel).await;
        result.map_err(refused_for_other_user)
    }

    /// Identity of the device and its system for checkpoints. Fails as unsupported while another user than
    /// the first one is active, so that nothing is looked up for them. Wiping an emulator gives it a new
    /// `android_id`.
    pub(crate) async fn scope(&self, cancel: &CancellationToken) -> Result<String> {
        let command = "getprop ro.build.fingerprint; getprop ro.boot.qemu.avd_name; \
                       settings get --user 0 secure android_id";
        let answer = self.shell_as_first_user(command, cancel).await?;
        let lines: Vec<&str> = answer.lines().map(str::trim).collect();
        if lines
            .first()
            .is_none_or(|fingerprint| fingerprint.is_empty())
        {
            return Err(AndroidDriverError::CommandFailed {
                program: "adb".to_string(),
                args: "shell getprop ro.build.fingerprint".to_string(),
                status: Some(0),
                stderr: "the device did not name its system".to_string(),
            });
        }
        Ok(format!("android:{}:{}", self.lock_key, lines.join(":")))
    }

    /// Fails as unsupported if some data of the app would be missing in a snapshot. Changes nothing.
    async fn check_can_save(&self, pkg: &str, cancel: &CancellationToken) -> Result<()> {
        let de = Area::DeviceProtected.dir(pkg);
        let skipped = |dir: &str| {
            let paths = TRANSIENT
                .split('|')
                .map(|name| format!("-path {dir}/{name}"));
            paths.collect::<Vec<_>>().join(" -o ")
        };
        // Everything that `find` prints is a reason to refuse, also its errors.
        let command = format!(
            r#"e=$(run-as {pkg} --user 0 true 2>&1) || {{ echo "refused: run-as cannot read the data of the app, which must be a debuggable build ($e)"; exit 0; }}
for d in /sdcard/Android/data/{pkg} /sdcard/Android/media/{pkg}; do
  [ -d "$d" ] || continue
  [ -z "$(find "$d" -type f ! -path "$d/cache/*" 2>&1 | head -n 1)" ] || {{ echo "refused: the app has files in shared storage"; exit 0; }}
done
[ -z "$(run-as {pkg} --user 0 find . {de} \( {} -o {} \) -prune -o \( -type s -o -type p \) -print 2>&1 | head -n 1)" ] || {{ echo "refused: the data of the app has sockets or cannot be listed"; exit 0; }}
echo ready"#,
            skipped("."),
            skipped(&de),
        );
        let answer = self.shell_as_first_user(&command, cancel).await?;
        match answer.trim() {
            "ready" => Ok(()),
            refused => Err(match refused.strip_prefix("refused: ") {
                Some(reason) => AndroidDriverError::Unsupported(
                    reason.split_whitespace().collect::<Vec<_>>().join(" "),
                ),
                None => AndroidDriverError::CommandFailed {
                    program: "adb".to_string(),
                    args: "check the app data".to_string(),
                    status: Some(0),
                    stderr: "unexpected answer".to_string(),
                },
            }),
        }
    }

    /// Saves the data of `pkg` in the new directory `dest`, and puts it in place like a restore does. The
    /// app is stopped then.
    pub(crate) async fn snapshot(
        &self,
        pkg: &str,
        dest: &Path,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let pkg = validate_package_id(pkg)?;
        self.check_can_save(&pkg, cancel).await?;

        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dest).map_err(io_err("save the app data"))?;
        self.shell_as_first_user(&format!("am force-stop --user 0 {pkg}"), cancel)
            .await?;
        let mut archives = Vec::new();
        for area in Area::ALL {
            let path = dest.join(area.file());
            let out = create_private(&path)?;
            // `--exclude` would also leave out directories with these names further down.
            let script = format!(
                r#"cd {} || exit 1
set --
for f in * .*; do
  case "$f" in .|..|{TRANSIENT}) continue ;; esac
  [ -e "$f" ] || [ -L "$f" ] || continue
  set -- "$@" "./$f"
done
[ $# -eq 0 ] || exec tar -cf - "$@""#,
                area.dir(&pkg)
            );
            self.adb
                .shell_transfer(
                    self.serial,
                    &self.locked(&as_first_user(&run_as(&pkg, &script))),
                    "save the app data",
                    Stdio::null(),
                    out.into(),
                    cancel,
                )
                .await?;
            let (bytes, sha256) = inspect(&path).await?;
            archives.push(Archive {
                area,
                bytes,
                sha256,
            });
        }
        let state = SavedState {
            version: STATE_VERSION,
            package: pkg.clone(),
            archives,
        };
        let text = serde_json::to_vec(&state).map_err(|source| AndroidDriverError::Json {
            context: "save the app data".to_string(),
            source,
        })?;
        create_private(&dest.join(STATE_FILE))?
            .write_all(&text)
            .map_err(io_err("save the app data"))?;
        self.restore(&pkg, dest, cancel).await.map_err(touched)
    }

    /// Replaces the data of `pkg` with that in `src`, and leaves the app stopped. Nothing changes if `src`
    /// is damaged or another user than the first one is active, which is the only case that is unsupported.
    /// If `pm clear` or `tar` fails later, the app is empty, and never has a part of the data.
    ///
    /// If the user switches in between, the first one still gets all of the data, because theirs is already
    /// deleted. Only then this fails, because the flow would go on with the app of the other user.
    pub(crate) async fn restore(
        &self,
        pkg: &str,
        src: &Path,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let pkg = validate_package_id(pkg)?;
        let archives = load(&pkg, src).await?;
        let mut files = Vec::new();
        for archive in archives.iter().filter(|archive| archive.bytes > 0) {
            let file = open_read_nofollow(&src.join(archive.area.file()))
                .map_err(io_err("read the saved app data"))?;
            files.push((archive.area, file));
        }
        self.shell_as_first_user(&format!("run-as {pkg} --user 0 true"), cancel)
            .await?;

        self.replace_data(&pkg, files, cancel).await?;
        self.shell_as_first_user("true", cancel)
            .await
            .map_err(touched)?;
        Ok(())
    }

    /// Deletes the data of the first user's `pkg` and unpacks `files` instead. After a failure, the app is
    /// cleared once more, but only if the first `pm clear` has started.
    async fn replace_data(
        &self,
        pkg: &str,
        files: Vec<(Area, File)>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let tracked = TrackedClear::new();
        let clear = tracked.command(pkg);
        // From here on, `cancel` counts only once `adb` was started: the first poll of the command starts
        // it. So "cancelled" below never means that nothing was sent.
        if cancel.is_cancelled() {
            return Err(AndroidDriverError::Cancelled);
        }
        let uncancelled = CancellationToken::new();
        let cleared = tokio::select! {
            biased;
            cleared = self.clear(&clear, &uncancelled) => cleared,
            () = cancel.cancelled() => Err(AndroidDriverError::Cancelled),
        };
        // The run may be cancelled, but the cleanup must still happen. `adb` has a time limit.
        match cleared {
            Ok(()) => {
                let result = self.extract(pkg, files, cancel).await;
                if result.is_err() {
                    // Also right for another active user: the unpacked part belongs to the first one.
                    let _ = self.clear(&clear_command(pkg), &uncancelled).await;
                }
                result
            }
            // Nothing was deleted, so the data of the first user stays as it is.
            Err(
                err @ (AndroidDriverError::Unsupported(_)
                | AndroidDriverError::CommandSpawn { .. }
                | AndroidDriverError::InvalidSerial(_)),
            ) => Err(err),
            Err(err) => {
                // Only the device knows how far it got.
                let _ = self.shell(&tracked.cleanup(pkg), &uncancelled).await;
                Err(err)
            }
        }
    }

    async fn extract(
        &self,
        pkg: &str,
        files: Vec<(Area, File)>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        for (area, file) in files {
            let script = format!("cd {} && exec tar -xf -", area.dir(pkg));
            self.adb
                .shell_transfer(
                    self.serial,
                    &self.locked(&run_as(pkg, &script)),
                    "restore the app data",
                    file.into(),
                    Stdio::null(),
                    cancel,
                )
                .await?;
        }
        Ok(())
    }

    fn locked(&self, command: &str) -> String {
        only_on_device(self.lock_key, command)
    }

    /// Runs `command`, which contains a [`clear_command`].
    async fn clear(&self, command: &str, cancel: &CancellationToken) -> Result<()> {
        let result = self.shell(command, cancel).await;
        let answer = result.map_err(refused_for_other_user)?;
        if answer.lines().any(|line| line.trim() == "Success") {
            return Ok(());
        }
        Err(AndroidDriverError::CommandFailed {
            program: "adb".to_string(),
            args: "shell pm clear".to_string(),
            status: Some(0),
            stderr: answer.trim().to_string(),
        })
    }
}

/// The archives in `src`, if all of them are complete and unchanged.
async fn load(pkg: &str, src: &Path) -> Result<Vec<Archive>> {
    let mut text = Vec::new();
    open_read_nofollow(&src.join(STATE_FILE))
        .and_then(|file| file.take(MAX_STATE_FILE_BYTES).read_to_end(&mut text))
        .map_err(io_err("read the saved app data"))?;
    let state: SavedState =
        serde_json::from_slice(&text).map_err(|_| damaged("its description is unreadable"))?;
    let areas = state.archives.iter().map(|archive| archive.area);
    if state.version != STATE_VERSION || state.package != pkg || !areas.eq(Area::ALL) {
        return Err(damaged("its description does not match"));
    }
    for archive in &state.archives {
        let (bytes, sha256) = inspect(&src.join(archive.area.file())).await?;
        if bytes != archive.bytes || sha256 != archive.sha256 {
            return Err(damaged("an archive has changed"));
        }
    }
    Ok(state.archives)
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::time::Duration;

    use deja_flow::{DriverCapability, DriverError, PlatformDriver};

    use super::*;
    use crate::driver::{AndroidDriver, AndroidDriverConfig};
    use crate::test_executable::make_executable;

    const PKG: &str = "com.example.shop";
    const TOKEN: &str = "s3cr3t-token";

    /// A phone whose commands run on this computer: `ce` and `de` have the data of the app. These files
    /// change what it does: `not-debuggable`, `fail-extract` (stops half-way), `fail-clear`,
    /// `hang-clear` (deletes a part and stops, once), `lose-clear` (the connection ends before the command
    /// starts, once), `switch-after-clear` (another user becomes active right after `pm clear`), `truncate` (loses the end
    /// of an archive), and `hang-extract`.
    struct Phone {
        dir: PathBuf,
        adb: Adb,
    }

    impl Phone {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let name = format!(
                "deja-app-state-{tag}-{}-{}",
                std::process::id(),
                nanos.as_nanos()
            );
            let dir = std::env::temp_dir().join(name);
            let tools = [
                (
                    "adb",
                    r#"[ "$1 $3" = "-s shell" ] || exit 9
case "$4" in *"mkdir "*) [ -e "$D/lose-clear" ] && { rm "$D/lose-clear"; exit 1; } ;; esac
command=$(printf '%s' "$4" | sed "s#/data/user_de/0/com.example.shop#$D/de#g; s#/sdcard/#$D/sdcard/#g; s#/data/local/tmp/#$D/tmp/#g")
export COPYFILE_DISABLE=1 PATH="$D/bin:$PATH"
exec sh -c "$command""#,
                ),
                (
                    "run-as",
                    r#"[ "$1" = com.example.shop ] || exit 1
[ -e "$D/not-debuggable" ] && { echo "run-as: package not debuggable: $1" >&2; exit 1; }
[ "$2 $3" = "--user 0" ] || exit 1
shift 3; cd "$D/ce" && exec "$@""#,
                ),
                (
                    "pm",
                    r#"[ "$1 $2 $3" = "clear --user 0" ] || exit 1
echo "pm $*" >> "$D/log"
[ -e "$D/fail-clear" ] && { echo Failed; exit 0; }
[ -e "$D/hang-clear" ] && { rm -rf "$D/ce/files" "$D/hang-clear"; exec sleep 30; }
rm -rf "$D/ce" "$D/de"; mkdir -p "$D/ce/cache" "$D/ce/code_cache" "$D/de/cache"; echo Success
[ -e "$D/switch-after-clear" ] && echo 10 > "$D/user"
exit 0"#,
                ),
                (
                    "am",
                    r#"[ "$1" = get-current-user ] && { cat; cat "$D/user"; exit 0; }
echo "am $*" >> "$D/log"
exit 0"#,
                ),
                (
                    "getprop",
                    r#"case "$1" in
  ro.serialno) cat "$D/hardware" ;;
  ro.build.fingerprint) echo vendor/phone:16/ABC ;;
  *) echo ;;
esac"#,
                ),
                ("settings", "echo 0123abcd"),
                (
                    "tar",
                    r#"echo "tar $1" >> "$D/log"
case "$1" in
  -xf)
    [ -e "$D/hang-extract" ] && { echo partial > partial; exec sleep 30; }
    /usr/bin/tar "$@" || exit 1
    [ -e "$D/fail-extract" ] && { echo "tar: No space left on device" >&2; exit 1; }
    exit 0 ;;
esac
[ -e "$D/truncate" ] && { /usr/bin/tar "$@" | head -c 1536; exit 0; }
exec /usr/bin/tar "$@""#,
                ),
            ];
            for sub in ["bin", "ce", "de", "sdcard/Android/data", "tmp"] {
                fs::create_dir_all(dir.join(sub)).unwrap();
            }
            for (name, body) in tools {
                let path = dir.join("bin").join(name);
                let script = format!("#!/bin/sh\nD='{}'\n{body}\n", dir.display());
                fs::write(&path, script).unwrap();
                make_executable(&path);
            }
            fs::write(dir.join("hardware"), "PHONE1").unwrap();
            fs::write(dir.join("log"), "").unwrap();
            fs::write(dir.join("user"), "0").unwrap();
            let adb = Adb::from_path(dir.join("bin/adb"), BTreeMap::new())
                .with_timeouts(Duration::from_secs(20), Duration::from_secs(20));
            let phone = Self { dir, adb };
            phone.sign_in();
            phone
        }

        fn device(&self) -> AppStateDevice<'_> {
            AppStateDevice::new(&self.adb, "192.0.2.1:5555", "hw-PHONE1")
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.dir.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn flag(&self, name: &str, on: bool) {
            if on {
                self.write(name, "");
            } else {
                fs::remove_file(self.dir.join(name)).unwrap();
            }
        }

        fn sign_in(&self) {
            self.write("ce/shared_prefs/session.xml", TOKEN);
            self.write("ce/databases/a b.db", "rows");
            self.write("ce/files/cache/kept", "not the cache of the app");
            self.write("ce/-dash", "dash");
            self.write("ce/.hidden", "hidden");
            symlink("files/cache/kept", self.dir.join("ce/link")).unwrap();
            self.write("de/files/early", "before unlock");
            for transient in [
                "ce/cache/c",
                "ce/code_cache/c",
                "ce/no_backup/n",
                "de/cache/c",
            ] {
                self.write(transient, "transient");
            }
        }

        /// All files of the app by path, with their content.
        fn data(&self) -> BTreeMap<String, String> {
            fn collect(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
                for entry in fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        collect(root, &path, out);
                    } else {
                        let name = path.strip_prefix(root).unwrap().display().to_string();
                        out.insert(name, fs::read_to_string(&path).unwrap());
                    }
                }
            }
            let mut out = BTreeMap::new();
            collect(&self.dir, &self.dir.join("ce"), &mut out);
            collect(&self.dir, &self.dir.join("de"), &mut out);
            out
        }

        fn log(&self) -> Vec<String> {
            let text = fs::read_to_string(self.dir.join("log")).unwrap();
            text.lines().map(ToString::to_string).collect()
        }

        fn saved(&self) -> PathBuf {
            self.dir.join("saved")
        }

        async fn save(&self) {
            let cancel = CancellationToken::new();
            self.device()
                .snapshot(PKG, &self.saved(), &cancel)
                .await
                .unwrap();
        }

        async fn restore(&self) -> Result<()> {
            let cancel = CancellationToken::new();
            self.device().restore(PKG, &self.saved(), &cancel).await
        }
    }

    impl Drop for Phone {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn signed_in_files() -> Vec<&'static str> {
        vec![
            "ce/-dash",
            "ce/.hidden",
            "ce/databases/a b.db",
            "ce/files/cache/kept",
            "ce/link",
            "ce/shared_prefs/session.xml",
            "de/files/early",
        ]
    }

    #[tokio::test]
    async fn app_data_is_saved_privately_and_comes_back_without_caches() {
        let phone = Phone::new("round-trip");
        phone.save().await;
        let after_snapshot = phone.data();
        assert_eq!(after_snapshot.keys().collect::<Vec<_>>(), signed_in_files());
        let restore = [
            "pm clear --user 0 com.example.shop",
            "am force-stop --user 0 com.example.shop",
        ];
        let expected = [&[
            "am force-stop --user 0 com.example.shop",
            "tar -cf",
            "tar -cf",
        ][..]]
        .into_iter()
        .chain([&restore[..], &["tar -xf", "tar -xf"][..]])
        .flatten()
        .copied()
        .collect::<Vec<_>>();
        assert_eq!(phone.log(), expected);

        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&phone.saved()), 0o700);
        for file in ["data.tar", "device-protected.tar", "state.json"] {
            assert_eq!(mode(&phone.saved().join(file)), 0o600, "{file}");
        }

        phone.write("ce/shared_prefs/session.xml", "signed out");
        phone.write("ce/files/new", "of a later run");
        phone.restore().await.unwrap();
        assert_eq!(phone.data(), after_snapshot);
        assert_eq!(phone.data()["ce/shared_prefs/session.xml"], TOKEN);
        assert!(
            fs::symlink_metadata(phone.dir.join("ce/link"))
                .unwrap()
                .is_symlink()
        );
    }

    #[tokio::test]
    async fn an_app_without_data_is_a_valid_state() {
        let phone = Phone::new("empty");
        fs::remove_dir_all(phone.dir.join("ce")).unwrap();
        fs::remove_dir_all(phone.dir.join("de")).unwrap();
        phone.write("ce/cache/c", "transient");
        phone.write("de/cache/c", "transient");
        phone.save().await;
        phone.write("ce/files/new", "of a later run");
        phone.restore().await.unwrap();
        assert!(phone.data().is_empty());
    }

    #[tokio::test]
    async fn an_app_that_cannot_be_saved_completely_is_left_alone() {
        let phone = Phone::new("refused");
        let before = phone.data();
        let cancel = CancellationToken::new();
        let refuse = async |reason: &str| {
            let err = phone
                .device()
                .snapshot(PKG, &phone.saved(), &cancel)
                .await
                .unwrap_err();
            assert!(matches!(err, AndroidDriverError::Unsupported(_)), "{err}");
            assert!(err.to_string().contains(reason), "{err}");
            assert!(!phone.saved().exists());
        };
        phone.flag("not-debuggable", true);
        refuse("package not debuggable: com.example.shop").await;
        phone.flag("not-debuggable", false);

        // Its cache there does not matter.
        phone.write("sdcard/Android/data/com.example.shop/cache/c", "transient");
        phone.write("sdcard/Android/data/com.example.shop/files/photo", "photo");
        refuse("shared storage").await;
        fs::remove_dir_all(phone.dir.join("sdcard/Android/data/com.example.shop/files")).unwrap();

        let fifo = phone.dir.join("ce/files/pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        refuse("sockets").await;
        fs::remove_file(fifo).unwrap();
        assert_eq!(phone.data(), before);
        assert!(phone.log().is_empty());

        phone.save().await;
    }

    /// `run-as` and `pm clear` would work with the app of the first user, which is not the one on the screen.
    #[tokio::test]
    async fn another_active_user_gets_no_lookup_and_the_first_one_keeps_their_data() {
        let phone = Phone::new("user");
        let driver = AndroidDriver::for_app_state_tests(
            AndroidDriverConfig::new("emulator-5554"),
            phone.adb.clone(),
            phone.dir.join("locks"),
        );
        let cancel = CancellationToken::new();
        let saved = phone.saved();
        driver
            .snapshot_app_state(PKG, &saved, &cancel)
            .await
            .unwrap();
        phone.write("ce/files/new", "of a later run");
        let (data, log) = (phone.data(), phone.log());

        phone.write("user", "10");
        let unused = phone.dir.join("unused");
        for result in [
            driver.checkpoint_scope(&cancel).await.map(|_| ()),
            driver.restore_app_state(PKG, &saved, &cancel).await,
            driver.snapshot_app_state(PKG, &unused, &cancel).await,
        ] {
            match result {
                Err(DriverError::Unsupported(err)) => {
                    assert_eq!(err.capability, DriverCapability::StateCheckpoints);
                    assert_eq!(err.reason, OTHER_USER);
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(phone.data(), data);
        assert_eq!(phone.log(), log);
        assert!(!unused.exists());

        // The user can also switch between the check of a restore and `pm clear`.
        let device = phone.device();
        let clear = as_first_user(&clear_command(PKG));
        let err = device.clear(&clear, &cancel).await.unwrap_err();
        assert!(matches!(err, AndroidDriverError::Unsupported(_)), "{err}");
        assert_eq!(phone.data(), data);

        // After `pm clear`, the first user still gets all of the data. The run fails, and "unsupported"
        // would mean that it can go on.
        phone.flag("switch-after-clear", true);
        for is_snapshot in [false, true] {
            phone.write("user", "0");
            let result = if is_snapshot {
                driver.snapshot_app_state(PKG, &unused, &cancel).await
            } else {
                driver.restore_app_state(PKG, &saved, &cancel).await
            };
            match result {
                Err(DriverError::Transport { detail, .. }) => {
                    assert!(detail.contains(OTHER_USER), "{detail}");
                }
                other => panic!("{other:?}"),
            }
            let user = fs::read_to_string(phone.dir.join("user")).unwrap();
            assert_eq!(user.trim(), "10");
            assert_eq!(phone.data().keys().collect::<Vec<_>>(), signed_in_files());
            assert_eq!(phone.data()["ce/shared_prefs/session.xml"], TOKEN);
        }

        // An archive that cannot be unpacked for them is still never there in part.
        phone.write("user", "0");
        phone.flag("fail-extract", true);
        phone.restore().await.unwrap_err();
        assert!(phone.data().is_empty());
        phone.flag("fail-extract", false);

        phone.write("user", "0");
        phone.flag("switch-after-clear", false);
        driver
            .restore_app_state(PKG, &saved, &cancel)
            .await
            .unwrap();
        assert_eq!(phone.data().len(), signed_in_files().len());
    }

    #[tokio::test]
    async fn an_archive_without_its_end_is_never_a_checkpoint() {
        let phone = Phone::new("truncated");
        phone.flag("truncate", true);
        let before = phone.data();
        let cancel = CancellationToken::new();
        let err = phone
            .device()
            .snapshot(PKG, &phone.saved(), &cancel)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("incomplete"), "{err}");
        assert!(!matches!(err, AndroidDriverError::Unsupported(_)));
        assert_eq!(phone.data(), before);
        assert!(!phone.saved().join(STATE_FILE).exists());
    }

    #[tokio::test]
    async fn damaged_files_are_noticed_before_the_app_is_touched() {
        let phone = Phone::new("damaged");
        phone.save().await;
        phone.write("ce/files/new", "of a later run");
        let before = phone.data();
        let log = phone.log();
        for file in ["data.tar", "device-protected.tar", "state.json"] {
            let path = phone.saved().join(file);
            let bytes = fs::read(&path).unwrap();
            let mut changed = bytes.clone();
            changed[20] ^= 1;
            for damaged in [&bytes[..bytes.len() / 2], &changed, b""] {
                fs::write(&path, damaged).unwrap();
                let err = phone.restore().await.unwrap_err();
                assert!(!format!("{err:?}").contains(TOKEN), "{err}");
            }
            fs::remove_file(&path).unwrap();
            phone.restore().await.unwrap_err();
            fs::write(&path, bytes).unwrap();
        }
        // Another app, another phone, and an app that is no longer debuggable.
        let cancel = CancellationToken::new();
        let device = phone.device();
        let saved = phone.saved();
        let other = device.restore("com.example.other", &saved, &cancel).await;
        assert!(other.is_err());
        phone.write("hardware", "PHONE2");
        phone.restore().await.unwrap_err();
        assert!(device.scope(&cancel).await.is_err());
        phone.write("hardware", "PHONE1");
        phone.flag("not-debuggable", true);
        phone.restore().await.unwrap_err();
        phone.flag("not-debuggable", false);
        assert_eq!(phone.data(), before);
        assert_eq!(phone.log(), log);
        phone.restore().await.unwrap();
    }

    #[tokio::test]
    async fn a_restore_that_stops_half_way_leaves_an_empty_app() {
        let phone = Phone::new("rollback");
        phone.save().await;
        phone.flag("fail-extract", true);
        let err = phone.restore().await.unwrap_err();
        assert!(err.to_string().contains("No space left on device"), "{err}");
        assert!(phone.data().is_empty());
        phone.flag("fail-extract", false);

        phone.restore().await.unwrap();
        phone.flag("fail-clear", true);
        assert!(phone.restore().await.is_err());
        assert_eq!(phone.data().len(), signed_in_files().len());
        phone.flag("fail-clear", false);

        phone.flag("hang-extract", true);
        let cancel = CancellationToken::new();
        let stop = async {
            while !phone.dir.join("ce/partial").exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            cancel.cancel();
        };
        let device = phone.device();
        let saved = phone.saved();
        let (result, ()) = tokio::join!(device.restore(PKG, &saved, &cancel), stop);
        assert!(matches!(result, Err(AndroidDriverError::Cancelled)));
        assert!(phone.data().is_empty());
    }

    #[tokio::test]
    async fn a_cancelled_restore_only_clears_the_app_if_it_was_already_changed() {
        let phone = Phone::new("cancelled");
        phone.save().await;
        phone.write("ce/files/new", "of a later run");
        let (data, log) = (phone.data(), phone.log());
        let device = phone.device();
        let saved = phone.saved();
        let is_cancelled =
            |result: Result<()>| matches!(result, Err(AndroidDriverError::Cancelled));

        // Before `pm clear`: at the start, and right after the last check.
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(is_cancelled(device.restore(PKG, &saved, &cancel).await));
        assert!(is_cancelled(
            device.replace_data(PKG, Vec::new(), &cancel).await
        ));
        assert_eq!(phone.data(), data);
        assert_eq!(phone.log(), log, "no `pm clear` and no `tar`");

        // `adb` that cannot be started has not changed anything either.
        let missing = Adb::from_path(phone.dir.join("no-adb"), BTreeMap::new());
        let result = AppStateDevice::new(&missing, "192.0.2.1:5555", "hw-PHONE1")
            .replace_data(PKG, Vec::new(), &CancellationToken::new())
            .await;
        assert!(matches!(
            result,
            Err(AndroidDriverError::CommandSpawn { .. })
        ));
        assert_eq!(phone.data(), data);

        // While `pm clear` runs, the rest has to go too.
        phone.flag("hang-clear", true);
        let cancel = CancellationToken::new();
        let stop = async {
            while phone.dir.join("hang-clear").exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            cancel.cancel();
        };
        let (result, ()) = tokio::join!(device.restore(PKG, &saved, &cancel), stop);
        assert!(is_cancelled(result));
        assert!(phone.data().is_empty());
        let clears = |log: &[String]| log.iter().filter(|line| line.starts_with("pm")).count();
        assert_eq!(clears(&phone.log()), clears(&log) + 2);
    }

    #[tokio::test]
    async fn a_started_clear_is_finished_for_the_first_user_even_if_another_one_is_active_by_then()
    {
        let phone = Phone::new("switched");
        phone.save().await;
        let device = phone.device();
        let saved = phone.saved();
        phone.flag("hang-clear", true);
        let cancel = CancellationToken::new();
        let switch = async {
            while phone.dir.join("hang-clear").exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            phone.write("user", "10");
            cancel.cancel();
        };
        let (result, ()) = tokio::join!(device.restore(PKG, &saved, &cancel), switch);
        assert!(matches!(result, Err(AndroidDriverError::Cancelled)));
        assert!(phone.data().is_empty(), "no part of the data is left");
        let markers = || fs::read_dir(phone.dir.join("tmp")).unwrap().count();
        assert_eq!(markers(), 0);

        // A command that never reached `pm clear` leaves nothing to clean up, and cannot start later.
        phone.write("user", "0");
        phone.sign_in();
        let (data, log) = (phone.data(), phone.log());
        phone.flag("lose-clear", true);
        phone.restore().await.unwrap_err();
        assert_eq!(phone.data(), data);
        assert_eq!(phone.log(), log);
        assert_eq!(markers(), 1);
        let tracked = TrackedClear::new();
        let uncancelled = CancellationToken::new();
        device
            .shell(&tracked.cleanup(PKG), &uncancelled)
            .await
            .unwrap();
        let late = device.clear(&tracked.command(PKG), &uncancelled).await;
        assert!(late.is_err());
        assert_eq!(phone.data(), data);
    }

    #[tokio::test]
    async fn the_driver_locks_the_device_and_reports_apps_it_cannot_save() {
        let phone = Phone::new("driver");
        let driver = AndroidDriver::for_app_state_tests(
            AndroidDriverConfig::new("emulator-5554"),
            phone.adb.clone(),
            phone.dir.join("locks"),
        );
        let cancel = CancellationToken::new();
        assert_eq!(
            driver.checkpoint_scope(&cancel).await.unwrap().as_deref(),
            Some("android:emulator-5554:vendor/phone:16/ABC::0123abcd")
        );
        let saved = phone.saved();
        phone.flag("not-debuggable", true);
        match driver.snapshot_app_state(PKG, &saved, &cancel).await {
            Err(DriverError::Unsupported(err)) => {
                assert_eq!(err.capability, DriverCapability::StateCheckpoints);
                assert!(err.reason.contains("debuggable"), "{}", err.reason);
            }
            other => panic!("{other:?}"),
        }
        phone.flag("not-debuggable", false);
        driver
            .snapshot_app_state(PKG, &saved, &cancel)
            .await
            .unwrap();

        // While another session has the phone, the app keeps its data.
        let lock =
            crate::process::acquire_device_lock_in_dir(&phone.dir.join("locks"), "emulator-5554")
                .unwrap();
        let before = phone.log();
        assert!(
            driver
                .restore_app_state(PKG, &saved, &cancel)
                .await
                .is_err()
        );
        assert_eq!(phone.log(), before);
        drop(lock);
        driver
            .restore_app_state(PKG, &saved, &cancel)
            .await
            .unwrap();
        assert_eq!(phone.data().len(), signed_in_files().len());
    }
}
