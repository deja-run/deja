//! [`OcrProvider`] over Apple Vision. A small Swift program does the work, so that Déjà links no native
//! code. It is compiled once with `swiftc` and cached under `$DEJA_HOME/ocr`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use deja_flow::CancellationToken;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use super::{OcrError, OcrFrame, OcrFuture, OcrProvider};

const SOURCE: &str = include_str!("vision_ocr.swift");
const COMPILE_TIMEOUT: Duration = Duration::from_secs(180);
const RECOGNIZE_TIMEOUT: Duration = Duration::from_secs(30);
/// Far more than a screen of text needs.
const MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DETAIL_CHARS: usize = 400;

static STAGING_NONCE: AtomicU64 = AtomicU64::new(0);

/// Local text recognition with `VNRecognizeTextRequest`. Only on macOS.
#[derive(Debug, Clone)]
pub struct VisionOcr {
    cache_dir: PathBuf,
}

impl VisionOcr {
    /// Fails on every other system than macOS. `deja_home` is where the compiled helper is kept.
    pub fn new(deja_home: &Path) -> Result<Self, OcrError> {
        Self::for_os(std::env::consts::OS, deja_home)
    }

    fn for_os(os: &str, deja_home: &Path) -> Result<Self, OcrError> {
        if os != "macos" {
            return Err(OcrError::UnsupportedPlatform(os.to_string()));
        }
        Ok(Self {
            cache_dir: deja_home.join("ocr"),
        })
    }

    fn helper_path(&self) -> PathBuf {
        let source = hex::encode(Sha256::digest(SOURCE));
        self.cache_dir
            .join(format!("{source}-{}", std::env::consts::ARCH))
            .join("deja-vision-ocr")
    }

    /// Compiles the helper unless that was done before. Call it before the device is touched, so that a
    /// missing toolchain shows early.
    pub async fn prepare(&self, cancel: &CancellationToken) -> Result<PathBuf, OcrError> {
        let helper = self.helper_path();
        if helper.is_file() {
            return Ok(helper);
        }
        let staging = Staging(self.cache_dir.join(format!(
            ".staging-{}-{}",
            std::process::id(),
            STAGING_NONCE.fetch_add(1, Ordering::Relaxed)
        )));
        let io = |err: std::io::Error| OcrError::Toolchain(format!("cannot write: {}", err.kind()));
        std::fs::create_dir_all(&staging.0).map_err(io)?;
        std::fs::write(staging.0.join("main.swift"), SOURCE).map_err(io)?;
        let mut swiftc = Command::new("xcrun");
        swiftc
            .args(["swiftc", "-O", "-o", "deja-vision-ocr", "main.swift"])
            .current_dir(&staging.0);
        run(swiftc, &[], COMPILE_TIMEOUT, cancel)
            .await
            .map_err(|err| match err {
                OcrError::Failed(detail) => OcrError::Toolchain(detail),
                err => err,
            })?;
        if let Some(dir) = helper.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        // Atomic, and whoever else compiled it meanwhile made the same program.
        std::fs::rename(staging.0.join("deja-vision-ocr"), &helper).map_err(io)?;
        Ok(helper)
    }
}

impl OcrProvider for VisionOcr {
    fn name(&self) -> &str {
        "apple-vision"
    }

    fn recognize<'a>(&'a self, image: &'a [u8], cancel: &'a CancellationToken) -> OcrFuture<'a> {
        Box::pin(async move {
            let helper = self.prepare(cancel).await?;
            let output = run(Command::new(helper), image, RECOGNIZE_TIMEOUT, cancel).await?;
            serde_json::from_slice::<OcrFrame>(&output)
                .map_err(|_| OcrError::Failed("the OCR helper gave no usable answer".to_string()))
        })
    }
}

/// Removes the directory when compiling ends, however it ends.
struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `command` with `input` on stdin and returns its stdout. The process does not outlive this call.
async fn run(
    mut command: Command,
    input: &[u8],
    time_limit: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, OcrError> {
    let failed = |err: std::io::Error| OcrError::Failed(format!("cannot run: {}", err.kind()));
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(failed)?;
    let (mut stdin, stdout, stderr) =
        match (child.stdin.take(), child.stdout.take(), child.stderr.take()) {
            (Some(stdin), Some(stdout), Some(stderr)) => (stdin, stdout, stderr),
            _ => return Err(OcrError::Failed("no pipes to the process".to_string())),
        };
    let work = async {
        let write = async move {
            // A process that fails early closes its end. Its exit status tells more than this error.
            let _ = stdin.write_all(input).await;
            let _ = stdin.shutdown().await;
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut stdout = stdout.take(MAX_OUTPUT_BYTES);
        let mut stderr = stderr.take(MAX_OUTPUT_BYTES);
        let ((), read_out, read_err) = tokio::join!(
            write,
            stdout.read_to_end(&mut out),
            stderr.read_to_end(&mut err)
        );
        read_out.map_err(failed)?;
        read_err.map_err(failed)?;
        let status = child.wait().await.map_err(failed)?;
        if status.success() {
            return Ok(out);
        }
        let detail = String::from_utf8_lossy(&err);
        let detail = detail.split_whitespace().collect::<Vec<_>>().join(" ");
        Err(OcrError::Failed(
            detail.chars().take(MAX_DETAIL_CHARS).collect(),
        ))
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(OcrError::Cancelled),
        done = tokio::time::timeout(time_limit, work) => done.unwrap_or(Err(OcrError::TimedOut)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_systems_say_that_they_cannot() {
        for os in ["linux", "windows"] {
            let err = VisionOcr::for_os(os, Path::new("home")).unwrap_err();
            assert_eq!(err, OcrError::UnsupportedPlatform(os.to_string()));
            assert!(err.to_string().contains("only available on macOS"), "{err}");
        }
        assert!(VisionOcr::for_os("macos", Path::new("home")).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn processes_are_bounded_and_report_why_they_failed() {
        let sh = |script: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            command
        };
        let cancel = CancellationToken::new();
        let limit = Duration::from_secs(20);
        let echoed = run(sh("cat"), b"picture", limit, &cancel).await;
        assert_eq!(echoed, Ok(b"picture".to_vec()));
        let failed = run(sh("echo 'no  luck' >&2; exit 3"), b"x", limit, &cancel).await;
        assert_eq!(failed, Err(OcrError::Failed("no luck".to_string())));
        let slow = run(sh("sleep 20"), b"", Duration::from_millis(50), &cancel).await;
        assert_eq!(slow, Err(OcrError::TimedOut));
        cancel.cancel();
        let cancelled = run(sh("sleep 20"), b"", limit, &cancel).await;
        assert_eq!(cancelled, Err(OcrError::Cancelled));
    }
}
