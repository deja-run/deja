//! For the tests of every crate that runs mock executables. Included with `#[path]`.

use std::path::Path;
use std::process::Command;

/// Makes the script at `path` executable, and safe to run at once.
///
/// Linux refuses to run a file that is open for writing anywhere (`ETXTBSY`). Whatever this process
/// wrote itself can still be open in a child that another test thread forked at the wrong moment, and
/// neither closing nor renaming the file helps, since the child has the same file open. So another
/// process, which forks nothing, writes a copy that takes the place of the script.
pub fn make_executable(path: &Path) {
    let mut copy = path.as_os_str().to_owned();
    copy.push(".copy");
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"/bin/cp "$1" "$2" && /bin/chmod 755 "$2" && /bin/mv -f "$2" "$1""#)
        .arg("sh")
        .arg(path)
        .arg(&copy)
        .status()
        .unwrap();
    assert!(status.success(), "could not copy {}", path.display());
}
