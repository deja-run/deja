use crate::error::{IosDriverError, Result};
use sha2::{Digest, Sha256};
use std::path::Path;

/// A single embedded source file from `drivers/ios/DejaXCTestRunner/`.
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedFile {
    pub relative_path: &'static str,
    pub contents: &'static [u8],
}

/// All files required to build `DejaXCTestRunner.xcodeproj`, in deterministic lexicographical order.
pub const EMBEDDED_FILES: &[EmbeddedFile] = &[
    EmbeddedFile {
        relative_path: "DejaRunnerHost/DejaRunnerHostApp.swift",
        contents: include_bytes!(
            "../../../drivers/ios/DejaXCTestRunner/DejaRunnerHost/DejaRunnerHostApp.swift"
        ),
    },
    EmbeddedFile {
        relative_path: "DejaRunnerHost/Info.plist",
        contents: include_bytes!("../../../drivers/ios/DejaXCTestRunner/DejaRunnerHost/Info.plist"),
    },
    EmbeddedFile {
        relative_path: "DejaXCTestRunner.xcodeproj/project.pbxproj",
        contents: include_bytes!(
            "../../../drivers/ios/DejaXCTestRunner/DejaXCTestRunner.xcodeproj/project.pbxproj"
        ),
    },
    EmbeddedFile {
        relative_path: "DejaXCTestRunner.xcodeproj/xcshareddata/xcschemes/DejaXCTestRunner.xcscheme",
        contents: include_bytes!(
            "../../../drivers/ios/DejaXCTestRunner/DejaXCTestRunner.xcodeproj/xcshareddata/xcschemes/DejaXCTestRunner.xcscheme"
        ),
    },
    EmbeddedFile {
        relative_path: "DejaXCTestRunner/DejaXCTestRunnerAgent.swift",
        contents: include_bytes!(
            "../../../drivers/ios/DejaXCTestRunner/DejaXCTestRunner/DejaXCTestRunnerAgent.swift"
        ),
    },
    EmbeddedFile {
        relative_path: "DejaXCTestRunner/HttpServer.swift",
        contents: include_bytes!(
            "../../../drivers/ios/DejaXCTestRunner/DejaXCTestRunner/HttpServer.swift"
        ),
    },
    EmbeddedFile {
        relative_path: "DejaXCTestRunner/Info.plist",
        contents: include_bytes!(
            "../../../drivers/ios/DejaXCTestRunner/DejaXCTestRunner/Info.plist"
        ),
    },
    EmbeddedFile {
        relative_path: "DejaXCTestRunner/XcuiActions.swift",
        contents: include_bytes!(
            "../../../drivers/ios/DejaXCTestRunner/DejaXCTestRunner/XcuiActions.swift"
        ),
    },
];

/// Computes a deterministic SHA-256 hex digest over all embedded `DejaXCTestRunner` project files.
pub fn source_sha256() -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"deja-xctest-runner-v1\0");
    for file in EMBEDDED_FILES {
        hasher.update((file.relative_path.len() as u64).to_be_bytes());
        hasher.update(file.relative_path.as_bytes());
        hasher.update((file.contents.len() as u64).to_be_bytes());
        hasher.update(file.contents);
    }
    hex::encode(hasher.finalize())
}

/// Materializes all embedded `DejaXCTestRunner` source files under `dest_root`.
pub fn materialize_project(dest_root: &Path) -> Result<()> {
    std::fs::create_dir_all(dest_root).map_err(|source| IosDriverError::Io {
        context: format!("create runner project root {}", dest_root.display()),
        source,
    })?;

    for file in EMBEDDED_FILES {
        let target = dest_root.join(file.relative_path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|source| IosDriverError::Io {
                context: format!("create parent dir {}", parent.display()),
                source,
            })?;
        }
        std::fs::write(&target, file.contents).map_err(|source| IosDriverError::Io {
            context: format!("write embedded file {}", target.display()),
            source,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{EMBEDDED_FILES, materialize_project, source_sha256};

    #[test]
    fn embedded_files_are_sorted_and_non_empty() {
        assert_eq!(EMBEDDED_FILES.len(), 8);
        for pair in EMBEDDED_FILES.windows(2) {
            assert!(
                pair[0].relative_path < pair[1].relative_path,
                "embedded files must be sorted: {} >= {}",
                pair[0].relative_path,
                pair[1].relative_path
            );
        }
        for file in EMBEDDED_FILES {
            assert!(
                !file.contents.is_empty(),
                "embedded file {} must not be empty",
                file.relative_path
            );
        }
    }

    /// The runner has no unit-test target, so this pins the guard in the source: only observed focus,
    /// never a visible keyboard, may end the focus wait or skip the `hasKeyboardFocus` check before
    /// typing.
    #[test]
    fn typing_checks_keyboard_focus_even_when_a_keyboard_is_visible() {
        let file = EMBEDDED_FILES
            .iter()
            .find(|f| f.relative_path.ends_with("/XcuiActions.swift"))
            .expect("XcuiActions.swift");
        let source = std::str::from_utf8(file.contents).expect("utf-8");
        let body = source
            .split_once("private func performType(")
            .expect("performType")
            .1;
        let code: String = body
            .split_once("app.typeText(text)")
            .expect("typeText")
            .0
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            code.trim_end().ends_with(
                "if !hasSnapshotFocus && !hasKeyboardFocusPredicateExists() {\n\
                 return .noKeyboardFocus\n\
                 }"
            ),
            "{code}"
        );
        assert!(
            code.contains(
                "func hasKeyboardFocusPredicateExists() -> Bool {\n\
                 app.descendants(matching: .any)\n\
                 .matching(NSPredicate(format: \"hasKeyboardFocus == true\"))\n\
                 .firstMatch\n\
                 .exists\n\
                 }"
            ),
            "{code}"
        );

        // A visible keyboard alone must not end the focus wait: `focused` is set only after a
        // focused snapshot or a passing `hasKeyboardFocus` check.
        let wait = code
            .split_once("func waitForFocus(")
            .expect("waitForFocus")
            .1
            .split_once("waitForFocus(Self.typeFocusWait)")
            .expect("first focus wait")
            .0;
        for guarded in [
            "if info.keyboardHeight > 0 {\n\
             hadSoftwareKeyboard = true\n\
             keyboardVisibleInSnapshot = true\n\
             }",
            "if info.hasFocus {\nhasSnapshotFocus = true\nfocused = true\n",
            "if info.keyboardHeight > 0 && hasKeyboardFocusPredicateExists() {\n\
             focused = true\n\
             return\n\
             }",
        ] {
            assert!(wait.contains(guarded), "missing {guarded:?} in:\n{wait}");
        }
        assert_eq!(code.matches("hasSnapshotFocus = true").count(), 1);
        assert_eq!(code.matches("focused = true").count(), 2);
        assert_eq!(wait.lines().filter(|line| *line == "return").count(), 2);
    }

    #[test]
    fn source_sha256_is_deterministic_64_hex() {
        let first = source_sha256();
        let second = source_sha256();
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
        assert!(
            first
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
    }

    #[test]
    fn materialize_project_writes_all_files() {
        let dir = std::env::temp_dir().join(format!(
            "deja-ios-embed-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        materialize_project(&dir).expect("materialize should succeed");
        for file in EMBEDDED_FILES {
            let written = std::fs::read(dir.join(file.relative_path)).expect("file written");
            assert_eq!(written.as_slice(), file.contents);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
