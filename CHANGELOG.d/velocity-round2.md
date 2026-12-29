### Added

- Pull requests describe their changes in a file in [`CHANGELOG.d/`](../CHANGELOG.d/README.md) instead of editing `CHANGELOG.md`. `scripts/changelog-assemble.sh` checks these files in CI, and merges them for a release.
- `scripts/cross-review.sh --commit <sha>` reviews only the changes of one commit.

### Changed

- The release smoke test always runs on all four targets, but no longer on routine Rust pull requests. It runs on pushes to `main`, on manual dispatch, and on pull requests that touch dependencies, drivers, packaging or the release files.

### Fixed

- `scripts/cross-review.sh` runs Codex without `RUSTC_WRAPPER`, so that `sccache` does not fail in its read-only sandbox.
