# CI checks and local platform gates

## CI: portable checks and live Web tests (Ubuntu always; macOS path-gated, no model)

[`.github/workflows/rust-checks.yml`](../.github/workflows/rust-checks.yml) runs on `main` pushes,
pull requests, and manual dispatch with read-only repository permissions:

- **`ubuntu-latest` always runs.** **`macos-latest`** runs next to it, without waiting for it. A short
  `changes` job starts it only on manual dispatch or when changes touch macOS/workspace files
  (`crates/deja-driver-ios/`, `crates/deja-cli/`, `crates/deja-flow/`, `crates/deja-store/`,
  `crates/deja-core/`, `crates/deja-mcp/`, `crates/deja-explore/`, `drivers/ios/`, `Cargo.toml`, `Cargo.lock`, `rustfmt.toml`, or
  `.github/workflows/rust-checks.yml`). This keeps remote CI fast and avoids spending macOS runner
  minutes on docs-only or Android/Web driver changes.
- **Live Web E2E always runs**, in a job of its own on `ubuntu-latest`. It runs
  [`scripts/verify-web-live.sh`](../scripts/verify-web-live.sh): the ignored tests of `web_cli_e2e`, in the headless
  Google Chrome of the runner image, with no Maestro, Java, Node or Bun on the `PATH`.
  `DEJA_CHROME` names that browser, because the bare Chromium build in the image cannot use the sandbox of Ubuntu.

The Ubuntu job checks out the exact commit, installs the stable Rust toolchain (`rustfmt`, `clippy`),
and runs the commands below. The macOS job leaves out `changelog-assemble.sh`, `cargo fmt` and `deja-repo-check`,
whose results do not depend on the platform, and may take up to 25 minutes:

```sh
scripts/changelog-assemble.sh --check
cargo fmt --all -- --check
cargo fetch --locked
cargo clippy --locked --offline --workspace --all-targets --all-features -- -D warnings
cargo test --locked --offline --workspace --all-features
DEJA_BOUNDARIES_ALL_TARGETS=1 cargo test --locked --offline -p deja-cli --test workspace_boundaries --all-features
cargo run --locked --offline --bin deja-repo-check -- --require-clean --check-chart
```

[`scripts/changelog-assemble.sh --check`](../scripts/changelog-assemble.sh) validates the
[changelog fragments](../CHANGELOG.d/README.md) of the pull request.

`deja-repo-check` validates every strict tracked JSON file, rejects generated cache/build/dependency/binary
artifacts (including tracked `target/` files), checks every local Markdown link, scans text for
private keys/token shapes and machine-specific home paths, verifies `docs/results-chart.svg` matches
`docs/benchmarks/ios-maestro-vs-deja.json`, and fails if the checkout changed during checks.

## CI: release smoke (all four targets, not on routine pull requests)

[`.github/workflows/release-smoke.yml`](../.github/workflows/release-smoke.yml) builds the release binary and runs
[`scripts/release-smoke.sh`](../scripts/release-smoke.sh) on `darwin-arm64`, `darwin-x64`, `linux-x64` and `linux-arm64`.
Every run tests all four:

- **Pushes to `main`** that change anything in `crates/`, `drivers/`, `packaging/`, the Cargo or toolchain files, the
  Web fixture, or the release scripts and workflows. So each merged code change gets a full run.
- **Manual dispatch.**
- **Pull requests** only if they touch dependencies (`Cargo.lock` or any `Cargo.toml`), the toolchain file, drivers
  (`crates/deja-driver-*/`, `drivers/`), `packaging/`, the Web fixture in `spikes/002-web-deja/`, or the release scripts
  and workflows.

Other Rust pull requests run `Rust checks` (Ubuntu, macOS for the paths above, and live Web E2E) and do not queue
`Release smoke`. If a merge breaks a release target, the run on `main` shows it before any tag exists.

## Reproduce a clean checkout

```sh
git clone https://github.com/deja-run/deja.git
cd deja
scripts/changelog-assemble.sh --check
cargo fmt --all -- --check
cargo fetch --locked
cargo clippy --locked --offline --workspace --all-targets --all-features -- -D warnings
cargo test --locked --offline --workspace --all-features
DEJA_BOUNDARIES_ALL_TARGETS=1 cargo test --locked --offline -p deja-cli --test workspace_boundaries --all-features
cargo run --locked --offline --bin deja-repo-check -- --require-clean --check-chart
```

No ignored cache, emulator state, credentials, or model keys are required for these checks.

## Platform integration is separately verified

Run the live suites on your own computer with:

```sh
scripts/verify-web-live.sh    # Chromium or Google Chrome
scripts/verify-ios-live.sh    # macOS and Xcode; makes a simulator and deletes it, about 10 minutes
```

Both include the [parity suite](../spikes/005-parity/README.md): the same flows with every command that Web and iOS
share, and the whole loop from `remember` to `gate` and `mcp`. Only the Web one runs in CI.

CI does **not** relabel unit tests as real iOS or Android device runs. Live device proofs live
alongside their fixtures and spike evidence:

- Native iOS Simulator (`DEJA-60`): [`SPIKE_EVIDENCE.md`](../drivers/ios/DejaXCTestRunner/SPIKE_EVIDENCE.md)
  (and historical Maestro 2.12 baseline [`walk011-warm.txt`](../spikes/003-ios-deja/evidence/walk011-warm.txt)
  / [`walk011-remember.txt`](../spikes/003-ios-deja/evidence/walk011-remember.txt)).
- Android: `scripts/verify-android-live.sh` runs the live tests on a connected emulator, and
  `scripts/verify-android-apk.sh` compares the embedded agent APK with its sources. Neither runs in CI.
- Android baseline: [`walk010-android-warm.txt`](../spikes/001-android-deja/evidence/walk010-android-warm.txt),
  [`walk012-readme-review.txt`](../spikes/001-android-deja/evidence/walk012-readme-review.txt), and
  [`SUBFLOW_COMPOSITION.md`](design/SUBFLOW_COMPOSITION.md).
- Web baseline: [`walk010-warm.txt`](../spikes/002-web-deja/evidence/walk010-warm.txt),
  [`walk010-remember.txt`](../spikes/002-web-deja/evidence/walk010-remember.txt),
  [`walk010-product-regression.txt`](../spikes/002-web-deja/evidence/walk010-product-regression.txt),
  and [`spikes/002-web-deja/README.md`](../spikes/002-web-deja/README.md).
