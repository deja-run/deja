# Releasing the standalone `deja` binary

Each release attaches standalone native Rust `deja` binaries to a GitHub release. A consumer needs
no Bun, Node, Java, or external Maestro runtime.

**A release is cut only when Sean asks.** Do not push a `v*` tag, run the release workflow, or
create a GitHub release on your own. Everything below describes the steps for when he does.

## What a release contains

| File | Platform |
| --- | --- |
| `deja-<version>-darwin-arm64` | macOS on Apple silicon (built and smoke-checked on `macos-latest`) |
| `deja-<version>-darwin-x64` | macOS on Intel (built and smoke-checked on `macos-15-intel`) |
| `deja-<version>-linux-x64` | Linux x86-64, `glibc >= 2.35` baseline (built and smoke-checked on `ubuntu-22.04`; the smoke test fails if the binary needs a newer glibc) |
| `deja-<version>-linux-arm64` | Linux arm64, the same `glibc >= 2.35` baseline (built and smoke-checked on `ubuntu-22.04-arm`, with Chromium from Playwright, because that image has no browser) |
| `SHA256SUMS` | SHA-256 checksum of each binary above |
| `install.sh` | The one-line installer, a copy of [`scripts/install.sh`](../scripts/install.sh) from the tagged commit |
| `deja.rb` | A [Homebrew formula](#homebrew-formula) with the URLs and checksums of the four binaries |

Releases up to `0.5.0` have only `darwin-arm64` and `linux-x64`, and no `deja.rb`. Every target is built on its own
architecture, so nothing is cross-compiled.

The release notes are the version's section of [`CHANGELOG.md`](../CHANGELOG.md), followed by the
commit the binaries were built from. Without such a section, only that last part is posted.
[`scripts/release-notes.sh`](../scripts/release-notes.sh) writes them. A manual run for an older tag
without these scripts leaves out `install.sh` and `deja.rb`, and posts only the last part.

## Cut a release (only when Sean asks)

1. Set `[workspace.package].version` in root `Cargo.toml`. Run `scripts/changelog-assemble.sh --apply`,
   which merges the [changelog fragments](../CHANGELOG.d/README.md) into `[Unreleased]` in
   `CHANGELOG.md` and deletes them (`--preview` only prints the result). Then move the
   `[Unreleased]` entries to a `## [<version>] - <date>` section and update the links at the end of
   the file. Merge both to `main` through a pull request. Preview the release notes with
   `scripts/release-notes.sh <version> <commit>`.
2. Tag the merge commit. The tag must be `v` plus that version, and the tagged commit must be on
   `main`, or the workflow stops.

   ```sh
   git fetch origin && git tag v0.5.0 origin/main && git push origin v0.5.0
   ```

3. The [Release workflow](../.github/workflows/release.yml) runs on the tag push (or on manual
   dispatch with the tag name). A `resolve` job pins the tag to one commit on `main` and verifies
   `Cargo.toml`, all four platform builds check out that exact SHA, run
   `deja-repo-check --require-clean --check-chart`, and build the native binaries. Each binary then
   runs [`scripts/release-smoke.sh`](../scripts/release-smoke.sh), the clean-PATH behavioral smoke
   test (see below). Only when all of them pass does the workflow re-verify that the tag did not move,
   compute `SHA256SUMS`, render `deja.rb`, add `install.sh`, and create a **draft** GitHub release with the notes from
   `CHANGELOG.md`.
4. Open the draft, verify the files, `SHA256SUMS` and the notes, then publish it by hand. The
   one-line installer reads `releases/latest`, which skips drafts and pre-releases. Publish with
   **Set as a pre-release** off and **Set as the latest release** on, or the installer URL returns 404.

The workflow runs only on a pushed `v*` tag or manual dispatch, never on pull requests or pushes to
`main`. Only the `release` job has `contents: write`.

## Release smoke test

`scripts/release-smoke.sh <binary>` runs the built binary with `env -i PATH=/usr/bin:/bin` (no
Bun, Node, Java, Maestro or Cargo) against the deterministic Web checkout fixture in
`spikes/002-web-deja`, served on `127.0.0.1` by the fixture's stdlib Python server in headless
Chromium. It checks:

- binary size (at most 60 MiB) and `--version` startup time (at most 1.5 s); `--help`; `guide`
- on Linux, that no symbol needs a glibc newer than 2.35
- `doctor --json`; `remember` (cold verify, `outcome=remembered`); `manifest check`
- a warm `run` with `outcome=passed cache=hit model_calls=0` in `deja-summary v=1`
- `list`, `inspect`, `gate` on the exact build, and `gate` refusing after the build changes

The [Release smoke workflow](../.github/workflows/release-smoke.yml) runs the same test on all four
targets, so the gate is proven before any tag exists. It runs on pushes to `main` that touch code or the release path, on
manual dispatch, and on pull requests that change dependencies, drivers, packaging or the release files. Routine Rust
pull requests run only `Rust checks` (Ubuntu, macOS and live Web E2E), so look at the run on `main` before you tag.
[`CI.md`](CI.md) has the exact paths.

## Windows

There is no Windows binary, and the workflow has no Windows job. It is not verified that Déjà compiles
or runs on Windows, so a job for it could fail or ship something broken. These parts are Unix-only today:

- The warm driver daemon talks over a Unix socket. Without it, each command attaches its driver again.
- Drivers stop process groups with `/bin/kill`, and check for stale processes with `ps`.
- The build fingerprint cache and several checks against symbolic links and other users rely on inode numbers,
  `O_NOFOLLOW` and file modes. On other systems the cache never hits, and those checks are weaker.
- Chromium is only looked up on `PATH` under its Unix names, with no Windows install locations.
- The smoke test needs `/usr/bin/python3`, `/bin/ps` and `env -i`.

A `windows-x64` target needs a port of these, a Windows job in the regular checks, and a smoke test first. iOS flows
need macOS in any case. Windows users can try the Linux binary in WSL 2, which is not tested either.

## Homebrew formula

[`scripts/render-homebrew-formula.sh`](../scripts/render-homebrew-formula.sh) fills the template
[`deja.rb.tmpl`](../packaging/homebrew/deja.rb.tmpl) with a version and the checksums of `SHA256SUMS`. It fails if one
of the four binaries is missing there. The release workflow attaches the result as `deja.rb`:

```sh
scripts/render-homebrew-formula.sh <version> SHA256SUMS > deja.rb
```

There is no tap yet, and the workflow does not publish to one. When Sean decides to have one, create a repository
named `homebrew-<tap>`, and copy `deja.rb` of each published release to its `Formula/` directory. The formula
downloads from the release, so it only works after the draft is published. Test it with
`brew install --formula <tap>/deja && brew test deja`.

## crates.io readiness

Nothing is published on crates.io, and `publish = false` in the root `Cargo.toml` prevents it.
[`scripts/check-publish-ready.sh`](../scripts/check-publish-ready.sh) shows what each crate still needs, in publish
order. It is offline and changes nothing. With `--strict` it exits `1` while anything is left:

```sh
scripts/check-publish-ready.sh
```

Before the first `cargo publish`, only when Sean asks:

1. Add `version` next to `path` for the internal crates in `[workspace.dependencies]`. Each release then has to
   change it together with `[workspace.package].version`.
2. Move the files that `deja-cli`, `deja-driver-ios` and `deja-driver-android` compile in from outside of their
   directory (`docs/AGENT_GUIDE.md` and `drivers/`) into the crates. A package has only files of its own crate.
3. Remove `publish = false`, check that the crate names are free, and publish in the order that the script prints.

## Build and check locally

```sh
cargo build --locked --release --bin deja
scripts/test-install.sh                        # offline test of install.sh, release-notes.sh and the formula
scripts/release-smoke.sh target/release/deja   # needs Chromium/Chrome and /usr/bin/python3
cargo run --locked --offline --bin deja-repo-check -- --require-clean --check-chart
```

## Pin a version and checksum (consumers)

Record the version and SHA-256 of your platform's binary in your repository from `SHA256SUMS` on
the release page:

```sh
DEJA_VERSION=0.5.0
DEJA_SHA256=<sha256 of deja-0.5.0-darwin-arm64>
```

[`docs/examples/install-deja.sh`](examples/install-deja.sh) downloads the pinned binary, verifies
the checksum before making it executable, caches it, and prints its path.
