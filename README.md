<h1 align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/brand/deja-logo-dark.svg"><img alt="Déjà" src="docs/brand/deja-logo.svg" width="260"></picture></h1>

<p align="center">
Native Rust test runner and verified flow memory for <code>maestro/v1</code> YAML — zero JVM, sharded iOS &amp; Web E2E, failure bundles, and MCP.
</p>

<p align="center">
  <a href="https://github.com/deja-run/deja/actions/workflows/rust-checks.yml"><img alt="Rust checks" src="https://github.com/deja-run/deja/actions/workflows/rust-checks.yml/badge.svg"></a>
  <a href="https://github.com/deja-run/deja/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/deja-run/deja?include_prereleases&style=flat-square"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square"></a>
  <a href="Cargo.toml"><img alt="Rust 1.89+" src="https://img.shields.io/badge/rust-1.89%2B-orange?style=flat-square"></a>
</p>

<p align="center">
  <a href="#highlights">Highlights</a> •
  <a href="#install">Install</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#benchmarks">Benchmarks</a> •
  <a href="#platforms">Platforms</a> •
  <a href="#cli">CLI</a> •
  <a href="#docs">Docs</a>
</p>

<p align="center"><img src="docs/results-chart.svg" alt="Bar chart of seven iOS end-to-end flows, averaged over three runs. Déjà 0.3.0 takes 332.3 s in total, plain Maestro 546.7 s: 1.6x faster." width="100%"></p>

<p align="center"><sub>Seven SwiftUI flows from a production iOS app, 3-run average, same build and simulators. Apple Silicon, iPhone 17 Simulator, iOS 27.2.</sub></p>

## Highlights

- **Runs the Maestro YAML you have.** `deja test` reads `maestro/v1` flows, `config.yaml`, tags, subflows, `-e` variables and JavaScript (sandboxed, in pure Rust via `boa_engine`). No JVM, Java or Node.
- **Native drivers.** iOS Simulators run through `xcrun simctl` and a cached Swift `DejaXCTestRunner`, with zero-orphan teardown and `.ips` crash attribution. Chromium runs directly over a CDP WebSocket.
- **Fast suites.** Spread flows over simulators with `--shards`, split CI jobs with `--shard 1/2`, retry with `--rerun-failed`, and skip shared sign-in steps with verified `--checkpoints`. `--watch` runs the affected flows again when you save.
- **Failure bundles.** Each failed attempt saves a screenshot, the UI hierarchy, a step trace and any `.ips` crash report, readable only by you (`0700`/`0600`). Text files are redacted; screenshots are not. `deja stats` shows flake rates and latency from local SQLite.
- **Verified walk memory.** `deja remember` saves a flow in `deja.walks.json` only after it passes. `deja run` replays it with zero model calls, and `deja gate` checks that every goal passed on this exact build.
- **Repairs flows, not assertions.** `deja fix` says whether the flow or the app is wrong. `deja heal` repairs a renamed or moved element, never changes an assertion, and proves the repair with a clean run. Both need no model.
- **Built for coding agents.** `deja mcp` is a local JSON-RPC 2.0 MCP server over stdio, confined to one workspace and app. `deja guide` prints the workflow for agents.

## Install

### Install script

```sh
install_sh="$(curl -fsSL https://github.com/deja-run/deja/releases/latest/download/install.sh)" &&
  printf '%s\n' "$install_sh" | sh
```

[`install.sh`](scripts/install.sh) downloads the binary for your Mac (Apple silicon or Intel) or Linux machine (x64 or arm64), verifies it against the release's `SHA256SUMS` and puts `deja` in `~/.local/bin`. To change the version or directory, set `DEJA_VERSION` or `DEJA_INSTALL_DIR` on `sh`: `printf '%s\n' "$install_sh" | DEJA_INSTALL_DIR=/opt/bin sh`. The script is downloaded first because `curl ... | sh` reports success even when the download fails.

### Pinned, for CI

Copy the checksum for your platform from `SHA256SUMS` on the [v0.6.0 release](https://github.com/deja-run/deja/releases/tag/v0.6.0). [`install-deja.sh`](docs/examples/install-deja.sh) downloads the binary, verifies it against that checksum and prints its path:

```sh
curl -fsSLO https://raw.githubusercontent.com/deja-run/deja/v0.6.0/docs/examples/install-deja.sh
deja="$(DEJA_VERSION=0.6.0 DEJA_SHA256=<sha256> bash install-deja.sh)"
"$deja" --version
```

The examples below assume `deja` is on your `PATH`.

### GitHub Actions

```yaml
- uses: deja-run/deja/.github/actions/setup-deja@v0.6.0
  with:
    version: v0.6.0
- run: deja --version
```

[`setup-deja`](.github/actions/setup-deja/action.yml) installs a release on macOS and Linux runners, arm64 or x64, checks it against `SHA256SUMS`, and caches the iOS runner. See the [reference](docs/REFERENCE.md#github-action-setup-deja).

### From source

You need Rust 1.89 or newer.

```sh
git clone https://github.com/deja-run/deja.git
cd deja
cargo build --release -p deja-cli   # target/release/deja
```

### What is in the release

The `v0.6.0` binaries for `darwin-arm64`, `darwin-x64`, `linux-x64` and `linux-arm64` have all commands in this README. The release also has `SHA256SUMS`, `install.sh` and a Homebrew formula, `deja.rb`. There is no Homebrew tap and no Windows binary yet. The "Since" column in the [CLI overview](#cli) shows when each command was added, and the [changelog](CHANGELOG.md) has the full release history.

iOS flows need macOS with Xcode and a simulator runtime. Web flows need Chrome or Chromium. The Android preview needs `adb`.

## Quick Start

**1. Set up your project.** `deja init` finds your platform, app ID and Maestro flows, and writes `deja.config.json`. Without flows, it adds a starter flow, `flows/smoke.yaml`. It never overwrites a file unless you pass `--force`; `--dry-run` shows the plan.

```sh
deja init                 # add --ci for a GitHub Actions workflow
```

Then add your build and, on iOS, a simulator. Or write `deja.config.json` yourself:

```json
{
  "workspaceRoot": ".",
  "platform": "ios",
  "appId": "com.example.app",
  "adapter": "maestro-ios/v1",
  "buildPath": "build/Example.app",
  "device": "<simulator-udid>",
  "manifest": "deja.walks.json"
}
```

**2. Write a flow**, or use one you have, such as `.maestro/login.yaml`:

```yaml
appId: com.example.app
tags: [core]
---
- launchApp:
    clearState: true
- tapOn: "Sign in"
- assertVisible: "Welcome back"
```

**3. Run it.** Déjà uses only the simulators you name, and boots one if it is shut down:

```sh
deja doctor                                  # check Xcode, simulators and Chromium
deja test .maestro --include-tags core       # run a suite on the configured device
deja test .maestro --include-tags core \
  --devices "$UDID1,$UDID2" --shards 2 --rerun-failed
deja stats                                   # flake rates, durations, worst steps
```

**4. Remember and gate** the flows a release depends on:

```sh
deja remember "sign in" --flow .maestro/login.yaml   # save it only if it passes
deja run "sign in"                                   # replay, zero model calls
deja gate --goals deja.walks.json                    # did every goal pass on this build?
deja mcp                                             # serve it to a coding agent
```

## Benchmarks

Seven passing end-to-end flows, averaged over three clean runs on the same app build and simulators ([data](docs/benchmarks/ios-maestro-vs-deja.json)):

| Flow | Plain Maestro | Déjà 0.3.0 | Speedup |
| --- | ---: | ---: | ---: |
| `update-required` | 18.4 s | 11.5 s | 1.6× |
| `smoke` | 19.8 s | 12.7 s | 1.6× |
| `onboarding` | 25.8 s | 14.2 s | 1.8× |
| `today` | 53.7 s | 30.8 s | 1.7× |
| `delete-account` | 93.4 s | 57.7 s | 1.6× |
| `sign-in` | 91.4 s | 43.7 s | 2.1× |
| `reveal` | 244.2 s | 161.7 s | 1.5× |
| **Total** | **546.7 s** | **332.3 s** | **1.6×** |

Split over two shards, the suite's wall time averaged 3m 40s with Déjà and 6m 50s with plain Maestro (its slower shard): 1.86× faster.

In an earlier baseline on the open-source `DejaFixture` app, a warm runner attach plus the full checkout flow took `17.9–19.7 s`, against `29.1–31.3 s` with Maestro 2.12. See the [raw evidence](drivers/ios/DejaXCTestRunner/SPIKE_EVIDENCE.md) and [performance notes](docs/PERFORMANCE.md).

<h2 id="platforms">Platform &amp; Feature Support</h2>

| Platform or feature | Status | Notes |
| --- | --- | --- |
| iOS Simulator | Available | macOS with Xcode. Physical devices are not supported. |
| Web (Chromium over CDP) | Available | Loopback URLs, such as `http://127.0.0.1:3000`. Other sites, such as a staging server, need `allowRemoteUrl: true` or `--allow-remote-url`. |
| Android | Preview | Emulators and devices over `adb`. No JDK or Android SDK build needed. |
| Self-heal of renamed or moved elements | Available | `deja heal`, `deja test --heal`. Assertions never change, and no model is needed. |
| UI graph and exploration | Available | `deja graph` and `deja explore`. A model is optional. |
| Checkpoints | Available | `--checkpoints` on iOS, Web and debuggable Android apps. Where an app's state cannot be saved, the flow runs without them and the run says why. |
| Remote driver | Preview | `remote` in the config drives a device on another machine. Déjà has only the client side of the [protocol](docs/REMOTE_DRIVER.md), so you need your own runner. |

The [reference](docs/REFERENCE.md#scripts-expressions-and-device-commands) lists the script and device commands, and the few Maestro commands Déjà refuses.

<h2 id="cli">CLI Overview</h2>

`deja --help` shows the same groups. "Since" says which release added the command.

**Core loop**, for people and coding agents:

| Command | What it does | Since |
| --- | --- | --- |
| `deja init` | Detect the app and flows, and write `deja.config.json` | `v0.5.0` |
| `deja test <path>` | Run a Maestro flow or suite directory as is | `v0.3.0` |
| `deja fix` | Explain the last failure: is it the flow or the app? | `v0.5.0` |
| `deja heal <flow\|goal>` | Repair a renamed or moved element, as a diff (`--apply` writes it) | `v0.5.0` |
| `deja verify` | Run the required goals on this build and write a receipt (`--check` checks one) | `v0.5.0` |
| `deja graph <show\|path\|diff\|clear>` | Show the screens and actions that runs recorded | `v0.5.0` |
| `deja trace <build\|inspect>` | Look at a recorded run step by step, in one HTML file or as a summary | `v0.5.0` |
| `deja report <report> --out <file>` | Write a saved run of one or many flows as one offline HTML file | `v0.6.0` |

**Walk memory and CI gates:**

| Command | What it does | Since |
| --- | --- | --- |
| `deja remember <goal> --flow <file>` | Run a reviewed flow and save it only if it passes | `v0.1.0` |
| `deja run <goal>` | Replay a remembered flow with zero model calls (`--all` for every goal) | `v0.1.0` |
| `deja list` | List remembered flows | `v0.1.0` |
| `deja gate --goals <file>` | Check that every required goal passed on this exact build | `v0.1.0` |
| `deja manifest check` | Check that flows still match `deja.walks.json`, without a device | `v0.1.0` |

**Explore, capture and local control plane:**

| Command | What it does | Since |
| --- | --- | --- |
| `deja explore <goal>` | Find a way to a goal and write it as a verified flow | `v0.5.0` |
| `deja shots <flows...>` | Collect screenshots from flows, with an HTML contact sheet | `v0.5.0` |
| `deja serve` | Show runs, the UI graph, traces and screenshots in a local web dashboard | `v0.5.0` |
| `deja net <proxy\|inspect\|ca>` | Record, replay or break HTTP traffic with a local proxy | `v0.5.0` |
| `deja checkpoints <list\|prune>` | List or remove saved app states | `v0.5.0` |
| `deja inspect <target>` | Show a saved report or a goal's history | `v0.1.0` |
| `deja stats` | Show pass and flake rates, durations and the steps that fail most | `v0.3.0` |

**Setup and runtime:**

| Command | What it does | Since |
| --- | --- | --- |
| `deja doctor` | Check the local toolchain and devices, read-only | `v0.1.0` |
| `deja mcp` | Start the MCP server on stdio | `v0.1.0` |
| `deja daemon <start\|status\|stop>` | Manage the daemon that keeps drivers warm between runs | `v0.2.0` |
| `deja runner <warmup\|cache-key>` | Build the iOS runner ahead of time, or print its CI cache key | `v0.3.0` |
| `deja guide` | Print the [agent guide](docs/AGENT_GUIDE.md) | `v0.1.0` |
| `deja completions <shell>` | Print completions for `bash`, `zsh`, `fish`, `elvish` or `powershell` | `v0.4.0` |
| `deja migrate` | Import a legacy `walks.json` into the SQLite store | `v0.1.0` |
| `deja bench` | Time Déjà itself and compare with an earlier result | `v0.6.0` |

Added in `v0.6.0`:

- **Suites:** `--watch`, `--data`, `--smart-retry`, `--order`, `--quarantine` and `--html-report` for `deja test`.
- **Speed and visual checks:** `deja stats --regressions`, `deja gate --enforce-budgets`, `deja shots --fail-on-diff` and `assertScreenshot`.
- **Network:** `--https` with a local CA (`deja net ca`), and `--auto-proxy` for Android.
- **Web and screens without a tree:** `--device-profile`, `--allow-remote-url` and `--ocr-fallback` (macOS only).
- **Receipts and agents:** optional signatures with `deja verify keygen` and `--sign-key`, and the MCP tools `deja_test`, `deja_shots`, `deja_stats`, `deja_gate` and `deja_net`.

Added in `v0.5.0`: the options `--trace`, `--heal`, `--audit`, `--installed-app`, `--changed-from`, `--record-net`, `--replay-net`, `--net-fault` and `--offline`, and the MCP tools `deja_graph`, `deja_heal`, `deja_fix` and `deja_verify`.

Add `--json` for machine-readable output. [Exit codes](docs/REFERENCE.md#exit-codes) are stable.

## Workspace Architecture

Ten crates with a dependency DAG [enforced in tests](crates/deja-cli/tests/workspace_boundaries.rs). `unsafe` code is denied, and TLS is `rustls` only.

| Crate | Responsibility | Status |
| --- | --- | --- |
| `deja-core` | Contracts, YAML closure and assertion hashing, manifest, redaction, build fingerprints | Implemented |
| `deja-store` | SQLite store, writer locks, run statistics, release gate | Implemented |
| `deja-flow` | `maestro/v1` interpreter, selectors, JavaScript, checkpoints, JUnit | Implemented |
| `deja-driver-ios` | iOS Simulator driver with the embedded Swift `DejaXCTestRunner` | Implemented |
| `deja-driver-web` | Chromium driver over the Chrome DevTools Protocol | Implemented |
| `deja-driver-remote` | Client for a device runner on another machine, over a [versioned HTTP protocol](docs/REMOTE_DRIVER.md) | Preview |
| `deja-mcp` | MCP server over stdio | Implemented |
| `deja-cli` | The `deja` binary, warm daemon and `deja-repo-check` | Implemented |
| `deja-driver-android` | Android driver over `adb` with an embedded UiAutomator agent | Preview |
| `deja-explore` | UI graph recording, exploration with or without a model, failure diagnosis, assertion-locked repair and receipt checks | Implemented |

<h2 id="docs">Documentation</h2>

- [Reference](docs/REFERENCE.md): configuration, commands, reports and exit codes
- [Agent guide](docs/AGENT_GUIDE.md): how coding agents should use Déjà
- [Architecture](docs/ARCHITECTURE.md) and [performance](docs/PERFORMANCE.md)
- [Stability](docs/STABILITY.md): which formats and interfaces you can build on
- [CI checks](docs/CI.md) and [releasing](docs/RELEASING.md)
- [Changelog](CHANGELOG.md) and [security policy](SECURITY.md)

## Contributing

Bug reports and ideas are welcome as [GitHub issues](https://github.com/deja-run/deja/issues). Pull requests from outside contributors are not accepted right now. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License & Trademarks

Déjà is licensed under [Apache-2.0](LICENSE). The Déjà name is covered by the draft [trademark policy](TRADEMARKS.md).

[Maestro](https://github.com/mobile-dev-inc/Maestro) is a project of mobile.dev. Déjà is independent and not affiliated with it.
