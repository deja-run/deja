# Changelog

All notable changes to Déjà are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a minor version may contain breaking changes.

## [Unreleased]

## [0.6.1] - 2026-12-31

### Fixed

- Ignore iOS system keyboard chrome (`SystemInputAssistantView` prediction bars, keyboard-window `dictation` / `Next keyboard` dock buttons) and UIKit's `Sheet Grabber` in passive UI audits so apps are not flagged for OS-owned controls. (DEJA-144)
- Screenshots work on iOS simulators with two displays, such as iPhone Duo, where `simctl` refused to choose one. Déjà
  captures the display that shows the app, or the primary one if it has not read the screen yet. (DEJA-146)

## [0.6.0] - 2026-12-29

### Added

- `remote` in `deja.config.json` drives a device on another machine, over the versioned HTTP protocol in [`docs/REMOTE_DRIVER.md`](docs/REMOTE_DRIVER.md). The bearer token comes only from an environment variable, and plain `http://` works only on this machine unless you allow it. Déjà has the client side only. Without `remote`, nothing changes. (DEJA-87)
- `deja test --smart-retry` retries a failed flow only if it has passed before. A flow that never passed fails at once, and the report says why it was not retried.
- `deja test --order fastest-first`, `flaky-first` or `failed-first` starts flows by their recorded runs. `--shard` still splits the suite the same way on every machine.
- `deja test --quarantine <file>`, or `quarantine` in the config, names flows whose failures do not fail the suite. They still run and are labelled in every report, which also says when a flow has passed 5 times in a row, with all of its rows, and can leave.
- `deja stats --regressions` exits `10` if a goal got more than 25 percent slower. `budgets` and `defaultMaxRegressionPct` in the config set other limits, also per goal.
- `deja gate --max-regression-pct`, `--budget-ms` and `--enforce-budgets` also close the gate for a goal that is too slow. Without them, the gate and its evidence stay the same.
- `deja test --html-report <file>` and `deja report <report> --out <file>` write one offline HTML page about a run of one or many flows: totals, filters and search, and for each flow its attempts, step times, errors, audit findings, and the screenshots and changed pixels of failures. Text is redacted, screenshots are not. The page holds up to 32 MiB of pictures, those of failed flows first, and only you can read it.
- `deja serve` and the viewer of `--trace`: click an element on the screenshot to select it in the hierarchy and copy `tapOn`, `assertVisible` or `inputText` steps for it, with a note if the selector matches more than one element. Both also have the steps on one time axis, and the arrow keys move through them.
- `--trace` with a network option such as `--record-net`, `--replay-net` or `--net-fault` saves the requests of the run in `network.json`, without headers and bodies. The viewer and `deja serve` mark those that overlap with the selected step.
- Cassette entries have an optional `startedAtMs`, the time since the recording started. Older cassettes work as before.
- `onFlowFailure` in a flow header or in `config.yaml` runs steps only after a failure, before `onFlowComplete`. It never changes the reported failure, and the screenshot, hierarchy and crash check are from before its first step.
- `deja test --data <file.csv|file.json>` runs each flow once per row, with the columns as variables. `data` and `matrix` in a flow header do the same without a file. `--row` selects rows, and `--max-rows` (default 100) limits them. Each row is a test case of its own, `--shard` spreads the rows, and errors never show a value.
- `deja serve` shows the JUnit files that runs wrote with `--junit`, also at `/api/junit`. A request names a run report, and only the path recorded there is read: an XML file inside the workspace, up to 8 MiB, not behind a symbolic link.
- [`docs/STABILITY.md`](docs/STABILITY.md) says which formats and interfaces are stable, and how they can change.
- A parity suite runs the same flows on Web and iOS, with the whole CLI and MCP loop. `scripts/verify-web-live.sh` and `scripts/verify-ios-live.sh` run it without Maestro, Java, Node or Bun on the `PATH`. CI runs the Web tests in headless Chrome on every pull request.
- `deja shots` can check for visual regressions: `--fail-on-diff` exits `1` if a screenshot differs from `--baseline` by more than `--threshold` percent of its pixels, has another size, or has no baseline. `--pixel-tolerance` sets how much a color channel may differ. The contact sheet shows pass or fail and the old screenshot, the new one and the changed pixels in red, which are also saved as PNG files in `diff/`.
- `deja shots --themes` also works on Android (night mode) and the web (`prefers-color-scheme`), and `--status-bar-clean` on Android (demo mode). The device gets its settings back afterwards. `--clean-status-bar` is another name for that option.
- `assertScreenshot` compares the screen with a PNG next to the flow. It takes `thresholdPercentage`, as in Maestro, or `maxDiffPercent`. A difference is a product assertion failure, which `deja heal` never repairs, and the failure evidence has the screen and the changed pixels. The baseline is part of the flow's hash. `cropOn` is not supported.
- Android: `setLocation`, `travel`, `setOrientation`, `setAirplaneMode` and `toggleAirplaneMode`. Rotation, airplane mode and test locations are put back when the session ends.
- Android: `setClipboard`, `copyTextFrom` and `pasteText` use the clipboard of the device.
- Android: `clearKeychain` is accepted and does nothing, as in Maestro. `clearState` deletes an app's credentials.
- `scripts/verify-android-apk.sh` checks that the embedded agent APK was built from the sources in the repository. `scripts/verify-android-live.sh` runs the Android tests on a live emulator without a JDK or Maestro.
- `--https` for `deja test`, `deja run` and `deja net proxy` reads HTTPS with a local CA, so that `--record-net`, `--replay-net` and `--net-fault` work with single HTTPS requests, with the same redaction. Without it, nothing changes. Chromium trusts this CA by its key (`--ignore-certificate-errors-spki-list`) and still checks all other certificates.
- `deja net ca init`, `path`, `info` and `trust` manage that CA. Its private key stays in `.deja/ca`, readable only by you. `--trust-ca` installs the CA on the iOS simulators of a run.
- Android devices reach the network proxy as `127.0.0.1` through `adb reverse`, for the time of the run. `--auto-proxy` also sets the proxy of the whole device, and restores the old one at the end. No other run gets the device in between.
- Fault rules can name a server: `--net-fault 'POST:https://api.example.com/checkout=503'`.
- Apps and flows also get the address of the proxy as `DEJA_NET_PROXY_URL`.
- `--ocr-fallback` for `deja explore` and `deja heal` (or `"ocrFallback": true`) reads the text of a screenshot when the accessibility tree is empty or unreadable, as in games and Canvas views. It uses Apple Vision on your Mac, is off by default, and redacts the text first. Other systems get a clear error.
- Observed elements have a `source`: `tree` or `pixels`. Selectors and assertions of a flow never match a `pixels` element, so replay stays on the accessibility tree.
- iOS and Android: a circuit breaker stops asking for an accessibility tree that stays busy or times out, tries again after a short pause, and reports `tree_busy` as the reason.
- `--checkpoints` works on Web. It saves cookies, `localStorage`, `sessionStorage` and the URL. An app that uses other storage, such as IndexedDB, runs as without checkpoints, and the run says why.
- `--checkpoints` works on Android for debuggable apps. It saves their private data without caches. Any other app runs as without checkpoints, and the run says why.
- `--checkpoints` also skips the `onFlowStart` steps of a flow if they start with a clean launch and have no conditions.
- `deja checkpoints list` shows the platform of each checkpoint, and `deja checkpoints prune` lists what it removes. Both print small sizes in B or KiB.
- `deja bench` times Déjà's own hot paths: build fingerprints, flow hashes, the store and selectors. It writes JSON and Markdown, and with `--baseline` it exits `10` if something got slower than `--max-regression-pct` allows. `--live` also times warm runs of remembered goals.
- Releases also have binaries for macOS on Intel (`darwin-x64`) and Linux on Arm (`linux-arm64`), and a Homebrew formula (`deja.rb`) with the checksums of the release. `install.sh` picks the right binary. There is no Windows binary yet.
- `deja test --watch` runs the suite, waits for changes, and runs the affected flows again: one flow for its own files, all of them for a shared subflow, the config or a `--watch-path`. `--watch-debounce-ms` (default 300) groups saves. Ctrl-C ends it with the status of the last run.
- MCP tools `deja_test`, `deja_shots`, `deja_stats`, `deja_gate` and `deja_net`. They follow the same rules as the others: one app, one device, redacted answers, and they can be cancelled.
- Optional signed receipts: `deja verify keygen` creates an Ed25519 key pair, `deja verify --sign-key` (or `DEJA_VERIFY_SIGNING_KEY`) signs, and `--check` with `--verify-key` and `--require-signed` verifies. Without a key, receipts have an integrity digest only, as before. Older versions cannot check signed receipts.
- `scripts/check-publish-ready.sh` reports what is missing before the crates could go to crates.io. Nothing is published there.
- Selectors: `css` (Web only), `width`, `height` and `tolerance`, and `traits` such as `button`, `header`, `search-field` or `disabled`.
- Scripts: `faker` makes test data, the same each time after `faker.seed(n)`. `multipartForm` in `http.post`, `http.put` and `http.request` uploads fields and files from the workspace.
- Web: `--device-profile iphone-15`, `pixel-8` or `ipad` emulates a phone or tablet. In the config, `deviceProfile`, `mobile`, `deviceScaleFactor`, `hasTouch` and `userAgent` do the same.
- Web: `--allow-remote-url` or `allowRemoteUrl: true` lets flows open sites that are not on this computer, such as a staging server. Without it, only loopback URLs work, as before. Such runs use no checkpoints, and `deja gate` only accepts them with the same setting.
- iOS: `back` and `pressKey: Back` tap the back button or swipe from the left edge. `openLink` accepts `autoVerify: true`, confirms the system's question and waits for the app.
- Key shortcuts can be written as `pressKey: cmd+a`. Key modifiers now work on iOS too.
- `deja doctor` lists connected iPhones and iPads. If you target one, Déjà explains what physical devices still need, instead of calling it an invalid simulator.
- Pull requests describe their changes in a file in [`CHANGELOG.d/`](CHANGELOG.d/README.md) instead of editing `CHANGELOG.md`. `scripts/changelog-assemble.sh` checks these files in CI, and merges them for a release.
- `scripts/cross-review.sh --commit <sha>` reviews only the changes of one commit.

### Changed

- CI also runs on macOS for changes to the CLI, flow, store, core, MCP and explore crates.
- The release smoke test always runs on all four targets, but no longer on routine Rust pull requests. It runs on pushes to `main`, on manual dispatch, and on pull requests that touch dependencies, drivers, packaging or the release files.

### Fixed

- If a run with `--devices` or `--store` finds no remembered walk, the suggested `deja remember` names the store that the run reads. (DEJA-140)
- Web: if the first Chromium that Déjà finds does not start, it tries the next one, and records the version of the one that runs. On Ubuntu, `/usr/bin/chromium` can fail where `/usr/bin/google-chrome` works.
- A goal with a line break, U+0085 or another control character can no longer split or forge a line in the text output of `run`, `test`, `list`, `inspect`, `stats`, `verify` and `gate`.
- The reference described Maestro's JUnit reports and MCP cancellation instead of Déjà's.
- Android: `id: save` finds the element `com.example:id/save`, as in Maestro. Before, only the full ID worked.
- Android: `copyTextFrom` copies the text of an element that also has a content description or a hint. Before, it copied one of those.
- `scripts/cross-review.sh` runs Codex without `RUSTC_WRAPPER`, so that `sccache` does not fail in its read-only sandbox.

## [0.5.0] - 2026-12-26

### Added

- `deja serve` shows the local results in a web dashboard: pass and flake rates, durations, the UI graph, traces with fix suggestions, and screenshots side by side. It is read-only, loads nothing from the internet and listens on `127.0.0.1:7788`. Any other address needs a token (`DEJA_SERVE_TOKEN` or `--token`).
- UI graph: every run now records the screens it saw and the actions between them in the local store, redacted and without extra device calls. `deja graph show`, `path`, `diff` and `clear` read it, and the `deja_graph` MCP tool gives it to agents.
- `deja explore <goal>` finds a way to a goal, writes it as a `maestro/v1` flow with an assertion, and verifies that flow from a clean state. It works without a model, or with any OpenAI-compatible one set by `DEJA_MODEL_BASE_URL`, `DEJA_MODEL_NAME` and `DEJA_MODEL_API_KEY`.
- The `deja_explore` MCP tool now works when `mcp.explore` is `true`.
- `deja init` sets up a project. It detects the platform, app ID and Maestro flows, and writes `deja.config.json`, `deja.walks.json` or a starter flow, and with `--ci` a GitHub Actions workflow. `--dry-run` and `--json` are supported.
- `setup-deja`, a GitHub Action that installs a checksum-verified release and caches the iOS runner.
- `--trace` on `deja test` and `deja run` records every step: its time, screenshot, tap point and UI hierarchy. The result is one HTML file that works offline, in `.deja/reports/traces/` or the directory given as `--trace=DIR`.
- `deja trace build` makes the same viewer from a saved trace, the evidence of a failed run, or a run report. `deja trace inspect [--json]` prints the failing step and the slowest steps.
- Preview of the native Android driver. `deja test`, `run` and `remember` work with emulators and devices over `adb`, using an agent APK embedded in the binary. Clipboard, location and orientation commands are not supported yet.
- `deja test --installed-app` drives an app that is already on the iOS simulator, such as `com.apple.MobileSMS`, without a build. An iOS config without `buildPath` does the same.
- `deja run --all --changed-from <git-ref>` (also with `--goals`) runs only the goals affected by a change. `--always-include`, `--fallback-all-on` and the `affectedSources` config field adjust the selection.
- `deja heal <flow-or-goal>` repairs a flow that fails because an element or a navigation target was renamed or moved. Assertions never change, and a repair must pass a run from a clean state. It shows a diff, and writes only with `--apply`. It needs no model; a model can be set up to pick an element when the built-in matcher is not sure.
- `deja test --heal` tries such repairs in a suite and reports healed flows as `repaired`. `--apply-heal` also writes them.
- `deja fix` explains the last failure: what kind it is, whether to change the flow or the app, a flow patch if one is safe, and what to search the code for.
- `deja verify` runs required goals on the current build and writes a receipt with the build, flow and assertion hashes, as JSON and optional Markdown. `deja verify --check` checks a receipt offline.
- MCP tools `deja_heal`, `deja_fix` and `deja_verify`.
- `--audit <a11y,layout,perf|all>` for `deja run` and `deja test` finds small tap targets, missing labels, duplicate ids, clipped and overlapping controls, slow steps and slower runs, without extra device calls. `--audit-strict` exits `1` on errors.
- `deja stats --budget-ms` and `--budget-regression-pct` exit `10` when the latest passed run of a goal is too slow.
- `deja shots` runs flows and collects their screenshots, with an offline HTML contact sheet, light and dark themes, a clean status bar (both iOS) and a comparison with an earlier run.
- `--record-net <cassette>`, `--replay-net <cassette>`, `--net-fault <rule>` and `--offline` for `deja test` and `deja run` record, replay or break an app's HTTP traffic with a built-in local proxy. Credentials are removed from cassettes. HTTPS tunnels cannot be recorded, and iOS and Android apps have to use the proxy themselves.
- `deja net proxy` runs that proxy on its own, and `deja net inspect` shows what a cassette holds.
- `deja checkpoints list` and `deja checkpoints prune`.

### Changed

- `deja --help` groups the commands and starts with the core loop: `init`, `test`, `fix`, `heal`, `verify`, `graph` and `trace`. The retired `engine` command is hidden. `deja guide` starts with the same loop in six steps.
- Rewrote `docs/ARCHITECTURE.md` for the Rust workspace, and removed prototype behavior from the reference. The README lists when each command was added.
- Failed `deja_run` and `deja_remember` calls over MCP save the UI hierarchy and step trace in `.deja/reports/failures/`, as CLI runs do. They save no screenshot.
- Saved checkpoints are now limited to 512 MiB and 7 days without use. `DEJA_CHECKPOINTS_MAX_BYTES` and `DEJA_CHECKPOINTS_TTL_DAYS` change the limits.
- Checkpoints also depend on animation, display, language and network settings, and on screens with little text they compare elements without text too. Existing checkpoints are not reused.
- The daemon keeps at most 4 idle browsers, and closes one that was idle for its `--idle-timeout` even while other sessions keep the daemon running.
- `--checkpoints` never silently runs a step twice. Only a restore that fails before the first step is replayed cold. If a checkpoint cannot be made after the prefix ran, or a later step fails, the run fails at once. With `--retries` or `--rerun-failed` the retry runs without checkpoints, so a failure caused by a checkpoint shows as `flaky`. JSON reports, JUnit failures and the text output of suites now say how a run used checkpoints.
- `clearState` on an iOS system app (`com.apple.*`) now fails before it changes anything. These apps share data containers.

### Fixed

- On iOS, a slow screen capture before a tap no longer restarts the test runner. The tap waits for the capture and uses the position it shows.
- `--checkpoints` no longer overwrites or deletes existing screenshots when a run is discarded and replayed.
- A failed app launch after restoring a checkpoint no longer runs `onFlowComplete` hooks twice.
- `deja heal --apply` never replaces a file that appears at the path of its patch while it is being written.
- `deja serve` refuses files over its size limit before it reads them.
- `deja test` hides configured secrets in errors about finding the suite.
- `takeScreenshot` adds `.png` to every path that does not end in it, as Maestro does. Before, a name with a dot, such as `home.v2`, was written without it.
- Network recording: encoded answers without a body can be recorded, redirects keep their fragment, stalled answers end, and a cassette that changed during the recording is not replaced. Setup failures are reported as `NET_ERROR`, also in JUnit.
- `deja init` leaves flows with steps that the platform does not support out of `deja.walks.json`, resolves app IDs from variables, and follows Git's rules for `.gitignore`.
- UI graph and `deja explore`: runs that only look at a screen are recorded, failures of optional steps count as failures, and installed apps have a graph of their own.
- Audits: hidden text and web test ids no longer count as labels, typed text is not quoted, and budgets are compared exactly.
- `deja shots` keeps a `final` screenshot that a hook took, and deletes the screenshots of the last run in `--out`, unless they were edited. It never replaces a file that it did not write. `shots.json` has the SHA-256 of each.
- `deja heal` refuses a second copy of a configured secret, and secrets never change the fixed words of its JSON report. `deja_heal` over MCP also hides secrets that a flow sets in `env:`.
- Receipts name a browser only on Web, and can be checked if a goal holds a secret. `deja_verify` over MCP does not delete a file that is not a receipt.
- A cancelled run never deletes an empty directory outside the workspace, and its warnings show no local paths.
- Crash reports with many keys that differ only in a secret are saved in linear time.
- The daemon recognizes a changed build by the linker's build ID and the headers, or else by the whole file. Before, a large executable that differed only between the sampled parts looked the same.
- The daemon never deletes a file in its directory that it did not write.
- Relative `DEJA_CHROME`, `CHROME_PATH`, `DEJA_HOME`, Android tool and `PATH` entries that go through a symlink name the same file with and without the daemon.
- Chromium starts when the path of the daemon directory is long.
- Runs that share a `DEJA_DAEMON_DIR` each use their own `DEJA_HOME`, also when it is not set.
- Android: `inputText` with text outside ASCII fails if no input field has the focus. Before, it could replace the text of another field.
- Android: `hideKeyboard` fails if the keyboard stays open.
- Android: `retryTapIfNoChange` no longer taps a checkbox twice on Android 7 to 10, which undid the first tap.
- Android: an ADB server on another computer is refused with a clear error, because Déjà cannot reach the ports it forwards.
- Android: a relative `ADB_SERVER_SOCKET=localfilesystem:` path names the same socket with and without the daemon. Runs that name one ADB server in different ways, such as `[::1]` and a `localhost` that only answers on IPv6, or a symlink to its socket, no longer use an emulator at the same time.

## [0.4.0] - 2026-12-23

### Added

- iOS benchmark data for plain Maestro and Déjà 0.3.0, averaged over three runs of seven flows, and a new results chart drawn from it. Déjà is 1.6× faster in total flow time and 1.86× faster in 2-shard wall time.
- Changelog, security policy, and issue and pull request templates.
- One-line installer, `install.sh`, attached to each release. It verifies the binary against `SHA256SUMS`, and takes `DEJA_VERSION` and `DEJA_INSTALL_DIR`.
- `deja completions <shell>` for `bash`, `zsh`, `fish`, `elvish` and `powershell`.

### Changed

- Rewrote the README and the guide printed by `deja guide` for the native CLI.
- Moved historical design documents to `docs/design/`.
- GitHub release notes now come from this changelog.
- The agent guide explains that `DEJA_DEVICE` overrides `device` in config files when several MCP servers run in parallel.

### Fixed

- `deja-repo-check` now flags any private home path under `/Users/` or `/home/`, not only one hardcoded name.
- `deja-repo-check` scans long tokens with many `/home/` segments in linear time.
- Error messages no longer turn every `.` or `/` into `<workspace>` when the workspace root or home directory is a relative path or `/`.
- A walk that times out on every attempt is now `failed` (exit `1`), not `flaky` (exit `7`), even if the attempts timed out at different steps.

### Removed

- The retired prototype's `demo/` directory. It stays in git history and in the `v0.3.0` tag.

## [0.3.0] - 2026-12-23

### Added

- `deja test` runs Maestro flows and suites as they are, with `config.yaml`, tags, `-e` variables, `--shards`, `--shard K/N`, reruns, and JUnit, JSON and Markdown reports.
- Sandboxed JavaScript in pure Rust: `${...}` expressions, `evalScript`, `runScript`, `assertTrue`, `when.true`, `while.true` and `http.*`.
- Clipboard, random input, location, travel, orientation and `openBrowser` commands on iOS and Web.
- Failure evidence for each failed attempt: screenshot, UI hierarchy, step trace and `.ips` crash report.
- `deja stats` for pass and flake rates, durations and the steps that fail most.
- `deja runner warmup` and `deja runner cache-key` for building the iOS runner ahead of time.
- `-e` for `deja run`, and tag filters for `deja run --all`.

### Changed

- Failures show the flow file and line, a clear error when a text field has no focus, and the most relevant visible elements.
- An idle daemon from another Déjà build is replaced automatically. A busy one is never interrupted.

### Fixed

- The simulator's Reduce Motion setting is restored even when teardown is interrupted.
- Overlapping secret values are redacted completely.

## [0.2.0] - 2026-12-08

### Added

- `deja daemon` keeps drivers warm between runs, and releases idle simulators that other runs need.
- `--checkpoints` restores a verified iOS app state instead of replaying a shared clean-launch prefix.

### Fixed

- A tap waits for the screen to settle first.
- `inputText` on iOS waits longer for keyboard focus and taps the field once more if it has none.

## [0.1.0] - 2026-11-28

First release as a standalone Rust binary for macOS (Apple silicon) and Linux (x86-64). It replaces the TypeScript prototype.

### Added

- Native `maestro/v1` interpreter with selectors, subflows, failure classification and JUnit XML.
- iOS Simulator driver with an embedded Swift XCTest runner and `.ips` crash detection.
- Chromium driver over the Chrome DevTools Protocol.
- `remember`, `run`, `gate`, `manifest check`, `list`, `inspect`, `doctor`, `migrate` and `guide` commands.
- Batch runs over several devices with `deja run --all --devices`.
- SQLite store with writer locks, and the committed `deja.walks.json` manifest.
- `deja mcp`, a local MCP server over stdio.

[Unreleased]: https://github.com/deja-run/deja/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/deja-run/deja/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/deja-run/deja/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/deja-run/deja/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/deja-run/deja/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/deja-run/deja/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/deja-run/deja/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/deja-run/deja/releases/tag/v0.1.0
