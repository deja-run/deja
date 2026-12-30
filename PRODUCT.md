# Product

<!-- impeccable:product-schema 1 -->

## Platform

cli

## Users

Three audiences:

- Mobile developers on small teams who skip end-to-end QA because writing and maintaining tests costs too much.
- QA and test engineers who maintain Maestro suites that break when selectors change.
- Developers whose AI coding agents need a cheap way to check app flows via CLI or MCP (`deja mcp`).

They work in a terminal, in CI and in a code editor, usually next to an iOS simulator, an Android emulator, or headless Chromium.

## Product Purpose

Déjà is an open-source verified app test memory and native `maestro/v1` runner built in Rust. Today a test comes from YAML you already have, which needs no model. Déjà runs it and saves it only if every check passes. Later runs replay the saved test with zero model calls, and a real product bug still fails. When an element is renamed or moved, `deja heal` proposes a small repair that keeps every assertion, and `deja fix` tells an agent whether the flow or the app is wrong. `deja verify` writes a receipt of what passed on which build. Déjà can also explore the app once to write the test, with or without an AI model.

Success means a team owns plain test files that keep working across builds, with no model cost after the first run and no external JVM/Maestro runtime dependency.

## Positioning

Déjà is a memory layer and native runner for app testing. It learns a flow once, then remembers and replays it, and teams use one standalone Rust binary for all of that.

Verification gates every saved test, and replay uses no model. `deja explore` learns a flow, and a model for that is optional. Every run also adds to a local map of the app's screens (`deja graph`), which people and agents can read without a device or a model. Déjà can verify and save `maestro/v1` test YAML a team already has (`remember --flow`), including the subflows it calls.

## Operating Context

- Released version: `0.6.0`, with pre-built binaries for `darwin-arm64`, `darwin-x64`, `linux-x64` and `linux-arm64`, and a Homebrew formula (`deja.rb`, no tap yet), on GitHub Releases. It has `init`, `test`, `fix`, `heal`, `verify`, `graph`, `explore`, `trace`, `report`, `net`, `shots`, `serve`, `remember`, `run`, `gate`, `stats`, `checkpoints`, `bench`, audits and the MCP server, for iOS, Web and the Android preview. New in `0.6.0`: HTML reports, watch mode, data-driven flows, smart retries and quarantine, visual regression checks, HTTPS recording with a local CA, checkpoints on Web and Android, optional signed receipts, and a preview of the remote driver (client only, no runner included).
- Standalone pure-Rust Cargo workspace at repository root (`edition = "2024"`, MSRV `1.89`, `unsafe_code = "deny"`). The unpublished TypeScript/Bun prototype packages have been retired (`DEJA-75`).
- Native platform drivers in priority order: iOS Simulator (available: `xcrun simctl` + embedded Swift `DejaXCTestRunner`), Android (preview: `adb` + bundled UiAutomator2 APK, zero host JDK), and Web (available: direct Chromium CDP over WebSocket, zero Node/Playwright).
- Exploration (`deja explore`) follows the UI graph on its own, or asks any OpenAI-compatible model the user configures with `DEJA_MODEL_*`. `deja test`, remember, replay, repair, and gating work with zero model calls and no API key.

## Capabilities and Constraints

- The repository is Apache-2.0. The maintainer may later offer paid features under other terms (`DEJA-28`).
- Replay never needs a model or a provider key.
- Self-heal (`deja heal`, `deja test --heal`) works without a model. It refuses failed assertions and crashes, never changes an assertion, and writes only when asked. An OpenAI-compatible model is optional and sees only redacted screen elements.
- The everyday loop for people and agents is `init`, `test`, `fix`, `heal`, `verify`, then `graph` and `trace`. `deja --help` and the agent guide lead with it.
- A `deja verify` receipt has an integrity digest by default, not a signature. Signing is optional: `--sign-key` adds an Ed25519 signature, and `--check --verify-key` verifies it. Only call a receipt signed if it was made with a key, and never call one tamper-proof: a signature shows who signed it, not that their machine was honest.

## Brand Commitments

- The name is always spelled **Déjà**, with both accents, in the wordmark and in prose. The ASCII form `deja` / `deja-run` is only for package names, domains and identifiers.
- The "déjà vu" idea is binding: the identity should evoke seeing something again, or a repeat.
- The mark must work as a CLI and terminal icon: monochrome, at small sizes, in README and terminal contexts, and as a 16px favicon.
- Original work only. No imagery from *The Matrix* or other Warner Bros. properties: no green digital or code rain, no black cat, no katakana columns.
- Formerly called WalkCache. That name and the "WC" placeholder favicon are retired and not brand assets.
- The trademark policy is in TRADEMARKS.md (draft, DEJA-27).
- GitHub org `deja-run`, domain `deja-run.com`.

## Evidence on Hand

- iOS benchmark, Déjà `0.3.0` vs plain Maestro: `332.3 s` vs `546.7 s` over seven SwiftUI flows, 3-run average (1.6x faster); 2-shard wall time `3m 40s` vs `6m 50s` (1.86x faster). Data in `docs/benchmarks/ios-maestro-vs-deja.json`, chart in `docs/results-chart.svg`.
- Live native iOS Simulator proof (`DEJA-60`): `drivers/ios/DejaXCTestRunner/SPIKE_EVIDENCE.md`.
- No exploration results exist for the Rust CLI. The retired prototype measured one model only, Kimi K3.1 Pro on Cerebras; claim no other.
- No customers, testimonials or pricing exist yet. Don't invent any.

## Product Principles

1. Verify before trusting: nothing is saved unless it passes on its own.
2. Zero-model replay is the default path; the model is there for learning, not running.
3. Users own plain test files, and Déjà interoperates with existing setups instead of replacing them.
4. Be honest about limits. Unmeasured claims are labeled unknown.
5. Small, scoped repairs never hide a real product bug.
