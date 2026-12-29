# Déjà — Agent Working Rules

Déjà is an Apache-2.0 memory layer and native Rust runner for `maestro/v1` app tests across iOS, Android, and Web. The Cargo workspace lives at the [repository root](Cargo.toml).

## Architecture & Boundaries

- Enforce the crate DAG via [`crates/deja-cli/tests/workspace_boundaries.rs`](crates/deja-cli/tests/workspace_boundaries.rs):
  - `deja-core` stays pure (closed-world direct dependency allowlist; zero driver, SQLite, HTTP, async runtime, or subprocess dependencies).
  - `deja-store` owns SQLite (`rusqlite` `bundled`); `deja-driver-web` owns WebSockets (`tokio-tungstenite`); `deja-cli` is the sole composition root (`clap`, `tracing-subscriber`, concrete drivers, `deja-mcp`).
  - No cross-driver edges (`deja-driver-{ios,android,web,remote}` depend only on `deja-core` and `deja-flow`).
  - No OpenSSL or native-TLS crates anywhere in the workspace (`reqwest` uses `rustls`).
- Preserve 100% compatibility with `deja.walks.json` v1 (`closureSha256`, `assertionsSha256`), `deja-summary v=1`, and build fingerprint SHA-256 digests.
- Priority order for platform parity and live integration: **iOS -> Android -> Web**.
- Standard `maestro/v1` flow/driver behavior may reference [mobile-dev-inc/Maestro](https://github.com/mobile-dev-inc/Maestro) (Apache-2.0).

## Plan -> Execute Workflow

- Structure non-trivial work in two phases: **Phase 1 (Plan, core architecture & hard invariants)** on a stronger planning/reasoning tier, then **Phase 2 (Standard wiring, tests & polish)** on the default execution tier (follow your local agent model mapping).
- **Delegation (`agy` = brain, `claude-worker` = hands):** Follow the local delegation harness (`claude-delegate`). Under Antigravity, delegate multi-file implementation, test/build-fix loops, codebase/doc research (`--mode research`), planning (`--mode plan`), and Codex-unavailable fallback reviews (`--mode review`) to `claude-worker` (using your locally configured Claude profile), and push/PR/review plumbing to `pr-review-plumb` (on public repos like this one, only once it enforces fail-closed pre-publication path/secret sanitization, otherwise `scripts/cross-review.sh`; see Cross-Review below). Never spend Antigravity/Gemini models on code reviews.
- **Changelog:** Feature/fix PRs add a fragment `CHANGELOG.d/<slug>.md` ([format](CHANGELOG.d/README.md)) and never edit `CHANGELOG.md`, which only `scripts/changelog-assemble.sh --apply` updates at release time.
- For quick local loops, `cargo nextest run` is optional if installed. It skips doctests and does not replace the `cargo test` commands below.
- Always verify locally before pushing (from repo root):
  - `scripts/changelog-assemble.sh --check`
  - `cargo fmt --all -- --check`
  - `cargo fetch --locked`
  - `cargo clippy --locked --offline --workspace --all-targets --all-features -- -D warnings`
  - `cargo test --locked --offline --workspace --all-features`
  - `DEJA_BOUNDARIES_ALL_TARGETS=1 cargo test --locked --offline -p deja-cli --test workspace_boundaries --all-features`
  - `cargo run --locked --offline --bin deja-repo-check -- --require-clean --check-chart` (must pass on a clean committed tree; never leak local `/Users/...` home paths or secrets, and keep all local Markdown links valid).

## Required Worktree Workflow

- Work in a dedicated sibling worktree off freshly fetched `origin/main` (for example `<parent>/deja-wt/<ticket>`). Never edit the primary checkout unless asked; never commit or push directly to `main`; always open PRs against `main`.
- [`scripts/wt-pool.sh`](scripts/wt-pool.sh) lends out such worktrees with a warm `target/`: `acquire <branch>` and `release <slot>` (agents pass `--owner-pid`; see [`docs/REFERENCE.md`](docs/REFERENCE.md)).
- Never shut down or modify unrelated simulators/emulators or other worktrees.
- After confirmed merge, clean up the task worktree (and any detached review worktree) and remove any temporary simulator state created by the task.

## Cross-Review & Auto-Merge

- Open every PR as a draft against `main`: `gh pr create --draft --base main` (note the authoring agent in the PR body and link `Closes DEJA-<N>` when applicable).
- Run independent cross-review from a detached checkout of the pushed head (`git worktree add --detach <review-path> origin/<branch>`). For Antigravity / Claude Code PRs only, and only once it meets the sanitization rule below, `pr-review-plumb --cwd <worktree>` automates the push, finding/creating the draft PR, detached checkout, review run (Codex primary, Claude fallback), verbatim comment, and receipt `build/cross-review-pr-<N>.sha`; never use it on Codex-authored PRs.
  - **Sanitize before publishing:** Before any review output reaches GitHub, strip local detached-checkout, home, and volume paths to repository-relative paths and check for secrets (no-leak rule above). Cleanup after posting cannot undo disclosure through comments and notifications.
  - **`pr-review-plumb` gate:** On this public repo, use either `pr-review-plumb`, once upgraded with fail-closed pre-publication path/secret sanitization, or [`scripts/cross-review.sh`](scripts/cross-review.sh), which has it. The script reviews an already pushed head in a detached checkout, against `--base <ref>` (default `origin/main`) or only `--commit <sha>` (a receipt then needs the head to be a non-merge commit that is the PR's only one or directly follows the last receipt; after a merge, use `--base origin/<PR base>`); `--post --receipt-dir <task worktree>` posts the sanitized review and records the exact reviewed SHA in `<task worktree>/build/cross-review-pr-<N>.sha`, and `--fallback-claude` covers an unavailable Codex. If it refuses to post, fix the cause; never post the raw output. Any other way of posting needs the same sanitization first.
  - **Antigravity / Claude Code PRs** are reviewed by Codex (`codex review --base origin/main --title "<PR title>"`, or `--base <prev_reviewed_sha>` on follow-up rounds). Keep raw diagnostics local and post findings verbatim (never rewritten or summarized) apart from that sanitizing.
  - **Codex PRs** are reviewed by Claude Code (`env ${CLAUDE_REVIEW_CONFIG_DIR:+CLAUDE_CONFIG_DIR="$CLAUDE_REVIEW_CONFIG_DIR"} claude`, defaulting to `CLAUDE_CONFIG_DIR` or `~/.claude`; optional override via shell env or gitignored `.env.local`, see [`.env.example`](.env.example)) in a restricted read-only review pass on a detached checkout (never Antigravity/Gemini). Once the sanitized review summary is posted, ending with `Reviewed head: <sha>`, record that exact SHA in `<task worktree>/build/cross-review-pr-<N>.sha` as the merge receipt.
  - **Codex unavailable fallback:** Applies only to a confirmed usage/rate/quota limit, service outage, network/timeout, or unauthenticated/missing CLI; never to skipped runs or local CLI/git errors. Run a fresh-context read-only Claude review on the detached checkout (via `claude-worker run --mode review`, or `pr-review-plumb` once it meets the gate above, or a fresh read-only Claude `reviewer` subagent in Claude Code). Post findings verbatim (sanitized per the no-leak rule) prefixed with `Self-review fallback (Codex limit/unavailable: <sanitized error or status code>)`, and apply the same review gate.
  - **Never spend Antigravity/Gemini models on code reviews:** if Codex and Claude Code are unavailable, leave the PR in draft and tell Sean.
- **Judgement layer:** Answer every finding on the PR in every round, from Round 1, including verification reviews and follow-up PRs:
  - **Fix now:** P0/P1 data loss, leak, privacy, security, crash, contract/product-rule break, or broken acceptance criteria. Fix, re-test, verify on the new SHA, and reply with it (the only round-cap exception).
  - **Ticket (`DEJA-`):** a real P2 correctness or user-visible bug the PR caused or touched, including out-of-scope P2s. File and link a `DEJA-` ticket.
  - **Drop (1-line PR reply):** P3/nits, speculative or unreproducible cases, doc-only polish, pre-existing issues below P2, or repeats of a kind already fixed or ticketed in this PR (count by kind, not round).
- **Round cap & diff-only re-reviews:** 1 fix round by default; up to 2 for high-risk Phase 1 changes (storage schema/migrations, auth/privacy/redaction, concurrency/state-machine/daemon lifecycle, or `deja.walks.json` / `deja-summary` / build-fingerprint contracts).
  - Every fix commit is reviewed on its exact SHA (follow-up rounds diff `prev_reviewed_sha..HEAD`); a no-fix round keeps its receipt.
  - A conflict-free `origin/main` merge touching 0 PR files keeps the receipt: advance `merge_sha`, note it on the PR, and re-run CI.
- **Depth limit = 1 (tickets only):** A follow-up PR from a `DEJA-` ticket runs the normal loop once; same-area would-be tickets from its own reviews become one note on the parent ticket.
- **Auto-merge:** A receipt only records which SHA was reviewed; it never authorizes merging with unresolved fix-now findings. Every finding must first be dispositioned under the judgement layer: the review is clean, or all fix-now items are fixed and re-verified on the exact final SHA, real P2s are ticketed, and the rest are dropped with a 1-line reply. Then, once base is `main`, the review receipt (`build/cross-review-pr-<N>.sha`, `merge_sha`) matches local `HEAD` and the remote PR head, all GitHub Actions CI checks pass on the exact head SHA, and no approval gate blocks it:
  1. `gh pr ready <pr>`
  2. `gh pr merge <pr> --merge --match-head-commit "$merge_sha"` (merge commits only; no squash)
  3. Clean up the review receipt, task/review worktrees, and temporary simulator state; mark the Linear `DEJA-` issue `Done`; and continue automatically onto unblocked P0–P2 follow-up tickets (bundle related tickets in 1 PR; 1 worktree per independent change).
- Stop and ask Sean only for genuine user decisions or approval gates (costs, legal/privacy/trademark copy, public releases/tags, destructive migrations).
