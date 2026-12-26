# Stability

What you can build on, how it can change, and which tests hold it in place. The [reference](REFERENCE.md) has the full
description of each format.

## Versions

Déjà follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the `deja` command and the formats below.

| | Before 1.0 (now) | From 1.0 |
| --- | --- | --- |
| Patch release | Fixes only | Fixes only |
| Minor release | May break something, with an entry in the [changelog](../CHANGELOG.md) | Adds only |
| Major release | | May break something |

- **The contracts on this page are stricter.** Also before 1.0, one of them only changes in a breaking way together with its own version
  number (`manifestVersion`, `v=1`, `schemaVersion`).
- **Additions are not breaking:** new commands, options, optional JSON fields, MCP tools, failure categories and exit
  codes for new situations. Ignore fields that you do not know, and treat an unknown exit code as a failure.
- **Not covered:** text for people, log lines, the local store in `.deja/`, the daemon protocol, the API of `deja serve`,
  traces and evidence files, and the Rust crates. Use `--json`, not the text output. Déjà reads or migrates older stores itself.
- Android support is a preview. The contracts hold there too, but which commands work can change.

### Deprecations

1. The changelog lists it under **Deprecated**, with what to use instead.
2. It keeps working for at least one minor release, and from 1.0 until the next major release. Where Déjà can notice
   the use, it prints a warning on stderr.
3. The changelog lists the removal under **Removed**.

A security problem can make a faster change necessary. The changelog then says so.

## `deja.walks.json` version 1

Your repository holds this file, so a new Déjà release must not change what it means.

- `manifestVersion` and `hashVersion` are `1`. A file with another version or an unknown field is refused, never guessed at.
- `closureSha256` covers the bytes and paths of the flow and every file it uses. `assertionsSha256` covers its
  assertions, however the YAML is written.
- The same files give the same hashes in every release that writes version 1, and the file is always written in the same order
  and layout. New hash rules need a new `hashVersion`.

Tests: [`manifest.rs`](../crates/deja-core/tests/manifest.rs), [`flow_closure.rs`](../crates/deja-core/tests/flow_closure.rs),
[`flow_assertions_golden.rs`](../crates/deja-core/tests/flow_assertions_golden.rs) (fixed hashes of real flows),
[`store_conformance.rs`](../crates/deja-store/tests/store_conformance.rs).
Details: [the walk manifest](REFERENCE.md#consumer-owned-flows-and-the-walk-manifest).

## `deja-summary v=1` and exit codes

- `--summary` prints one line per goal with a fixed [grammar](REFERENCE.md#junit-and-summary-output-for-ci-hosts). `goal` is last and
  percent-encoded, so no goal can add a field or a line.
- New keys may be added before `goal`. Renaming or removing a key, or changing its characters, needs `v=2`.
- The meaning of an [exit code](REFERENCE.md#exit-codes) does not change. `0` always means success, and a flaky run is never `0`.

Tests: [`output.rs`](../crates/deja-cli/src/output.rs) (exact lines and forged goals),
[`exit_codes.rs`](../crates/deja-cli/src/exit_codes.rs), [`cli_integration.rs`](../crates/deja-cli/tests/cli_integration.rs).

## Build fingerprint

The SHA-256 that says which build a result belongs to.

- A file, such as an `.apk`, has the SHA-256 of its bytes. A directory, such as an `.app` or a Web build, has one digest over the relative
  paths and contents of all its files.
- The same build has the same fingerprint on every computer and in every release. Times and permissions do not count.
- An empty directory or one with symbolic links is refused.

Tests: [`fingerprint.rs`](../crates/deja-core/tests/fingerprint.rs) (fixed digests of an APK, an app and a Web build).

## `deja mcp`

- **Protocol:** JSON-RPC 2.0 over stdio, MCP versions `2025-06-18` and `2024-11-05`. Stdout has nothing but the protocol.
- **Tools:** the [names, arguments and results](REFERENCE.md#mcp-server) in the reference. New optional arguments
  and new result fields may be added. An unknown argument is an error.
- **Results:** `deja_run` and `deja_remember` return the same `RunResult` (`schemaVersion` 1) as `--json`. A failed run is a result. Only a tool that
  could not do its work sets `isError`, with `error.code` and `error.message`.
- **Cancellation:** `notifications/cancelled` and `$/cancelRequest` stop a running flow. The call is answered with error `-32800`, and
  the device and the store are free again.
- **Limits:** no tool can leave the configured workspace, app, device and store, and all answers are redacted. `deja_run` never repairs or explores.

Tests: [`mcp_server.rs`](../crates/deja-mcp/tests/mcp_server.rs), [`agent_tools.rs`](../crates/deja-mcp/tests/agent_tools.rs), and the live
[parity suite](../crates/deja-cli/tests/support/parity.rs).

## `deja verify` receipts

- `schemaVersion` is `1`, with the fields in the [reference](REFERENCE.md#verification-receipts-deja-verify).
- `receiptSha256` is the SHA-256 of all other fields. It shows damage, but it is not a signature.
- `deja verify --check` refuses unknown versions and unknown fields. So an older Déjà can refuse a receipt of a newer one that
  has a new optional field. Check receipts with the release that wrote them, or a newer one.

Tests: [`receipt.rs`](../crates/deja-core/src/receipt.rs), [`receipt_check.rs`](../crates/deja-explore/src/receipt_check.rs),
[`heal_fix_verify.rs`](../crates/deja-cli/tests/heal_fix_verify.rs).

## Report a break

If a release breaks something on this page without a new version number, that is a bug. Please open an
[issue](https://github.com/deja-run/deja/issues).
