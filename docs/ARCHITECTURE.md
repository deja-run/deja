# Déjà architecture

Déjà is one Rust binary, `deja`. It runs `maestro/v1` flows with its own interpreter and drivers, remembers the flows
that pass, and helps to repair, explain and prove them. This document describes how the code is divided and which rules
it keeps. For commands, options and file formats, see the [reference](REFERENCE.md).

## Crates

The workspace has ten crates. An arrow means "depends on":

```text
deja-cli -----------------------> every other crate

deja-mcp ---> deja-explore --+--> deja-store --+
                             |                 +--> deja-core
deja-driver-ios -----+       +--> deja-flow ---+
deja-driver-android -+----------> deja-flow
deja-driver-web -----+
deja-driver-remote --+
```

| Crate | Responsibility | May depend on |
| --- | --- | --- |
| `deja-core` | Contracts, YAML, flow closures, assertion hashes, manifest, build fingerprints, redaction, and the pure logic of the UI graph, repair, audits, cassettes and receipts | no other Déjà crate |
| `deja-store` | SQLite store, writer lock, manifest lifecycle, release gate, run statistics, stored UI graph | `deja-core` |
| `deja-flow` | `maestro/v1` interpreter, `PlatformDriver` trait, selectors, JavaScript sandbox, failure classification, checkpoints, JUnit | `deja-core` |
| `deja-driver-ios` | `xcrun simctl`, the embedded Swift `DejaXCTestRunner`, `.ips` crash reports | `deja-core`, `deja-flow` |
| `deja-driver-android` | `adb` and an embedded UiAutomator agent (preview) | `deja-core`, `deja-flow` |
| `deja-driver-web` | Chromium over one Chrome DevTools Protocol WebSocket | `deja-core`, `deja-flow` |
| `deja-driver-remote` | A device on another machine, over the [remote driver protocol](REMOTE_DRIVER.md) | `deja-core`, `deja-flow` |
| `deja-explore` | Recording and exploring the UI graph, self-heal, failure diagnosis, receipt checks, optional model access | `deja-core`, `deja-store`, `deja-flow` |
| `deja-mcp` | MCP server over stdio | `deja-core`, `deja-store`, `deja-flow`, `deja-explore` |
| `deja-cli` | Commands, configuration, reports, the warm daemon, and the wiring of concrete drivers | all |

[`workspace_boundaries.rs`](../crates/deja-cli/tests/workspace_boundaries.rs) enforces this in CI, together with these
rules:

- `deja-core` has a closed list of dependencies: no driver, SQLite, HTTP client, async runtime or subprocess crate.
- Drivers do not depend on each other. `deja-explore` and `deja-mcp` see only the `PlatformDriver` trait; `deja-cli`
  passes them a concrete driver.
- Only `deja-store` uses SQLite, and only `deja-driver-web` uses WebSockets.
- There is no OpenSSL or native TLS anywhere. HTTPS uses `rustls`.

The whole workspace denies `unsafe` code.

## What happens in a run

```text
config + goal or flow file
        |
        v
collect the flow closure  ->  fingerprint the build  ->  look up the goal (deja run)
        |
        v
lease a driver (warm daemon or in process), install the app
        |
        v
FlowExecutor runs each step through PlatformDriver
        |                                  |
      pass                               fail -> classify, save evidence
        |                                  |
        v                                  v
record validation, statistics and UI graph; write report, JUnit and trace
```

- `deja test` runs flow files as they are. It keeps statistics and the UI graph, but remembers nothing.
- `deja remember` runs a reviewed flow and saves it only after a full pass.
- `deja run` replays a remembered flow. It never explores, repairs or asks a model.
- `deja run --all`, `deja test` and `deja verify` share one batch engine
  ([`run_batch/`](../crates/deja-cli/src/commands/run_batch/mod.rs)). The orchestrator plans the work and starts one
  worker per device. Workers take flows from a shared queue, longest first, and the build is fingerprinted once.

### Drivers

`PlatformDriver` in `deja-flow` is the only interface to a device. A driver lists the capabilities it really has, and a
command that needs a missing one fails instead of being skipped.

`deja daemon` keeps drivers warm between commands. It listens on a Unix socket that only the current user can open. One
client at a time holds a device, and a driver that was interrupted is thrown away. `--no-daemon` runs the driver in the
CLI process.

With `remote` in the config, the device belongs to a runner on another machine. `RemoteDriver` speaks the versioned HTTP
protocol in [Remote driver protocol](REMOTE_DRIVER.md). It is another `PlatformDriver`, so flows, memory and the gate work as with a local
device. The daemon is not used, and nothing is built or installed from here.

## Identity and lookup

A remembered walk is a hit only if all of this matches: normalized goal, app ID, platform, flow schema, adapter,
browser (Web), and the build fingerprint. The latest validation must also have passed, and the flow files must still
have the recorded SHA-256.

- **Build fingerprint:** SHA-256 of the build file, or of the names and contents of every file in the `.app` or web
  directory. The hash is cached with the file's metadata.
- **Flow closure:** the main flow plus every file it runs or reads (`runFlow`, `retry`, `runScript`, `addMedia`), at
  most 64 files and 16 levels. References must stay inside the workspace, also after symbolic links are resolved. Hidden
  files and key files are refused. `closureSha256` covers all of it.
- **Assertions:** `assertionsSha256` covers what the closure checks, in order and with the conditions around it. It is
  how Déjà notices that a change to a flow also changes what the flow proves.

A miss names its reason, such as `not-found`, `stale-build` or `flow-changed`. The CLI then stops and says what to do.
The one exception is `staleBuild: "replay-last-verified"` on iOS: the last verified flow runs once on the new build, and
is recorded for it only if it passes.

### Two places for flows

With a **manifest** (`deja.walks.json`), your own files are the walks. Déjà runs them in place, and the manifest holds
their hashes. The files and the manifest are committed; history stays in `.deja/`. Flows are hashed before and after a
run, so an edit during the run is noticed and nothing is saved. See
[Consumer-owned flows](REFERENCE.md#consumer-owned-flows-and-the-walk-manifest).

Without a manifest, Déjà keeps verified copies in `.deja/flows/`, in paths that contain their hash.

## Storage

All local state is under `.deja/` in the workspace, and none of it should be committed.

The store is one SQLite file, `.deja/memory/walks.sqlite`, at schema version 5, in WAL mode with full synchronization:

| Tables | Contents |
| --- | --- |
| `walks`, `walk_files` | One row per remembered walk, and the files of its closure |
| `validation_runs` | The latest result per walk, build and runtime. `deja gate` reads this |
| `validation_history`, `repair_history` | What happened to a walk over time |
| `run_events`, `failed_step_events` | Every run, including flaky attempts. `deja stats` reads this |
| `ui_graph_nodes`, `ui_graph_edges` | Screens and actions, per build |
| `build_fingerprint_cache` | Fingerprints of builds that have not changed |

Rows about walks and validations carry an integrity hash, and a row that does not match it is an error (exit `4`), not
a miss. Older SQLite stores (versions 2 to 4) are upgraded in one transaction. `deja migrate` imports a legacy
`walks.json` and leaves that file as it is.

### One writer per store, one store per device (DEJA-4)

A store has one writer. The first write takes a lock file next to the database, with the process ID, its start time, the
machine and a random token. The writer checks that the token is still its own before it starts a write and before it
commits. A second writer gets `STORE_LOCKED` (exit `5`) before it runs anything. Readers never take the lock.

A lock is stale only if it is from this machine and its process is gone, or the process ID now belongs to another
process. If Déjà cannot tell, the lock counts as held. A stale lock is first renamed and checked again, so a lock that
another process has just taken is put back.

To use several devices at once, give each its own store with `--store <id>`
(`.deja/memory/stores/<id>/walks.sqlite`). `--devices` and `--shards` do this for you. The lock does not protect a
network file system that several machines share.

### Writing files

New files are written completely under a temporary name and then published in one step. A file that must not exist yet is
published with a hard link, which never replaces a file that appeared in the meantime. Paths are checked against the
workspace root, and symbolic links are not followed.

## Failures

`deja-flow` knows exactly which step failed, so it classifies the failure from the step and not from output text:
`selector`, `navigation`, `product_assertion`, `runner`, `timeout`, `app_crash` or `unknown`. A crash report from the
time of the run turns an unclear failure into `app_crash`.

Each failed attempt saves its evidence under `.deja/reports/failures/`: a screenshot, the UI hierarchy, the steps and
any crash report. Text is redacted, screenshots are not. `deja fix` reads that evidence without a device or a model,
says whether the flow or the app has to change, and adds a flow patch only if one is safe.

## UI graph, explorer and repair

These parts of `deja-explore` build on pure code in `deja-core`.

**UI graph.** Every run records the screens it saw anyway and the actions between them. A screen is identified by its
structure, so changing text does not make a new screen. Text is redacted before it is stored. `deja graph` and
`deja_graph` read the graph without a device.

**Explorer.** `deja explore` looks at the screen, chooses an action, does it and records it, up to a step limit. The
default chooser needs no model: it compares the goal with the screen and the graph. When it reaches the goal, it writes
a `maestro/v1` flow that ends with an assertion. The result counts only if that flow also passes on its own from a clean
state.

**Self-heal.** `deja heal` first runs the flow to see how it fails now. It repairs only a renamed or moved element or
navigation target. The code is in [`deja-core/src/heal/`](../crates/deja-core/src/heal/mod.rs):

1. `matcher` scores the elements on the screen against the missing selector: names, type and position.
2. `patch` changes the selector of that one step and leaves every other byte of the file alone.
3. `guard` is the assertion lock. It refuses a candidate that changes an assertion, moves a step across one, adds a
   script, changes the header or edits too many steps. Repairs from a person, an agent or a model pass the same lock.

The repaired flow must then pass a run from a clean state. Nothing is written without `--apply`. With it, the diff is
saved in `.deja/patches/`, and files that changed in the meantime are not replaced.

**Receipts.** `deja verify` runs the required goals and writes which goals passed on which build, with the hashes of
their flows and assertions, under one digest. `deja verify --check` compares a receipt with the workspace, without a
device. The digest finds careless changes. It is not a signature. With `--sign-key`, an Ed25519 key also signs the digest
([`receipt_signing.rs`](../crates/deja-cli/src/receipt_signing.rs)).

**Models.** A model is optional. The explorer can ask one for the next action, and self-heal can ask one to pick an
element when the matcher is not sure. Both use the same client for OpenAI-compatible endpoints
([`llm_http.rs`](../crates/deja-explore/src/llm_http.rs)): `https` only, except on this machine; no redirects; a limit
on time and size; and errors that contain neither the URL nor the key. See [Models](REFERENCE.md#models) for what is
sent.

## Tools in the CLI crate

| Part | How it works |
| --- | --- |
| `init` | Detects the platform, app and flows, plans every file first, and overwrites nothing without `--force` |
| `--trace`, `deja trace` | Captures each step, and renders one HTML file that needs no network |
| `--audit` | Checks accessibility, layout and speed from screens the run captured anyway |
| `deja shots` | Runs flows for their screenshots and builds a contact sheet. Counts as no validation |
| `deja net`, `--record-net`, `--replay-net` | An HTTP proxy on loopback that records, replays and breaks traffic. Secrets are removed before a cassette is saved |
| `deja serve` | A read-only dashboard. It listens on loopback, and any other address needs a token |

## MCP server

`deja mcp` speaks JSON-RPC 2.0 over stdio. The workspace, app, device and store are fixed when it starts, and no tool can
change them. The modules in [`deja-mcp/src/tools/`](../crates/deja-mcp/src/tools/mod.rs) follow the tools:

| Module | Tools |
| --- | --- |
| `inspect` | `deja_list`, `deja_inspect` |
| `run` | `deja_run` |
| `remember` | `deja_remember` |
| `batch` | `deja_exec_batch`, also called `deja_run_steps` |
| `graph_explore` | `deja_graph`, and `deja_explore` if the config allows it |
| `agent` | `deja_heal`, `deja_fix`, `deja_verify` |
| `commands` | `deja_test`, `deja_shots`, `deja_stats`, `deja_gate`. `deja-cli` runs the commands, through a trait |
| `net` | `deja_net` |

`policy` checks every flow before it runs: it must stay in the configured app and workspace, and cannot hold configured
secrets. `session` keeps one driver warm and runs one call at a time on it. Tools that only read do not wait for it.
Every answer is redacted. See the [reference](REFERENCE.md#mcp-server) for inputs and limits.

## Compatibility

These formats are contracts. A change needs a new version number, and old files stay readable:

- `deja.walks.json` (`manifestVersion` 1), with `closureSha256` and `assertionsSha256` (`hashVersion` 1)
- the summary line `deja-summary v=1`
- build fingerprints
- run reports, traces, cassettes and receipts (each at `schemaVersion` 1)
- [exit codes](REFERENCE.md#exit-codes)

## History

The first Déjà was a TypeScript prototype on top of Maestro. It was removed in `DEJA-75`. Its evidence is kept in
[`spikes/`](../spikes/001-android-deja/README.md), and its design documents in [`docs/design/`](design/PROJECT_PLAN.md).
They describe that prototype and not this code.
