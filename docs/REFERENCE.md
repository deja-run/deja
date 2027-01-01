# Déjà reference

Long reference material moved from the README.

## Verified support and limitations

| Platform | Status | Limits |
| --- | --- | --- |
| iOS Simulator | Available, through the native `DejaXCTestRunner` ([evidence](../drivers/ios/DejaXCTestRunner/SPIKE_EVIDENCE.md)) | No [physical devices](#physical-ios-devices) |
| Web (Chromium) | Available, over the Chrome DevTools Protocol | Loopback URLs unless you [allow others](#web-emulated-devices-and-remote-sites). No Firefox or Safari |
| Android | Preview. Runs over `adb` with an embedded UiAutomator agent. [`scripts/verify-android-live.sh`](../scripts/verify-android-live.sh) checks it on a live emulator; CI only uses a simulated `adb` | Airplane mode needs Android 11 or later. `setLocation` and `travel` need an emulator, or Android 12 or later |

`deja explore` and [`deja heal`](#repair-a-flow-deja-heal) work on the platforms that have a driver. A flow that works on
one platform is not proof that it works on another. For timings against plain Maestro, see
[PERFORMANCE.md](PERFORMANCE.md).

The retired prototype ran on Maestro 2.12. Its evidence is kept with the [Android](../spikes/001-android-deja/README.md),
[Chromium](../spikes/002-web-deja/README.md) and [iOS](../spikes/003-ios-deja/README.md) fixtures.

## CLI

`deja --help` lists the commands by group. This reference describes the current CLI; the
[README](../README.md#cli) lists when each command was added. IDs such as `WALK-016` or `DEJA-36` name the ticket that added a feature.

| Command | Behavior |
| --- | --- |
| `explore <goal>` | Find a way to a goal in the running app, write it as a flow, and verify that flow from a clean state. Works without a model. See [Explore](#explore-deja-explore). |
| `graph show`, `graph path`, `graph diff`, `graph clear` | The map of screens and actions that runs recorded. Never touches a device. See [UI graph](#ui-graph-deja-graph). |
| `init` | Detect the platform, app and Maestro flows, and write `deja.config.json`. See [Set up a project](#set-up-a-project-deja-init). |
| `run <goal> [--rerun-failed]` | Compute exact identity and check memory first. A hit replays YAML; a normal miss in the classic store returns `exploration-rejected` (exit 3) and points to `deja remember`, while with `manifest` a goal with no manifest entry and no legacy walk returns `failed` (exit 1, `manifest lookup missed (not-found)`) and one that needs migration returns `needs-migration` (exit 6). A goal that was verified only on another build returns `repair-rejected` (exit 1) in the classic store, on every platform; iOS with `staleBuild: "replay-last-verified"` replays the last verified YAML instead. `run` never explores or repairs: use `deja explore` or [`deja heal`](#repair-a-flow-deja-heal) for that. A failed hit is recorded and is not reusable. |
| `run --all` / `run --goals <file>` | Run every goal of the manifest, or a list of goals, on one or more `--devices`. `--all` takes `--include-tags` and `--exclude-tags`. `--changed-from <git-ref>` runs only the goals a change affects: see [Run only affected goals](#run-only-affected-goals---changed-from). |
| `test <path>` | Run a Maestro flow file or suite directory as is, with no manifest and nothing remembered first. See [Run a Maestro suite](#run-a-maestro-suite-deja-test). |
| `shots <flows...> [--out <dir>] [--themes light,dark]` | Run flows and collect their screenshots, with an HTML contact sheet. See [Collect screenshots](#collect-screenshots-deja-shots). |
| `remember <goal> --flow <candidate.yaml>` | Independently execute reviewed YAML and persist only after a complete pass. A bad product assertion remains a failure. |
| `migrate [--dry-run] [--store <id>]` | Import a legacy `.deja/memory/walks.json` into the SQLite store. Never changes `walks.json`. See [Consumer-owned flows](#consumer-owned-flows-and-the-walk-manifest). |
| `manifest check [--untracked]` | With a manifest: static check that your flow files still match the manifest. No device, Maestro, store or write. See [Manifest check](#manifest-check-a-lint-for-your-pull-requests). |
| `fix [<failure>]` | Explain a saved failure: fix the flow or the app? See [Explain a failure](#explain-a-failure-deja-fix). |
| `heal <flow-or-goal> [--apply]` | Repair a flow whose element was renamed or moved, without touching its assertions. See [Repair a flow](#repair-a-flow-deja-heal). |
| `verify [--goals <file>]`, `verify --check <receipt>` | Run required goals and write a receipt, or check one offline. See [Verification receipts](#verification-receipts-deja-verify). |
| `gate --goals <file>` | Read-only release gate: did every listed goal pass on this exact build? See [Release gate](#release-gate). |
| `list` | List valid local walks; does not invoke a runner, explorer, or model. |
| `inspect <report>` | Print a saved, redacted report. Inspecting a failed result returns its original failure class. |
| `trace build <input> [--out <file.html>]`, `trace inspect <input>` | Make an HTML viewer from a saved run, or summarize its steps. See [Step traces](#step-traces---trace-and-deja-trace). |
| `report <input> --out <file.html> [--title <title>]` | Write one offline HTML page about a saved run of one or many flows. See [HTML report](#html-report---html-report-and-deja-report). |
| `stats [--goal <name>] [--days <n>] [--limit <n>] [--store <id>...] [--budget-ms <n>] [--budget-regression-pct <n>] [--regressions]` | Read-only pass and flake rates, durations and the steps that fail most. Can fail on slow goals. See [Run statistics](#run-statistics). |
| `serve [--bind <ip:port>] [--open] [--token <secret>]` | Read-only web dashboard of runs, the UI graph, traces and screenshots. See [Dashboard](#dashboard-deja-serve). |
| `runner cache-key`, `runner warmup` | Print the key of the iOS runner build, or build it ahead of time. See [Build the iOS runner ahead of time](#build-the-ios-runner-ahead-of-time). |
| `net proxy`, `net inspect <cassette>` | Record, replay or break HTTP traffic with a local proxy, or show what a cassette holds. See [Network record, replay and faults](#network-record-replay-and-faults). |
| `checkpoints list`, `checkpoints prune` | List or remove saved app states. See [Checkpoint storage](#checkpoint-storage). |
| `mcp [--device <id>] [--store <id>]` | Serve saved walks to a coding agent over MCP on stdio. See [MCP server](#mcp-server). |
| `completions <shell>` | Print a completion script for `bash`, `zsh`, `fish`, `elvish` or `powershell` to stdout, for example `deja completions fish > ~/.config/fish/completions/deja.fish`. |

Global options are `--config <file>` (default `./deja.config.json`), `--json`, and
`-h`/`--help`. `--verify` (`run`) and `--accept-assertion-change` (`remember`) need a manifest. `--rerun-failed` (`run`) is described in [Rerun a failed walk](#rerun-a-failed-walk-flaky-and-crash-results). `--checkpoints` (`run`) is described in [App-state checkpoints](#app-state-checkpoints). `--store <id>` keeps this run's history in its own store (see
[One store per device](#one-store-per-device)). `--flow` is valid only with `remember`. `--junit <file>` (`run`,
`remember`) and `--summary` (those two and `inspect`) are described in
[JUnit and summary output](#junit-and-summary-output-for-ci-hosts). Goals may contain multiple words; quote them
as one shell argument.

`run -e KEY=VAL` (repeatable) sets a flow variable for that run. It wins over `env` in the config
and in the flows. Such a run is ad hoc: it tests other values than your project's own, so neither a pass
nor a failure is recorded as a validation. It cannot open or close `deja gate`, and with `--verify` it does
not update the manifest. A note on stderr says so. `deja stats` still counts the run.

### Set up a project: `deja init`

```sh
deja init                             # detect everything
deja init --dry-run --json            # show the plan, write nothing
deja init --from-maestro e2e/flows --platform android --app-id com.example.app --ci
```

Run it in the project folder. It needs no flags and writes:

| File | When |
| --- | --- |
| `deja.config.json` | Always. It has no `buildPath`, and no `device` on iOS and Android: add them, or pass `--device`. |
| `flows/smoke.yaml` | Only if the project has no flows |
| `deja.walks.json` | Only if it has flows. Lists each flow Déjà can run. |
| `.github/workflows/deja.yml` | With `--ci`. It uses [`setup-deja`](#github-action-setup-deja) and `deja run --all --verify`, so every flow runs. A comment in it explains how to add `--changed-from` once `affectedSources` is set. Its build step fails until you fill it in. |
| `.gitignore` | With `--update-gitignore`, if `.deja/` is not in it. Without the flag you only get a note. |

- **Flows** come from `.maestro/`, `maestro/` or `flows/`, the first that has any, or from `--from-maestro <dir>`.
  `--from-maestro` without a folder fails if there are none. Flows without a header count too.
- **The suite's `config.yaml`:** its `flows` patterns apply, and its `env` is copied to `deja.config.json`. `deja run`
  does not run its `onFlowStart`, `onFlowFailure` and `onFlowComplete`, so with those no flow is listed: move the steps into each flow's
  header first.
- **Platform:** project files in the root, `ios/` and `android/` (`*.xcodeproj`, `*.xcworkspace` or `Package.swift`;
  `build.gradle`, `build.gradle.kts` or `gradlew`; `package.json`). If several match, the order is iOS, Android, Web.
  A bundle ID in the flows rules out Web, and a URL rules out iOS and Android. If nothing matches, it is iOS.
- **`appId`:** the most common one in the flow headers that is valid on the platform, or else a placeholder.
- **Flows with problems** are not in `deja.walks.json`. The report gives the first problem of each, as `flows[].issue.code`:
  `unsupported-command`, `invalid-flow`, `other-app`, `workspace-hooks`, `invalid-suite-config`, `unreadable`,
  `unsupported-on-platform` or `not-allowed-in-manifest`.

The entries in `deja.walks.json` have real checksums, but no pass is recorded, so `deja gate` stays closed until
the flows have passed. `deja run --all --verify` runs them.

If a file already exists, nothing is written and the exit code is `2`. `--force` overwrites, and that includes
reviewed entries and `ownerRules` in `deja.walks.json`. Overwritten files keep their
permissions. If one write fails, the others are undone. A link anywhere in an output path is refused, also by `--dry-run`, and nothing outside the project folder is changed.

### GitHub Action: `setup-deja`

```yaml
- uses: deja-run/deja/.github/actions/setup-deja@v0.6.1
  with:
    version: v0.6.1
- run: deja --version
```

| Input | Default | Meaning |
| --- | --- | --- |
| `version` | `latest` | A release such as `v0.6.1`, or `latest` |
| `github-token` | `${{ github.token }}` | Used only to look up `latest` without hitting GitHub's rate limit |
| `cache-runner` | `true` | On macOS with Xcode, cache the iOS runner under `deja runner cache-key` |

Outputs: `deja-path`, `version` (without `v`) and `runner-cache-key` (empty if nothing is cached).

The action downloads the binary for the runner and compares it with the release's `SHA256SUMS`. If the
checksum is missing or different, the step fails and the binary never runs. Releases have binaries for macOS
and Linux (glibc 2.35 or newer), each on arm64 and x64; releases up to `0.5.0` have only macOS arm64 and Linux x64.
Other runners fail with a clear error. `SHA256SUMS` comes from the same release,
so it does not protect against a replaced release. To pin a checksum yourself, use
[`install-deja.sh`](examples/install-deja.sh).

Run `deja runner warmup` after this action to build the runner in its own step. The cache is saved when the job passes.

### Run only affected goals: `--changed-from`

```bash
deja run --all --changed-from origin/main
deja run --goals goals.txt --changed-from origin/main --always-include login --fallback-all-on 'ci/**'
```

`--changed-from <git-ref>` needs `--all` or `--goals`. It collects the files that changed since the merge
base with that ref, plus staged, unstaged and untracked files that are not ignored. A goal runs when:

1. its flow, or a file the flow uses (subflow, script, media), changed. For a symlink, both the link
   and the file it points to count. In the classic store this covers
   the recorded flow of every runtime;
2. an `affectedSources` entry in the config links the goal to a changed file; or
3. `--always-include` names it. The value is a goal name or a glob over flow paths, and is repeatable.

The other goals are skipped, and no device is used when nothing is selected. That run passes (exit `0`).

Déjà runs every goal instead of guessing when git or the ref fails, when git finds no merge base (for
example in a shallow CI checkout, so fetch enough history), or when one of these changed: the
Déjà config, the manifest, `.maestro/config.yaml` (or `.yml`), a submodule or nested repository, or a file
that matches `--fallback-all-on <glob>` (repeatable). A submodule with uncommitted or untracked files counts
as changed. A goal whose flow files cannot be read is also selected.

Paths and globs are relative to the workspace root. `--fallback-all-on` also matches paths relative to the
git root, so it sees files outside the workspace. Globs support `*`, `?`, `**`, `[a-z]` and `{a,b}`.

`affectedSources` in `deja.config.json` maps a goal name, a flow path glob or a `tag:<name>` to source globs:

```json
{
  "affectedSources": {
    "checkout": ["src/checkout/**"],
    "flows/auth/*.yaml": ["src/auth/**"],
    "tag:payments": ["src/billing/**"]
  }
}
```

With `--json`, the batch report gets a `selection` object (`baseRef`, `fallbackAll`, `fallbackReason`,
`changedFilesCount`, `selectedCount`, `skippedCount`, `skippedGoals`) and `counts.skippedBySelection`. Each goal
gets a `selectionReason`: `changed-closure` (also for `affectedSources`), `always-include` or `fallback-all`.
The text output shows the same as `selection=<reason>` per goal; the `--summary` line does not contain it.

### Run a Maestro suite: `deja test`

`deja test` runs the flows you already have. It needs a `deja.config.json` for the platform, app,
build and device, but no `deja.walks.json` (on iOS the [build is optional](#installed-and-system-apps-ios)):

```sh
deja test .maestro                              # a suite directory
deja test .maestro/login.yaml                   # one flow
deja test .maestro --include-tags smoke -e USER=qa@example.com
deja test .maestro --devices "$UDID1,$UDID2"    # in parallel on both
deja test .maestro --shard 1/2 --junit out/junit.xml --markdown-summary "$GITHUB_STEP_SUMMARY"
```

Each flow runs through the same engine as `deja run --all`: daemon, checkpoints, reruns, failure
evidence, crash labels and redaction are the same, and `deja stats` counts the runs under the flow's
path. No walk is stored, so `deja test` never satisfies `deja gate`. The exception is a flow that `--apply-heal` writes:
its repair is remembered with the flow's path as the goal.

| Option | Meaning |
| --- | --- |
| `--config-yaml <file>` | Use this workspace config instead of the suite's own `config.yaml`. Its patterns still start at the suite directory. |
| `--include-tags`, `--exclude-tags` | Repeatable or comma-separated. A flow runs if it has any included tag and no excluded one. Each option, when given, replaces the config's list. |
| `-e`, `--env KEY=VAL` | Repeatable. Order of precedence, lowest first: `env` in `config.yaml`, `env` in `deja.config.json`, `env` in the flow, `-e`. |
| `--data <file>`, `--row <row>`, `--max-rows <n>` | Run each flow once for every row of a CSV or JSON file. See [Rows of data](#rows-of-data). |
| `--platform`, `--app-id` | `--platform` must match the config's platform. `--app-id` replaces its `appId`. |
| `--installed-app` | iOS only. Drive the app that is already on the simulator and ignore `buildPath`. See [Installed and system apps](#installed-and-system-apps-ios). |
| `--device`, `--devices` | Repeatable or comma-separated. Flows are spread over all of them, each with its own store. Without it, the configured device runs everything. |
| `--shards <n>` | Use the first `n` of `--devices`. Fewer than `n` different devices is an error (exit `2`): Déjà never picks a simulator for you. A run boots the simulator you selected if it is shut down. |
| `--shard <k/n>` | Run part `k` of `n`, for splitting one suite over CI jobs. The parts never overlap and together cover the suite. A part with no flows passes. |
| `--fail-fast`, `--continue-on-failure` | Override `continueOnFailure`. After a failure, `--fail-fast` starts no more flows and reports the rest as `skipped`. A flaky flow does not stop the run. |
| `--rerun-failed`, `--retries <n>` | Rerun a failed flow. See [Rerun a failed walk](#rerun-a-failed-walk-flaky-and-crash-results). |
| `--smart-retry`, `--order <order>`, `--quarantine <file>` | Use the recorded runs to retry, order and quarantine flows. See [Retries, order and quarantine](#retries-order-and-quarantine). |
| `--checkpoints`, `--no-checkpoints` | See [App-state checkpoints](#app-state-checkpoints). `--no-checkpoints` also overrides `DEJA_CHECKPOINTS`. |
| `--heal`, `--apply-heal` | Repair flows whose elements were renamed or moved, and with `--apply-heal` also write the repairs. See [Repair a flow](#repair-a-flow-deja-heal). |
| `--record-net`, `--replay-net`, `--net-fault`, `--offline` | See [Network record, replay and faults](#network-record-replay-and-faults). Also for `deja run`. |
| `--timeout <s>`, `--step-timeout <s>` | Seconds for one attempt at a flow, and for a step that sets no timeout of its own. |
| `--audit <list>`, `--audit-strict` | See [Audit accessibility, layout and speed](#audit-accessibility-layout-and-speed---audit). |
| `--trace[=<dir>]` | Record every step for an HTML viewer. See [Step traces](#step-traces---trace-and-deja-trace). |
| `--watch`, `--watch-path <path>`, `--watch-debounce-ms <ms>` | Run again when files change. See [Watch mode](#watch-mode). |
| `--html-report <path>` | Write an offline HTML page about all flows. See [HTML report](#html-report---html-report-and-deja-report). The path must end in `.html`, and the rules of the next row apply. |
| `--junit`, `--report`, `--markdown-summary` | Write JUnit XML, the JSON report, or a Markdown summary. The paths must differ and may not be files of the suite, also not of a flow that tags or `--shard` leave out. The same goes for `junit` in `deja.config.json`. Existing files are replaced. |

The Markdown summary has the pass, flaky and fail counts, the duration, and a table with the status,
failed step (`file:line`), failure class and evidence directory of each flow. Like the other reports it
is redacted: `secrets`, `redact` and `fixtureCredentials` values, and the value of any variable with a
secret-like name (such as `PASSWORD` or `API_TOKEN`) from `-e`, an `env` block or a [row of data](#rows-of-data), also in subflows and hooks.

If the suite cannot be run, for example because no flow matches the tags, the Markdown and JUnit files say
why. They are not written when the problem comes before Déjà knows the suite's files, such as a bad option or
`deja.config.json`: the path you gave could be one of those files. Go by the exit code, not by an old file.

Déjà protects the files that flows use, such as `addMedia` images. If it cannot list them for every flow in the
suite, for example because one is not valid YAML, it refuses (exit `2`) to write to any path in the suite
directory and to any existing file in the workspace, even if tags leave that flow out. Fix the flow, or write to
a new file outside the suite directory. Existing files outside the workspace, such as
`$GITHUB_STEP_SUMMARY`, are fine.

Exit codes: `0` all passed, `1` a flow failed, `7` nothing failed but a flow was flaky, `2` a usage or
config error, a flow that cannot be parsed, or no matching flow. See [Exit codes](#exit-codes).

#### Retries, order and quarantine

Every run is recorded in the local store (see [Run statistics](#run-statistics)). These options use that history. In CI, keep
`.deja/memory` between jobs, or there is none.

```sh
deja test .maestro --order failed-first --smart-retry
deja test .maestro --quarantine .maestro/quarantine.txt --junit out/junit.xml
```

**`--smart-retry`** retries a failed flow only if it has passed or was flaky before on this target. A flow that never
passed fails at once, and the report says so (`retrySkipped`). `--retries <n>` sets the most retries. Without it, that is `retries` of the
config, or one. A retry that passes is still `flaky` (exit `7`). `--retries 0` with it is an error (exit `2`).

**`--order`** sets which flows start first. Flows that are equal keep the order of the suite. It replaces `flowsOrder`, so do not use it if
flows depend on each other.

| Order | First |
| --- | --- |
| `default` | The order of the suite |
| `fastest-first` | The shortest median duration of passed runs. Flows that never passed come last. |
| `flaky-first` | The most flaky runs among the last 20 |
| `failed-first` | Flows whose last run failed, then those whose last run was flaky |

`--shard` picks its flows before this, so CI jobs with different histories still cover the suite exactly once. Reports list the flows in
the order of the suite; `scheduledOrder` has the order they were queued in.

**`--quarantine`** names flows whose failures do not fail the suite. The file has one flow path per line, from the workspace root and in any
case, with `#` comments, or is a JSON array. `quarantine` in `deja.config.json` is an array of the same paths, and both add up.

- Quarantined flows run, are retried, keep their failure evidence and are recorded like others.
- Their failed and flaky results do not change the exit code and do not trigger `--fail-fast`. All other flows count as ever: `1` if one failed, `7` if one was flaky.
- They stay visible: `quarantined` in the JSON report (also in `counts`), a `quarantined` property in JUnit, and a label in the text and Markdown. JUnit still has
  their `<failure>`, so a CI step that reads the file may count it.
- Only failures of the flow or the app are tolerated. A quarantined flow still fails the suite if it could not run, for example because its YAML is
  not valid or the driver got no session, or if the runner or the connection to the device failed (`runner` failures). With retries, this goes for every failed attempt.
- After 5 passed runs in a row, the report suggests to remove the flow from the list.

With [rows of data](#rows-of-data), each row has its own history: it is ordered and retried by its own runs, and counts its own passes. A quarantine
entry names the flow and covers all of its rows, so the report suggests to remove it only once every row of the flow ran and has 5
passes in a row. The same goes for flows whose paths differ only in case, since one entry covers them all. If a row or flow has 5 passes but another one of the entry
failed, or was left out by tags, `--row` or `--shard`, its result has `otherRowsUnstable`.

#### Rows of data

A flow can run several times with different variables. Put the rows in a file:

```sh
deja test .maestro/login.yaml --data users.csv
deja test .maestro/login.yaml --data users.json --row 2          # only the second row
deja test .maestro/login.yaml --data users.csv --row "wrong password"
```

```csv
name,EMAIL,PASSWORD
valid,qa@example.com,correct-horse
wrong password,qa@example.com,nope
```

Or put them in the header of the flow, as `data` (a list of rows) or `matrix` (every combination of the lists):

```yaml
appId: com.example.app
matrix:
  LOCALE: [en, de]
  PLAN: [free, pro]        # changes first: en/free, en/pro, de/free, de/pro
---
- launchApp
- inputText: ${PLAN}
```

- **Files.** CSV follows RFC 4180, and its first line has the variable names. JSON is a list of flat objects with strings, numbers and booleans, such as `[{"EMAIL": "a@example.com"}]`.
  Names use letters, digits and `_`. Put a number in quotes if its exact digits matter, such as `"007"` or `"1.10"`.
- **Precedence**, lowest first: `env` in `config.yaml`, `env` in `deja.config.json`, every `env` in the flows, the row, `-e`.
- **Names.** Each row is a run of its own in every report, called `login.yaml[row-1]`, `login.yaml[row-2]` and so on. A row with a `name` or `case` is called
  after that instead: `login.yaml[wrong-password]`. No other value gets into a name.
- **`--row`** takes a number from 1, the name of a row in reports, or its `name` or `case`. A name in reports wins, and a `name` or `case` that several rows have is an error. It is repeatable or comma-separated. Flows without rows are left out then.
- **`--max-rows`** is the most rows a flow may have, before `--row` selects any (default 100, at most 1000). A flow with more is an error.
- **`--shard`** spreads the rows, not the flows. A row has the same name in every shard.
- **Secrets.** The value of a variable with a secret-like name is hidden in all output, also when another shard has the row. Errors about the data name the row and the column, never the value.
- `--data` applies to every selected flow. It cannot be used with a flow that has its own `data` or `matrix`, or with `--heal`. `--heal` does not repair flows with `data` or `matrix`.
- Only `deja test` and `deja_test` use the rows. Other commands run such a flow once without them, so give its variables a default in `env`. In a subflow, `data` and `matrix` do nothing.
- A run with a row never counts for `deja gate` and never changes the manifest.

#### Failure hook: `onFlowFailure`

`onFlowFailure` in the header of a flow, or in the suite's `config.yaml`, has steps that only run after a failure:

```yaml
appId: com.example.app
onFlowFailure:
  - runFlow: common/sign-out.yaml
onFlowComplete:
  - stopApp
---
- launchApp
- assertVisible: Welcome
```

- After a failure in `onFlowStart` or the main steps, the order is: `onFlowFailure` of the flow, its `onFlowComplete`, `onFlowFailure` of the workspace, its `onFlowComplete`.
- It never changes how the flow failed. The failed step, the failure class, the screenshot, the hierarchy and the crash check are from before its first step.
  If one of its own steps fails, the rest of them are skipped and the report lists the error after that of the flow, as `onFlowFailure: ...`.
- It does not run after a pass, a cancelled run or a flow that ran out of time. Its steps count towards `--timeout`.
- In a subflow, it also runs when the failure is then ignored (`optional`) or retried.
- Maestro does not have this hook.

#### Watch mode

`--watch` keeps `deja test` open. It runs the suite once, waits for a file to change, and runs what the change affects:

```sh
deja test .maestro --watch
deja test .maestro --include-tags smoke --watch --watch-path build/App.app
```

| Change | What runs |
| --- | --- |
| A flow, or a subflow, script or media file that only one selected flow uses | That flow |
| A file that several selected flows use | All selected flows |
| `deja.config.json`, the suite's `config.yaml`, a file its hooks use, or the `--data` file | All selected flows |
| Anything in a `--watch-path` (repeatable; a file or a directory, but not where Déjà writes, such as `.deja`) | All selected flows |
| Another YAML or JavaScript file in the suite directory | Nothing, until a flow uses it |

- Déjà compares times and sizes of the files several times per second. It does not look into `.git`, `.deja`, `target`
  and `node_modules`, does not follow links to directories, and ignores the reports and the `--trace` directory that the run itself writes.
- A subflow, script or media file can be missing for a while, for example during a branch switch. The flows that name it run again when it is back.
- Files saved shortly after each other count as one change: the next run starts when nothing has changed for
  `--watch-debounce-ms` (default 300). A change during a run starts another run after it.
- Déjà does not build your app. Watch the build output with `--watch-path`, so that a new build starts a run.
- The warm driver of the daemon stays open between runs. With `--no-daemon`, each run starts its own.
- A header names the run and the changed files. It goes to stderr, so with `--json` stdout has one report per run.
- Ctrl-C ends it with the exit code of the last finished run, or `130` if the first one had not finished. `SIGTERM` ends it with `143`.
- `--shard`, `--shards` above 1, several devices and `--record-net` cannot be used with `--watch` (exit `2`).

#### Installed and system apps (iOS)

`--installed-app` runs flows on an app that is already on the simulator, such as Messages:

```sh
deja test sms.yaml --installed-app --app-id com.apple.MobileSMS
```

It overrides `buildPath`, so a project can keep its normal `deja.config.json`. An iOS config without
`buildPath` does the same without the flag. Déjà installs nothing and only checks that the app is on the
simulator; if it is not, the run fails with exit `2`.

- There is no build to verify, so `buildFingerprint` in the report is `installed-app` and checkpoints are off.
- `clearState` works for an app you installed. For a system app (`com.apple.*`) the step fails and changes
  nothing: these apps share data with each other and cannot be reinstalled.
- `deja remember`, `deja run` and `deja gate` do not have this option. They need the exact build.

#### Screenshot paths

`takeScreenshot: 01-home` writes `01-home.png`, as in Maestro. Déjà adds `.png` unless the path already ends in
it (`.PNG` counts too), so `home.v2` becomes `home.v2.png`. Reports list the file that was written. `deja test`
and `deja run --all` write to `.deja/reports/batch-screenshots/`, and a path that leaves that directory
fails the step.

#### `config.yaml`

A suite directory may have a Maestro workspace config, `config.yaml` or `config.yml`:

```yaml
flows:
  - "smoke/**"
  - "checkout/*.yaml"
includeTags: [core]
excludeTags: [wip]
env:
  LOCALE: en_US
executionOrder:
  continueOnFailure: false   # default true
  flowsOrder:
    - login
    - checkout/pay
onFlowStart:
  - runFlow: setup/reset.yaml
```

- `flows` are glob patterns (`*`, `**`, `?`) from the suite directory. Directories that no pattern can match in are not
  opened. Without them, only the `.yaml` and `.yml`
  files directly in that directory run. A single flow file uses a workspace config only with
  `--config-yaml`.
- `flowsOrder` entries match a relative path, a file name or a flow `name`, with or without the
  extension. They run first, in that order; the rest follow sorted by path. With several devices,
  flows start in this order but overlap.
- `appId` must be the app in `deja.config.json`. `onFlowStart` and `onFlowComplete` run around every flow, and
  [`onFlowFailure`](#failure-hook-onflowfailure) after each one that fails.
- Tags are read from the flow's header alone. A flow that tags leave out may have unfinished or invalid commands.
- Other keys, such as Maestro Cloud settings, are ignored with a warning.
- The suite, its config and its flows must be inside `workspaceRoot`. `..` patterns are refused, and symlinks that
  lead out of the suite are skipped.

### Selectors

Besides `text`, `id`, `index`, the states (`enabled`, `checked`, `focused`, `selected`) and the relations (`below`,
`childOf`, `containsChild` and so on), these keys find elements. An element must match every key of a selector.

```yaml
- tapOn:
    css: form > button.primary          # web only
- tapOn:
    text: Save
    traits: button, enabled
- assertVisible:
    id: avatar
    width: 48
    height: 48
    tolerance: 2
```

| Key | Meaning |
| --- | --- |
| `css` | A CSS selector for elements of the page. Inside a shadow root it only sees that root, so it cannot reach across its border. It also finds `<html>`, elements without a text or a role, and those with `aria-hidden`. Selectors without `css` do not find these. iOS and Android apps have no DOM: the step fails there with `unsupported_capability`. |
| `width`, `height` | The size of the element as a whole number: points on iOS, pixels on Android, CSS pixels on Web. `tolerance` is how far it may be off (default `0`, after rounding). |
| `traits` | Names separated by commas or spaces. The element must have all of them. An unknown name is an error. |

| Traits | Elements |
| --- | --- |
| `button`, `link`, `image`, `switch`, `checkbox`, `radio-button`, `slider`, `tab`, `cell` | Elements of that kind |
| `header` | Headings, and the title of a navigation bar or toolbar |
| `static-text`, `text-field`, `secure-text-field`, `search-field` | Text that cannot be edited, and fields. `text-field` includes password and search fields. |
| `selected`, `checked`, `focused`, `enabled`, `disabled` | Elements in that state |
| `text`, `long-text`, `square` | As in Maestro: has a text, has a text of more than 200 characters, has sides that differ by less than 3% |

Kinds come from what the app tells the accessibility system. Android has none for links, headings outside a toolbar,
tabs or password fields, and custom controls can lack one.

### Scripts, expressions and device commands

Déjà runs the JavaScript in Maestro flows itself, in a sandbox without file or process access. Everything
here works in `deja run`, `deja remember`, `deja test` and `deja mcp`.

#### Expressions: `${...}`

Every text in a flow can contain JavaScript: selectors, `inputText`, `openLink`, `launchApp` arguments, `env`
values, `takeScreenshot` paths and so on.

```yaml
- tapOn: "${maestro.platform == 'ios' ? 'Continue' : 'Next'}"
- assertVisible: "Order ${output.order.id}"
```

- `${NAME}` on its own is the variable `NAME`. If there is no such variable, the text stays as it is.
- In longer expressions, a variable that does not exist is `undefined`. A result of `undefined` or `null`
  becomes that word.
- Write `\${...}` for the literal text. The result of one text may have up to 64 KiB.
- `runFlow`, `retry`, `runScript` and `addMedia` paths, and the numbers in a `point`, `start` or `end`, must be
  written out. App IDs may use variables but not JavaScript, because Déjà checks them before the run.

| Name in scripts | Meaning |
| --- | --- |
| `output` | An object that lasts for the whole flow, including its subflows and hooks. Put results here. |
| `NAME` | The flow's `env` variables, as strings. |
| `maestro.platform`, `maestro.appId`, `maestro.copiedText` | The platform (`ios`, `android`, `web`), the app under test, and the text copied last. |
| `json(text)` | Parses JSON. |
| `console.log(...)` | Writes to Déjà's log. See it with `DEJA_LOG=info`. |
| `faker` | [Test data](#test-data-faker), such as `faker.internet.email()`. |
| `http.get`, `http.post`, `http.put`, `http.delete`, `http.request` | `http.post(url, { headers, body })`. `body` is a string. For files, use [`multipartForm`](#upload-files-multipartform) instead. The result has `ok`, `status`, `body` and `headers`. `http.request` also takes `method`. |

Other variables do not last from one script to the next.

#### Test data: `faker`

```yaml
- evalScript: ${output.user = { name: faker.person.fullName(), email: faker.internet.email() }}
- inputText: ${output.user.email}
```

| Object | Functions |
| --- | --- |
| `faker.person`, `faker.name` | `firstName()`, `lastName()`, `fullName()`; `faker.name` also has `findName()` |
| `faker.internet` | `email()`, `userName()`, `username()`, `password(length)`, `url()`, `domainName()` |
| `faker.phone` | `number()`, `number('##-####')`, `phoneNumber()` |
| `faker.string` | `alphanumeric(n)`, `alpha(n)`, `numeric(n)`, `uuid()` |
| `faker.number`, `faker.datatype` | `faker.number.int({ min, max })`, `faker.number.float({ min, max, fractionDigits })`, `faker.datatype.number()`, `boolean()`, `uuid()` |
| `faker.lorem` | `word()`, `words(n)`, `sentence()`, `paragraph()` |
| `faker.address`, `faker.location` | `city()`, `zipCode()`, `streetAddress()`, `country()` |
| `faker.company`, `faker.helpers` | `faker.company.name()`, `faker.helpers.arrayElement(list)` |

Values are different in every run. After `faker.seed(42)`, the flow gets the same values each time. The names and
words are Déjà's own short lists in English, so a seed gives other values than faker.js does. Emails end in
`example.com`, and the default phone numbers are reserved for fiction. Do not use these values as real passwords.

#### Upload files: `multipartForm`

```js
http.post('https://api.example.com/avatar', {
  headers: { Authorization: `Bearer ${TOKEN}` },
  multipartForm: {
    userId: '42',
    avatar: { filePath: 'images/avatar.png', mediaType: 'image/png' },
  },
})
```

- A field is a text, a number or a boolean, or a file with `filePath`. Without `mediaType`, Déjà takes it from the
  extension. The request cannot have a `body` too, and Déjà sets its `Content-Type`.
- `filePath` is relative to the script file, or to the flow for JavaScript in the flow itself. The file must be
  inside `workspaceRoot`, also after symlinks. All files of a request together may have 32 MiB.
- These files are not part of `closureSha256`, so changing one does not make a remembered walk stale.

#### Script commands

```yaml
- evalScript: ${output.total = 2 * 5}
- runScript: scripts/create-user.js      # relative to this file
- runScript:
    file: scripts/create-user.js
    env:
      NAME: Ann
    when:
      platform: iOS
- assertTrue: ${output.total == 10}
- runFlow:
    when:
      true: ${output.isNew}
    file: onboarding.yaml
- repeat:
    while:
      true: ${output.page < 3}
    commands:
      - evalScript: ${output.page = (output.page || 0) + 1}
```

- `evalScript` also accepts `{script, label, optional}`, and `assertTrue` accepts `{condition, label, optional}`.
- A condition is false if its result is empty, `false`, `undefined`, `null` or `0`. A false `assertTrue` counts as
  a product assertion failure, like `assertVisible`.
- `runScript` files belong to the flow: they must be inside the workspace, they are part of `closureSha256`,
  and `deja test` never overwrites them with a report.
- A script that throws an error or hits a limit fails its step with `failedStep.kind` `script_error` or
  `limit_exceeded`.

Limits for one script: 10 seconds without the time spent waiting for HTTP, 5 million loop rounds, 100 HTTP
requests and 200 log lines. Log lines and error messages are cut after 4,096 characters, and left out if they have
more than 65,536. After a script hits the time limit, no more scripts run in that flow. There is no
separate memory limit, so run only scripts you trust.

HTTP calls may go to any `http` or `https` address, including `localhost`. Each may take 30 seconds and
return 2 MiB. Up to 10 redirects are followed, never from `https` to `http`, and a redirect to another origin
does not get your headers. If a redirect would send the request's body to another origin (status 307 or 308), the
request fails.

**Secrets.** Reports, logs and errors hide the values of secret-like names, also when a script sets
them (`output.token`) or gets them from a server (`{"token": ...}`). Déjà cannot recognize a secret that a script
has changed, for example by splitting it, so do not do that in `console.log` or in a selector. If `output` holds
a `Proxy`, a getter, more than 10,000 values or more than 16 levels, Déjà cannot look for secrets in all of it.
Log lines and error messages of scripts are then replaced by a note.

#### Clipboard and random input

| Command | Meaning |
| --- | --- |
| `copyTextFrom: <selector>` | Copies the element's text to `maestro.copiedText` and the clipboard of the simulator or Android device. |
| `setClipboard: <text>` | Does the same with a text you give. |
| `pasteText` | Types the text copied last. If the flow copied none, types what is on that clipboard. |
| `inputRandomText`, `inputRandomNumber` | Types random letters or digits. Optional `length` (default 8). |
| `inputRandomEmail`, `inputRandomPersonName`, `inputRandomCityName` | Types a random value of that kind. Emails end in `example.com`. |

On Web only the flow sees the copied text, not the browser. The Simulator app can sync its clipboard with
your Mac (Edit > Automatically Sync Pasteboard). While that is on, these commands also read and replace the Mac's
clipboard. Flows that run through the MCP server never use the device's clipboard, only the text that the flow
copied itself.

On Android the agent sets and reads the clipboard. An emulator can share its clipboard with your computer too. If
the device does not let the agent read it, `pasteText` still types what the flow itself copied.

#### Device commands

```yaml
- setLocation:
    latitude: 37.7749
    longitude: -122.4194
- travel:
    points: ["37.7749,-122.4194", "37.7793,-122.4193"]
    speed: 50                             # km/h, default 14.4
- setOrientation: LANDSCAPE_LEFT          # PORTRAIT, LANDSCAPE_LEFT, LANDSCAPE_RIGHT, UPSIDE_DOWN
- openBrowser: https://example.com
```

| Command | iOS Simulator | Android | Web |
| --- | --- | --- | --- |
| `setLocation`, `travel` | The simulator keeps the last location after the run. | An emulator keeps the last location after the run. Other devices need Android 12 or later, and get test locations until the session ends. The step fails if another app already sets one. | For this flow only. Pages may read the location without asking. |
| `setOrientation` | The simulator stays turned after the run. The app must support the orientation. | Turns automatic rotation off until the session ends. An app that does not support the orientation stays as it is, and the step still passes. | Swaps the width and height of the page, for this flow only. |
| `openBrowser` | Opens an `http` or `https` URL in the default browser. | Opens it in the default browser. | Opens it in the same page. Only loopback addresses work, as with `openLink`, unless you [allow others](#web-emulated-devices-and-remote-sites). |
| `setAirplaneMode`, `toggleAirplaneMode` | Not supported: the step fails. | Until the session ends. Needs Android 11 or later, or root access. | Not supported: the step fails. |
| `back`, `pressKey: Back` | Taps the back button of the navigation bar, or else swipes from the left edge. Does nothing on the first screen. | Presses Back. | Goes back in the history of the page. |
| `openLink` with `autoVerify: true` | Confirms the question "Open in App?" (in English) and waits up to 5 seconds until the app is in front. If another app opens the link, Déjà only prints a warning. | Accepted without effect: links open in the app under test anyway. | Accepted without effect. |
| `clearKeychain` | Clears the keychain of the simulator. | Does nothing, as in Maestro: an app's credentials are part of its data, which `clearState` deletes. | Not supported: the step fails. |

A `travel` step may take at most one hour. Set the location and orientation at the start of each iOS or Android flow
that depends on them, and airplane mode at the start of each Android one.

On Android, Déjà puts the rotation, airplane mode and test locations back when the session ends. With the warm daemon
that is when the daemon drops the device or stops, not after each run. If Déjà is killed with `SIGKILL`, they stay as
they are. Do not turn on airplane mode on a device that is connected over Wi-Fi: `adb` can lose it, and then Déjà
cannot turn it off again. If another phone gets the address of a device connected over Wi-Fi, Déjà does not change
that phone: steps fail until the first one is back, or until you start a new run (with the daemon, after
`deja daemon stop`).

`pressKey` takes modifiers as `cmd+shift+z` or as a list: `{key: z, modifiers: [cmd, shift]}`. They are `cmd`, `ctrl`,
`alt` and `shift`, also written `command`, `meta`, `control` and `option`. On iOS the shortcut comes from a hardware
keyboard. What it does is up to the app.

An `id` on Android matches with or without the package: `save` and `com.example:id/save` are the same element.

`launchApp` accepts the `notifications` permission on iOS, but `simctl` has no way to set it. Déjà prints a warning,
and the app still shows the system prompt, so tap it in the flow.

`assertWithAI`, `assertNoDefectsWithAi`, `startRecording` and `stopRecording` are not
supported. A flow that uses them is refused before it runs.

All commands in this section except the unsupported ones take `label` and `optional: true`.

### Compare the screen with a picture: `assertScreenshot`

```yaml
- waitForAnimationToEnd
- assertScreenshot: baselines/home.png     # relative to this file; .png is added if it is missing
- assertScreenshot:
    path: baselines/checkout
    maxDiffPercent: 0.5                    # or thresholdPercentage: 99.5
    label: Checkout looks right
```

It takes one screenshot and compares it with the baseline, a PNG that you keep next to the flow. It does not wait
for the screen to match, so let animations end first.

| Field | Meaning |
| --- | --- |
| `path` | The baseline, relative to the flow file. It must be inside the workspace, without variables, and not in a hidden directory, except one that the main flow is in, such as `.maestro`. |
| `thresholdPercentage` | How much of the picture has to match, from 0 to 100. The default is `95`, as in Maestro. |
| `maxDiffPercent` | The same limit the other way round: how much may differ. Use one of the two. |
| `optional`, `label` | As for other commands. |

- A pixel counts as different if any of its color channels differs by more than 2 of 255. A screen of another size
  always fails.
- A difference over the limit is a product assertion failure (`product_assertion`), so `deja heal` does not repair
  it. The evidence of the failed attempt then also has `failure-attempt-<n>-current.png`, the screen that was
  compared, and `failure-attempt-<n>-diff.png`, which shows the changed pixels in red. There is no diff picture if
  the sizes differ.
- The baseline is part of `closureSha256`, like the files of `addMedia`, with the same size limits. If you change
  it, remember the goal again.
- To make a baseline, use `takeScreenshot` or the `-current.png` of a failed run. Paths of `takeScreenshot`
  start at the workspace, not at the flow file.
- The screenshot shows the whole screen, with the clock in the status bar. The limit has to leave room for that.
- `cropOn` is not supported. A flow that uses it is refused.

### Physical iOS devices

Déjà drives iOS Simulators only. `deja doctor` lists the iPhones and iPads that this Mac can reach, using
`xcrun devicectl` (Xcode 15 or later). If you pass the UDID of one as `device`, `deja test`, `run` and `remember` stop
with exit code 2 and say what a physical device would need:

- a `DejaXCTestRunner` that is signed with your Apple development team;
- a device that is paired with the Mac, trusts it, and has Developer Mode turned on;
- a CoreDevice tunnel between the Mac and the runner.

Déjà does not set these up yet.

### Web: emulated devices and remote sites

By default, Web flows run in a desktop browser window. To test the mobile version of a site, choose a device:

```bash
deja test flows --device-profile iphone-15
```

| `deviceProfile` | Page | Device pixels per CSS pixel |
| --- | --- | --- |
| `iphone-15` | 393x852 | 3 |
| `pixel-8` | 412x915 | 2.625 |
| `ipad` | 820x1180 | 2 |

Each one also sets a mobile layout, a touch screen and the user agent of the device. These fields of
`deja.config.json` change single settings, with or without a profile:

| Field | Meaning |
| --- | --- |
| `deviceProfile` | One of the devices above. `--device-profile` wins over it. |
| `screenSize` | The size of the page, such as `"390x844"`. |
| `mobile` | `true` lays the page out as a phone does. Then `hasTouch` is `true` too, unless you set it. |
| `deviceScaleFactor` | Device pixels per CSS pixel, up to `10`. |
| `hasTouch` | Whether the page finds a touch screen. Taps still arrive as mouse clicks. |
| `userAgent` | What the browser calls itself. |
| `allowRemoteUrl` | `true` lets flows open sites that are not on this computer. |

The browser is still Chromium, so this does not find bugs that only Safari has. A remembered walk is only valid for
the device it ran on: the device is part of its runtime, for example `chromium-<version>@393x852-mobile-3x-touch-ua<hash>`.
With `allowRemoteUrl`, `-remote` is added, so `deja gate` only accepts such a run if it gets the same setting.

**Remote sites.** Flows may only open `127.0.0.1`, `localhost` and `[::1]`, so that a test does not change real data by
accident. To test a staging server, set `allowRemoteUrl: true` or pass `--allow-remote-url`. Then `appId`, `openLink`
and `openBrowser` take every `http` and `https` URL without a user name or password in it. The limit is only for URLs
that a flow opens. It does not stop a page from loading or linking to other servers.

`--device-profile` and `--allow-remote-url` work with every command that runs flows, and with `deja init`. In CI you can
also set `DEJA_DEVICE_PROFILE` and `DEJA_ALLOW_REMOTE_URL=1`.

**Browser.** Déjà uses the first Chromium or Chrome that it finds on `PATH` or in the usual places. If that one does
not start, it tries the next one and prints a warning. If browsers of different versions are installed, Déjà starts
one briefly before the run to find out which one works, so that the runtime in the report is right. Set `DEJA_CHROME`
to choose a browser; Déjà then uses no other and skips this check.

### Build the iOS runner ahead of time

The first iOS run after an Xcode or Déjà update builds `DejaXCTestRunner`. CI can do that in its own step
and cache the result:

```sh
key="$(deja runner cache-key)"      # changes with Xcode, the SDK, the CPU type and the runner source
# restore $DEJA_HOME/ios-runner/builds/$key from the CI cache
deja runner warmup --json           # builds only when that directory is not complete
```

`warmup --json` prints `cache_hit`, `cache_key`, `build_dir` and `duration_ms`; `cache-key --json` adds
the `cache_dir` and the Xcode version. `--device <udid>` also checks that the simulator exists. Neither
command boots or changes a simulator. They exit `2` without Xcode and for `--platform android`, whose
agent ships prebuilt inside Déjà; a failed build exits `1`.

### Engine

Déjà runs `maestro/v1` flows itself: the `deja` binary is a native Rust interpreter with its own
drivers (`DejaXCTestRunner` on iOS, a UiAutomator agent on Android, Chromium CDP on Web). There is no Maestro, JVM, Bun or Node to
install, pin or override, and Déjà never reads or writes `~/.maestro`. Install a release binary
with [`scripts/install.sh`](../scripts/install.sh), or pin its checksum with
[`docs/examples/install-deja.sh`](examples/install-deja.sh) (see [Releasing](RELEASING.md)).

- `deja doctor [--json]` reports the native engine, Xcode and the iOS Simulator runtimes, the cached
  `DejaXCTestRunner` build, iPhones and iPads (which Déjà cannot drive yet), and (on Web) Chromium. It is read-only
  and boots nothing.
- Reports carry `engine` with the native engine version; the summary line carries
  `engine=<x.y.z|unknown>`.
- `maestro.executable` and `DEJA_MAESTRO` are rejected with a clear error. `maestro.timeoutMs` and
  `maestro.allowUntested` are accepted with a deprecation warning; use top-level `timeoutMs`.

### Configuration

The checked-in [Android config](../spikes/001-android-deja/deja.config.json) and
[Chromium config](../spikes/002-web-deja/deja.config.json) are complete fixture examples.
Paths are resolved from the config/workspace as described below; use separate configs for separate
workspaces.

| Field | Meaning |
| --- | --- |
| `workspaceRoot` | Canonical workspace boundary, relative to the config file. `.deja/` lives here. |
| `appId`, `platform`, `buildPath`, `device` | App/platform identity, APK or static tree to fingerprint, and execution target. |
| `openClawModel`, `openClawBaseUrl`, `explorationTimeoutSeconds` | Retired with the TypeScript prototype. The Rust CLI ignores them. `deja explore` takes its model from `DEJA_MODEL_*` environment variables; see [Models](#models). |
| `verificationTimeoutMs`, `maestro.timeoutMs` | Independent verification and Maestro execution limits in milliseconds. |
| `fixtureCredentials` | Explicit deterministic fixture values only; never real user credentials. Values are redacted from CLI output/reports. |
| Optional `maestro.executable` | No longer supported: Déjà runs flows natively (see [Engine](#engine)). Setting it is an error. |
| Optional `maestro.allowUntested` | `true` runs an override outside the tested Maestro range with a warning instead of refusing. Default `false`. |
| `openClaw` section | No longer supported: Déjà does not use OpenClaw. Setting it is an error. |
| `repair` section | Left over from the prototype, which patched Android sources. Not used, and refused on iOS, on Web and together with `manifest`. [`deja heal`](#repair-a-flow-deja-heal) needs no configuration. |
| Optional `crashReportGraceMs` | iOS and Android. Integer milliseconds, default `10000`, `0` turns it off, maximum `120000`. How long Déjà waits for a crash report after a failed attempt it labels `selector`, `navigation` or `unknown`, before the next attempt starts. See [Rerun a failed walk](#rerun-a-failed-walk-flaky-and-crash-results). |
| Optional `junit` | Path for the JUnit report, relative to the config file. Same as `--junit`; the flag wins. Off when neither is set. |
| Optional `semantic.provider`, `minimumSimilarity`, `minimumMargin` | Checked, but not used by any command yet. See [Semantic lookup](#semantic-lookup-not-used-yet). |
| Web-only `adapter`, `browser`, `headless`, `screenSize` | Exact execution/cache identity and Chromium launch settings. Only `browser: chromium` is accepted, and only loopback `appId` URLs unless `allowRemoteUrl` is `true`. |
| Web-only `deviceProfile`, `mobile`, `deviceScaleFactor`, `hasTouch`, `userAgent`, `allowRemoteUrl` | See [Web: emulated devices and remote sites](#web-emulated-devices-and-remote-sites). |
| iOS `adapter`, `.app` `buildPath`, simulator-UDID `device` | Exact native bundle-tree/adapter identity and explicit `--platform ios` execution on the dedicated simulator. No repair block is permitted. |
| iOS-only optional `staleBuild` | WALK-021. Off by default (a stale build returns `repair-rejected`). `"replay-last-verified"` replays the latest verified walk's stored YAML on a new build fingerprint, after the store re-checks its checksum. A pass stores that same YAML for the new build, so the next run is an exact hit. That pass **replaces the old build's entry** (one entry per goal, app, platform, adapter and browser) and **restarts its validation and repair history** at one entry, so rolling back to the old build triggers another replay. Keeping history across builds is tracked as DEJA-12. The stored walk has `origin: "replayed-on-new-build"` (not `remember`), because only the automatic replay verified it on this build and no person reviewed it there. The store refuses the write, before storing anything, if the file's bytes differ from the replayed ones. A fail reports the real Maestro failure and stores nothing, so every later run on that build replays again (one Maestro run each); it never repairs or explores. Model calls are 0 either way, and the report's `replayedOnNewBuild` names the build the YAML was last verified on. No prior verified walk keeps `repair-rejected`. Any other value, or any other platform, is a configuration error, and core also refuses the policy when `identity.platform` is not `ios`. |
| Optional `manifest` | DEJA-36. A relative `.json` path inside `workspaceRoot`, for example `"deja.walks.json"`. Turns on consumer-owned flows: see [Consumer-owned flows](#consumer-owned-flows-and-the-walk-manifest). Not allowed with `repair`. |
| Optional `mcp.explore` | DEJA-9. Opts in to the `deja_explore` tool in `deja mcp`. Default `false`: the server is replay only. See [MCP server](#mcp-server). |
| Optional `quarantine` | Array of flow paths whose failures do not fail `deja test`. See [Retries, order and quarantine](#retries-order-and-quarantine). |
| Optional `budgets`, `defaultMaxRegressionPct` | Time limits per goal or flow path, and the allowed slowdown for all others. Used by `stats --regressions` and `gate`: see [Time budgets](#time-budgets). |
| Optional `affectedSources` | Object that maps a goal name, flow path glob or `tag:<name>` to an array of source globs. Used by `run --changed-from`: see [Run only affected goals](#run-only-affected-goals---changed-from). |
| Optional `remote` | Drives a device on another machine: `url`, `bearerTokenEnv`, `timeoutMs` and `allowInsecureHttp`. The token comes only from the environment variable that `bearerTokenEnv` names. See [Remote driver protocol](REMOTE_DRIVER.md). |
| Optional `flowsDir` | With `manifest` only. A relative folder inside `workspaceRoot`, outside `.deja/` (default `".maestro/flows/deja"`). Where your flows live: `deja manifest check --untracked` looks for flows without a manifest entry here. |

When neither `timeoutMs` nor the legacy `maestro.timeoutMs` is set, `DEJA_TIMEOUT_MS` sets the flow
execution timeout. `verificationTimeoutMs` does not override it, and verification uses the same
value when `verificationTimeoutMs` is not set. `DEJA_MAESTRO` is rejected (see [Engine](#engine)). `ANDROID_HOME`/
`ANDROID_SDK_ROOT` and `JAVA_HOME` come from the environment and are not serialized into reports.
By default a missing `tapOn`, `longPressOn` or `doubleTapOn` target waits the full step timeout, like Maestro (DEJA-88).
`DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS` (`0` to `30000`) lets a static screen end that wait early after the given time. `swipe` origins keep failing fast.
Once a tap target is found, the tap waits up to 3 s for the screen to settle (two identical hierarchy captures in a row), then taps the target where it sits on the settled screen, like Maestro (DEJA-98). A tap made during a launch or dialog animation could otherwise do nothing, such as leave a text field without keyboard focus. A screen that never settles is still tapped after 3 s, plus up to 2 s for a capture already in progress. On iOS the tap waits for that capture to end, because dropping it would restart the runner (DEJA-101).

On iOS, `inputText` waits up to 3 s for keyboard focus before it types. If nothing has focus and the previous action was a single tap on a text field, it taps that field once more and waits up to 1.5 s again. It never repeats a tap that landed outside a text field.

### Consumer-owned flows and the walk manifest

DEJA-36. With `"manifest": "deja.walks.json"` in the config, your own Maestro files are the walks.
`remember` and `run` run your flow in place, at its path in your repo, with its subflows. Déjà keeps
no copy that replay depends on, and `.deja/flows` is not read or written. The manifest is a JSON
file you commit and review like the flows:

```ts
type WalkManifest = {
  manifestVersion: 1          // an unknown version is refused
  hashVersion: 1              // version of the closure and assertion hash forms
  walks: ManifestWalk[]       // sorted, no timestamps
}
type ManifestWalk = {
  goal: string
  appId: string
  platform: 'ios' | 'android' | 'web'
  adapter: string             // for example maestro-ios/v1
  browser?: string            // web only
  flow: string                // relative to the workspace root, never under .deja/
  closureSha256: string       // the main flow plus every runFlow and runScript file
  assertionsSha256: string    // the frozen product assertions
  ownerRules?: { minAssertions?: number; requiredAssertionIds?: string[] }  // enforced on every save
  profile?: { name?: string; launchArguments?: Record<string, string | number | boolean>; clearState?: boolean }  // recorded, not read by replay yet
}
```

The manifest holds no secrets, no absolute paths and no machine data: an unknown field, an absolute
or `..` path, a path under `.deja/`, a home-path-looking value, a duplicate entry or a bad hash is
refused (exit 2). The CLI also refuses to write it if it would hold a `fixtureCredentials` value.

- **History** stays in the gitignored `.deja/`: one record per goal, app,
  platform, adapter and browser, keyed by the manifest's `closureSha256`, with the build
  fingerprint and its validations. A new closure sha starts a new history. Reports, attempts and
  locks stay there too.
- **Which bytes run.** `remember` and `run` hash the closure, run your files in place, then
  hash again before they write anything. If a file moved in between, nothing is written and the
  run is `flow-changed`.
- **`flow-changed`.** If the main flow or any file it runs no longer matches the manifest's
  `closureSha256`, `run` replays nothing and exits 6. A deleted file is the same outcome with the
  miss reason `missing-flow`. It never explores.
- **`run --verify`.** Re-runs your current file in place when it changed, when no build has
  validated it (a fresh clone has the manifest but an empty `.deja/`: `not-validated`), or when the
  last run on this build failed or the build is new. A pass with an unchanged assertion hash updates
  `closureSha256` in the manifest and records the validation. If the assertion hash differs, the run
  is `assertions-changed`, exit 6, and nothing is written.
- **Changing assertions** needs a reviewed `remember <goal> --flow <file> --accept-assertion-change`.
  Without the flag, `remember` refuses a flow whose assertions differ from the manifest's.
- **Assertion hash, version 1.** An ordered list
  that keeps repeats, built by walking the flow the way it runs, from the main file down. Every
  line starts with the file's path and the chain of calls that reaches it, each with its
  parameters and the blocks around it, so an assertion moved into another file, or into a subflow
  that is called under a `when`, is a different line. The lines are:
  each mapping key starting with `assert`, with its whole command mapping (canonical JSON, sorted
  keys); each `runFlow`, `retry` and `runScript` call with its parameters (`when`, `times`,
  `while`, `maxRetries`, `env`, an inline `script`) and the file it reaches; each `repeat`; every
  `evalScript` with its source and every `env` mapping, because `assertTrue` and `${VAR}`
  selectors read what they set; and the sha256 of every `runScript` file. Adding `optional:
  true`, wrapping an assertion in a condition, `times: 0`, a loosened env value, another script
  result, or swapping two assertions all change it. Not in it: actions (`tapOn` and the like), so
  an assertion moved before the action it checks is not seen; and `label`. A bare word item such
  as `- assertNoDefectsWithAi` counts like the mapping form. `extendedWaitUntil` is hashed with its
  whole mapping (`visible`, `notVisible`, `timeout`) because it fails the run when its condition is
  not met, but it does not count toward `minAssertions`. For `ownerRules`, an assertion counts as
  always running only when nothing around it is conditional or `optional` (any value but an absent
  or literal `false`, so `yes` and a `<<` merge count). Golden vectors are in
  [`flow_assertions_golden.rs`](../crates/deja-core/tests/flow_assertions_golden.rs).
- **Stateless CI.** A checkout with an empty `.deja/` has no validation history, so each run says
  `not-validated` until `--verify` runs. `--verify` also accepts a changed flow, so a CI job that
  always passes `--verify` does not see `flow-changed`. Keep `.deja/` between runs, or run
  `--verify` only on the first run of a build.
- **An edit that is undone** before the save is not seen: the check is the closure hash before and
  after the run, not a copy of the files.
- **Déjà writes files and never commits.** A write to the manifest is atomic, under
  `.deja/manifest.lock` (all stores of one workspace share it), and re-checks the entry it read.
- **New-build replay** (`staleBuild: "replay-last-verified"`) runs your file at its manifest sha and
  records the new build in history. It never changes the manifest.
- **Explore writes into your tree** only where you say: `deja explore <goal> --out <flow.yaml> --remember`
  writes the verified flow as a **new** file and adds a manifest entry. See [Explore](#explore-deja-explore).
  Nothing is ever overwritten: if there is a file at that path, the save stops.
- **Repair** works on your own files: `deja heal <goal> --apply` changes the flow in place and updates the manifest. See
  [Repair a flow](#repair-a-flow-deja-heal). The `repair` section of old configs is refused together with `manifest`.
- **Migration.** `deja migrate` (add `--dry-run` to preview, `--store <id>` for a device store) imports the walks of a
  legacy `walks.json`, versions 1 to 4, into the SQLite store in one transaction. It never changes `walks.json`, and
  writes neither flow files nor manifest entries. A goal that has only such a walk and no manifest entry gives
  `needs-migration` (exit 6): save its flow in your repository and run `deja remember <goal> --flow <file>`.

### Manifest check: a lint for your pull requests

DEJA-43. `deja manifest check [--config <file>] [--json] [--untracked]` tells you before merge
that a flow edit and `deja.walks.json` disagree. It hashes each entry's flow, every `runFlow`,
`runScript`, `addMedia` and `retry` file it reaches, and its assertions, with the same code `run`
uses (`collectFlowClosure` and `assertionsSha256`), then compares them with the manifest. It needs
no device, Maestro or model, opens no store, takes no lock and writes nothing, not even `.deja/`.
It never runs a fix. Eight flows take tens of milliseconds.

| Status | Meaning | Fix it prints |
| --- | --- | --- |
| `ok` | Closure and assertion hashes match | none |
| `flow-changed` | The flow or a file it runs differs from `closureSha256` | `deja run <goal> --verify` |
| `assertions-changed` | Files match, but the assertions differ from `assertionsSha256` | `deja remember <goal> --flow <path> --accept-assertion-change` |
| `identity-mismatch` | `run` would not use the entry: its `appId`, `platform`, `adapter` or `browser` differs from the config (`identity` names the first field, with both values). Same matching `run` does | none: fix the manifest entry or the config |
| `missing-file` | The flow, or a file it runs, is gone (`file` names it) | none: restore the file or change the manifest |
| `closure-error` | The files cannot be used safely (a variable path, a cycle, a size cap, a secret-looking file) (`reason`) | none: fix the flow |

`ok` means the files and the identity match the manifest. It is not a promise that `run` replays:
`not-validated` and `stale-build` depend on the store's history, `ownerRules` are enforced when a
walk is saved, and the build fingerprint needs a build. A static check cannot see them. An entry for
another platform is fine when the goal also has an entry for this config, as in `run`.

When the closure and the assertions both differ, the status is `flow-changed` (the same order `run`
uses), `assertionsAlsoChanged` is `true`, and the text adds the `remember` command to use if
`--verify` then reports `assertions-changed`. The fix command keeps your
`--config` as typed (it is left out for the default `./deja.config.json`), uses only POSIX
single-quote quoting for the goal and paths, so the line means the same in `sh`, `dash`, `bash` and
`zsh`, and puts a goal that starts with `-` after `--` (the CLI reads every word after `--` as a
positional). If the goal, the flow path or the config path holds a control character, a C1 control, a
bidi control (including U+061C), a line or paragraph separator or a zero-width character, no
runnable line is printed: the text says to run `deja run --verify` (or `deja remember --accept-assertion-change`)
for that goal by hand, and `--json` gives `"fix": null` and `"fixUnsafe": true`. Such characters are
shown as escapes (`\x1b`, `\u202e`) in the text output. They are a defect in the manifest entry.

Every entry is checked, including entries for another platform than the config's, even when the same
goal also has an entry for this config. That is stricter than `run`, which never reads them. An
entry is `identity-mismatch` only when no entry of its goal fits the config, as in `run`.

Exit `0` when every entry is `ok`. Exit `8` when any entry is not. Exit `2` for a manifest that is
malformed, of an unknown `manifestVersion` or `hashVersion`, or missing (an absent file is refused
rather than read as an empty manifest, which would pass every check), and for usage errors.

`--json` prints `{ "manifest", "ok", "entries": [{ goal, flow, status, manifestClosureSha256,
manifestAssertionsSha256, currentClosureSha256?, currentAssertionsSha256?, assertionsAlsoChanged?,
file?, reason?, fix? }], "untracked"? }`. Paths are workspace-relative and redacted like other output.

`--untracked` also lists `.yaml`/`.yml` files that no entry's closure uses, under `flowsDir` (all
levels) and in the folder of each entry's main flow (that folder only). A scan folder that is a symlink out of the workspace is skipped. It only reports: the exit
code is not changed. An entry that has a `missing-file` or `closure-error` has no known closure, so
its subflows may show up as untracked until that is fixed.

Run it as a lint in the host repository, the way you run any contract check:

```sh
#!/usr/bin/env bash
# scripts/check-walks.sh: fail a pull request that edits a .maestro/ flow without its manifest update.
set -euo pipefail
cd "$(dirname "$0")/.."
deja manifest check --config deja.config.json --untracked
# exit 8: run the printed `deja run <goal> --verify` (or `deja remember ...`), commit deja.walks.json.
```

### Semantic lookup (not used yet)

The prototype could find a remembered goal by similar wording. The CLI accepts and checks the `semantic` section of the
config, but no command uses it: `deja run` finds a goal only by its exact normalized text. The matching code is in
`deja-core` ([`semantic.rs`](../crates/deja-core/src/semantic.rs)).

### Shared validation cache (interface only)

`deja-store` defines `RemoteValidationCas`, a read-only lookup for validations that another machine
already ran. The key is the SHA-256 of canonical JSON with the build fingerprint, runtime,
`closureSha256` and `assertionsSha256`. The only implementation today is `NoopRemoteValidationCas`,
which never finds anything. No command uses it yet, and Déjà sends nothing over the network for it.

### Rerun a failed walk: flaky and crash results

`deja run <goal> --rerun-failed` is off by default. When a replay fails, Déjà replays the same stored
YAML once more, on the same build, under the same timeout, and reports both attempts. The rerun makes
no model call, never explores, never repairs, never changes the YAML and never weakens an assertion.
It also applies to the iOS stale-build replay and to `--verify`.

| First attempt | Second attempt | Outcome | Exit |
| --- | --- | --- | --- |
| failed | failed, same label and same failing step (two timeouts are the same failure at any step) | the failure as today (`failed` or `product-regression`), with both attempts | `1` |
| failed | passed | `flaky` | `7` |
| failed | failed, different label, or different step unless both timed out | `flaky` | `7` |
| failed | the flow's files changed between the attempts (manifest mode) | `flow-changed`, not rerun | `6` |

- `flaky` is an outcome, never a pass, and the host decides what to do with exit `7`. The first
  failure is recorded in the walk's history as a failure. A rerun pass is never recorded, so a flaky
  run is never a passing validation. In manifest mode the closure is re-hashed before and after the
  rerun, so the rerun only ever replays the same bytes.
- `RunResult.attempts` (optional, additive) lists both attempts in order, each with `passed`, its
  `failure` (label, failing step, raw output path, crash signal) and its artifacts. For a `flaky`
  result, `failure` is the first attempt's.
- `app_crash` and `flaky` are never repair-eligible, and a crash is never sent to repair. Labels stay
  advisory.

**`app_crash`** is set only from explicit signals, and wins over `selector` and `navigation`. A
timeout or a runner error still wins over it. Two signals count:

1. A whole line of Maestro's own output: `App crashed`, `App crashed (SIGxxx)`,
   `App crashed (signal N)`, `App crashed (unknown cause)`, or `<text> (pid N) was terminated by
   SIGxxx.` These strings are constants in the Maestro 2.12.0 jars (`maestro-client`,
   `maestro-ios-driver`). Maestro's text "The app is not running. It may have crashed or been closed."
   is not a signal. A crash-like message without a signal keeps its label.
2. iOS only: a new `.ips` crash report in `~/Library/Logs/DiagnosticReports` (a seam for tests and
   hosts: `crashReportDirectory`), written during the failed run, whose header names the app ID
   (`bundleID` or `CFBundleIdentifier`) and whose `procPath` is inside
   `CoreSimulator/Devices/<UDID>/` for the run's own simulator UDID (the config's `device`,
   compared case-insensitively). Déjà reads a bounded head of the file to match the app ID
   and puts only its file name and process name in the report (`failure.crash.reportFile`,
   `.process`). A redacted copy of the whole file is saved under `.deja/`; see
   [Evidence of failed attempts](#evidence-of-failed-attempts).

Limits of the labels, which stay advisory:

- A crash report can land a few seconds after the process dies, so after a failed iOS attempt that
  Déjà labels `selector`, `navigation` or `unknown` it waits up to 10 s for the report before the
  next attempt starts. The wait applies to every such failed iOS run, with or without
  `--rerun-failed`, and costs the full 10 s when there is no crash. A timeout, a runner error and a
  failed assertion never wait. Set the config field `crashReportGraceMs` (integer, default `10000`,
  `0` turns the wait off, maximum `120000`). The wait is outside `maestro.timeoutMs` and nothing
  can abort it, so one attempt can take the timeout plus the grace period. A report is attributed
  to the attempt whose window it falls in.
- A crash followed by a failed assertion can still be labeled `product_assertion`: the report is
  still being written when Maestro prints the assertion, and no wait happens. The first-launch
  fixture run must check which step fails after the crash.
- The `.ips` match is by app ID, time and simulator. Every simulator on the Mac writes to the one
  folder, so a report counts only when its `procPath` names the run's own UDID. A report with a
  different UDID, with no UDID (for example a host process such as the Swift Testing helper), or
  with `procPath` past the 32 KB head is ignored, and Déjà writes one line to stderr:
  `deja: crash report ignored: other simulator (<file>)`, `... no simulator in report ...` or
  `... run simulator unknown ...`. Parallel runs of the same app on other simulators no longer
  give a false `app_crash`. If the run's device is not a simulator UDID (for example `booted`),
  no `.ips` report is accepted at all: the label never comes from a report it cannot attribute,
  and Maestro's own crash lines still count. Parallel runs on the same simulator are not separated.
- Déjà skips a crash report that is a symlink. It opens the file with `O_NOFOLLOW`. It also skips
  a report over 8 MB.
- The 2.12.0 sources show no prefix or format on those lines that a flow cannot produce (not seen in live output). A flow whose own
  output (for example `echo`) is exactly one of those lines can spoof the label. The cost is a wrong
  advisory label, never a repair.

Not yet recorded on a real simulator: see `spikes/003-ios-deja/README.md` for the first-launch crash
mode that will produce the evidence.

### Failure diagnostics in reports

A failed `run`, `remember` or MCP result adds an optional `failedStep` object next to `failure`. It
describes the attempt that supplies `failure`, and is absent when the run passed:

```json
"failedStep": {
  "stepIndex": 1,
  "command": "tapOn",
  "kind": "selector_not_found",
  "flowFile": "flows/checkout.yaml",
  "flowLine": 4
}
```

- `stepIndex` is the 0-based count of leaf steps executed at run time, not a position in the file.
  `runFlow`, `repeat` and `retry` containers do not increment it; hooks, every loop iteration and
  every retry do. Use `flowFile` and `flowLine` to find the step.
- `command` is the failing command, and `kind` says how it failed: `timeout`, `cancelled`,
  `unsupported_capability`, `transport`, `parse_or_confinement`, `limit_exceeded`, `app_crash`,
  `no_keyboard_focus`, `assertion_failed`, `selector_not_found`, `navigation_failed`, `script_error` or `other`.
- `flowFile` is the workspace-relative, redacted path of the file that holds the innermost failing
  step, so a failure inside a subflow names the subflow. Without a manifest, `deja run` replays the
  stored copy under `.deja/flows/`, and that is the path shown. `flowLine` is the 1-based line. Each
  is left out when unknown: `deja_exec_batch` steps sent as YAML have a line but no file, and steps
  sent as an array have neither.
- Human output prints the same place as `at: <file>:<line> (step index <n>)` below the `failure:`
  line. JUnit files, `attempts` and the `deja-summary v=1` line are unchanged.

**No keyboard focus (iOS).** `inputText` types nothing when no element has keyboard focus. The step
fails with `failedStep.kind` `no_keyboard_focus`, `failure` is `unknown` and `repairEligible` is
`false`; a crash signal still wins. Tap the field before typing. `pressKey` and `eraseText` do not
report this kind.

**What was on screen.** When a wait for an element fails, `visibleContext` (`visibleElements` over
MCP, `saw: [...]` in human output) lists up to 30 on-screen texts and IDs. Those most like the
missing selector come first, so a missed `tab.feed` shows `tab.home` before a long list of rows; the
rest keep screen order. On-screen keyboards and system chrome are left out.

**Reduce Motion (iOS).** Unless `disableAnimations` is `false`, Déjà turns on the simulator's
`ReduceMotionEnabled` setting when it attaches and puts the earlier value back when the driver shuts
down. With the warm daemon that is when the daemon drops the device or stops, not after each run. If
Déjà is killed with `SIGKILL`, or cannot read the earlier value, the setting stays on.

**Idle browsers.** The warm daemon keeps up to 4 idle browsers, one for each combination of settings
such as the viewport. Above that it closes the least recently used one, and it closes a browser that
was idle for the daemon's `--idle-timeout`, even if other sessions keep the daemon running. Browsers
in use, simulators and Android devices are not affected.

**Files of the daemon.** Before it starts or cleans up, the daemon checks that `deja.sock`, `deja.tmp`
and `daemon.json` in its directory are its own. If you put another file there, it reports an error and
deletes nothing. If the path of the directory is too long for Chromium's socket, browsers use a private
directory in `/tmp` instead, which the daemon deletes when it stops.

**Upgrading.** You rarely need to stop the warm daemon after upgrading Déjà. A client compares the
build ID of its own executable with that of the daemon. It is a digest of the ID that the linker wrote
(`LC_UUID` on macOS, `.note.gnu.build-id` on Linux), the file size, and the headers and loader data that
tools such as `install_name_tool`, `codesign` or `patchelf` change. Without a linker ID, it is the
SHA-256 of the whole file. If they differ and the daemon is idle,
the client stops it and starts its own. It leaves the daemon alone if it is still in use after
2 seconds, if it is too old to stop safely (it does not report a build), or if it started at the same
moment as the client's own. Then a run prints a warning and uses the device directly, and
`deja daemon start` fails with `DAEMON_BUSY` or `DAEMON_BUILD_MISMATCH`. Run `deja daemon stop` to
replace such a daemon yourself. If an executable cannot be read, only the versions are compared.

### Evidence of failed attempts

Every failed attempt of `deja run`, `deja run --all`, `deja test` and `deja remember` saves what the device looked
like, with no flow changes. This includes the first attempt of a `flaky` run. A cancelled CLI run deletes
what it saved. `deja_run` and `deja_remember` over MCP save only the hierarchy and the trace. The files are in `.deja/reports/failures/<report name>/`:

| File | Artifact `kind` | Content |
| --- | --- | --- |
| `failure-attempt-<n>.png` | `failure-screenshot` | The screen after the failure, before any `onFlowFailure` step |
| `failure-attempt-<n>-current.png` | `failure-screenshot` | The screen that a failed `assertScreenshot` compared |
| `failure-attempt-<n>-diff.png` | `diff` | The pixels in it that changed, in red |
| `failure-attempt-<n>-hierarchy.json` | `failure-hierarchy` | The last UI hierarchy the flow read (`null` if it read none) and `visibleContext` |
| `failure-attempt-<n>-trace.json` | `failure-trace` | Failing step, command, error, `visibleContext`, duration and crash report path |
| `failure-attempt-<n>-crash.ips` | `crash-report` | The app's crash report, if one was found; `failure.rawArtifactPath` points to it |

Each file is listed in `artifacts` with its `attempt` number. Saving is best effort: a file that
cannot be captured is left out, and the result of the run does not change. The JSON files and the
crash report are redacted, including the keys and numbers of a crash report; one that is not valid
JSON is not copied. **The screenshot is
not redacted**, so check it before you share it. On macOS and Linux only your user can read these
files. Déjà does not delete old evidence.

### Step traces: `--trace` and `deja trace`

`deja test --trace` and `deja run --trace` record every step of every attempt. Each flow gets its own
directory, `.deja/reports/traces/<report name>/`:

| File | Content |
| --- | --- |
| `trace.html` | The viewer. One file that needs no network and no other file, so it also works as a CI artifact |
| `trace.json` | The same data for tools (`schemaVersion` 1) |
| `network.json` | The requests of the run, if it used a [network option](#network-record-replay-and-faults) and there were any |
| `attempt-<n>-step-<m>.png` | One screenshot per step |

The run prints the path of `trace.html`, and the report lists it in `artifacts` with `kind` `trace`.

```sh
deja test .maestro --trace                   # in .deja/reports/traces/
deja run checkout --trace=artifacts/traces   # in artifacts/traces/<report name>/; the `=` is required
deja trace build .deja/reports/failures/<report name>/ --out failure.html
deja trace inspect .deja/reports/traces/<report name>/ --json
```

The viewer has a list of steps with a filter, the screenshot with a mark where the step tapped, the
searchable UI hierarchy, the error, and the crash report if there is one. The arrow keys, `j` and `k`
move through the steps.

- **Click an element** on the screen or in the hierarchy to get steps for it: `tapOn`, `assertVisible`, and
  `inputText` for a text field, each with a Copy button. The selector is the `id`, or else the text. A badge says
  how many elements of that screen it matches, or that an `id` is unique. A trace does not have every title and
  placeholder that a `text` selector looks at, so for a text the badge only speaks of the recorded labels and values. Characters that mean something in a pattern are
  escaped; the dots of an `id` only if they could match another element. Of overlapping elements, a click selects the smallest.
- **Timing** shows all steps on one time axis.
- **Network** lists the requests and marks those that overlap with the selected step.

What to know about a trace:

- **Tap steps show the screen right before the tap**, so the mark is on the element it was meant for.
  A swipe is marked where it starts. All other steps show the screen after them.
- `status` is `passed`, `failed` or `skipped`. A step is skipped if it is optional and its failure was
  ignored, or if the `when` condition of its `runFlow` was false. `startedAtMs` counts from the start of the trace.
- Tracing makes extra device calls after each step, so a run takes longer. That time is not part of a
  step's `durationMs`, but it does count towards the flow timeout. Without `--trace` there are no extra calls.
- `network.json` has `seq`, `startedAtMs`, `durationMs`, `method`, `url`, `status` and `mode` (`record`, `replay`,
  `passthrough` or `fault`) of up to 2,000 requests, and no headers or bodies. A URL of more than 8 KiB is left out. Its times count from the start of the trace,
  like those of the steps. If several devices share the proxy, `shared` is `true` and requests of other flows are in it too.
- A screenshot that cannot be taken is left out, and a trace that cannot be saved only gives a warning.
  Neither changes the result. A cancelled run leaves no trace.
- `trace.json` is never larger than the 64 MiB that `deja trace` reads. A larger trace loses the UI hierarchies
  of its oldest steps first and those of failed steps last, and then most of its longer texts.
- One trace keeps up to 2,000 steps, 500 elements per step and 256 MiB of screenshots. `trace.html` holds up to
  32 MiB of them, failed steps first, and links to the rest, which then have to stay next to it.
- All text is redacted, and only you can read the files. **The screenshots are not redacted**, also not inside
  `trace.html`. Check them before you share a trace.
- `<dir>` must be in the workspace, with no symbolic link on the way.

`deja trace build` and `deja trace inspect` accept a trace directory or its `trace.json`, a
[failure evidence](#evidence-of-failed-attempts) directory, or a JSON run report. For a run
without `--trace`, they show what is known: the steps with their times, and the screen of each failed
attempt. `--out` must be an `.html` file in the workspace or in the directory of the input, which is also
the default place. A report of several flows is refused; use the `reportPath` of one of them.
Exit codes: `0`, or `2` if the input cannot be used or the output is refused.

### HTML report: `--html-report` and `deja report`

```sh
deja test .maestro --html-report artifacts/report.html
deja report .deja/reports --out report.html --title "Nightly"
```

Both write one HTML file about a whole run. It needs no network and no other file, so it works as a CI artifact.

It has the totals, the platform, app and build, filters by status, a search, and a card for each flow with:

- the errors, the failed steps and all attempts
- the steps on one time axis
- the findings of [`--audit`](#audit-accessibility-layout-and-speed---audit)
- the screenshots of failed attempts. For `assertScreenshot`, the changed pixels lie over the screen, and a slider fades them
- whether the flow is in [quarantine](#retries-order-and-quarantine), and why it was not retried with `--smart-retry`
- the `deja-summary` line

`deja report` takes the JSON report of a run of one or many flows, or a directory. In a directory it uses
`batch-latest.json`, or else `latest.json`. Paths in a report count from the directory that has `.deja/reports`, so
you can copy `.deja` to another computer and make the page there. Files that are missing, outside that directory or behind
a symbolic link are left out.

- All text is redacted before it is shortened and written. **The screenshots are not redacted.** Check them before you share the file.
- The file is readable only by you (`0600`).
- It holds up to 32 MiB of pictures, those of failed flows first, then of flaky ones. It says how many did not fit.
- `--out` must be an `.html` file in the workspace or in the directory of the input, and not the input itself.
- If `--html-report` cannot be written, `deja test` exits with `2`, and the other files that you asked for, also `--junit`, say so. One that
  cannot be written again is removed. If the suite cannot be run, the page says why, as for
  the [Markdown summary](#run-a-maestro-suite-deja-test).

Exit codes of `deja report`: `0`, or `2` if the input cannot be used or the output is refused.

### Run statistics

Each finished `deja run`, `deja run --all`, `deja test` and `deja remember` adds its outcome, duration and failed
steps to the store. `deja stats` reads them; it never touches a device or the network.

```sh
deja stats                                  # all goals, last 30 days
deja stats --goal checkout --days 7 --json
deja stats --store shard-a --store shard-b  # combine device shards; each database counts once
```

- For each goal it shows the number of runs, pass rate, flake rate, and median and p95 duration. A
  `flaky` run is not a pass. Below that are the steps that ended the most runs; `--limit` (default 10)
  sets how many.
- Only the configured app and platform are counted. Cancelled runs, runs that never started a replay
  and MCP runs are not recorded.
- Recording starts with the first run after you upgrade. The newest 1,000 runs of each goal and target
  are kept.

Budgets turn it into a check for CI:

```sh
deja stats --budget-ms 60000                # no goal slower than a minute
deja stats --budget-regression-pct 25       # no goal over 25% slower than before
```

Both look at the latest passed run of each goal. `--budget-regression-pct` compares it with the p95 of the passed runs
before it, within `--days`, and needs at least 3 of those. The output gets a table with every goal (`budget` in
the JSON), and the command exits `10` if a goal is over a budget. A goal with too few passed runs is shown but
does not fail.

#### Time budgets

`deja stats --regressions` checks every goal without other options, and exits `10` if one got slower. The allowed slowdown is
`--budget-regression-pct`, or else `defaultMaxRegressionPct` of the config, or else 25 percent. Goals and flows can have their own limits in
`deja.config.json`, which win over these:

```json
{
  "defaultMaxRegressionPct": 30,
  "budgets": {
    "checkout": { "maxDurationMs": 15000, "maxRegressionPct": 25 },
    "flows/login.yaml": { "maxDurationMs": 8000 }
  }
}
```

- All limits must be greater than 0. An unknown field is an error (exit `2`).
- A flow path may start with `./`. If a goal's exact name is also listed, that entry wins.
- A [row of data](#rows-of-data) is a goal of its own, so name the row: `flows/login.yaml[row-1]`. A limit for `flows/login.yaml` does not apply to it.
- The output has the latest duration, the p95 and median of the earlier passed runs, their number and the change.
- With fewer than 3 earlier passed runs, a slowdown cannot be judged. That is a warning, not a failure. `maxDurationMs` always counts.
- The config alone fails nothing: only `stats --regressions` and the [budget options of `deja gate`](#release-gate) use it.

### Benchmarks: `deja bench`

`deja bench` times Déjà's own hot paths. It needs no config, device or network, works in a temporary directory that
it deletes, and usually takes less than 5 seconds.

```sh
deja bench                                      # print a Markdown table
deja bench --json bench.json                    # print the table, write the JSON report
deja bench --json                               # print the JSON report
deja bench --out bench.json --markdown bench.md
deja bench --baseline bench.json --max-regression-pct 25
```

| Benchmark | One iteration |
| --- | --- |
| `fingerprint_tree_cold` | Read and hash a build of 128 files of 16 KiB. The files are in the cache of the operating system |
| `fingerprint_tree_cached` | Get the hash of that unchanged build from the store, by comparing file stats |
| `yaml_closure_sha256` | Parse a flow with 8 subflows, and compute its closure hash and `assertionsSha256` |
| `store_1000_walks_lookup_upsert` | One lookup and one update in a store with 1,000 walks |
| `selector_match_2048_nodes` | Compile 4 selectors and match them on a screen with 2,048 elements |

- Each result has the number of iterations and `min`, `p50`, `p95` and `max`. `--iterations <n>` sets the number.
  Without it, each benchmark has its own number (50 to 200) and stops early after about half a second.
- The report also has the peak memory of the process. On Linux it is the kernel's own peak (`vmhwm`). On macOS it is
  the highest value after a benchmark (`ps-sampled`), so a short peak can be missing.
- `--baseline <file>` compares with an earlier JSON report. A benchmark regressed if both its median and its
  fastest sample are slower by more than `--max-regression-pct` (default `25`) and by more than `--min-delta-ms`
  (default `0.25`). Then the command exits `10`, after writing the reports.
- A baseline only counts for the same build profile (release or debug), operating system and architecture. Any
  other one is refused. Record it on the same computer while nothing else is running: a busy one can look like a
  regression.

`--live` also times real runs, on the platform and device of `deja.config.json`:

```sh
deja bench --live --goal checkout --live-iterations 5
deja bench --live --live-reference docs/benchmarks/ios-maestro-vs-deja.json
```

- For each remembered goal of the app, or each `--goal`, it runs `deja run` once to warm up and then
  `--live-iterations` times (default 3). The result is the wall clock time of the command, as `live:<platform>:<goal>`.
- `workload` in the JSON has a hash of the app, the flow with its subflows, and the OS or browser version with its
  screen size. With `--baseline`, a goal is only compared if it is the same, or else shown as `workload changed`.
  A baseline whose live results are from a version with another hash is refused (exit `2`): record a new one.
- These are normal runs: they count in `deja stats` and for `deja gate`, and a failed one is recorded as failed.
- Without a config or remembered goals, live runs are skipped with a note. A goal that does not pass has no
  timing, and the command exits `1`.
- `--live-reference <file>` shows recorded timings next to goals with the same name. They are not measured
  again, and only compare on the same app, build and device. They never change the exit code.

Exit codes: `0`; `1` if a benchmark or live goal failed; `2` for wrong flags or a file that cannot be used; `10` for a
regression.

### Audit accessibility, layout and speed: `--audit`

`deja run` and `deja test` can check the screens and timings that a run captures anyway:

```sh
deja test .maestro --audit all
deja run checkout --audit a11y,layout --audit-strict
```

An audit makes no extra device calls. It therefore only covers screens that a step looked at: the screen before
each action, the screen a wait or assertion ended on, and the last one. With retries, it covers the first attempt.

| Rule | Severity | Finds |
| --- | --- | --- |
| `a11y.small-tap-target` | warning | A control under 44×44 points (iOS) or CSS pixels (web), or 48×48 dp (Android). |
| `a11y.missing-label` | error | A control with no label, title, placeholder or accessibility id. Visible text inside the control counts as its label. On the web, a `data-testid`, `id` or `name` does not count, because screen readers do not read it. |
| `a11y.duplicate-id` | warning | Controls next to each other (same parent) with the same id. |
| `layout.offscreen-clip` | warning | A control that reaches more than 2 points outside the screen. Content of scroll views is skipped, and so are the top and bottom of web pages. |
| `layout.interactive-overlap` | error | Two controls with the same parent, where over 40% of the smaller one is covered. |
| `perf.slow-step` | warning | A step slower than `--audit-slow-step-ms` (default `5000`). |
| `perf.regression` | error | A passed run over `--budget-pct` percent (default `25`) slower than the p95 of the goal's passed runs in the last 30 days. Needs at least 3 of them in the same store. |

Only visible controls of the app itself count: no system UI, no keyboard, nothing hidden or of zero size. Each
finding is listed once, with the first step it was seen in.

Findings do not change the result unless you add `--audit-strict`. Then a run with at least one error is reported as
`failed` and exits `1`. The flow itself did pass, so it is still recorded as passed for `deja gate`, the manifest
and `deja stats`.

With `--json`, and in the saved report, each run gets an `audit` object: `schemaVersion`, `categories`, `strict`,
`findings` (`category`, `ruleId`, `severity`, `stepIndex`, `elementKey`, `summary`, `bounds`, `remediation`), `errorCount`,
`warningCount`, `passed`, and `notes` on rules that could not be checked, for example because every screen had too many elements to read in full. Text that a user typed is not quoted. `bounds` is `[x, y, width, height]`, in raw
pixels on Android. At most 500 a11y and layout findings are listed, errors first; the counts include all of them. Findings are redacted like the rest of the report.

### Collect screenshots: `deja shots`

```sh
deja shots .maestro/login.yaml checkout                       # flow files, suite directories or goals
deja shots .maestro --themes light,dark --status-bar-clean    # both themes, 9:41, full battery
deja shots .maestro --out shots/new --baseline shots/old      # compare with an earlier run
deja shots .maestro --out shots/new --baseline shots/old --fail-on-diff --threshold 0.5   # for CI
```

It runs each flow, once per theme, and collects what `takeScreenshot` captures. A flow without that step gets one
`final` screenshot after its last step, before any `onFlowComplete` hook, unless a hook takes one with that name. An argument that is not an existing path is the name of a remembered goal; quote it
if it has spaces.

| Option | Meaning |
| --- | --- |
| `--out <dir>` | Where to write (default `.deja/shots`). It must be inside the workspace, without `..` or symbolic links. An existing directory must be empty or from an earlier `deja shots`, whose screenshots are deleted unless they changed since. If a new screenshot would replace a file that was edited or that `deja shots` did not write, the command fails and changes nothing there. |
| `--themes light,dark` | Switches the theme between passes and restores it afterwards: the appearance of an iOS simulator, the night mode of an Android device (also `auto` or a schedule), or `prefers-color-scheme` in the browser. On the web this starts a browser of its own, without the daemon. |
| `--status-bar-clean`, `--clean-status-bar` | iOS simulators and Android. Shows 9:41, a full battery and full signal, and clears that afterwards, also after a failure or Ctrl-C. On Android it uses the demo mode of the system UI, which also hides notifications. If that demo mode is already on, or a version before Android 12 allows it and so could have it on, the command stops and changes nothing, because it could not put it back. |
| `--contact-sheet=false` | Do not write `contact-sheet.html`. |
| `--baseline <dir>` | Compare with the `--out` directory of an earlier run. Screenshots are matched by flow, name and theme from its `shots.json`, or by file name if that file is gone. A difference does not fail the command without `--fail-on-diff`. |
| `--threshold <pct>` | Percent of the pixels of a screenshot that may differ from the baseline, from 0 to 100 (default `0`). Marks each screenshot as pass or fail. |
| `--fail-on-diff` | Exit `1` if a screenshot differs by more than the threshold, has another size, cannot be read, or is not in the baseline. |
| `--pixel-tolerance <n>` | How much a color channel of a pixel may differ, from 0 to 255 (default `2`), before the pixel counts as changed. A higher value ignores differences in anti-aliasing. |
| `--device <id>`, `-e KEY=VAL` | As for `deja run`. |

The directory gets `<theme>/<flow>/<name>.png` (`default/` without `--themes`), `shots.json` (with the SHA-256 of each
screenshot; also printed with `--json`) and `contact-sheet.html`. The sheet is one file that loads nothing from elsewhere. It shows light
and dark side by side, with the share of pixels that changed between them and since the baseline. Large
screenshots are scaled down in the sheet; the PNG files are the originals.

With `--baseline`, a screenshot that changed also gets `diff/<theme>/<flow>/<name>.png`, with the changed pixels in
red. The sheet shows it next to the old and the new screenshot. In `shots.json`, each image has `baseline` (`status`,
`changedPct`, `changedPixels`, `totalPixels`), `diff` (`path`, `sha256`) and, with a threshold, `baselinePassed`. The
`baseline` object of the report counts the `changed` and `failed` screenshots. Screenshots that are only in the
baseline are not reported. On macOS and Linux only your user can
read the files.

`deja shots` exits `0` if every flow passed, and `1` if one failed or `--fail-on-diff` found a difference; the screenshots taken so far are kept. It records
no run and no validation. **Screenshots are not redacted**, so check them before you share them.

### UI graph: `deja graph`

Every `deja run`, `deja test`, `deja remember` and `deja explore`, and the same tools over MCP, also records which
screens it saw and which actions led from one to the next. This uses only what the run read anyway, so it adds
no device calls. If the graph cannot be saved, the run's result does not change.

```sh
deja graph show                                       # short text summary, about 400 tokens
deja graph show --format mermaid                      # or json
deja graph path launch "Dark mode"                    # fewest known actions between two screens
deja graph diff --from-build 3f2a --to-build 91bc     # what changed between two builds
deja graph clear                                      # forget the graph; walks and statistics stay
```

- A screen is known by its structure: the roles, ids and labels of the app's elements. Counters, dates, long
  numbers, field values, the keyboard and system bars do not make a new screen.
- What a user types into a text field is never stored. The graph knows a field only by its id and
  placeholder, and does the same for elements that contain a field, since their labels can repeat its text.
- `path` takes a screen fingerprint, a title, or a part of a title or element. `launch` is the app launch. It
  avoids actions that often fail, and says so when there is no other way. Exit `1` when there is no known way.
- Long presses and double taps are recorded apart from taps (`longPress`, `doubleTap`). `deja explore` does not
  repeat them.
- `diff` takes a build fingerprint or the start of one. It compares what runs saw, so a screen that no run
  visited on the new build is listed as missing too. Differences do not change the exit code.
- `--app-id`, `--platform` and `--store` pick another graph than the configured one. `--json` works with
  every command.
- The graph lives in the local store under `.deja/`. Titles, labels, ids and selectors are redacted
  before they are written, and again with the current config before they are shown or sent to a model. The values
  of secret-like `env` variables are hidden as well. The store keeps at most 2,000
  screens and 10,000 actions per app and platform.

### Dashboard: `deja serve`

```sh
deja serve --open                                            # http://127.0.0.1:7788/
DEJA_SERVE_TOKEN="$(openssl rand -hex 24)" deja serve --bind 0.0.0.0:7788
```

One web page over the local store and `.deja/`. It never touches a device, writes nothing and loads
nothing from elsewhere. It runs until Ctrl-C or `SIGTERM`.

- **Overview:** pass and flake rate, P50 and P95 duration, flaky goals, recent failures and runs, counted as in
  [`deja stats`](#run-statistics).
- **UI graph:** every known screen, the actions that lead on, how often they work, and the elements no run has used yet.
- **Traces & fixes:** the steps of each trace or failed run with screenshot, tap point, hierarchy, times and requests, and
  what [`deja fix`](#explain-a-failure-deja-fix) says about the failure. As in the [trace viewer](#step-traces---trace-and-deja-trace),
  a click on an element gives steps for it, and the left and right arrow keys move through the steps.
- **Screenshots:** two sets side by side, or their difference. Sets come from `deja shots`, in `.deja/shots`,
  `.deja/reports/shots` or a directory directly below one of them. Traces can be compared too.
- **JUnit:** the files that recent runs wrote with [`--junit`](#junit-and-summary-output-for-ci-hosts), as text.

It shows the configured app and platform, and the default store, not those of `--store`. Restart it after you change the
config.

| Option | Meaning |
| --- | --- |
| `--bind <ip:port>` | Where to listen (default `127.0.0.1:7788`). Port `0` picks a free one. Any address but loopback is refused without a token. |
| `--token <secret>` | Require `Authorization: Bearer <secret>` for everything but the empty page, which asks for it. Other users of the computer can see arguments, so prefer `DEJA_SERVE_TOKEN`. |
| `--open` | Open the page in the default browser. |

With `--json`, the first line on stdout is `{"event":"listening","url":...,"authRequired":...}`. The page uses this
API, which is open to your own scripts. It only answers `GET` and `HEAD`:

| Path | Answer |
| --- | --- |
| `/api/overview?days=30` | Rates, durations per day, flaky goals, recent failures, size of the UI graph |
| `/api/runs?days=30&status=failed&limit=50&offset=0` | Runs, newest first. A passed run has its change in duration since the pass before. |
| `/api/graph` | The graph as in `deja graph show`, as JSON and Mermaid, and the unused elements of each screen |
| `/api/traces?limit=50&offset=0` | Runs with a trace or failure evidence |
| `/api/traces/<id>` | The trace, made from the evidence if there is none, the `deja fix` packet, `snippets` with selectors for the elements of each step, and `network` with the requests or `null` |
| `/api/shots` | Screenshot sets |
| `/api/junit` | The JUnit files of the configured app and platform that can be shown, last written first, each with the run report that has its digest. `isCurrent` is `false`, `outcome` is `unknown`, and `goal` and `passed` are `null` if no report does, because the file was changed later. Reports of older versions have no digest; there the time and the result have to fit, and they only count if no digest does. A file that a run of another app or platform wrote last is not listed. |
| `/api/junit/<report>` | The JUnit file that the run report `.deja/reports/<report>.json` recorded, as `{ path, isCurrent, xml }`, or `404` if a run of another app or platform wrote it last |
| `/api/artifacts/<path>` | A PNG file; the path is relative to `.deja/` |

- **Text is redacted** with the current config before it is sent. **Screenshots are not.** Runs whose directory name
  holds a secret are left out.
- Files are only read below `.deja/`, never through a symbolic link, and only PNG files are sent as they are. There
  are two exceptions. One is the flow that failed, which `deja fix` quotes. The other is a JUnit file: a request names a
  run report, never a path, and only the exact path in that report is read. It has to be an `.xml` file inside the workspace of at most 8 MiB,
  not behind a symbolic link, with a JUnit root element. If the file was replaced later, its new contents are shown.
- Without a token, requests must name a loopback host, so a website cannot reach the server through its own domain.
  Every other user of the computer still can; set a token if that matters.
- HTTP is not encrypted. For access from other computers, put a TLS proxy in front.

Exit codes: `2` for a refused address, an unusable token or config, or a port in use; after a signal `130` or `143`.

### Explore: `deja explore`

```sh
deja explore "open the privacy settings" --out .maestro/privacy.yaml --remember
```

`deja explore` installs and launches the app and takes one action at a time until it reaches the goal. Then
it writes the way there as a `maestro/v1` flow that ends in an assertion, without the detours, and runs
that flow on its own from a clean state. It passes (exit `0`) only if that run passes. Otherwise it writes and
remembers nothing and exits `3`.

| Option | Meaning |
| --- | --- |
| `--max-steps <n>` | Most actions before it gives up, 1 to 500. Default 15 |
| `--out <flow.yaml>` | Write the verified flow to this new file inside the workspace. An existing file is never replaced |
| `--remember` | Also save it, as `deja remember` does. With `manifest`, this needs `--out`, since your project owns its flows |
| `--deterministic` | Never ask a model |
| `--ocr-fallback` | Read screens without an accessibility tree from a screenshot. macOS only, off by default. See [below](#screens-without-an-accessibility-tree---ocr-fallback) |
| `--device`, `--store` | As for `deja run` |

- **Without a model** it uses the words of the goal and the UI graph, and tries the closest unused element
  first. This suits goals that name what is on the screen. It fills a field from the variable that is
  named like it, such as `${LOGIN_EMAIL}` for `Email`, and a search field with what the goal puts in double quotes.
  It does not tap buttons such as `Delete` unless the goal says so.
- **With a model** (see [Models](#models)) a model picks each action. It can type, but only `${NAME}` for the
  value of a configured variable. It can use only elements of the current screen.
- **It never keeps a flow with a credential.** If the flow would contain a value from `fixtureCredentials`, `secrets`, or
  `redact`, also URL-encoded or in base64, it is discarded. The command then exits `2` with `FORBIDDEN_SECRET`.
- It stops early when three actions in a row change nothing or when it repeats itself.
- **Use a test account.** Exploring taps real buttons in the app.
- Read the flow before you commit it. A passing flow proves that it works, not that it checks what you meant.

#### Screens without an accessibility tree: `--ocr-fallback`

Games, Canvas and Metal views can have an empty accessibility tree, and an animation that never stops can make the
tree unreadable. With `--ocr-fallback`, or `"ocrFallback": true` in the config, `deja explore` and `deja heal` then read the
text of a screenshot instead. It is off by default, and no other command uses it, not even `deja test --heal`.

- **It runs on your Mac.** Apple Vision reads the text through a small Swift program. Déjà compiles it once with
  `xcrun swiftc` and keeps it in `$DEJA_HOME/ocr`. On other systems the command exits `2` with `OCR_UNSUPPORTED`.
- **The screenshot stays on this computer.** The Swift program gets it through a pipe, and Android and Web screenshots are only
  ever in memory. On iOS, `simctl` can only write a file, so the picture is for a moment in a temporary directory that only your
  user can open. Déjà deletes it right after reading it, before the text is recognized.
- **The text is redacted before anything uses it,** and only then can it reach a model that you set up. A line with a
  configured secret is hidden completely, also if OCR split it or misread a character. This finds one wrong character in
  secrets of 6 or more characters, and two from 12 characters on, so a very similar word can be hidden too.
- **Every element says where it came from.** `source` is `tree` or `pixels`, also in the `steps` of `deja explore --json`.
  Data that was saved without a `source` counts as `tree`.
- **Replay never uses pixels.** No selector and no assertion of a flow matches a `pixels` element, and such a screen does
  not prove that something is gone. So a flow taps such an element by its place (`tapOn: {point: "50%,40%"}`), and
  cannot assert its text. The goal must end on a screen that the tree can read.
- **Check point taps on every screen size you use.** A point does not move with the layout, and a replay does not wait for the
  canvas to finish drawing.
- The app must have a readable tree when it launches. On iOS, Déjà also needs that tree to learn the size of the screen, and the
  fallback stops with `OCR_ERROR` if the screen was rotated since.

**Tree-busy circuit breaker (iOS and Android).** With or without OCR, Déjà stops asking for a tree that cannot be read: after 5 busy
answers, or 2 timeouts, in a row within 60 seconds. For the next 5 seconds each request fails at once, and a step that needs the
tree fails with `failedStep.kind` `tree_busy`. After that, or after an action that can change the screen, one
request tries again. A tree that can be read, or a launch of the app, resets the count, so normal screens never notice it.

### App-state checkpoints

`deja run --checkpoints` (or `DEJA_CHECKPOINTS=1`) lets flows that share an expensive start, such as
signing in, skip replaying it. It is off by default and works on iOS simulators, Android and Web. A flow
qualifies when it starts from a clean launch and then runs one subflow file, in either shape:

```yaml
- launchApp:
    clearState: true
    clearKeychain: true    # only needed on iOS
- runFlow: login.yaml      # the shared prefix
- tapOn: Checkout          # the rest of the flow
```

```yaml
- runFlow: login.yaml      # login.yaml starts with that clean launch
- tapOn: Checkout
```

On Android and Web, `clearState` alone is a clean launch, because it also deletes saved logins.

`onFlowStart` steps run first, so in a flow that has them, the clean launch must be the first of them
(or the first step of the file that they start with). The prefix is then all of `onFlowStart`:

```yaml
appId: com.example.shop
onFlowStart:
  - runFlow: login.yaml    # starts with a clean launch
  - tapOn: Skip tour
---
- tapOn: Checkout          # the rest of the flow
```

If the clean launch is the only `onFlowStart` step, the prefix also includes the `runFlow: <file>` that the
flow itself starts with.

The first qualifying run replays the prefix, stops the app, saves its state into
`$DEJA_HOME/checkpoints`, relaunches the app with the prefix's own `launchApp` options (without
`clearState`), and keeps the checkpoint only when the relaunched screen
matches the screen the prefix ended on. Later runs restore it and relaunch instead of replaying the
prefix, and continue only when the screen matches again.

| Platform | What is saved | What is not |
| --- | --- | --- |
| iOS simulator | Data and App Group containers, with APFS copy-on-write | The keychain |
| Android | Private data of a debuggable app, read with `run-as` | `cache`, `code_cache`, `no_backup`, Keystore keys, accounts and granted permissions |
| Web | Cookies, `localStorage` and `sessionStorage` of all visited origins, and the URL | The history of the tab |

Some apps have data that a checkpoint cannot hold. Déjà notices the following before it touches the app. The
run then goes on without a checkpoint, and says why:

- Android: the build is not debuggable, the app has files in shared storage (`/sdcard/Android/data` or
  `media`, except its cache), its data has sockets, or another user than the first one is active.
- Web: an origin uses IndexedDB, Cache Storage, a service worker or its private file system, the page has a frame of
  another site, the app opened another tab or window, it visited a site that is not on this computer or has
  a cookie of one, or the run allows [remote sites](#web-emulated-devices-and-remote-sites).

Déjà never silently runs a step of the flow twice. What happens after a failure depends on when it occurs:

| Failure | Result | Checkpoint |
| --- | --- | --- |
| The restore fails, the restored app does not launch, or it shows another screen | One cold replay decides the result. No step of the flow had run yet. | Removed |
| The restore fails and the device is not the same any more, such as with another active Android user | The run fails with `checkpoint` as the failing step. No step or hook of the flow runs. | Kept |
| Before the first step, the keychain cannot be cleared, the screen cannot be read, or the time runs out | One cold replay, as above | Kept |
| After the prefix, the screen never settles, the app has data that cannot be saved, or the checkpoint directory cannot be written | The run goes on. The app was not touched yet. | Not saved |
| After the prefix, the app was stopped to save it, but saving, relaunching or comparing the screen fails, or the time runs out | The run fails with `checkpoint` as the failing step. The prefix is not replayed. | Not saved |
| A later step fails after a restore or a save | The run fails at once. No step is repeated. | Removed |

- After a failed creation, `onFlowComplete` hooks still run, unless the time ran out. When the relaunch landed on
  a different screen, Déjà remembers the prefix as not checkpointable, and all later runs replay it cold.
- **Use `--checkpoints` with `--rerun-failed` or `--retries`.** After a failed attempt that used, saved or could
  not save a checkpoint, all later retries run without checkpoints. A failure that only the checkpoint caused then ends as
  `flaky` (exit `7`), and not as `failed`. A retry does run the whole flow again, including its side effects.

More rules:

- The key covers the engine version, platform, app id, build fingerprint, the device and its system (on Web,
  the browser version), the prefix steps with their launch permissions, all `onFlowStart` steps, every file the prefix subflow references, the run's
  environment, and settings that change what the app shows: `disableAnimations`, `headless`, screen
  size, language and time zone (`LANG`, `LC_*`, `TZ`), `SIMCTL_CHILD_*` variables, and the network
  cassette, fault rules and, with `--https`, the CA. Any change replays cold. Environment values are hashed, never stored.
- With `--record-net`, checkpoints are off, because the cassette would miss the skipped requests. With
  `--replay-net`, they are off when the cassette has different answers to the same request, because
  skipped requests would shift them. On Web, they are always off with `--replay-net`: a restore loads the saved
  page by its URL, and the cassette may not have it.
- `takeScreenshot` works as in a cold run.
- On iOS, snapshots never include the keychain. Every relaunch on saved state (when creating and when
  restoring) first clears the simulator's keychain, exactly as the flow's own clean launch does, so a
  session left by another run can never stand in for the saved one. That is why the clean launch
  must set `clearKeychain: true`: checkpoints never reset a keychain the flow keeps. An app that
  keeps its session in the keychain lands on a different screen and is never checkpointed.
- On Android, every restore starts with `pm clear`. If it fails later, the app is cleared again, so the cold
  replay never starts with a part of the saved data. `pm clear` also deletes the Keystore keys of the app, so
  an app that encrypts its session with them (such as with `EncryptedSharedPreferences`) lands on a different
  screen and is never checkpointed.
  Saving and restoring only work while the first Android user is active. For any other user, the flow runs
  cold. If the user switches during a restore, the first one still gets all of their data back, and the run fails.
- On Web, every restore uses a new browser context. Saved cookies that have expired by then cause a cold replay.
  The history of the tab starts with the restored page, so a flow that can run `back` or `pressKey: Back` after
  its prefix, also in a subflow or in `onFlowComplete`, always runs cold. A button of the app that goes back in
  the history is not noticed.
- `--verify`, `deja verify`, `deja heal` and `deja remember` always replay cold.
- A hit skips the prefix's own steps and assertions. They passed cold on this exact build when the
  checkpoint was created, so a checkpoint never hides a change in your app. It can hide a change
  outside it, such as a sign-in backend that broke after the checkpoint was saved; replay cold
  (without `--checkpoints`) when the prefix itself is under test.
- Checkpoints hold real app data such as session cookies and tokens. Only you can read them (directories
  `0700`, Android archives and Web files `0600`), and Déjà never prints what is in them.
- Verification compares everything selectors can read on elements with any selector-visible text
  (types, identifiers, labels, titles, values, placeholders, states, rounded frames, and nesting),
  ignoring only subtrees with no such text, and waits
  up to 10 s for splash or loading screens to pass. Truncated or unreadable screens never match.
  On a screen with fewer than five labelled elements, visible elements without text count too: their
  type, state, index among siblings of the same type, and position in steps of 8 points.

A prefix is never checkpointed when it clears the keychain again after its clean launch, launches the
app more than once, launches, stops or clears another app, takes screenshots, adds media, runs JavaScript, or uses a clipboard, random input or
device command, since a hit could not reproduce those.

Not covered yet: `deja mcp`, `onFlowStart` of the workspace, `onFlowStart` steps that do not start with a clean
launch, and a `runFlow` with `when` or `optional`. No `onFlowStart` step of the prefix, and no step of the files that
they run, may be `optional`, have a condition, or be a `retry`.

**In reports.** With checkpoints on, JSON run reports, each entry of `attempts`, and the goals of batch and suite
reports have a `checkpoint` object. With several attempts, the one of the run is
that of the first failure that a checkpoint may have caused, or else that of the first attempt:

```json
"checkpoint": { "status": "hit", "invalidated": true, "reason": "the run failed after using a checkpoint; ..." }
```

| `status` | Meaning |
| --- | --- |
| `hit` | Restored; the prefix was skipped |
| `created` | The prefix ran and a checkpoint was saved |
| `createFailed` | The prefix ran, but no checkpoint could be made, and the run failed |
| `replayed` | The flow ran cold |
| `ineligible` | The flow has no prefix that qualifies |
| `unsupported` | The flow ran cold, because the state of this app cannot be saved. `reason` says why. |

`invalidated` is only present when it is `true`: the run removed the checkpoint. If it could not, for example because
the directory is read-only, the field is absent and `reason` says so after a failed run. `reason` is redacted. Human output
prints the same as one `Checkpoint ...` line on stderr, for each flow in a suite. In JUnit, a failure that a
checkpoint may have caused has `checkpoint: ...` in its text. Without checkpoints the field is absent, and
`deja-summary` never changes.

#### Checkpoint storage

Saving a checkpoint also cleans up `$DEJA_HOME/checkpoints`. Déjà removes checkpoints that were not used
for 7 days, then the least recently used ones until the rest fits into 512 MiB, and leftovers of
interrupted runs that are older than an hour. The checkpoint that was just saved always stays.

| Variable | Meaning |
| --- | --- |
| `DEJA_CHECKPOINTS_TTL_DAYS` | Days without use after which a checkpoint is removed. Default `7`. |
| `DEJA_CHECKPOINTS_MAX_BYTES` | Size limit for all checkpoints together, in bytes. Default `536870912`. |

```sh
deja checkpoints list                      # key, state, platform, size, last use and app
deja checkpoints prune                     # apply the limits now
deja checkpoints prune --max-age-days 1    # with another age
deja checkpoints prune --all               # remove everything
```

The platform is `ios`, `android` or `web`. `prune` also prints a line for each checkpoint that it removes. All of
them take `--json`, with a `platform` for each entry. For Web, the app is only the origin of its URL
(`http://127.0.0.1:4174`), since the rest can have a token. They only touch entries that Déjà made in that directory and never follow
symbolic links. A run that loses its checkpoint to `prune --all` replays the flow in full.

### Network record, replay and faults

Déjà has a small HTTP proxy for tests that must not depend on a backend. It runs inside `deja test` and
`deja run`, or on its own, and only listens on `127.0.0.1`.

```sh
deja test .maestro --record-net net/shop.json              # record while the flows run
deja test .maestro --replay-net net/shop.json              # replay: no server, no waiting
deja test .maestro --net-fault 'POST:/api/checkout=503'    # break one endpoint
deja run checkout --replay-net net/shop.json --net-fault 'GET:/api/*=delay:400'
```

| Option | Meaning |
| --- | --- |
| `--record-net <cassette>` | Pass requests on and save them with their answers. The file must end in `.json` and be inside the workspace. It is written once, when the run ends, and only replaces another cassette. |
| `--replay-net <cassette>` | Answer from the cassette and never contact a server. Cannot be combined with `--record-net`. |
| `--net-fault <rule>` | Break matching requests. Repeatable; the first matching rule wins. |
| `--offline` | Fail every request with `503`. Wins over all rules. |
| `--https` | Also read HTTPS, with a local CA. See [HTTPS](#https). |
| `--ca-dir <dir>` | Directory of that CA. Default: `.deja/ca` in the workspace. |
| `--trust-ca` | Install the CA on the iOS simulators of the run. It stays there. |
| `--auto-proxy` | Android: use the proxy for the whole device until the run ends. |

The last four need one of the others.

**Which traffic goes through the proxy**

- **Web:** everything the app requests, also the page itself, but almost none of Chrome's own background
  requests, which are blocked. A few can still show up as tunnels to `www.google.com`. So `--offline` blocks the page too; use
  `--net-fault` to break only its API. These runs start their own browser instead of using the daemon's.
- **iOS:** only what the app sends there. Déjà cannot redirect an app's traffic. The app gets the address in
  the launch environment variables `DEJA_NET_PROXY`, `DEJA_NET_PROXY_URL` (the same), `HTTP_PROXY` and
  `HTTPS_PROXY`. `URLSession` ignores these, so a debug build has to set the proxy in its
  `connectionProxyDictionary`.
- **Android:** for each device of the run, Déjà opens the port of the proxy with `adb reverse`, so the address is
  the same on the device, `http://127.0.0.1:<port>`, and closes it at the end. The app can use it directly: pass
  `${DEJA_NET_PROXY}` as a launch argument. Or add `--auto-proxy`, see [below](#android-proxy-setting). The
  device belongs to this run until all of that is undone, so other runs on it are refused, and the daemon is not used.
  If a device already maps the port to something else, Déjà takes another one. After five it gives up and starts no app.
- **Scripts:** `http.*` calls in flows. Flows have the address as `${DEJA_NET_PROXY}`.

At the end, stderr shows how many requests were recorded, replayed, faulted and missed, and warns when no
request reached the proxy.

**Rules** have the form `METHOD:PATH_GLOB=ACTION`:

- The method is a name or `*`.
- `*` in the path matches any characters, also `/`. The query only counts if the rule has a `?`.
- The action is a status from `200` to `599`, `delay:<ms>` (up to 120000), or `offline`.
- `*=offline` is short for `*:*=offline`.
- A rule for one server has its address before the path: `POST:https://api.example.com/checkout=503`. Scheme, host
  and port must be equal, and the host cannot have a `*`.

**Matching** in a replay is strict: method, URL and request body must all be equal. Values that were
redacted count as equal, so another token still matches. If the same request was recorded more than once,
the answers come in the recorded order, and then the last one repeats. Anything else gets a `502` with the
header `X-Deja-Net: cassette-miss`. With several `--devices`, that order depends on which flow runs first.

**What a cassette holds** (`schemaVersion` 1): method, URL, headers, the SHA-256 of the request body, and the
status, headers, body and duration of the answer. `startedAtMs` is the time since the recording started, and is
missing in older cassettes. Before anything is stored, Déjà removes the values of
`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Proxy-Authorization` and other headers with a
secret-like name, credentials and secret-like parameters in URLs, and the secrets it knows from
`deja.config.json`, `-e` and the environment, also in text bodies. It does not look for secrets in the `env`
block of a flow or `config.yaml`, and it cannot know other private data in a body, such as a new session
token, so read a cassette before you commit it. The file is readable only by you (`0600`). A replay leaves out redacted
headers, so the app gets no cookies.

Limits: 2 MiB per answer, 64 MiB and 10000 requests per cassette, 32 MiB per request body, and 30 s for a
server to answer. Larger answers and event streams still reach the app, but are not recorded. While it
records, the proxy asks servers for uncompressed answers. If one still sends a `Content-Encoding` such as
`gzip`, the app gets that answer, but it is not recorded, because Déjà cannot find secrets in it. The proxy
refuses link-local addresses, where cloud machines keep credentials.

A run with a network flag is ad hoc, like one with `-e`: it is not recorded as a validation and cannot open
or close `deja gate`.

#### HTTPS

Without `--https`, HTTPS goes through the proxy as an encrypted tunnel that it cannot read. A recording passes
tunnels on and warns that they are not in the cassette. A replay refuses them. Rules with a path do not apply to
them; `*=offline`, `*=503`, `*=delay:<ms>` and `*:https://<host>/*=<action>` do.

With `--https`, the proxy ends the encryption itself, and requests are recorded, replayed and broken by path like
all others, with the same redaction:

```sh
deja test .maestro --record-net net/shop.json --https
deja test .maestro --replay-net net/shop.json --https
deja test .maestro --https --net-fault 'POST:https://api.example.com/checkout=503'
```

For this, Déjà has its own certificate authority (CA). `--https` creates it on first use in `.deja/ca`, and signs a
certificate with it for every host the app asks for. An app that does not trust the CA refuses these connections,
and Déjà then prints the hosts. The proxy itself checks the certificates of servers as this computer does, and
answers `502` if one is not trusted.

- **Web:** nothing to do. Déjà starts Chromium with `--ignore-certificate-errors-spki-list=<hash of the CA key>`,
  so this browser accepts certificates from this CA, and all others are still checked as usual. A few of Chrome's
  own background requests to `www.google.com` are now readable, and so end up in the cassette.
- **iOS:** add `--trust-ca`, or run `deja net ca trust --ios-udid <udid>` once on a booted simulator. Erase the
  simulator to remove the CA. Resetting its keychain, as `clearKeychain` does, is not enough.
- **Android:** apps only trust a CA that they name in their network security config.
  `deja net ca trust --android-serial <serial>` prints what to add to a debug build, and changes nothing.
- **Scripts:** `http.*` calls trust the CA by themselves.

| Command | Meaning |
| --- | --- |
| `deja net ca init` | Create the CA, or keep the one that is there, and print its path and hashes |
| `deja net ca path` | Print the path of the certificate, `ca.pem` |
| `deja net ca info` | Print its path, its SHA-256 fingerprint and the SHA-256 of its public key for Chromium |
| `deja net ca trust` | See above. Takes `--ios-udid` or `--android-serial` |

They use `.deja/ca` in the current directory, or `--ca-dir <dir>`, and take `--json`. `ca-key.pem` holds the private
key. Whoever has it can read the HTTPS traffic of every device that trusts the CA, so it is readable only by you
(`0600`), is never written to a cassette, report or log, and Déjà refuses it if others can read it. The new
directory has a `.gitignore` for everything in it. A run with `--https` refuses to write a report, trace or
cassette to its files. Do not share a CA between computers. It is valid for 10 years;
to replace it, delete the directory.

Apps with certificate pinning refuse the proxy in any case. HTTP/2 becomes HTTP/1.1, so gRPC does not work.
WebSockets are passed on, but not recorded.

#### Android proxy setting

`--auto-proxy` sets the global setting `http_proxy` of the device to the proxy, and puts the old value back at the
end. Meanwhile, other apps on the device use the proxy too, and their requests can end up in a recording. Apps can
ignore the setting. If Android does not start to use the proxy within 10 seconds, the run fails with exit code `2`
before the app starts, so that nothing reaches a real server by accident. If Déjà is killed, the device stays without a working proxy: the next run with `--auto-proxy`
restores the old value, or run `adb -s <serial> shell settings put global http_proxy :0`.

#### `deja net proxy`

`deja net proxy` runs the proxy without a test, for example for a local app or script. It takes `--record <file>`,
`--replay <file>`, `--fault <rule>`, `--offline`, `--https`, `--ca-dir <dir>` and `--port <port>`, and prints its
address, with `--https` also the CA. It changes nothing on devices. Stop it with
Ctrl-C or `SIGTERM`; it then writes the cassette, which must be inside the current directory. `deja net inspect
<cassette>` lists the requests. Both take `--json`.

### JUnit and summary output for CI hosts

Both are opt-in. Without them, nothing changes. Exit codes are unchanged.

**`--junit <file>`** (or config `junit`) writes a JUnit XML report. Déjà makes it from its own result, after
the run. A run of one goal has one `<testcase>`, and a suite or a run of several goals has one for each. The path
is added to the `artifacts` of the JSON report as `{ "kind": "junit", "sha256": ... }`, relative to the workspace when it is
inside. If a part of the path had to be redacted, the entry has `"unavailable": true`, and `deja serve` does not show the file. [`deja serve`](#dashboard-deja-serve) shows such files.

A host must never read a missing or old file as a pass. **Hosts must treat a missing file as a
failure.** Déjà keeps that rule easy:

1. It deletes any file at that path before the run starts and creates its folder. A symbolic link is refused.
2. A pass has `status="SUCCESS"`. Anything else has `status="ERROR"` and a `<failure message="...">` with the
   outcome, failure category, failing step and errors. That includes runs that never started a flow, such as a goal
   that is not remembered, a stale build, or a usage or config error after the command was parsed.
   In a report on several goals, a goal that ended with an error or was cancelled has
   `<error type="..." message="...">` instead of `<failure>`. A goal cancelled before it started has
   `status="SKIPPED"` and `<skipped message="..."/>`.
3. If one goal ran several times (`--rerun-failed` or `--retries`), its report has one `<testcase>` per attempt,
   `<goal> (attempt 1)`, `<goal> (attempt 2)` and so on. A `flaky` run always has at least one failed case. In a
   report on several flows, the failure text lists the attempts.

Every report has `<property name="source" value="deja-synthesized"/>`. Reports on several goals also have the
properties `mode` (`batch`) and `outcome`. A report on several attempts of one goal also has `outcome`.

Limits that leave no fresh file (a missing or old file still means failure):

- A path from the config field is known only after the config loads. If the config is missing or
  invalid, nothing is deleted or written and an older file stays. Pass `--junit` on the command line
  when the host needs the file replaced on every failure.
- If Déjà is killed (SIGKILL, power loss), the old file is already deleted and no new one is written.

**Redaction.** Déjà redacts the text a person can read in the file: attribute values, text nodes, CDATA and
comments, with entities decoded first (`&amp;`, `&lt;`, `&quot;`, `&apos;`, numeric forms), so an escaped
secret cannot slip through. Redacted text is escaped again, so the XML stays well formed. Element and attribute
names and the `status`, `failures`, `errors`, `tests`, `skipped` and `time` attributes are never changed.
Redaction knows the workspace and home paths, configured secrets and common key shapes only: do not publish the
file as a public CI artifact if flows contain other personal data.

The `status` values are those of Maestro, so a host that treats any `<testcase>` with a status other
than `SUCCESS` as failing works with both.

**`--summary`** prints one line per run, last on stdout (with `--json` it goes to stderr, so stdout
stays one JSON document):

```text
deja-summary v=1 outcome=passed cache=hit fingerprint=3f9a1c20b7de engine=0.6.1 model_calls=0 failure=none goal=checkout
```

Grammar (one physical line, fields in this order, single spaces between them):

```text
line        = "deja-summary v=1 outcome=" outcome " cache=" cache " fingerprint=" fingerprint
              " engine=" engine " model_calls=" calls " failure=" failure [rerun] " goal=" goal
outcome     = 1*( %x61-7A / "-" )              ; a run outcome, or "error" when no result exists
cache       = "hit" / "miss" / "not-checked" / "unknown"
fingerprint = 12LOWHEX / "unknown"             ; first 12 hex characters of the build fingerprint
engine      = 1*DIGIT "." 1*DIGIT "." 1*DIGIT / "unknown"   ; the Déjà version that ran the flows
calls       = 1*DIGIT / "unknown"
failure     = 1*( %x61-7A / "_" )              ; selector, navigation, product_assertion, runner,
                                               ; timeout, app_crash, unknown, unclassified, none, or error
rerun       = " attempts=2 attempt1=" label " attempt2=" label
              [" attempt1_step=" enc] [" attempt1_artifact=" enc]
              [" attempt2_step=" enc] [" attempt2_artifact=" enc]   ; only after a --rerun-failed rerun
label       = 1*32( %x61-7A / "_" )            ; that attempt's failure label, or "none" if it passed
enc         = *( ALPHA / DIGIT / "." / "_" / "~" / "-" / "%" 2HEXDIG )   ; redacted, at most 200 chars
goal        = *( ALPHA / DIGIT / "." / "_" / "~" / "-" / "%" 2HEXDIG )
```

`goal` is always last. It is the redacted, normalized goal as UTF-8, with every byte outside
`[A-Za-z0-9._~-]` percent-encoded. A goal therefore cannot contain a space, `=`, a quote, a newline,
U+0085, U+2028 or any other control or separator character, and cannot add or change a field or a
line. U+0085 is not whitespace when a goal is normalized, so it appears as `%C2%85`, not as `%20`. Text output for
people shows such a goal on one line, with a space instead. All other fields have the fixed charsets above. Parse the whole line with the grammar; the
text after `goal=` is the goal. Example:

```python
import re, urllib.parse
m = re.fullmatch(r"deja-summary v=1 outcome=([a-z-]+) cache=([a-z-]+) fingerprint=([0-9a-f]{12}|unknown) "
                 r"engine=(\d+\.\d+\.\d+|unknown) model_calls=(\d+|unknown) failure=([a-z_]+) goal=([A-Za-z0-9._~%-]*)", line)
outcome, goal = m[1], urllib.parse.unquote(m[7])
```

The `rerun` keys appear only when a rerun happened, so every other line is unchanged. A step or
path is redacted, cut to 200 characters and percent-encoded like `goal`, and a label that is not
`[a-z_]{1,32}` prints as `unclassified`. A flaky run reads
`outcome=flaky ... failure=app_crash attempts=2 attempt1=app_crash attempt2=none ... goal=checkout`.

`v=1` changes only if a field is renamed, removed or its charset changes. New keys may be added
before `goal`, which stays last, so parse by key (or with the whole grammar) and ignore keys you do
not know. `engine` was added this way. It is `unknown` for a run without an engine record, such as
`inspect` of an older report, and it is always strict `x.y.z` or `unknown`, whatever a report holds. When a command
fails with exit 2 or 4 after it was parsed, the line still prints, with `outcome=error`.

### Closure errors

`closure-error` (exit `2`, summary `outcome=closure-error failure=unclassified`) means a flow's files could not
be used safely, so nothing was recorded or written. The flow was not run, unless the result carries an
`execution` (the error came after the run). Causes: a reference that is unsafe or
missing (a variable, an absolute path, a hidden file, a path outside the workspace, a flow in a cycle,
two spellings of one path), a manifest or flow path that is refused, or stored
files that no longer match what the walk recorded (a subflow swapped before a new-build replay runs).
The message names the file. Before DEJA-32 the same problems were thrown out of `run`: exit `2`, and a
summary with `outcome=error`. The exit code is the same; the summary now carries the outcome.
With a manifest, `run` can refuse such files before there is a result. It then prints an error and exits `2`, with
`outcome=error` in the summary, and `deja manifest check` shows the entry as `closure-error` (exit `8`).
A manifest that cannot be parsed still exits `2` with its own message and `outcome=error`. A stored
file of a classic store that changed on disk is still corrupt memory (exit `4`).

Files a flow reads are `runFlow` and `retry` files, `runScript` files, `addMedia` files (a list, or a
`files` list) and the baselines of `assertScreenshot`. Media, which includes baselines, is hashed as bytes (limit
8 MiB; flows and scripts 1 MiB). `takeScreenshot` and `startRecording`
write their paths and are not part of the closure.

Media files are hashed and copied as bytes, up to 8 MiB each and 32 MiB in total per closure; more is a
closure error. The fixture-value scan of a media file matches the raw byte spellings of each value
only. It cannot see text that is compressed or UTF-16, or text drawn in the pixels of an image, so
keep credentials out of media. Fixture values apply in manifest mode, where Déjà writes explore output
into your tree; a classic store has no fixture values to check.

#### Behavior changes (DEJA-32)

- `run` now returns a `closure-error` result where it used to throw `FlowClosureError` (and the
  related closure and manifest errors). A host that caught the error around `run` must read the
  outcome instead. `RunOutcome` has a new member, so an exhaustive `switch` needs a case for it.
- `findFlowReferences` now throws `FlowFileCommandError` (a `FlowReferenceError`) for
  a malformed `addMedia`, and `retry` with a bare value. `retry` takes a mapping, as in Maestro.
- `FlowReference` has a new `command` field, and its `kind` can be `media`.
- `CandidateSnapshot` has an optional `files` list.

### Release gate

`deja gate` answers one question for a host (for example a TestFlight upload step): did every goal on
my list pass on **this exact build**? It only reads. It never runs Maestro, explores, repairs, calls a
model, writes the store or takes the writer lock, so it can run while another `deja` is writing.

```sh
deja gate --goals goals.txt --build build/Dev.app --label "$(git rev-parse HEAD)" --evidence out/gate.json
```

| Option | Meaning |
| --- | --- |
| `--goals <file>` | Required. A plain list (one goal per line, `#` comments), a JSON array of goals, or the walk manifest itself (`deja.walks.json`, whose entries name the goals). A missing file or an empty list is exit 2. |
| `--build <path>` | The build to fingerprint. Default: the config's `buildPath`. The fingerprint is a hash of the build files, so a simulator build and a store archive of one commit differ. |
| `--label <text>` | Recorded in the evidence as given, for example a commit SHA. The gate never checks it. Control characters, line breaks and format characters (bidi controls, zero-width characters) are refused (exit 2), as they are in goals, so the text table cannot be forged or reordered. |
| `--evidence <file>` | Evidence JSON path (default `.deja/gate/evidence.json`). A text table is written beside it (`.txt`). An older file is deleted first, so a stale pass is never read as this run's. Only a previous gate evidence file is ever replaced (`"kind": "deja-gate-evidence"`; the text file only when the JSON beside it is valid evidence and the text is exactly its table). Files are written through a random temporary name created with O_EXCL, so a planted symlink is never followed, and a file that changed between the check and the delete (a different inode, a symlink) is not deleted. What remains: a local user who can write that folder could still swap a file inside the microseconds between the final check and the unlink or rename. Any other existing file, a symlink, the goals file, the manifest, or a path in `.deja/` outside `.deja/gate/` is refused with exit 2 and nothing is deleted. |
| `--store <id>` | Read this store, as for other commands. |
| `--budget-ms <ms>`, `--max-regression-pct <pct>` | Also close the gate if a goal is too slow. See below. |
| `--enforce-budgets` | The same with only the `budgets` and `defaultMaxRegressionPct` of the config. An error (exit `2`) if it has none. |

There is no option to allow a failure or skip a goal. To check fewer goals, edit the goals file.

Per goal, the latest validation on this fingerprint decides:

| Outcome | Meaning |
| --- | --- |
| `passed` | The latest validation on this fingerprint is a pass. |
| `failed` | The latest validation on this fingerprint is a failure. |
| `flaky` | That failure came from a run that passed on a rerun or failed differently (`--rerun-failed`). See below. |
| `not-run` | No validation on this fingerprint, even if older builds passed, or the goal is not in the store. |
| `flow-changed` | Manifest mode: the flow or a file it runs no longer matches the manifest's closure sha, so an earlier pass does not speak for the file on disk. |
| `invalid` | The stored walk or its flow file cannot be read or trusted (checksum mismatch, missing file). The gate could not decide this goal: exit 11, not 10. |

"Latest" is the store's own `lastValidation` for the one walk on this fingerprint: the last one written. Timestamps are recorded but never compared, so equal timestamps and clock skew cannot reorder a pass and a failure. In manifest mode only the walk of the manifest's current closure counts.

The gate exits 0 only when every goal is `passed`. A store that cannot be read, a corrupt walk and a
build that cannot be fingerprinted never pass: exit 11 with `"verdict": "error"` in the evidence.

`flaky`: a flaky run records its first failure as an ordinary failed validation and never records the
rerun pass, so the store alone cannot tell it from `failed`. The gate reads `flaky` from the run
report (outcome `flaky` whose first attempt ended at the failed validation's time, on this
fingerprint). Without that report it reads `failed`. Both close the gate.

With a budget option, the gate also looks at the latest passed run of each goal on this build. It closes (exit `10`) if that run took longer than
`--budget-ms`, or over `--max-regression-pct` percent longer than the p95 of the passed runs in the 30 days before it, on any
build. The [budgets of the config](#time-budgets) apply too, and win for their goals. With fewer than 3 earlier runs, or if the run itself was
not recorded, the gate only warns. A history that cannot be read is exit 11. As in `deja stats`, runs with `-e` or a network option count. Each goal in the evidence
then has `performance`, and the text has a second table. Without these options, the evidence is the same as before.

The evidence JSON (`schemaVersion` 1) holds `verdict` (`passed`, `closed` or `error`), the build
fingerprint, the host's `label`, and per goal: `outcome`, `validatedAt` (the run time), `flowSha256`,
`closureSha256` (manifest mode), `detail` and `reportPath` (the run report that recorded the
validation, when it is still in `.deja/reports`). It goes through the same redaction as run reports.

### Explain a failure: `deja fix`

`deja fix` reads the saved [evidence](#evidence-of-failed-attempts) of a failed attempt and says what to do next. It
needs no device, network or model, and changes nothing.

```sh
deja fix                                             # the latest failure
deja fix .deja/reports/failures/<report name>        # the last failed attempt of that run
deja fix --json
```

The JSON output (`schemaVersion` 1) has these fields:

| Field | Meaning |
| --- | --- |
| `category` | `selector-drift`, `timing-or-animation`, `navigation-regression`, `product-assertion`, `app-crash` or `infra-error` |
| `repairableFlow` | Whether a change of the flow can be the fix. Always `false` for `product-assertion` and `app-crash`. |
| `confidence` | `0` to `1` |
| `goal`, `flowPath`, `failedStepIndex`, `failedCommand`, `errorSummary` | What failed. `failedFlowFile` and `failedLine` say where, if that is known. |
| `candidateReplacements` | Up to three elements on the failure screen that are most like the missing one, with scores |
| `proposedPatch` | A diff, only if it passes the assertion lock below. It has not run yet: `deja heal` does that. |
| `codeSearchHints` | Texts and IDs to search the app's code for |
| `recommendedCommand` | The next command |

Everything is redacted like a report. Exit codes: `0` for a diagnosis, `2` if there is no evidence to read.

### Repair a flow: `deja heal`

`deja heal` repairs a flow that fails because an element or a navigation target was renamed or moved.

```sh
deja heal .maestro/checkout.yaml                     # propose a repair and show the diff
deja heal checkout --apply                           # repair the flow of a remembered goal and write it
deja heal checkout --candidate new-checkout.yaml     # check your own version instead
```

1. It runs the flow once to see how it fails now. A failed assertion, a crash, a timeout or an infrastructure problem
   is refused: a repair of the flow would hide it.
2. It looks for a repair, in this order: your `--candidate`, if you give one, and nothing else; elements on the screen that
   are similar to the missing one; and a [model](#models), if you set one up and the matcher is not sure.
3. It checks the repair against the assertion lock.
4. It runs the repaired flow from a clean state. Only a full pass counts.

**The assertion lock.** `assertionsSha256` of the flow must stay the same. A repair also must not move a step to the
other side of an assertion or of a subflow that has one, make a required step optional, change the flow header, add
`evalScript` or `runScript`, use other files (`runFlow`, `retry`, `runScript`, `addMedia`), or change more than
`--max-changed-steps` steps (default 6). The app ID, `secrets` and owner rules of a normal run apply too. If the flow already
holds a `secrets` value, a repair may keep it but not add another one.

Assertions, and subflows that have one, cut a flow into segments. If a repair leaves fewer steps of one command, such as `tapOn`,
in one segment and more in another, Déjà treats it as a moved step and refuses it, however the step is written. The same goes
for steps that do the same thing, such as `tapOn: Save` and `tapOn: {text: Save}`, so two steps cannot trade places. Editing steps where they are, in any segment, is fine.

**Writing.** Without `--apply`, no flow file changes. With it, Déjà replaces the flow files atomically, saves the diff
in `.deja/patches/`, and records the repair in the store and, for a manifest goal, in `deja.walks.json`. It refuses if a file has changed
since the check, if a path has a symbolic link, or if a path leaves the workspace. It never commits.

- **Screens without an accessibility tree:** with [`--ocr-fallback`](#screens-without-an-accessibility-tree---ocr-fallback), Déjà also looks for the
  missing element in the text of a screenshot. The repair then taps a point. The assertion lock and the clean run on the
  tree stay the same. It cannot be used with `--candidate`.
- **App data:** `deja heal` clears the app's data before each run. It does not do this for an [installed app](#installed-and-system-apps-ios)
  that Déjà did not install: there it only restarts the app.
- **Screenshots** that the flow takes during a heal are thrown away, so they do not replace yours.
- If the assertions of a manifest flow no longer match the manifest, the flow is refused, by goal and by file.
- For a goal without a manifest, `--apply` changes Déjà's own copy of the flow, not the file that you remembered it from.
- For a flow file that is not in the manifest, `--apply` remembers the flow with its path as the goal.
- With `-e`, or without a build, nothing is recorded, and only a plain flow file can be written.
- A repair can change a subflow that other goals use. Run `deja manifest check` afterwards, and
  `deja run <goal> --verify` for each goal that it lists.

Exit codes: `0` healed or no repair needed, `1` not repaired, `2` usage or config error.

**In a suite.** `deja test --heal` does the same for each flow that fails for a reason that can be repaired. A healed flow passes with the
outcome `repaired`, and the reports list it as healed, so the exit code is `0`. Files change only with `--apply-heal`.
A flaky flow is not healed. Healing clears the app's data, also for the flows that run after it on that device.

### Verification receipts: `deja verify`

`deja verify` runs the goals you require on the current build and writes a receipt: which flows, with which
assertions, passed on which build.

```sh
deja verify                                          # every goal in the manifest
deja verify --goals goals.txt --markdown receipt.md  # a list of goals, and a table for a pull request
deja verify --check .deja/receipts/latest.json       # check a receipt; runs nothing
deja verify keygen --out keys/ci                     # a key pair for signed receipts
deja verify --sign-key keys/ci.pem                   # sign the receipt
deja verify --check receipt.json --verify-key ci.pub.pem   # who signed it?
```

| Option | Meaning |
| --- | --- |
| `--goals <file>`, `--all` | The same formats as `deja gate --goals`, or every goal of the manifest (the default) |
| `--out <file>` | The receipt, inside the workspace. Default `.deja/receipts/latest.json`. Only your user can read it (`0600`). An old receipt is deleted first; any other existing file is refused. |
| `--markdown <file>` | Also write a Markdown table |
| `--check <file>` | Check a receipt instead of running goals |
| `--sign-key <file>` | Sign the receipt with this Ed25519 private key. Default: the path in `DEJA_VERIFY_SIGNING_KEY`, if set. |
| `--verify-key <file>` | With `--check`: the receipt must be signed by the key of this public key |
| `--require-signed` | With `--check`: refuse a receipt whose signature is missing or was not verified. Without `--verify-key`, no receipt passes. |

A goal passes only if the flow is exactly the remembered one and passes. A flow that no longer matches the manifest
does not run: review it and use `deja run <goal> --verify` first. A flaky goal does not pass. `--installed-app` is refused, since
there is no build to verify. If the manifest changes during the run, no receipt is written.

The receipt (`schemaVersion` 1) has `appId`, `platform`, `adapter`, `browser` (Web only), `runtime`, `buildFingerprint`, `manifestSha256`, the sorted
`goals` (`goal`, `outcome`, `closureSha256`, `assertionsSha256`, `durationMs`, `attempts`, `healed`, and `goalRedacted: true` if a secret was removed from the goal's text, with `manifestIndex`, its position in the manifest from 0), `allPassed`, `passedCount`, `failedCount`,
`healedCount`, `generatedAt` and `receiptSha256`, the SHA-256 of all other fields.

`--check` fails if the digest is wrong, the receipt is for another app, platform, adapter or browser, a goal did not pass, a goal of `--goals` is missing, or a flow or its assertions
differ from the files or the manifest now. A redacted goal is found by its `manifestIndex`. Without a manifest, it is found by its hashes and the rest of its
text, so check with the same secrets configured; if several remembered goals have the same flow, nobody can tell which ran, and the check fails. It does not look at the build, so compare `buildFingerprint` yourself if you need that.
**The digest is not a signature.** It shows that a receipt was damaged or edited by accident, but anyone can compute a new one. Only trust
an unsigned receipt from a place you trust, such as your own CI job.

**Signed receipts** are optional. `deja verify keygen --out <directory or prefix>` creates an Ed25519 key pair: `keys/ci` gives `keys/ci.pem` (the
private key, `0600`) and `keys/ci.pub.pem`, and a directory gets `deja-verify.pem` and `deja-verify.pub.pem`. Existing keys stay without `--force`.
Keep the private key in the secret store of your CI and out of version control. Give the public key to whoever checks receipts, in a
way they trust.

- A signed receipt has one more field, `signature`: `algorithm` (`ed25519`), `publicKeyFingerprint` (the SHA-256 of the public key) and the
  signature of `receiptSha256`, and so of all other fields. Without a key, a receipt has the same fields as before.
- Déjà refuses a private key that your group or others can access (use `0600`) before any goal runs, and never prints the key.
- It also refuses a private key `<name>.pem` that does not match a `<name>.pub.pem` next to it. That can happen when `keygen --force` is killed
  between the two files; run it again.
- The Markdown says `Signed: yes (ed25519, key <fingerprint>)` or `Signed: no (integrity digest only)`.
- `--check` without `--verify-key` says that a signature is there but was not verified. Anyone can sign with a key of their own.
- A signature proves that somebody with the private key signed this receipt. It does not prove that the machine that ran the goals was
  honest, and an old signed receipt stays valid, so compare `buildFingerprint` and `generatedAt` too.
- Déjà `0.5.0` and older cannot check signed receipts. `deja_verify` over MCP writes unsigned ones.

Exit codes: `0` every goal passed, or the receipt is valid; `10` a goal failed, or the receipt is not valid; `2` usage or config error.

### MCP server

`deja mcp [--config <file>] [--device <id>] [--store <id>]` (DEJA-9) is a stdio MCP server, so a coding agent in a
worktree can run the loop: edit the app, build, call `deja_run`, read a structured result.
Stdout carries the protocol and nothing else; warnings go to stderr. It exits when the host closes stdin.

The device, app ID, workspace and store come from the host's config and flags. No tool can name
another workspace or device, or write to another store. Only `deja_gate` can read other stores. Tool names use underscores because the Claude API rejects dots.

| Tool | Input (strict: an unknown field is an error) | Result |
| --- | --- | --- |
| `deja_list` | none | `{ manifest?, walks: [{ goal, goalKey, appId, platform, adapter?, buildFingerprint, flowPath, lastValidation: { passed, at }, origin }] }` |
| `deja_run` | `goal` | The schema-1 `RunResult` plus `report` (the saved report's paths). Replay only. |
| `deja_inspect` | `report?` (under `.deja/reports/`, default `latest.json`) or `goal?` | `{ reportPath, report }` with a saved, redacted `RunResult`, or `{ store, walk, validationRuns }` for a goal |
| `deja_remember` | `goal`, `flow` (workspace-relative `.yaml` or `.yml`) | The `RunResult`. Saved only on a full pass. |
| `deja_graph` | `action?` (`summary`, `json`, `mermaid`, `path` or `frontier`), `from?` and `to` for `path`, `screen?` for `frontier` | The [UI graph](#ui-graph-deja-graph) of the configured app. `summary` is the cheapest way for an agent to learn how to move around the app. `frontier` lists the elements no run has used yet. No device, no model. |
| `deja_heal` | `goal` or `flow` (workspace-relative), `candidateYaml?`, `apply?`, `maxChangedSteps?` | The heal report with the diff, plus `goal`, `flowPath` and `applied`. The rules of [`deja heal`](#repair-a-flow-deja-heal) apply; it needs a build. |
| `deja_fix` | `failure?` (inside `.deja/reports/failures/`) | `{ packet, markdown }`, see [`deja fix`](#explain-a-failure-deja-fix) |
| `deja_verify` | `goals?` (an array; default: every goal of the manifest) | `{ receipt, markdown, receiptPath, failures }`, see [`deja verify`](#verification-receipts-deja-verify) |
| `deja_test` | `path` (a flow or suite directory), `tags?`, `excludeTags?`, `env?` (an object), `shards?`, `rerunFailed?`, `audit?` (array of `a11y`, `layout`, `perf`), `trace?` | `{ passed, outcome, exitCode, counts, flows: [{ flow, outcome, passed, durationMs, failureClass?, failedStep?, errors, audit?, reportPath?, tracePath? }] }`, see [`deja test`](#run-a-maestro-suite-deja-test). The server drives one device, so `shards` above 1 is refused. |
| `deja_shots` | `flows` (an array of flows and suite directories), `themes?` (`light`, `dark`), `baseline?` (directory), `threshold?` (percent, default 0) | `{ passed, flowsPassed, matchesBaseline?, contactSheet, counts, runs, shots: [{ flow, name, theme, status, diffPct?, path, diffPath? }] }`. `status` is `captured` without a baseline, or else `matched`, `changed`, `size-differs`, `new` or `unreadable-baseline`. With a baseline it judges like `--fail-on-diff`: every status but `matched` fails, also `new`. Files go to `.deja/shots/`. |
| `deja_stats` | `goal?`, `days?`, `limit?`, `budgetMs?`, `budgetRegressionPct?` | The JSON of `deja stats`: `goals` with pass and flake rates, `medianDurationMs` and `p95DurationMs`, `topFailingSteps`, and `budget` if one was given. No device. |
| `deja_gate` | `goals?` (default: every goal of the manifest) or `requiredTags?`, `stores?` (default: the server's store), `runtime?` | `{ passed, verdict, counts, missingGoals, failingGoals, goals }`. Decides like `deja gate`, but writes no evidence file and leaves an existing one alone. Every tag must be on a goal's flow. No device. |
| `deja_net` | `action` (`list` or `inspect`), `cassette` for `inspect`, `directory?` for `list`, `limit?` | `list`: the cassettes in the workspace with hosts and statuses. `inspect`: for each request `method`, `host`, `path`, `queryParameters` and header names, `status`, `responseBytes`, `durationMs`. Never bodies, header values or query values, and known secrets are hidden, also those in `env` of `deja.config.json`. It starts no proxy. |
| `deja_explore` | `goal`, `maxSteps?`, `maxDepth?`, `deterministic?` | `{ passed, stopReason, yaml, steps, modelCalls, ... }`, see [Explore](#explore-deja-explore). Advertised only with `"mcp": { "explore": true }`; otherwise a call returns `EXPLORE_DISABLED`. It writes no flow file and saves no walk: save `yaml` in the workspace and call `deja_remember`. |

What the server will not do, whatever a tool call says:

- `deja_run` never explores and never repairs. A goal with no saved walk returns `exploration-rejected`
  with `cacheMissReason: "not-found"` and `modelCalls: 0`. A stale selector is reported, not patched.
  `staleBuild` from the config still applies (iOS), because it replays an already verified flow.
- `deja_test` and `deja_shots` check every selected flow and the suite's hooks first, with the variables of `env`, by the rules for all MCP
  flows: the configured app only, files in the workspace and outside `.deja/`, no links, no device-wide commands. Only what was checked
  can run: a flow that changed since then is not run, and if a change is found, the answer is `FLOW_CHANGED` instead of a result. The values of secret-like names in `env` are redacted.
- After a change of `deja.config.json`, `deja_test`, `deja_shots`, `deja_stats` and `deja_gate` answer `CONFIG_CHANGED`: restart the server.
- A cancelled `deja_test` or `deja_shots` answers when it has let go of the device. `deja_stats`, `deja_gate` and `deja_net` do not wait for the device.
- No tool takes `acceptAssertionChange`. A `flaky` outcome and `attempts` appear in a
  `deja_run` result only if the result carries them; they are results, never `isError`. `deja_remember` keeps the CLI rule: a failing
  candidate is never saved, and a flow whose assertions changed returns `assertions-changed`. Accepting
  that change stays a person's decision on the CLI (`deja remember --accept-assertion-change`).
- `deja_remember` resolves `flow` with `realpath`. It refuses an absolute path, a path outside the
  workspace (a symlink that leaves it included), anything under `.deja/` (also through a symlink),
  a file whose name or symlink target is not `.yaml` or `.yml`, a file with more than one hard link, and a
  flow whose config document (the first YAML document, parsed with `yaml`) does not have a plain-string `appId`
  equal to the configured app ID (a web flow: a `url` on the configured origin). It fails closed: a flow that
  does not parse, repeats a key, or has no such header is refused. Only the header is checked: per-command
  app IDs such as `launchApp: {appId}` are not (DEJA-41). The canonical path is what is verified and saved. In manifest mode the store then applies the same rules as
  `deja remember`.
- Responses use the CLI's report redaction (workspace and home paths, fixture credentials, secret-like
  keys), plus the values of key-like environment variables and the shapes of common secrets. An environment variable is key-like when
  its name (split on `_`, `-`, `.` and camelCase, with trailing digits dropped) contains PASSWORD, PASSWD, SECRET, TOKEN,
  APIKEY, CREDENTIAL, PRIVATEKEY or ACCESSKEY anywhere (`PGPASSWORD`, `APITOKEN`, `TOKEN2`), or has a whole part KEY, PASS, PWD,
  AUTH, SESSION, COOKIE, PAT, JWT, SK or PRIVATE, or a part that is API, SECRET, ACCESS, PRIVATE, DB, SSH, AUTH, SIGNING, ENCRYPTION,
  MASTER or PG followed by KEY or PASS (`DBPASS`, `SSHKEY`, `PGPASS`). `KEYBOARD`, `MONKEY`, `KEYS_DIR`, `AUTHOR`, `SESSIONNAME`, `PASSAGE` and
  `COMPASS` do not match, and the shell's own `PWD` and `OLDPWD` are left out. A key-like variable always redacts its value:
  from 4 characters for password-type names (`PASSWORD`, `PASSWD`, `PASS`, `PWD`), from 8 for the others. So an ordinary word in one
  (a `KEY` set to `dvorak-layout`) is hidden too; hiding too much is the safe side. A secret in a variable whose name has none of these words is
  caught only if its value has one of the shapes below. Value shapes
  redacted anywhere: `sk-`, `sk_`, `pk-`, `pk_`, `rk-`, `rk_` keys, `ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_` and `github_pat_` tokens, `AKIA` and
  `ASIA` AWS key IDs, `xoxa-`, `xoxb-`, `xoxe-`, `xoxp-`, `xoxr-` and `xoxs-` Slack tokens, `Bearer` tokens of 20 or more characters, and the password
  in any `scheme://user:password@host` URL (only the password part, which runs to the last `@` before the path; the user may be empty).
  Every pattern is bounded and linear: a 1 MB hostile string goes through the redactor in well under 100 ms (tested). Artifact paths are relative to the workspace.
- `deja_exec_batch` runs `evalScript` and `${...}` but without HTTP, and refuses `runScript`. Its result has the
  `console.log` lines in `scriptLogs`. Scripts of workspace flows may use HTTP. In every MCP flow, `openBrowser`
  follows the rules of `openLink` (Web only, on the configured origin), airplane mode commands are refused, and
  clipboard commands use only the text that the flow copied itself, never the device's clipboard.
- One writer per store: a second `deja_run`, `deja_remember` or `deja_explore` while one is running is
  refused at once with `error.code` `STORE_LOCKED`. `deja_list`, `deja_inspect` and `deja_graph` never take the lock.
  Run one `deja mcp --device <id> --store <id>` per device; `--store` alone does not change the device.
- The server never edits app source, commits or opens a PR.

**Cancellation.** Send `notifications/cancelled` with `requestId`, or `$/cancelRequest` with `id`. Déjà reads both
while a tool runs. The call stops, also in the middle of a flow, and is answered with the JSON-RPC error `-32800`
("Request cancelled"). A call that waits for another one is cancelled the same way. The device and the store lock are
then free for the next call. Steps that already ran are not undone in the app. Closing stdin cancels every call and ends the server, and calls that were running get no answer.

Errors that stop a tool (a locked store, a bad path, bad configuration) come back with `isError: true` and
`{ "error": { "code", "message" } }`. A failing replay is not an error: it is a result with its failure
label and failing step. A bad argument is a JSON-RPC invalid-params error.

Claude Code, in the project's `.mcp.json`:

```json
{
  "mcpServers": {
    "deja": {
      "command": "/path/to/deja",
      "args": ["mcp", "--config", "/path/to/project/deja.config.json"]
    }
  }
}
```

Codex, in `~/.codex/config.toml`:

```toml
[mcp_servers.deja]
command = "/path/to/deja"
args = ["mcp", "--config", "/path/to/project/deja.config.json"]
```

The agent then sees `mcp__deja__deja_run` and its siblings. The server starts in the client's working
directory, so give an absolute `--config` path unless the client starts in the project.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Successful `run`/`test`/`explore`/`remember`, `list`, `inspect` of a passing report, or help |
| `1` | Product/unknown/runner failure, or errors with `--audit-strict` (including a Maestro executable-launch failure), rejected candidate, rejected/failed bounded repair, or `deja doctor` not ready |
| `2` | Usage, configuration, engine (not installed, checksum mismatch, untested version), report-inspection, or direct I/O error; also no command, or a `test` suite with no matching flow. Also `closure-error` (below) |
| `3` | `explore` found no flow that passes on its own, or `run` has no remembered walk for the goal |
| `4` | Invalid/corrupt local memory; quarantine it and recover through verified cold exploration |
| `7` | Flaky (`--rerun-failed`): the replay failed, then passed or failed differently on a rerun of the same YAML. Not a pass; the first failure is recorded |
| `6` | Manifest mode: `flow-changed`, `not-validated`, `needs-migration` or `assertions-changed`. Nothing was replayed or written. Run with `--verify`, or review the change and run `remember` |
| `8` | `manifest check`: at least one entry is `flow-changed`, `assertions-changed`, `identity-mismatch`, `missing-file` or `closure-error`. A manifest that is malformed, of an unknown version or missing exits `2` |
| `10` | `gate`: the gate is closed. At least one goal is `failed`, `flaky`, `not-run` or `flow-changed`, or over a time budget you asked for. `verify`: a goal did not pass, or the receipt is not valid. `stats`: a goal is over `--budget-ms`, `--budget-regression-pct` or a budget of `--regressions` |
| `11` | `gate`: it could not decide. The store, a stored walk or flow, or the build could not be read or trusted (`invalid`), or the evidence file could not be written |
| `5` | The store is locked by another run (`STORE_LOCKED`), two runs collided taking over a stale lock (`STORE_LOCK_CONTENTION`), or the filesystem cannot hold the lock (`STORE_LOCK_UNAVAILABLE`). Use a different `--store <id>` per device; for contention, run again |

### One store per device

A store has one writer. To run several devices at once, start one `deja` per device with its own
store id, for example a simulator UDID:

```sh
deja run checkout --device "$UDID1" --store "$UDID1" &   # .deja/memory/stores/<UDID1>/
deja run checkout --device "$UDID2" --store "$UDID2" &
```

Ids are 1 to 128 of `[A-Za-z0-9._-]`, starting with a letter or digit. Flow files stay shared in
`.deja/flows` (content-addressed, written atomically). Without `--store` the original single store
is used. `list` and `inspect` work while a run holds the lock. Two runs on one store: the second
exits `5` before it runs anything. The lock is released on exit, SIGINT and SIGTERM; after SIGKILL
or a crash the next run takes over once the holder is provably gone. Details and limits:
[ARCHITECTURE.md](ARCHITECTURE.md#one-writer-per-store-one-store-per-device-deja-4).

### Artifacts and clean-state recovery

All runtime state is generated beneath the configured workspace's ignored `.deja/`:

```text
.deja/
  flows/<goal>/<platform>-<flow-sha256>.yaml  # content-addressed verified flows
  memory/walks.sqlite                         # walks, validations, run statistics and the UI graph
  memory/walks.sqlite.lock                    # writer lock, present while a run can write
  memory/stores/<id>/walks.sqlite             # the same, for `--store <id>`
  manifest.lock                               # lock for writes to `deja.walks.json`
  patches/                                    # diffs of repairs that `deja heal --apply` wrote
  reports/<command>-<timestamp>-<pid>.json    # immutable per-run result
  reports/latest.json                         # atomically replaced latest result
  receipts/latest.json                        # receipt of the last `deja verify`
  reports/failures/<report name>/             # screenshot, hierarchy, trace and crash report per failed attempt
  reports/traces/<report name>/               # trace.html, trace.json and a PNG per step, with --trace
  shots/                                      # screenshots and contact sheet of `deja shots`
```

`.deja/` is local state, not release evidence. Preserve it for diagnosis or move the whole
directory aside as shown in the quick start; do not edit a checksum-invalid flow into a hit. If
metadata is malformed or unsafe, the CLI exits `4` before it runs a flow. Move the whole
directory away, then run `deja remember` or `deja run --verify` again. Never delete curated files under
`spikes/*/evidence/` as part of cleanup. Only reviewed, secret-free reports, logs, flows, and diffs
belong in committed evidence.

## Models

Two things can use a model, and both also work without one: exploration (`deja explore`, `deja_explore`) and repair
(`deja heal`, `deja test --heal`, `deja_heal`). `remember`, `run`, `gate`, `fix` and `verify` never call a model, and
replay never needs a provider key.

Déjà is not tied to a model or provider. Bring your own key for any API that speaks the OpenAI chat
completions protocol, and set it in the environment, never in `deja.config.json`:

| Variable | Meaning |
| --- | --- |
| `DEJA_MODEL_BASE_URL` | What comes before `/chat/completions`, such as `https://api.example.com/v1`. Must be `https`, except on this machine |
| `DEJA_MODEL_NAME` | The model to ask |
| `DEJA_MODEL_API_KEY` | Sent as a bearer token. Not needed for most local models |

Without these variables, no request leaves your machine.

**Explore.** With `--deterministic`, no model is asked. Otherwise, each step sends
the goal, the redacted texts and elements of the current screen, the last steps, the graph summary and the names
of your variables to that endpoint. It never sends screenshots, source code or the values of variables. Texts that
redaction does not know, such as names in your test data, are sent as they are.

**Repair.** The model is asked only when the built-in matcher is not sure which element replaces the missing one. The
request has the missing selector and the redacted IDs, texts and types of the elements on the screen. It never has
flows, app code, paths or screenshots. The model can only pick one of these elements, and the repair must still pass the
assertion lock and a run from a clean state.

For the design, see [Exploration, AI testing and optimization](design/PATH_MEMORY_AND_EXPLORATION.md).

The retired TypeScript prototype explored through OpenClaw with Kimi K3.1 Pro on Cerebras, set by
`openClawModel` and `openClawBaseUrl`. That was the hackathon setup, not a requirement. The Rust CLI
ignores those two keys and rejects an `openClaw` section. Every measured exploration result so far
comes from that prototype, for example the cold-run samples in `spikes/001-android-deja/evidence/` and
the [recorded runs](https://github.com/deja-run/deja/tree/v0.3.0/demo/live-evidence) in the `v0.3.0` tag.

## Safety rules

- **Secrets:** use only deterministic fixture values. Raw prompts, model responses, screen content,
  YAML-bearing subprocess output, screenshots, and state artifacts remain ignored. CLI text/JSON
  redacts configured values, credential-like fields, and workspace/home absolute paths, but redaction
  is not permission to commit raw runtime state.
- **Bounded writes:** `deja heal --apply` changes only flow files inside the workspace, never through a symbolic link,
  and only if they still have the contents that were verified. If a write fails, the files get their old contents back.
  Déjà never changes your app's source.
- **No auto-commit:** a repair is shown as a diff and saved in `.deja/patches/`. Déjà never commits or opens a pull
  request.
- **Product regression rule:** a failed product assertion can be a real bug in the app. Déjà never weakens or rewrites an
  assertion to make a flow pass, and `deja heal` refuses failed assertions and crashes.

See [Architecture](ARCHITECTURE.md) for the crates, walk identity, storage, locks and failure classification.

## Tech stack

- Rust 1.89+ (edition 2024), one standalone binary with no JVM, Node, Bun or Maestro install
- A native `maestro/v1` interpreter (`deja-flow`)
- iOS Simulator driver with an embedded Swift XCTest runner and a Chromium driver over the Chrome
  DevTools Protocol. The Android driver works over `adb` with an embedded UiAutomator agent
  (preview)
- SQLite through `rusqlite` (bundled), `rustls` only
- A local stdio MCP server (`deja mcp`)
- No fixed model or provider (see [Models](#models))

The retired TypeScript prototype used Bun, OpenClaw, Kimi K3.1 Pro on Cerebras and Maestro 2.12.

Déjà was formerly called WalkCache.

## Development

```sh
scripts/changelog-assemble.sh --check
cargo fmt --all -- --check
cargo clippy --locked --offline --workspace --all-targets --all-features -- -D warnings
cargo test --locked --offline --workspace --all-features
cargo run --locked --offline --bin deja-repo-check -- --require-clean --check-chart
```

[`CI checks`](CI.md) additionally documents the GitHub Actions Rust workflow, its exact
clean-checkout commands and artifact scans, and why real device runs remain separately
evidenced local integration gates. CI makes no device, model, or iOS simulator claim.

#### Warm worktrees and cross-review

[`scripts/wt-pool.sh`](../scripts/wt-pool.sh) lends out sibling worktrees (`pool-1` to `pool-4`, in `deja-wt/`
next to the primary checkout or in `DEJA_WT_POOL_DIR`). Each slot keeps its `target/`, so builds stay incremental:

```sh
cd "$(scripts/wt-pool.sh acquire my-branch)"   # new branch from a fetched origin/main (or --base <ref>)
scripts/wt-pool.sh status
scripts/wt-pool.sh release pool-1              # refuses unsaved work without --force; keeps target/
scripts/wt-pool.sh prune                       # frees stale leases; --all also deletes free slots
```

`acquire` skips slots with unsaved work and worktrees that the script did not make. A lease is stale when its owner
process is gone, it is older than 24 hours (`DEJA_WT_STALE_HOURS`), and the worktree is clean. `prune --all` keeps a slot
with another git repository in it or with ignored files outside of `target/`, such as `.env.local`, and `release --force`
refuses to drop work if there is another repository outside of `target/`. The owner is the
calling shell. If that shell ends before the task, as it does for most agents, pass `--owner-pid <PID>` or set
`DEJA_WT_OWNER_PID` to a process that lives as long as the task.

[`scripts/cross-review.sh`](../scripts/cross-review.sh) runs `codex review` on the pushed head of a pull request in
a detached checkout, and replaces local paths in the result. It refuses to post if a secret pattern, a URL with a password or a home path is left, or if
the head of the pull request is no longer the reviewed commit:

```sh
scripts/cross-review.sh --pr 123                                  # review only; prints where the file is
scripts/cross-review.sh --pr 123 --post --receipt-dir . --fallback-claude
scripts/cross-review.sh --pr 123 --commit <sha>                   # only the changes of one commit, not with --base
```

`--receipt-dir` needs `--post`, and records the reviewed SHA in `build/cross-review-pr-<N>.sha` once the review is
posted. With `--commit`, that commit has to be the head of the pull request, not a merge, and either its only
commit or the next one after the SHA in the existing receipt. Otherwise, use `--base`. `--fallback-claude` uses `claude-worker`
only if Codex is unavailable. Codex runs without `RUSTC_WRAPPER`, because `sccache` fails in its read-only sandbox.

#### Changelog fragments

Pull requests add a file to [`CHANGELOG.d/`](../CHANGELOG.d/README.md) instead of editing `CHANGELOG.md`, so that parallel
ones do not conflict. [`scripts/changelog-assemble.sh`](../scripts/changelog-assemble.sh) checks and merges them:

```sh
scripts/changelog-assemble.sh --check          # validates the fragments; CI runs this too
scripts/changelog-assemble.sh --preview        # prints the merged changelog
scripts/changelog-assemble.sh --apply          # for a release: updates CHANGELOG.md and deletes the fragments
```

After you change one of these three scripts, run it with `--self-test`.

The legacy TypeScript/Bun packages and optional read-only Vite viewer were retired in `DEJA-75`.

## Repository guide and evidence workflow

- [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) — crates, storage, and how the parts work together.
- [`docs/REMOTE_DRIVER.md`](REMOTE_DRIVER.md) — the HTTP protocol for devices on other machines.
- [`docs/PERFORMANCE.md`](PERFORMANCE.md) — latency baselines and native Rust optimization roadmap.
- [`docs/AGENT_GUIDE.md`](AGENT_GUIDE.md) — embedded agent guide printed by `deja guide`.
- [`docs/design/ROUTE_GRAPH.md`](design/ROUTE_GRAPH.md) — diagnostic-only bounded Android route graphs, exact
  WALK-020 evidence provenance, conservative screen matching, and acceptance limits.
- [`docs/design/SUBFLOW_COMPOSITION.md`](design/SUBFLOW_COMPOSITION.md) — WALK-018 typed verified login reuse,
  clean-state composed/exact replay, byte-preservation evidence, and narrow composition limits.
- [`spikes/001-android-deja/`](../spikes/001-android-deja/README.md) — preserved Android fixture/evidence.
- [`spikes/002-web-deja/`](../spikes/002-web-deja/README.md) — bounded Chromium fixture/evidence.
- [`spikes/003-ios-deja/`](../spikes/003-ios-deja/README.md) — bounded native iOS simulator fixture/evidence.
- [`docs/design/PROJECT_PLAN.md`](design/PROJECT_PLAN.md) — historical hackathon scope and plan; current verified behavior is defined by ticket evidence, not aspirations.

The backlog lives in the Linear team DEJA (open work moved there from the old repo-local `WALK-`
tickets, which stay in git history). An issue is done only when all acceptance criteria link
reproducible commands and secret-free evidence in this repo. Record exact commands and measured
values, use `unknown` when instrumentation is unavailable, and preserve prior evidence. Closing an
issue does not authorize social posts, external submission, or other publication.

Licensed under [Apache-2.0](../LICENSE).

