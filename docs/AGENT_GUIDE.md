# Déjà Agent Guide

Déjà is a native Rust test runner and verified flow memory for `maestro/v1` YAML. It runs flows on iOS Simulators, Chromium and Android (preview), saves the ones that pass in a committed manifest (`deja.walks.json`), and replays them with **zero model calls**. It needs no Maestro, JVM or Node.

## Agent-First Workflow

1. **`deja init`**: set up the project once. It finds the app and its Maestro flows.
2. **`deja test <flow or directory>`**: run flows after each change and rebuild.
3. **`deja fix`**: if a flow failed, find out whether the flow or the app is wrong. Fix the app if an assertion failed.
4. **`deja heal <flow or goal>`**: if an element was renamed or moved on purpose, review the repair, then add `--apply`.
5. **`deja verify`**: run the goals in `deja.walks.json` on the final build and write a receipt. Add goals with `deja remember`.
6. **`deja graph show`** and **`deja trace inspect <trace-dir>`**: learn the app's screens, or see what a run with `--trace` did, without a device.

Add `--json` to read the result in a program. `deja --help` lists every command by group.

## Working Method

1. **Inspect before asking.** Run `deja doctor --json` first. Report what is ready and name only the exact missing prerequisite. Do not retry in a loop on a step a person has to do.
2. **Verify before trusting.** Save a flow with `deja remember`, which keeps it only after a full pass. Never edit the checksums in `deja.walks.json` by hand.
3. **Replay after each code edit.** Rebuild the app, then run `deja run <goal>`. Pin the device per call (`--device` or `DEJA_DEVICE`) so that parallel agents never share one.
4. **Gate releases.** Run `deja manifest check` before device suites. `deja gate` must exit `0` on the current build.
5. **Respect product assertions.** A failing assertion may be a real bug. Never weaken or remove one to get a green run.
6. **Explain, then repair.** After a failure run `deja fix`. Use `deja heal` only for renamed or moved elements, and review its diff.

## Commands

```sh
# Set up a project
deja init --dry-run --json                       # what would be written; no flags needed
deja init [--from-maestro <dir>] [--platform ios|android|web] [--app-id <id>]
deja init --ci --update-gitignore                # also a GitHub Actions workflow and .gitignore entry

# Check the environment
deja doctor [--json]                             # Xcode, simulators, runner cache, Chromium; changes nothing
deja runner warmup                               # build the iOS runner ahead of time
deja daemon status                               # warm driver daemon (also: start, stop)

# Run Maestro flows as they are
deja test .maestro                               # a suite directory or one flow file
deja test .maestro --include-tags core -e USER=qa@example.com
deja test .maestro --devices <udid1,udid2> --shards 2 --rerun-failed
deja test .maestro --shard 1/2 --junit out/junit.xml
deja test .maestro --smart-retry --order failed-first             # retry only flows that passed before
deja test .maestro --quarantine quarantine.txt                    # known flaky flows do not fail the suite
deja test .maestro/login.yaml --data users.csv   # once per row; or `data:` / `matrix:` in the flow header
deja test .maestro --watch                       # run affected flows again after each edit, until Ctrl-C
deja test sms.yaml --installed-app --app-id com.apple.MobileSMS   # iOS app already on the simulator
deja test .maestro --audit all                   # also check accessibility, layout and slow steps

# Control the app's HTTP traffic
deja test .maestro --record-net net/shop.json    # save it to a cassette
deja test .maestro --replay-net net/shop.json    # answer from the cassette, with no server
deja test .maestro --net-fault 'POST:/api/checkout=503' --net-fault 'GET:/api/*=delay:400'
deja test .maestro --offline                     # every request through the proxy fails
deja net inspect net/shop.json                   # what a cassette holds, without the bodies
deja net proxy --replay net/shop.json --port 8080   # the same proxy on its own

# Remember, replay and gate
deja remember <goal> --flow <path.yaml>          # run a reviewed flow, save it only on a full pass
deja run <goal> [--device <id>]                  # replay a remembered goal
deja run <goal> --verify                         # re-verify after the flow file changed
deja run --all [--devices <d1,d2>]               # replay every goal in the manifest
deja run --all --changed-from origin/main        # only goals affected by changes since a git ref
deja manifest check                              # do flows still match deja.walks.json? (no device)
deja gate --goals deja.walks.json                # did every goal pass on this exact build?
deja gate --goals deja.walks.json --max-regression-pct 25        # and did none get slower?

# Explain, repair and prove
deja fix                                         # explain the last failure: fix the flow or the app?
deja heal <flow.yaml|goal>                       # propose a repair of a renamed element, as a diff
deja heal <flow.yaml|goal> --apply               # also write it
deja test .maestro --heal                        # repaired flows pass as `repaired`; files stay as they are
deja verify                                      # run every goal in the manifest, write a receipt
deja verify --check .deja/receipts/latest.json   # is this receipt intact and still true? (no device)
deja verify --check <file> --verify-key <pub.pem> # was it also signed with this key? (sign: --sign-key)

# Learn the app and write new flows
deja graph show                                  # known screens and the actions between them (no device)
deja graph path launch "<screen or element>"     # fewest known actions to get there
deja graph diff --from-build <fp> --to-build <fp> # screens and actions that changed between builds
deja explore "<goal>" --out <new.yaml>           # find a way to a goal and write it as a verified flow

# Look at results
deja list                                        # remembered flows
deja inspect .deja/reports/latest.json           # a saved report, or a goal's history
deja stats [--goal <name>] [--days <n>]          # pass and flake rates, durations, worst steps
deja stats --regressions                         # exit 10 if a goal got slower, with the budgets of the config
deja stats --budget-ms 60000 --budget-regression-pct 25          # exit 10 if a goal got too slow
deja shots .maestro --themes light,dark --status-bar-clean       # screenshots and a contact sheet (themes: iOS, Android, web)
deja run <goal> --trace                          # record every step (also: deja test --trace)
deja trace inspect <trace-dir> --json            # failing step, slowest steps, artifact counts
deja trace build <failure-dir|report.json>       # one offline HTML viewer from a saved run
deja report .deja/reports --out report.html       # one offline HTML page about the last run (also: deja test --html-report)
deja serve [--open]                              # web dashboard of all of this, on 127.0.0.1:7788; runs until Ctrl-C

# Clean up
deja checkpoints list                            # saved app states of --checkpoints
deja checkpoints prune [--all]                   # remove old ones, or all

# Integrate
deja mcp --config deja.config.json               # MCP server on stdio
deja guide                                       # print this guide
```

Commands that work with an app read `deja.config.json` in the current directory, or the file given with `--config`. Add `--json` for machine-readable output. `deja <command> --help` lists every option.

`deja init` never overwrites a file without `--force`. Do not pass `--force` when `deja.walks.json` exists: it replaces reviewed entries. In the JSON report, read `flows[].issue` for flows Déjà cannot run, and `nextSteps` for what is left. The flows it lists in `deja.walks.json` have not passed yet: run `deja run --all --verify`.

`--shards <n>` needs at least `n` different `--devices`. Déjà never picks a simulator for you. A run boots the simulator you selected if it is shut down.

On Web, all traffic of the browser goes through the network proxy, so `--offline` also blocks the page itself: break only its API with `--net-fault` instead. On iOS and Android, the app has to use the address in `DEJA_NET_PROXY` itself; on Android, `--auto-proxy` sets it for the whole device. Add `--https` to record HTTPS or break it by path. Chromium then works at once, but mobile apps have to trust the local CA first: see `deja net ca trust`. A `502` with the header `X-Deja-Net: cassette-miss` means that the request is not in the cassette: record again. Runs with a network flag never count for `deja gate`.

## When a Run Fails

1. Run `deja fix` (or call `deja_fix`). It names the category, the failing step and the next command.
2. If you need more, open the evidence in `.deja/reports/failures/<report name>/`: screenshot, UI hierarchy, step trace and any `.ips` crash report. `deja_run`, `deja_remember` and `deja_verify` save only the hierarchy and the step trace. To see the steps before the failure too, run it again with `--trace` and read `deja trace inspect <trace-dir> --json`. The path is in the output.
3. `product-assertion` and `app-crash`: fix the app. `deja heal` refuses these. Search the code for the hints that `deja fix` gives.
4. `selector-drift` or `navigation-regression`: check that the change in the app is intended. Then run `deja heal <flow-or-goal>`, review the diff, and run it again with `--apply`. You can write the repair yourself and pass it with `--candidate <file.yaml>`; it has to follow the same rules.
5. If the assertions themselves changed, stop. A person reviews that and runs `deja remember <goal> --flow <file> --accept-assertion-change`.

| Exit code | Meaning |
| --- | --- |
| `0` | Passed |
| `1` | A flow failed, `--audit-strict` found errors, the goal is not in the manifest, or `deja doctor` is not ready |
| `2` | Usage or configuration error |
| `3` | No remembered flow for this goal, in a project without a manifest: use `deja remember`. `deja explore`: it found no flow that passes |
| `4` | Local memory is invalid or corrupt |
| `5` | Another run holds the store lock |
| `6` | The flow, its assertions or its validation do not match the manifest |
| `7` | Flaky: it failed, then passed or failed differently on a rerun |
| `8` | `deja manifest check` found a mismatch |
| `10` | `deja gate`: a required goal has not passed on this build. `deja verify`: a goal failed, or the receipt is not valid. `deja stats`: a goal is over its time budget |
| `11` | `deja gate`: it could not decide, so treat it as closed |

## MCP Tools

`deja mcp` serves `deja_list`, `deja_run`, `deja_inspect`, `deja_remember`, `deja_exec_batch`, `deja_graph`, `deja_heal`, `deja_fix`, `deja_verify`, `deja_test`, `deja_shots`, `deja_stats`, `deja_gate` and `deja_net`, and `deja_explore` when the config sets `"mcp": { "explore": true }`. The app, device and store come from the config and flags; no tool can change them.

- **Call `deja_graph` before you look around the app.** Its default `summary` costs about 400 tokens. `action: "path"` with `to` gives the taps to a screen, and `action: "frontier"` lists elements no run has used yet. It fills up on its own with every run.
- `deja_test` runs a flow or a suite (`path`, with `tags`, `excludeTags` and `env`) and remembers nothing. Read `counts` first, then `failureClass` and `failedStep` of the flows that failed. Set `trace: true` if you need the steps before a failure.
- `deja_shots` takes screenshots of `flows` and compares them with a `baseline` directory. Look at the `shots` with the status `changed`. Screenshots are not redacted.
- `deja_stats` shows which goals are slow or flaky, and `deja_gate` which required goals are missing or failing on this build (`missingGoals`, `failingGoals`). Neither needs a device. Only `deja gate` on the command line writes evidence for a release.
- `deja_net` with `action: "list"` finds recorded cassettes, and `action: "inspect"` shows their requests without bodies or header values. To record or replay, use `deja test --record-net` or `--replay-net`.
- If a tool answers `CONFIG_CHANGED`, ask for a restart of the MCP server: it keeps the `deja.config.json` it started with.
- `deja_explore` returns a verified flow as `yaml` and saves nothing. Read it, write it to a file in the workspace, then call `deja_remember`.

To run several servers in parallel, give each one its own device **and** its own store. `--store` alone does not change the device:

```sh
deja mcp --device <udid1> --store <udid1>
deja mcp --device <udid2> --store <udid2>
```

Or give each server its own `--config` with a different `device`, and still pass a different `--store`. `DEJA_DEVICE` overrides `device` in every config file, so unset it first, or pass an explicit `--device <id>` to each server. Otherwise all servers use the same device.

## Platforms and Limits

- **iOS Simulator:** available. Needs macOS and Xcode. No physical devices.
- **Web (Chromium):** available, for loopback URLs only.
- **Android:** preview, for emulators and devices over `adb`. Set `device` to the exact `adb devices` serial. Airplane mode needs Android 11 or later. Locations need an emulator, or Android 12 or later.
- **Repair:** `deja heal` looks for a renamed or moved element. It never changes an assertion, and it clears the app's data before each run.
- **Exploration:** `deja explore` works without a model. Set `DEJA_MODEL_BASE_URL`, `DEJA_MODEL_NAME` and `DEJA_MODEL_API_KEY` to let a model pick the steps. It taps real buttons, so use a test account.

## Privacy Rules

- Never commit `.deja/`. It is local state.
- Read a network cassette before you commit it. Known secrets and credential headers are removed, but other private data in a response body is not.
- Failure and trace screenshots (also inside `trace.html`) and `deja shots` output are not redacted. Check them before you share them.
- `deja serve` shows those screenshots too. Keep it on loopback. On any other address it needs `DEJA_SERVE_TOKEN`, and HTTP does not encrypt.
- Never put local home paths (`/Users/...`) or credentials in committed flows, configs or reports.
- Keep flows as plain `maestro/v1` YAML in the app repository, next to `deja.walks.json`.
