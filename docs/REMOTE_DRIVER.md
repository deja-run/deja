# Remote driver protocol

Déjà can drive a device on another machine. The CLI keeps the interpreter, the memory and the gate. The other machine runs a
_runner_: an HTTP server that owns the device and follows the protocol on this page, `deja-remote-driver/v1`. Déjà has
the client side, in [`deja-driver-remote`](../crates/deja-driver-remote/src/lib.rs). It does not come with a runner.

## Configuration

```json
{
  "platform": "ios",
  "appId": "com.example.shop",
  "remote": {
    "url": "https://runner.example.com",
    "bearerTokenEnv": "DEJA_REMOTE_TOKEN",
    "timeoutMs": 30000
  }
}
```

| Field | Meaning |
| --- | --- |
| `url` | Base URL of the runner. A path is kept, so `https://host/devices/7` asks `https://host/devices/7/health`. No user name, password, query or fragment. |
| `bearerTokenEnv` | Name of the environment variable with the token. Without this field, no token is sent. A token in the config itself is refused. |
| `timeoutMs` | Limit of one request, including its answer. Default `30000`. Waits, swipes and long presses get their own time on top. |
| `allowInsecureHttp` | `true` allows `http://` to another machine. Default `false`: then only `127.0.0.1`, `localhost` and `[::1]` may use it. |

`platform` stays `ios`, `android` or `web`. The runner must report the same one.

What is different with `remote`:

- Déjà does not look for simulators, `adb` or a browser, installs no build, and does not use its daemon. `deja doctor` checks the
  runner instead.
- **The app must already be on the device.** `buildPath` is still the build that a walk belongs to, so `run` and `remember`
  need it and `test` does not. Déjà cannot see which build the runner has. Keeping the two the same is up to you.
- `device` is optional and only a name in reports. One runner is one session, so several devices or shards are refused.
  `deja run --devices <name>` keeps its results in a store of that name, as for local devices.
- Web flows may only open `127.0.0.1`, `localhost` and `[::1]`, seen from the runner, as without `remote`. With
  `allowRemoteUrl: true` or `--allow-remote-url`, they may open every `http` and `https` site. Déjà checks this before it asks the runner.
- Reports and `deja gate` show the runtime as `remote-ios`, `remote-android` or `remote-web`. For Web, `deja gate` needs runs
  with the configured window size in their runtime, so it does not count remote ones.
- The network flags (`--record-net`, `--replay-net`, `--net-fault`) are refused, and checkpoints are off.

## Rules for every request

- Déjà sends `Authorization: Bearer <token>` with each request. It uses no proxy and follows no redirect, so the token only
  reaches the configured server.
- Bodies are JSON with camelCase names. Both sides ignore fields that they do not know.
- Déjà never sends a request twice. After a timeout, an action may still have run.
- If the client closes the connection, the runner should stop what it is doing for that request.
- Déjà refuses JSON answers over 16 MiB and screenshots over 32 MiB.
- Flows can type passwords, so the runner receives these. It should not log bodies.
- On iOS, `launchApp` also sends every variable of the flow in `env`, as launch variables for the app. On Android and Web, an
  app cannot receive them, so `env` is always empty.

## Handshake

`GET /health`, at the start of every flow and in `deja doctor`:

```json
{ "ok": true, "protocolVersion": "deja-remote-driver/v1", "platform": "ios" }
```

`/health` is stateless. It must not open a session, reserve the device or change a run that is going on. It checks the token
like every other request. `deja doctor` only sends this one request, so it is safe while a test uses the same runner.

`GET /capabilities`, once per session. The runner may reserve the device here. `sessionId` is optional:

```json
{
  "protocolVersion": "deja-remote-driver/v1",
  "platform": "ios",
  "capabilities": ["accessibility_tree", "clear_state", "compound_act", "server_side_wait"],
  "sessionId": "7f3a"
}
```

Any other `protocolVersion` is refused. Unknown capabilities are ignored. These have a meaning in v1:

| Capability | What the runner can do |
| --- | --- |
| `accessibility_tree` | `GET /hierarchy`. Needed by almost every flow |
| `compound_act` | `returnHierarchy` and `postActionDelayMs` in `POST /act` |
| `server_side_wait` | `POST /waitForSelector`. Otherwise Déjà polls `/hierarchy` |
| `hierarchy_hash_short_circuit` | Answer `unchanged` for a `knownHash` |
| `css_selectors` | The `css` parameter of `/hierarchy` |
| `clear_state`, `clear_keychain` | The actions, and the options of `launchApp` |
| `system_back` | `back` |
| `hold_scroll` | `holdDurationMs` of `swipe` |
| `app_crash_reports` | `checkAppCrash` |
| `disable_animations`, `pixel_ocr_fallback` | Only information |

A flow that needs a missing capability fails before Déjà sends the request. Clipboard, location, orientation, airplane mode,
color scheme and checkpoints have no request in v1, so Déjà treats them as missing even if a runner lists them.

## `GET /hierarchy`

Parameters: `appId`, `includeSystemUi` (`true` or `false`), `knownHash` (optional), and `css` (repeated, optional).
Déjà always sends the first two.

```json
{
  "appId": "com.example.shop",
  "state": "running_foreground",
  "viewport": { "width": 390, "height": 844 },
  "truncated": false,
  "hierarchyHash": "0123456789abcdef",
  "unchanged": false,
  "nodes": [
    {
      "index": 2, "parentIndex": 0, "depth": 1, "source": "app",
      "elementType": "Button", "identifier": "login", "label": "Log in", "title": "",
      "value": null, "placeholderValue": null,
      "enabled": true, "checked": false, "selected": false, "hasFocus": false,
      "hittable": true, "isOnScreen": true,
      "frame": { "x": 20, "y": 200, "width": 200, "height": 40 }
    }
  ]
}
```

- `nodes` is always needed, also if it is empty, except with `"unchanged": true`. Without it, the answer is an error. The
  same is true for `/waitForSelector`. In `/act`, a bad hierarchy only counts as a `hierarchyError`, because the action has run.
- `frame` and taps use the same units.
- `truncated: true` means that elements are missing. Such a screen never proves that something is gone.
- `hierarchyHash` is optional. If its value equals `knownHash`, the answer can be `"unchanged": true` without `nodes`.
  `unchanged` without a `knownHash` in the request is an error.
- With `css`, elements that match have the selectors in `cssMatches`. Those that are only listed for that reason have
  `"cssOnly": true`.

## `GET /screenshot`

Parameter: `appId`. The answer is the PNG as `image/png`, or `{ "pngBase64": "..." }` as `application/json`.

## `POST /act`

```json
{
  "appId": "com.example.shop",
  "action": { "type": "tap", "x": 120, "y": 220 },
  "postActionDelayMs": 100,
  "returnHierarchy": true,
  "includeSystemUi": false,
  "knownHash": "0123456789abcdef"
}
```

Only `action` is always there. `appId` is missing for `clearKeychain`, `addMedia` and `shutdown`, and can be for `openLink`.

| `type` | Other fields |
| --- | --- |
| `tap`, `doubleTap` | `x`, `y` |
| `longPress` | `x`, `y`, `durationMs?` |
| `swipe` | `start: { x, y }`, `end: { x, y }`, `durationMs`, `holdDurationMs?` |
| `inputText` | `text` |
| `eraseText` | `count` |
| `pressKey` | `key`, `modifiers`, `count` |
| `hideKeyboard`, `back` | none |
| `launchApp` | `options: { clearState, clearKeychain, stopApp, permissions?, arguments, env }` |
| `stopApp`, `killApp`, `clearState`, `clearKeychain` | none |
| `openLink` | `url`, `autoVerify?`, `browser?` |
| `addMedia` | `files: [{ name, contentBase64 }]`, up to 32 MiB together. `name` has no directory |
| `checkAppCrash` | `sinceEpochMs`, `clientEpochMs` |
| `shutdown` | none. The session ends, and the runner can free the device |

The answer:

```json
{ "ok": true, "elapsedMs": 85, "hierarchy": { "nodes": [] }, "hierarchyError": null }
```

- `ok: false` means that the action did not work. This is an error for every action, also for `shutdown`.
- If the action worked but the screen could not be read, the answer is `ok: true` with a `hierarchyError`. Déjà then does not
  repeat the action.
- `checkAppCrash` answers with `"crash": { "source": "crash-report", "reportFile?", "process?", "detail?" }`, or without
  `crash` if there was none. Both times are from the clock of the client. If the clock of the runner is different, use
  `clientEpochMs - sinceEpochMs` as the age.

## `POST /waitForSelector`

```json
{
  "appId": "com.example.shop",
  "selector": { "text": "Log in", "optional": false },
  "notVisible": false,
  "requireHittable": false,
  "waitStable": false,
  "stablePolls": 2,
  "failFastOnSettlePolls": 3,
  "failFastMinWaitMs": 5000,
  "timeoutMs": 5000,
  "includeSystemUi": false
}
```

Déjà only sends selectors with a plain `text`, an `id`, or both, never a pattern. It matches all others itself.

- `notVisible: true` waits until the element is gone.
- `waitStable: true` also waits for `stablePolls` equal screens in a row.
- `failFastOnSettlePolls` (optional) lets a wait for a missing element end early, after that many equal screens in a row and not
  before `failFastMinWaitMs`.
- `timeoutMs: 0` looks once.

```json
{ "matched": true, "elapsedMs": 240, "polls": 3, "settledEarly": false, "node": null, "hierarchy": { "nodes": [] } }
```

`matched` says whether the condition held. Running out of time is `"matched": false`, not an error. `hierarchy` is the last screen
and always needed. `node` is the element. Without it, Déjà looks for the element in `hierarchy`.

## Errors

Every status other than 2xx has this body:

```json
{ "code": "unsupported_capability", "message": "no hardware back button", "capability": "system_back" }
```

| `code` | Meaning for the flow |
| --- | --- |
| `unsupported_capability` | The step is not supported. `capability` names what is missing |
| `invalid_argument` | The flow asked for something invalid |
| `timeout` | The device took too long |
| `app_crashed` | The app crashed |
| `transport` | The runner lost its device. Déjà can read the screen again, but repeats no action |
| `internal`, and all others | The runner failed |

Déjà removes the token from every message before it shows or saves it.

## Watching a run

[`ObservationSink`](../crates/deja-driver-remote/src/driver.rs) is a hook for programs that use the crate. It gets each screen,
action and screenshot as it arrives. What it gets is not redacted.
