# Déjà parity fixture

The same [flows](flows) run on every platform that has the app. The Web page in [`web`](web) and the SwiftUI app in
[`ios`](ios) have the same ids, texts and behavior. The apps hold no secrets and use no network except the page's own server.

| Flow | Covers |
| --- | --- |
| [`parity.yaml`](flows/parity.yaml) | `scrollUntilVisible`, `swipe`, `longPressOn`, `doubleTapOn`, `eraseText`, `pressKey`, `assertNotVisible`, `extendedWaitUntil`, `runFlow` (file, inline, `env`, `when`), `repeat` (`times`, `while`), `retry`, `evalScript`, `runScript`, `assertTrue`, `copyTextFrom`, `pasteText`, `setClipboard` and all `inputRandom*` commands |
| [`order.yaml`](flows/order.yaml) | One product assertion, whose answer the test can change |
| [`link.yaml`](flows/link.yaml) | `openLink` |

[`parity.rs`](../../crates/deja-cli/tests/support/parity.rs) replaces the app ID and the link in the flows, and then runs
the loop through the real binary: `remember`, a warm `run`, `--rerun-failed`, `gate`, `manifest check`, and `mcp` with
`deja_list`, `deja_run`, `deja_inspect` and `$/cancelRequest`. It ends with what has to fail: a wrong product, a changed flow, a
flow cycle (`closure-error`) and a new build.

```sh
scripts/verify-web-live.sh live_web_parity_suite
scripts/verify-ios-live.sh live_ios_parity_suite
```

Android is not covered yet: it needs an app with the same ids.

On iOS, the test approves the link scheme on its simulator. Otherwise iOS asks "Open in Parity?", and flows cannot see
that prompt while the app is in front.
