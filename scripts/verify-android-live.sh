#!/usr/bin/env bash
# Runs `deja` against a live Android emulator or device, without a JDK or Maestro at run time.
#
#   scripts/verify-android-live.sh [--serial <serial>] [--apk <dev.deja.checkout apk>]
#
# Uses the only connected emulator without --serial. It installs the fixture app in spikes/001-android-deja and
# clears its data, so use a dedicated emulator. The script does not start or stop emulators. Give
# a new one a few minutes after its first start: until then it can be too slow for the time limits.
#
# First, with the normal environment: builds `deja`, the E2E tests, and the fixture app (with javac and the
# Android build tools), unless --apk is given. Then, with an environment that holds only adb, the Rust toolchain
# and /usr/bin:/bin:
#   1. `deja doctor`, `remember` and a warm `run` with zero model calls of the flow in spikes/001-android-deja.
#   2. The live tests: cargo test -p deja-cli --test android_cli_e2e -- --ignored
# In that second part, `java`, `javac`, `keytool` and `maestro` are traps: calling one fails the run.
set -euo pipefail

ROOT="$(CDPATH="" cd -- "$(dirname "$0")/.." && pwd)"
SPIKE="$ROOT/spikes/001-android-deja"
APP_ID=dev.deja.checkout
SERIAL=""
APK=""

usage() { echo "usage: scripts/verify-android-live.sh [--serial <serial>] [--apk <dev.deja.checkout apk>]" >&2; exit 2; }
fail() { echo "verify-android-live: FAIL: $*" >&2; exit 1; }
step() { printf '== %s\n' "$*"; }

while [[ $# -gt 0 ]]; do
  [[ $# -ge 2 ]] || usage
  case "$1" in
    --serial) SERIAL="$2" ;;
    --apk) APK="$2" ;;
    *) usage ;;
  esac
  shift 2
done

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
ADB="${DEJA_ADB:-}"
[[ -n "$ADB" ]] || ADB="$(command -v adb || true)"
[[ -n "$ADB" ]] || ADB="$SDK/platform-tools/adb"
[[ -x "$ADB" ]] || fail "adb not found: set ANDROID_HOME or DEJA_ADB"

if [[ -z "$SERIAL" ]]; then
  SERIAL="$("$ADB" devices | awk '/^emulator-[0-9]+\tdevice$/ { print $1 }')"
  [[ "$SERIAL" != *$'\n'* ]] || fail "several emulators are connected, choose one with --serial"
  [[ -n "$SERIAL" ]] || fail "no emulator is connected"
fi
# Before anything is run on the device: the tests turn on airplane mode, which ends such a connection, and then
# nothing can turn it off again. The same rule as `is_wireless_or_tcp_serial` in deja-driver-android.
case "$SERIAL" in
  *:* | *._adb-tls-connect._tcp | *._adb-tls-connect._tcp.* | *._adb._tcp | *._adb._tcp.*)
    fail "$SERIAL is connected over the network, and the tests turn on airplane mode. Use USB or a local emulator" ;;
esac
[[ "$("$ADB" -s "$SERIAL" get-state 2>/dev/null)" == device ]] || fail "$SERIAL is not ready"
# A fresh emulator shows its lock screen, which `deja` refuses. This only opens one without a PIN, and only when
# the emulator has finished starting.
if [[ "$SERIAL" == emulator-* ]]; then
  for _ in $(seq 30); do
    "$ADB" -s "$SERIAL" shell "input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard"
    sleep 2
    [[ "$("$ADB" -s "$SERIAL" shell dumpsys window)" == *isKeyguardShowing=true* ]] || break
  done
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/deja-android-live.XXXXXX")"
WORK="$(CDPATH="" cd -- "$WORK" && pwd -P)"
trap 'rm -rf "$WORK"' EXIT

# Without Gradle, which would download itself, its Android plugin and another platform.
build_fixture() {
  local tools jar src="$SPIKE/app/src/main"
  tools="$(find "$SDK/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
  jar="$(find "$SDK/platforms" -mindepth 2 -maxdepth 2 -name android.jar | sort -V | tail -n 1)"
  mkdir -p "$WORK/fixture/gen" "$WORK/fixture/classes"
  cd "$WORK/fixture"
  sed "s/<manifest /<manifest package=\"$APP_ID\" /" "$src/AndroidManifest.xml" >AndroidManifest.xml
  "$tools/aapt2" compile --dir "$src/res" -o res.zip
  "$tools/aapt2" link -o app.apk -I "$jar" --manifest AndroidManifest.xml --java gen \
    --min-sdk-version 26 --target-sdk-version 34 --version-code 1 --version-name 0.1.0 res.zip
  "${JAVA_HOME:+$JAVA_HOME/bin/}javac" --release 11 -encoding UTF-8 -classpath "$jar" -d classes \
    $(find gen "$src/java" -name '*.java')
  "$tools/d8" --min-api 26 --lib "$jar" --output . $(find classes -name '*.class')
  zip -q app.apk classes.dex
  "$tools/zipalign" -f 4 app.apk "$WORK/fixture.apk"
  "${JAVA_HOME:+$JAVA_HOME/bin/}keytool" -genkeypair -keystore ks -storepass android -alias a -keyalg RSA \
    -keysize 2048 -validity 10000 -dname CN=Fixture
  "$tools/apksigner" sign --ks ks --ks-pass pass:android "$WORK/fixture.apk"
}

cd "$ROOT"
step "build deja and the live tests"
cargo build --locked -p deja-cli --bin deja
cargo test --locked -p deja-cli --test android_cli_e2e --no-run
if [[ -n "$APK" ]]; then
  [[ -f "$APK" ]] || fail "$APK does not exist"
  cp "$APK" "$WORK/fixture.apk"
else
  step "build the fixture app"
  # Not in an `if` or `||`, where bash would ignore `set -e` inside.
  (build_fixture) >"$WORK/fixture.log" 2>&1 &
  wait $! || { cat "$WORK/fixture.log" >&2; fail "the fixture app does not build"; }
fi

mkdir "$WORK/bin" "$WORK/home"
for tool in java javac keytool maestro; do
  printf '#!/bin/sh\necho "%s $*" >>"%s/forbidden"\nexit 97\n' "$tool" "$WORK" >"$WORK/bin/$tool"
  chmod +x "$WORK/bin/$tool"
done
RUST_BIN="$(rustc --print sysroot)/bin"
# HOME stays, because the emulator console token is there. DEJA_HOME is new, so the embedded APK is unpacked.
clean() {
  env -i PATH="$WORK/bin:$RUST_BIN:/usr/bin:/bin" HOME="$HOME" TMPDIR="$WORK" DEJA_HOME="$WORK/home" DEJA_ADB="$ADB" \
    ${CARGO_HOME:+CARGO_HOME="$CARGO_HOME"} ${CARGO_TARGET_DIR:+CARGO_TARGET_DIR="$CARGO_TARGET_DIR"} \
    DEJA_ANDROID_TEST_SERIAL="$SERIAL" DEJA_ANDROID_TEST_APK="$WORK/fixture.apk" \
    DEJA_ANDROID_TEST_APP_ID="$APP_ID" "$@"
}
DEJA="${CARGO_TARGET_DIR:-$ROOT/target}/debug/deja"

step "spikes/001-android-deja on $SERIAL"
mkdir "$WORK/ws"
cp -R "$SPIKE/flows" "$WORK/ws/flows"
cat >"$WORK/ws/deja.config.json" <<JSON
{
  "workspaceRoot": ".",
  "platform": "android",
  "appId": "$APP_ID",
  "adapter": "maestro-android/v1",
  "buildPath": "$WORK/fixture.apk",
  "device": "$SERIAL",
  "manifest": "deja.walks.json",
  "flowsDir": "flows"
}
JSON
deja() { (cd "$WORK/ws" && clean "$DEJA" "$@" --no-daemon); }
deja doctor
deja remember checkout --flow flows/checkout.yaml --store live
deja run checkout --store live --json >"$WORK/run.json" || { cat "$WORK/run.json" >&2; fail "the warm run failed"; }
for expected in '"outcome": *"passed"' '"cacheStatus": *"hit"' '"modelCalls": *0'; do
  grep -Eq "$expected" "$WORK/run.json" || { cat "$WORK/run.json" >&2; fail "the warm run has no $expected"; }
done
echo "ok: warm run passed from memory with 0 model calls"

step "live tests"
clean "$RUST_BIN/cargo" test --locked --offline -p deja-cli --test android_cli_e2e -- --ignored --nocapture

[[ ! -e "$WORK/forbidden" ]] || { cat "$WORK/forbidden" >&2; fail "a JDK or Maestro was used at run time"; }
echo "verify-android-live: passed on $SERIAL without a JDK or Maestro at run time"
