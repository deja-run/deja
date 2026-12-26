#!/usr/bin/env bash
# Runs the live iOS E2E and parity tests on a simulator of their own.
#
#   scripts/verify-ios-live.sh [test name filter]
#
# Creates a simulator, and deletes it at the end. No other simulator is touched. Set
# DEJA_IOS_TEST_UDID to use a booted simulator that you made for this; it is kept, but the tests
# change its apps and settings. DEJA_IOS_DEVICE_TYPE chooses the model (default: iPhone 17).
# The tests are built first, and then run with a PATH that has no Maestro, Java, Bun, Node or
# Playwright. Needs macOS and Xcode. Exits non-zero on the first problem.
set -euo pipefail

ROOT="$(CDPATH="" cd -- "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# shellcheck source=scripts/clean-path.sh
source scripts/clean-path.sh

[[ "$(uname -s)" == Darwin ]] || { echo "verify-ios-live: needs macOS" >&2; exit 1; }

BIN="$(mktemp -d "${TMPDIR:-/tmp}/deja-ios-live.XXXXXX")"
CREATED=""
cleanup() {
  rm -rf "$BIN"
  if [[ -n "$CREATED" ]]; then
    xcrun simctl shutdown "$CREATED" >/dev/null 2>&1 || true
    xcrun simctl delete "$CREATED" || true
  fi
}
trap cleanup EXIT
CLEAN_PATH="$(clean_path "$BIN")"

cargo test --locked --offline -p deja-cli --test ios_cli_e2e --no-run
if [[ -z "${DEJA_IOS_TEST_UDID:-}" ]]; then
  # Without a runtime, simctl takes the newest one that fits.
  CREATED="$(xcrun simctl create "deja-live-$$" "${DEJA_IOS_DEVICE_TYPE:-iPhone 17}")"
  export DEJA_IOS_TEST_UDID="$CREATED"
  xcrun simctl bootstatus "$CREATED" -b
fi
env -u JAVA_HOME PATH="$CLEAN_PATH" cargo test --locked --offline -p deja-cli --test ios_cli_e2e -- \
  --ignored --nocapture --test-threads=1 "$@"
echo "verify-ios-live: passed without Maestro, Java, Bun, Node or Playwright on the PATH"
