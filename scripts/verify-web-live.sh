#!/usr/bin/env bash
# Runs the live Web E2E and parity tests against headless Chromium or Google Chrome.
#
#   scripts/verify-web-live.sh [test name filter]
#
# Needs a browser at a standard path, or DEJA_CHROME. The tests are built first, and then run with a
# PATH that has no Maestro, Java, Bun, Node or Playwright. Exits non-zero on the first problem.
set -euo pipefail

ROOT="$(CDPATH="" cd -- "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# shellcheck source=scripts/clean-path.sh
source scripts/clean-path.sh

BIN="$(mktemp -d "${TMPDIR:-/tmp}/deja-web-live.XXXXXX")"
trap 'rm -rf "$BIN"' EXIT
CLEAN_PATH="$(clean_path "$BIN")"

cargo test --locked --offline -p deja-cli --test web_cli_e2e --no-run
# One test at a time, so that several browsers do not slow each other down.
env -u JAVA_HOME PATH="$CLEAN_PATH" cargo test --locked --offline -p deja-cli --test web_cli_e2e -- \
  --ignored --nocapture --test-threads=1 "$@"
echo "verify-web-live: passed without Maestro, Java, Bun, Node or Playwright on the PATH"
