#!/usr/bin/env bash
# Checks that the Android agent APK embedded in `deja` was built from the sources in this repository.
#
#   scripts/verify-android-apk.sh [--build-tools <version-or-dir>] [--platform <version-or-dir>]
#
# 1. The checked-in APK has the SHA-256 pinned in crates/deja-driver-android/src/embed.rs.
# 2. `apksigner` accepts its signature.
# 3. The sources build in a temporary directory.
# 4. Every file in that APK, apart from the signature, has the same bytes as in the checked-in APK.
#
# The SHA-256 of the rebuilt APK is always different, so it is not compared: build-apk.sh signs with a new
# throwaway key each time, and the private key of the checked-in APK is not kept. Everything else is
# reproducible with the same tools, which are the defaults below. Others can produce different bytes.
#
# Needs JDK 21 (JAVA_HOME or PATH), the Android SDK (ANDROID_HOME) and `unzip`.
set -euo pipefail

ROOT="$(CDPATH="" cd -- "$(dirname "$0")/.." && pwd)"
AGENT="$ROOT/drivers/android/deja-android-agent"
APK="$AGENT/prebuilt/deja-android-agent.apk"
EMBED="$ROOT/crates/deja-driver-android/src/embed.rs"
BUILD_TOOLS=36.1.0
PLATFORM=android-37.0

fail() { echo "verify-android-apk: FAIL: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-tools) BUILD_TOOLS="${2:?--build-tools needs a value}"; shift 2 ;;
    --platform) PLATFORM="${2:?--platform needs a value}"; shift 2 ;;
    *) echo "usage: scripts/verify-android-apk.sh [--build-tools <version-or-dir>] [--platform <version-or-dir>]" >&2; exit 2 ;;
  esac
done

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

pinned="$(sed -n '/PREBUILT_AGENT_APK_SHA256: &str/,/;/s/.*"\([0-9a-f]\{64\}\)".*/\1/p' "$EMBED")"
[[ -n "$pinned" ]] || fail "no pinned SHA-256 found in embed.rs"
actual="$(sha256 "$APK")"
[[ "$actual" == "$pinned" ]] || fail "the checked-in APK has SHA-256 $actual, but embed.rs pins $pinned"
echo "ok: the checked-in APK matches the pinned SHA-256 $pinned"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
[[ -d "$SDK" ]] || fail "set ANDROID_HOME to the Android SDK"
tools="$BUILD_TOOLS"
[[ -d "$tools" ]] || tools="$SDK/build-tools/$BUILD_TOOLS"
[[ -x "$tools/apksigner" ]] || fail "build tools $BUILD_TOOLS are not installed"
"$tools/apksigner" verify "$APK" || fail "the signature of the checked-in APK is not valid"
echo "ok: the signature of the checked-in APK is valid"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/deja-verify-apk.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
"$AGENT/build-apk.sh" --sdk-root "$SDK" --build-tools "$BUILD_TOOLS" --platform "$PLATFORM" \
  --out "$WORK/rebuilt.apk" >"$WORK/build.log" 2>&1 || { cat "$WORK/build.log" >&2; fail "the sources do not build"; }
echo "ok: the sources build"

# Without the signature files. `META-INF` can hold other files too, and those count.
entries() { unzip -Z1 "$1" | grep -vE '^META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))$' | LC_ALL=C sort; }
entries "$APK" >"$WORK/checked-in.txt"
entries "$WORK/rebuilt.apk" >"$WORK/rebuilt.txt"
diff "$WORK/checked-in.txt" "$WORK/rebuilt.txt" || fail "the APKs do not hold the same files"
grep -qx classes.dex "$WORK/checked-in.txt" || fail "the checked-in APK holds no classes.dex"
while IFS= read -r name; do
  unzip -p "$APK" "$name" >"$WORK/a"
  unzip -p "$WORK/rebuilt.apk" "$name" >"$WORK/b"
  cmp -s "$WORK/a" "$WORK/b" ||
    fail "$name differs from the rebuilt one: the sources changed, or the tools are not JDK 21, build tools 36.1.0 and android-37.0"
  echo "ok: $name $(sha256 "$WORK/a")"
done <"$WORK/checked-in.txt"
echo "verify-android-apk: the embedded APK was built from these sources"
