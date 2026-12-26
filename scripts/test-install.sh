#!/bin/sh
# Offline self-test for scripts/install.sh, scripts/release-notes.sh and
# scripts/render-homebrew-formula.sh.
#
#   scripts/test-install.sh
#
# `curl`, `uname` and `sysctl` are replaced by stubs on PATH: `curl` serves a local fixture tree
# and refuses anything but the expected HTTPS release URLs. `cargo test` runs this script too.
set -eu

root="$(CDPATH="" cd -- "$(dirname -- "$0")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/deja-test-install.XXXXXX")"
trap 'rm -rf "$work"' EXIT
stubs="$work/stubs"
site="$work/site"
home="$work/home"
tmp="$work/tmp"
mkdir -p "$stubs" "$site/latest/download" "$home" "$tmp"

die() {
  echo "test-install: FAIL: $*" >&2
  if [ -f "$work/out" ]; then cat "$work/out" >&2; fi
  exit 1
}

sha() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum <"$1"; else shasum -a 256 <"$1"; fi |
    awk '{ print $1 }'
}

cat >"$stubs/curl" <<'STUB'
#!/bin/sh
output="" proto="" url=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output) output="$2"; shift ;;
    --proto) proto="$2"; shift ;;
    --retry | --connect-timeout) shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
[ "$proto" = "=https" ] || { echo "stub curl: HTTPS is not enforced" >&2; exit 2; }
prefix="https://github.com/deja-run/deja/releases/"
case "$url" in "$prefix"*) ;; *) echo "stub curl: unexpected URL $url" >&2; exit 2 ;; esac
echo "$url" >>"$STUB_LOG"
file="$STUB_SITE/${url#"$prefix"}"
[ -f "$file" ] || { echo "stub curl: 404 $url" >&2; exit 22; }
cp "$file" "$output"
STUB
cat >"$stubs/uname" <<'STUB'
#!/bin/sh
case "$1" in -s) echo "$STUB_OS" ;; -m) echo "$STUB_ARCH" ;; esac
STUB
cat >"$stubs/sysctl" <<'STUB'
#!/bin/sh
echo "${STUB_TRANSLATED:-0}"
STUB
chmod +x "$stubs/curl" "$stubs/uname" "$stubs/sysctl"

# release <version>: publish fixture binaries that print their own name.
release() {
  dir="$site/download/v$1"
  mkdir -p "$dir"
  : >"$dir/SHA256SUMS"
  for platform in darwin-arm64 darwin-x64 linux-x64 linux-arm64; do
    printf '#!/bin/sh\necho "deja %s %s"\n' "$1" "$platform" >"$dir/deja-$1-$platform"
    echo "$(sha "$dir/deja-$1-$platform")  deja-$1-$platform" >>"$dir/SHA256SUMS"
  done
}
release 1.2.3
release 1.3.0-rc.1
cp "$site/download/v1.2.3/SHA256SUMS" "$site/latest/download/SHA256SUMS"

# install <os> <arch> [VAR=value...]: run the installer from stdin, as users do. Returns its status.
install() {
  os="$1" arch="$2"
  shift 2
  : >"$work/log"
  status=0
  env -i PATH="$stubs:/usr/bin:/bin" HOME="$home" TMPDIR="$tmp" STUB_LOG="$work/log" \
    STUB_SITE="$site" STUB_OS="$os" STUB_ARCH="$arch" "$@" \
    sh <"$root/scripts/install.sh" >"$work/out" 2>&1 || status=$?
  [ -z "$(ls -A "$tmp")" ] || die "left files in TMPDIR"
  return "$status"
}
said() { grep -qF -- "$1" "$work/out" || die "output does not contain: $1"; }
refuses() {
  message="$1"
  shift
  if install "$@"; then die "expected a failure: $message"; fi
  said "$message"
}
reports() { [ "$("$1")" = "$2" ] || die "$1 is not '$2'"; }

default="$home/.local/bin/deja"

# The latest release, in the default directory, from its versioned URL.
install Darwin arm64 || die "default install"
reports "$default" "deja 1.2.3 darwin-arm64"
said "Add it to your PATH"
grep -q '/releases/download/v1.2.3/deja-1.2.3-darwin-arm64$' "$work/log" || die "binary URL is not pinned"

# A version override replaces the binary, with or without the leading v.
install Linux x86_64 DEJA_VERSION=1.3.0-rc.1 || die "version override"
reports "$default" "deja 1.3.0-rc.1 linux-x64"
if grep -q /latest/ "$work/log"; then die "a pinned version asked for the latest release"; fi
install Darwin x86_64 STUB_TRANSLATED=1 DEJA_VERSION=v1.2.3 || die "Rosetta"
reports "$default" "deja 1.2.3 darwin-arm64"

# Every supported system gets its own binary.
for system in \
  "Darwin arm64 darwin-arm64" \
  "Darwin x86_64 darwin-x64" \
  "Linux x86_64 linux-x64" \
  "Linux amd64 linux-x64" \
  "Linux aarch64 linux-arm64" \
  "Linux arm64 linux-arm64"; do
  # shellcheck disable=SC2086 # split into system, machine and platform
  set -- $system
  install "$1" "$2" || die "install on $1 $2"
  reports "$default" "deja 1.2.3 $3"
done
install Darwin arm64 || die "restore the first binary"

# A directory override, with a space, already on PATH.
custom="$work/custom dir/bin"
install Linux x86_64 DEJA_INSTALL_DIR="$custom" PATH="$stubs:/usr/bin:/bin:$custom" || die "directory override"
reports "$custom/deja" "deja 1.2.3 linux-x64"
if grep -q "Add it to your PATH" "$work/out"; then die "PATH hint for a directory on PATH"; fi

# Every failure keeps the installed binary and leaves nothing else behind.
refuses "no binary for Linux riscv64" Linux riscv64
refuses "no binary for Linux armv7l" Linux armv7l
refuses "no binary for MINGW64_NT-10.0 x86_64" MINGW64_NT-10.0 x86_64
refuses "must look like 0.3.0" Linux x86_64 DEJA_VERSION=../../evil
refuses "must look like 0.3.0" Linux x86_64 DEJA_VERSION=1.2/3
refuses "must look like 0.3.0" Linux x86_64 DEJA_VERSION=v
[ ! -s "$work/log" ] || die "a bad version still downloaded something"
refuses "could not download" Linux x86_64 DEJA_VERSION=9.9.9
echo "echo tampered" >>"$site/download/v1.2.3/deja-1.2.3-linux-x64"
refuses "checksum mismatch for deja-1.2.3-linux-x64" Linux x86_64
release 1.2.4
grep -v linux "$site/download/v1.2.4/SHA256SUMS" >"$work/sums"
cp "$work/sums" "$site/download/v1.2.4/SHA256SUMS"
refuses "SHA256SUMS has no entry for deja-1.2.4-linux-x64" Linux x86_64 DEJA_VERSION=1.2.4
cp "$work/sums" "$site/latest/download/SHA256SUMS"
refuses "the latest release has no binary for linux-x64" Linux x86_64
release 1.2.5
printf '#!/bin/sh\nexit 1\n' >"$site/download/v1.2.5/deja-1.2.5-linux-x64"
echo "$(sha "$site/download/v1.2.5/deja-1.2.5-linux-x64")  deja-1.2.5-linux-x64" >"$site/download/v1.2.5/SHA256SUMS"
refuses "does not run on this system" Linux x86_64 DEJA_VERSION=1.2.5
reports "$default" "deja 1.2.3 darwin-arm64"
[ "$(ls -A "$home/.local/bin")" = deja ] || die "left staged files in the install directory"

# A cut-off script must not install anything.
lines="$(wc -l <"$root/scripts/install.sh")"
head -n "$((lines - 1))" "$root/scripts/install.sh" >"$work/cut.sh"
: >"$work/log"
env -i PATH="$stubs:/usr/bin:/bin" HOME="$work/cut" STUB_LOG="$work/log" sh "$work/cut.sh"
[ ! -s "$work/log" ] && [ ! -e "$work/cut" ] || die "a cut-off script did something"

# Release notes: one section only, or the plain text without a usable section.
rm -f "$work/out"
cat >"$work/CHANGELOG.md" <<'LOG'
# Changelog

## [Unreleased]

- Not released.

## [1.2.30] - 2026-01-03

- Similar version.

## [1.2.3] - 2026-01-02

### Added

- The `right` section.

## [1.2.2] - 2026-01-01

## [1.2.1] - 2026-01-01

- Oldest.

[1.2.1]: https://example.com/1.2.1
LOG
notes() { sh "$root/scripts/release-notes.sh" "$1" abc123 "$work/CHANGELOG.md" 2>/dev/null; }
plain="Standalone native Rust deja binaries (built from abc123). Verify with SHA256SUMS. See docs/RELEASING.md."
[ "$(notes 1.2.3)" = "### Added

- The \`right\` section.

---

$plain" ] || die "notes for 1.2.3: $(notes 1.2.3)"
[ "$(notes 1.2.1)" = "- Oldest.

---

$plain" ] || die "notes for the oldest version: $(notes 1.2.1)"
for version in 1.2.2 9.9.9 1x2.3; do
  [ "$(notes "$version")" = "$plain" ] || die "notes fallback for $version"
done

# Homebrew formula: each platform block has the checksum of its own binary.
render() { sh "$root/scripts/render-homebrew-formula.sh" "$@" >"$work/out" 2>&1; }
sums="$site/download/v1.3.0-rc.1/SHA256SUMS"
render 1.3.0-rc.1 "$sums" || die "render the formula"
cp "$work/out" "$work/deja.rb"
[ "$(grep -c 'sha256 "' "$work/deja.rb")" = 4 ] || die "the formula needs four checksums"
if grep -q '@[A-Z0-9_]*@' "$work/deja.rb"; then die "the formula has a placeholder left"; fi
for platform in darwin-arm64 darwin-x64 linux-x64 linux-arm64; do
  sum="$(awk -v name="deja-1.3.0-rc.1-$platform" '$2 == name { print $1 }' "$sums")"
  grep -A1 "/v1.3.0-rc.1/deja-1.3.0-rc.1-$platform\"" "$work/deja.rb" | grep -qF "sha256 \"$sum\"" ||
    die "wrong checksum for $platform"
done
if command -v ruby >/dev/null 2>&1; then
  ruby -c "$work/deja.rb" >/dev/null || die "the formula is not valid Ruby"
fi
if render 1.2.4 "$site/download/v1.2.4/SHA256SUMS"; then die "a formula without Linux checksums"; fi
said "no valid checksum for deja-1.2.4-linux-arm64"
if render '1.2.3"; evil' "$sums"; then die "a formula for a bad version"; fi
said "must look like 0.5.0"

echo "test-install: ok"
