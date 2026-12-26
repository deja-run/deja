#!/bin/sh
# Install the deja binary from a GitHub release and verify it against SHA256SUMS.
#
#   install_sh="$(curl -fsSL https://github.com/deja-run/deja/releases/latest/download/install.sh)" &&
#     printf '%s\n' "$install_sh" | sh
#
# `curl ... | sh` would hide a failed download: `sh` exits 0 on empty input.
#
# Options (environment variables, set on `sh`: `... | DEJA_INSTALL_DIR=/opt/bin sh`):
#   DEJA_VERSION      version to install, for example 0.3.0 (default: the latest release)
#   DEJA_INSTALL_DIR  where to put `deja` (default: $HOME/.local/bin)
#
# SHA256SUMS comes from the same release as the binary, so it catches a broken download, not a
# replaced release. To pin a checksum in your own repository, use docs/examples/install-deja.sh.
set -eu
LC_ALL=C
export LC_ALL

releases="https://github.com/deja-run/deja/releases"
scratch=""
staged=""

fail() {
  printf 'deja install: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [ -n "$staged" ]; then rm -f "$staged"; fi
  if [ -n "$scratch" ]; then rm -rf "$scratch"; fi
}

download() {
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
    --retry 3 --connect-timeout 20 --output "$2" "$1" || fail "could not download $1"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum <"$1" | awk '{ print $1 }'
  else
    shasum -a 256 <"$1" | awk '{ print $1 }'
  fi
}

detect_platform() {
  os="$(uname -s)"
  arch="$(uname -m)"
  # A shell under Rosetta reports x86_64 on Apple silicon.
  if [ "$os" = Darwin ] && [ "$arch" = x86_64 ] &&
    [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
    arch=arm64
  fi
  case "$os-$arch" in
    Darwin-arm64) echo darwin-arm64 ;;
    Darwin-x86_64) echo darwin-x64 ;;
    Linux-x86_64 | Linux-amd64) echo linux-x64 ;;
    Linux-aarch64 | Linux-arm64) echo linux-arm64 ;;
    *) fail "no binary for $os $arch. Build from source: https://github.com/deja-run/deja#from-source" ;;
  esac
}

check_version() {
  case "$1" in
    [0-9]*) ;;
    *) fail "the version must look like 0.3.0, got: $1" ;;
  esac
  case "$1" in
    *[!0-9A-Za-z.+-]*) fail "the version must look like 0.3.0, got: $1" ;;
  esac
}

# Everything runs from main, called on the last line, so a cut-off download runs nothing.
main() {
  command -v curl >/dev/null 2>&1 || fail "curl is required"
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 ||
    fail "sha256sum or shasum is required"

  platform="$(detect_platform)"
  version=""
  if [ -n "${DEJA_VERSION:-}" ]; then
    version="${DEJA_VERSION#v}"
    check_version "$version"
  fi

  install_dir="${DEJA_INSTALL_DIR:-}"
  if [ -z "$install_dir" ]; then
    [ -n "${HOME:-}" ] || fail "HOME is not set. Set DEJA_INSTALL_DIR"
    install_dir="$HOME/.local/bin"
  fi
  case "$install_dir" in
    /*) ;;
    *) install_dir="$PWD/$install_dir" ;;
  esac
  target="$install_dir/deja"
  [ ! -d "$target" ] || fail "$target is a directory"

  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  scratch="$(mktemp -d "${TMPDIR:-/tmp}/deja-install.XXXXXX")"
  sums="$scratch/SHA256SUMS"

  if [ -n "$version" ]; then
    download "$releases/download/v$version/SHA256SUMS" "$sums"
  else
    # The checksum list names the version. The binary then comes from that exact release, even if
    # a newer one is published in between.
    download "$releases/latest/download/SHA256SUMS" "$sums"
    version="$(awk -v suffix="-$platform" '
      { name = $2; sub(/^\*/, "", name); start = length(name) - length(suffix) + 1 }
      start > 6 && index(name, "deja-") == 1 && substr(name, start) == suffix {
        print substr(name, 6, start - 6)
        exit
      }' "$sums")"
    [ -n "$version" ] || fail "the latest release has no binary for $platform"
    check_version "$version"
  fi

  name="deja-$version-$platform"
  expected="$(awk -v name="$name" '$2 == name || $2 == "*" name { print $1; exit }' "$sums")"
  [ -n "$expected" ] || fail "SHA256SUMS has no entry for $name"

  mkdir -p "$install_dir" || fail "could not create $install_dir"
  # Staged next to the target, so that the final rename is atomic.
  staged="$(mktemp "$install_dir/.deja.XXXXXX")" || fail "cannot write to $install_dir"
  printf 'Downloading %s\n' "$name"
  download "$releases/download/v$version/$name" "$staged"
  actual="$(sha256_of "$staged")"
  [ "$actual" = "$expected" ] ||
    fail "checksum mismatch for $name: expected $expected, got $actual"

  chmod 755 "$staged"
  "$staged" --version >/dev/null ||
    fail "$name does not run on this system (Linux needs glibc 2.35 or newer)"
  mv -f "$staged" "$target"
  staged=""

  printf 'Installed deja %s to %s\n' "$version" "$target"
  case ":${PATH:-}:" in
    *":$install_dir:"*) ;;
    *) printf 'Add it to your PATH: export PATH="%s:$PATH"\n' "$install_dir" ;;
  esac
}

main "$@"
