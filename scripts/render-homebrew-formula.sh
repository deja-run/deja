#!/bin/sh
# Print the Homebrew formula of a release, from packaging/homebrew/deja.rb.tmpl.
#
#   scripts/render-homebrew-formula.sh <version> <SHA256SUMS> > deja.rb
#
# Fails if SHA256SUMS lacks the binary of any platform in the template. It downloads and publishes
# nothing.
set -eu
LC_ALL=C
export LC_ALL

usage="usage: scripts/render-homebrew-formula.sh <version> <SHA256SUMS>"
version="${1:?$usage}"
sums="${2:?$usage}"
template="$(CDPATH="" cd -- "$(dirname -- "$0")/.." && pwd)/packaging/homebrew/deja.rb.tmpl"

fail() {
  printf 'render-homebrew-formula: %s\n' "$*" >&2
  exit 1
}

case "$version" in
  [0-9]*) ;;
  *) fail "the version must look like 0.6.0, got: $version" ;;
esac
# The version goes into Ruby strings and into sed.
case "$version" in
  *[!0-9A-Za-z.+-]*) fail "the version must look like 0.6.0, got: $version" ;;
esac
[ -f "$sums" ] || fail "no such file: $sums"

checksum() {
  name="deja-$version-$1"
  sum="$(awk -v name="$name" '$2 == name || $2 == "*" name { print $1; exit }' "$sums")"
  case "$sum" in
    *[!0-9a-f]*) sum="" ;;
  esac
  [ "${#sum}" -eq 64 ] || fail "no valid checksum for $name in $sums"
  printf '%s\n' "$sum"
}

darwin_arm64="$(checksum darwin-arm64)"
darwin_x64="$(checksum darwin-x64)"
linux_arm64="$(checksum linux-arm64)"
linux_x64="$(checksum linux-x64)"

sed \
  -e "s/@VERSION@/$version/g" \
  -e "s/@SHA256_DARWIN_ARM64@/$darwin_arm64/" \
  -e "s/@SHA256_DARWIN_X64@/$darwin_x64/" \
  -e "s/@SHA256_LINUX_ARM64@/$linux_arm64/" \
  -e "s/@SHA256_LINUX_X64@/$linux_x64/" \
  "$template"
