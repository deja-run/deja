#!/bin/sh
# Print the GitHub release notes for one version (used by .github/workflows/release.yml).
#
#   scripts/release-notes.sh <version> <commit> [changelog]
#
# Prints the version's section of CHANGELOG.md, then how the binaries were built. Without such a
# section, or with an empty one, only the second part is printed.
set -eu

version="${1:?usage: scripts/release-notes.sh <version> <commit> [changelog]}"
commit="${2:?usage: scripts/release-notes.sh <version> <commit> [changelog]}"
changelog="${3:-CHANGELOG.md}"

section=""
if [ -f "$changelog" ]; then
  # Ends at the next version or at the link definitions that close the file. `$(...)` drops
  # trailing blank lines, and awk drops the leading ones.
  section="$(awk -v heading="## [$version]" '
    index($0, "## ") == 1 { inside = index($0, heading) == 1; next }
    /^\[[^]]+\]: / { inside = 0 }
    inside && (started || NF) { started = 1; print }
  ' "$changelog")"
fi

if [ -n "$section" ]; then
  printf '%s\n\n---\n\n' "$section"
else
  echo "release-notes: no section for $version in $changelog" >&2
fi
printf 'Standalone native Rust deja binaries (built from %s). Verify with SHA256SUMS. See docs/RELEASING.md.\n' "$commit"
