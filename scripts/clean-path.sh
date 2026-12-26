# Sourced by the verify-*-live.sh scripts. Not a program of its own.
#
# clean_path <dir>: fills <dir> with links to every system tool except Maestro, Java, Bun, Node and
# Playwright, checks that none of those can be found there, and prints a PATH of only <dir>. Plain
# /usr/bin is not enough: macOS always has a `java` there, and so do many Linux images.
clean_path() {
  local bin="$1" dir tool name
  for dir in /usr/bin /bin /usr/sbin /sbin; do
    for tool in "$dir"/*; do
      name="${tool##*/}"
      case "$name" in
        maestro | java | bun | bunx | node | nodejs | npx | npm | playwright) ;;
        *) [[ -e "$bin/$name" ]] || ln -s "$tool" "$bin/$name" 2>/dev/null || true ;;
      esac
    done
  done
  # Cargo itself is not a system tool.
  for tool in cargo rustc rustup; do
    dir="$(command -v "$tool" || true)"
    if [[ -n "$dir" ]]; then ln -sf "$dir" "$bin/$tool"; fi
  done
  for tool in maestro java bun bunx node nodejs npx npm playwright; do
    if PATH="$bin" command -v "$tool" >/dev/null 2>&1; then
      echo "clean-path: $tool is still on the PATH" >&2
      return 1
    fi
  done
  printf '%s\n' "$bin"
}
