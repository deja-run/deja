#!/usr/bin/env bash
# Keeps a pool of git worktrees whose Cargo target/ directories stay warm between tasks.
#
#   scripts/wt-pool.sh acquire <branch> [--base <ref>] [--slots <N>] [--no-fetch]
#   scripts/wt-pool.sh release <slot-or-path> [--force]
#   scripts/wt-pool.sh status
#   scripts/wt-pool.sh prune [--all]
#   scripts/wt-pool.sh --self-test
#
# Slots are pool-1 .. pool-N (default 4) in a deja-wt directory next to the primary checkout, or in
# DEJA_WT_POOL_DIR. A slot is taken while .pool-<i>.lock exists.
#
# acquire  Prints the path of the worktree, and nothing else, on stdout. A new branch starts at --base
#          (default origin/main). A branch that already exists locally is checked out as it is.
# release  Refuses to drop uncommitted work, or commits that are on no branch, without --force.
# prune    Frees locks that are older than DEJA_WT_STALE_HOURS (default 24), whose caller is gone and
#          whose worktree is clean. --all also deletes the free slots with their target/ directories.
#
# Only pool-* worktrees of this repository are ever changed.
set -euo pipefail
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR

SELF="$(CDPATH="" cd -- "$(dirname "$0")" && pwd -P)/$(basename "$0")"
CLAIMED="" # lock directory to give back if the script stops early
TEST_DIR=""

say() { echo "wt-pool: $*" >&2; }
die() { say "$*"; exit 1; }
usage() { sed -n '2,/^set -/p' "$SELF" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }

cleanup() {
  if [[ -n "$CLAIMED" ]]; then rm -rf "$CLAIMED"; fi
  if [[ -n "$TEST_DIR" ]]; then rm -rf "$TEST_DIR"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

locate_pool() {
  local common
  common="$(cd "$(dirname "$SELF")" && cd "$(git rev-parse --git-common-dir)" && pwd -P)" \
    || die "not in a git repository"
  [[ "$(basename "$common")" == .git ]] || die "cannot find the primary checkout"
  COMMON_DIR="$common"
  MAIN_REPO_ROOT="$(dirname "$common")"
  POOL_DIR="${DEJA_WT_POOL_DIR:-$(dirname "$MAIN_REPO_ROOT")/deja-wt}"
  if [[ -d "$POOL_DIR" ]]; then POOL_DIR="$(CDPATH="" cd -- "$POOL_DIR" && pwd -P)"; fi
}

lock_of() { echo "$POOL_DIR/.pool-$1.lock"; }
slot_of() { echo "$POOL_DIR/pool-$1"; }

# Whether the slot is a linked worktree of this repository, and so not the primary checkout.
is_our_worktree() {
  local slot="$1" top git_dir common
  [[ -d "$slot" && ! -L "$slot" ]] || return 1
  top="$(git -C "$slot" rev-parse --show-toplevel 2>/dev/null)" || return 1
  git_dir="$(cd "$slot" && cd "$(git rev-parse --git-dir)" && pwd -P)" || return 1
  common="$(cd "$slot" && cd "$(git rev-parse --git-common-dir)" && pwd -P)" || return 1
  [[ "$top" == "$slot" && "$common" == "$COMMON_DIR" && "$git_dir" != "$common" ]]
}

# Prints why resetting the slot would lose work. Prints nothing if it would not.
unsaved_work() {
  local slot="$1" changes orphans
  changes="$(git -C "$slot" status --porcelain -- . ':(exclude,glob)**/target/**')" \
    || { echo "git status fails"; return; }
  if [[ -n "$changes" ]]; then echo "uncommitted changes"; return; fi
  orphans="$(git -C "$slot" rev-list --max-count=1 HEAD --not --branches --tags --remotes)" \
    || { echo "git rev-list fails"; return; }
  if [[ -n "$orphans" ]]; then echo "commits that are on no branch"; fi
}

# Moves the slot to a commit without a branch. Never moves a branch, and keeps target/.
reset_slot() {
  local slot="$1" commit="$2"
  git -C "$slot" rebase --quit >/dev/null 2>&1 || true
  # Detach first: a reset would otherwise move the branch that is checked out.
  git -C "$slot" checkout --quiet --force --detach HEAD >&2
  git -C "$slot" reset --quiet --hard "$commit" >&2
  git -C "$slot" clean -fdq --exclude=target >&2
}

# Numbers of all slots that have a worktree or a lock, in order.
slot_numbers() {
  local entry name
  for entry in "$POOL_DIR"/pool-* "$POOL_DIR"/.pool-*.lock; do
    [[ -e "$entry" ]] || continue
    name="$(basename "$entry")"
    name="${name#.}"
    name="${name%.lock}"
    name="${name#pool-}"
    if [[ "$name" =~ ^[1-9][0-9]*$ ]]; then echo "$name"; fi
  done | sort -nu
}

lock_field() { sed -n "s/^$2=//p" "$1/meta" 2>/dev/null || true; }

cmd_acquire() {
  local branch="" base="origin/main" slots=4 fetch=1
  while (($#)); do
    case "$1" in
      --base) [[ $# -ge 2 ]] || usage; base="$2"; shift 2 ;;
      --slots) [[ $# -ge 2 ]] || usage; slots="$2"; shift 2 ;;
      --no-fetch) fetch=0; shift ;;
      -*) usage ;;
      *) [[ -z "$branch" ]] || usage; branch="$1"; shift ;;
    esac
  done
  [[ -n "$branch" ]] || usage
  [[ "$slots" =~ ^[1-9][0-9]*$ ]] || die "--slots needs a positive number"
  git check-ref-format "refs/heads/$branch" || die "not a valid branch name: $branch"

  mkdir -p "$POOL_DIR"
  locate_pool
  if ((fetch)); then
    # Two fetches at once can collide on a ref lock, so try a second time.
    git -C "$MAIN_REPO_ROOT" fetch --quiet origin >&2 \
      || { sleep 1; git -C "$MAIN_REPO_ROOT" fetch --quiet origin >&2; } \
      || die "git fetch failed (use --no-fetch to work offline)"
  fi
  local commit
  commit="$(git -C "$MAIN_REPO_ROOT" rev-parse --verify --quiet "$base^{commit}")" \
    || die "unknown base: $base"

  local i slot=""
  for ((i = 1; i <= slots; i++)); do
    mkdir "$(lock_of "$i")" 2>/dev/null || continue
    CLAIMED="$(lock_of "$i")"
    slot="$(slot_of "$i")"
    if [[ ! -e "$slot" ]] || is_our_worktree "$slot"; then break; fi
    say "skipping pool-$i: it is not a worktree of this repository"
    rm -rf "$CLAIMED"
    CLAIMED=""
    slot=""
  done
  [[ -n "$slot" ]] || die "all $slots slots are taken (see: scripts/wt-pool.sh status)"

  # The caller's process, because this script ends as soon as the slot is ready.
  printf 'branch=%s\npid=%s\nacquired_at=%s\n' "$branch" "$PPID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    >"$CLAIMED/meta"

  if [[ -e "$slot" ]]; then
    reset_slot "$slot" "$commit"
  else
    # --force: the slot can still be registered after its directory was deleted by hand.
    git -C "$MAIN_REPO_ROOT" worktree add --quiet --force --detach "$slot" "$commit" >&2
  fi
  if git -C "$slot" show-ref --verify --quiet "refs/heads/$branch"; then
    say "branch $branch exists, so it is checked out as it is and --base is not used"
    git -C "$slot" switch --quiet "$branch" >&2
  else
    if git -C "$slot" show-ref --verify --quiet "refs/remotes/origin/$branch"; then
      say "warning: origin/$branch exists, but the new branch starts at $base"
    fi
    git -C "$slot" switch --quiet --no-track -c "$branch" >&2
  fi
  CLAIMED=""
  echo "$slot"
}

# Leaves the slot without a branch at origin/main, then frees it. Keeps target/.
free_slot() {
  local i="$1" slot commit
  slot="$(slot_of "$i")"
  if [[ -e "$slot" ]]; then
    commit="$(git -C "$slot" rev-parse --verify --quiet "origin/main^{commit}")" \
      || commit="$(git -C "$slot" rev-parse HEAD)"
    reset_slot "$slot" "$commit"
  fi
  rm -rf "$(lock_of "$i")"
}

cmd_release() {
  local target="" force=0 i slot reason
  while (($#)); do
    case "$1" in
      --force) force=1; shift ;;
      -*) usage ;;
      *) [[ -z "$target" ]] || usage; target="$1"; shift ;;
    esac
  done
  [[ -n "$target" ]] || usage
  if [[ "$target" == */* || "$target" == . ]]; then
    target="$(CDPATH="" cd -- "$target" 2>/dev/null && pwd -P)" || die "no such directory"
    [[ "$(dirname "$target")" == "$POOL_DIR" ]] || die "not a pool slot: $target"
    target="$(basename "$target")"
  fi
  [[ "$target" =~ ^pool-[1-9][0-9]*$ ]] || die "not a pool slot: $target"
  i="${target#pool-}"
  slot="$(slot_of "$i")"
  # Without a lock another task may be about to take the slot, so leave it alone.
  if [[ ! -d "$(lock_of "$i")" ]]; then say "$target is already free"; return; fi
  if [[ -e "$slot" ]]; then
    is_our_worktree "$slot" || die "$target is not a worktree of this repository"
    reason="$(unsaved_work "$slot")"
    if [[ -n "$reason" ]] && ! ((force)); then
      die "$target has $reason (use --force to drop them)"
    fi
  fi
  free_slot "$i"
  say "released $target"
}

cmd_status() {
  (($# == 0)) || usage
  local i slot lock state head target format='%-9s %-45s %-42s %s\n'
  # shellcheck disable=SC2059
  printf "$format" SLOT LOCK HEAD TARGET
  for i in $(slot_numbers); do
    slot="$(slot_of "$i")"
    lock="$(lock_of "$i")"
    state=free
    if [[ -d "$lock" ]]; then
      state="locked $(lock_field "$lock" acquired_at) pid $(lock_field "$lock" pid)"
    fi
    if [[ ! -e "$slot" ]]; then
      head="(no worktree)"
    elif ! is_our_worktree "$slot"; then
      head="(not a worktree of this repository)"
    else
      head="$(git -C "$slot" symbolic-ref --quiet --short HEAD)" \
        || head="detached $(git -C "$slot" rev-parse --short HEAD)"
    fi
    target=no
    if [[ -d "$slot/target" ]]; then target=yes; fi
    # shellcheck disable=SC2059
    printf "$format" "pool-$i" "$state" "$head" "$target"
  done
}

cmd_prune() {
  local all=0 i slot lock pid reason hours="${DEJA_WT_STALE_HOURS:-24}"
  case "${1:-}" in
    "") ;;
    --all) all=1; shift ;;
    *) usage ;;
  esac
  (($# == 0)) || usage
  [[ "$hours" =~ ^[0-9]+$ ]] || die "DEJA_WT_STALE_HOURS needs a number"
  for i in $(slot_numbers); do
    slot="$(slot_of "$i")"
    lock="$(lock_of "$i")"
    if [[ -e "$slot" ]] && ! is_our_worktree "$slot"; then
      say "keeping pool-$i: it is not a worktree of this repository"
      continue
    fi
    reason=""
    if [[ -e "$slot" ]]; then reason="$(unsaved_work "$slot")"; fi

    if [[ -d "$lock" ]]; then
      pid="$(lock_field "$lock" pid)"
      if [[ "$pid" =~ ^[0-9]+$ ]] && ps -p "$pid" >/dev/null 2>&1; then
        reason="a running caller (pid $pid)"
      elif ((10#$hours > 0)) && [[ -z "$(find "$lock" -maxdepth 0 -mmin "+$((10#$hours * 60))")" ]]; then
        reason="a lock that is younger than $hours hours"
      fi
      if [[ -n "$reason" ]]; then say "keeping pool-$i: it has $reason"; continue; fi
      free_slot "$i"
      say "freed the stale lock of pool-$i"
    fi

    if ((all)) && [[ -e "$slot" ]]; then
      if [[ -n "$reason" ]]; then say "keeping pool-$i: it has $reason"; continue; fi
      # Hold the lock, so that no task takes the slot while it is deleted.
      mkdir "$lock" 2>/dev/null || { say "keeping pool-$i: it was just taken"; continue; }
      CLAIMED="$lock"
      git -C "$MAIN_REPO_ROOT" worktree remove --force "$slot" >&2
      rm -rf "$lock"
      CLAIMED=""
      say "deleted pool-$i"
    fi
  done
}

self_test() {
  TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/deja-wt-pool.XXXXXX")"
  TEST_DIR="$(cd "$TEST_DIR" && pwd -P)"
  unset DEJA_WT_POOL_DIR DEJA_WT_STALE_HOURS
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
  export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

  local clone="$TEST_DIR/repo" pool="$TEST_DIR/deja-wt" first second third a b head
  local tool="$clone/scripts/wt-pool.sh"
  check() { local what="$1"; shift; "$@" || die "self-test failed: $what"; }
  refuses() { ! "$@" >/dev/null 2>&1; }

  git init --quiet --bare "$TEST_DIR/remote.git"
  git -C "$TEST_DIR/remote.git" symbolic-ref HEAD refs/heads/main
  git clone --quiet "$TEST_DIR/remote.git" "$clone" 2>/dev/null
  git -C "$clone" symbolic-ref HEAD refs/heads/main
  mkdir "$clone/scripts"
  cp "$SELF" "$tool"
  echo one >"$clone/file"
  git -C "$clone" add .
  git -C "$clone" commit --quiet -m one
  git -C "$clone" push --quiet origin main
  head="$(git -C "$clone" rev-parse HEAD)"

  first="$("$tool" acquire task/one)"
  check "acquire creates pool-1" [ "$first" = "$pool/pool-1" ]
  check "acquire creates the branch" [ "$(git -C "$first" symbolic-ref --short HEAD)" = task/one ]
  check "acquire writes metadata" grep -qx branch=task/one "$pool/.pool-1.lock/meta"
  mkdir "$first/target"
  echo warm >"$first/target/sentinel"

  echo changed >"$first/file"
  check "release refuses a dirty slot" refuses "$tool" release pool-1
  check "a refused release keeps the lock" [ -d "$pool/.pool-1.lock" ]
  git -C "$first" commit --quiet -am two
  "$tool" release "$first" 2>/dev/null
  check "release keeps target/" [ "$(cat "$first/target/sentinel")" = warm ]
  check "release detaches HEAD" refuses git -C "$first" symbolic-ref HEAD
  check "release moves to origin/main" [ "$(git -C "$first" rev-parse HEAD)" = "$head" ]
  check "release keeps the commits of the branch" [ "$(git -C "$clone" show task/one:file)" = changed ]
  check "release removes the lock" [ ! -e "$pool/.pool-1.lock" ]
  check "the branch can be deleted" git -C "$clone" branch --quiet -D task/one

  echo leftover >"$first/untracked"
  second="$("$tool" acquire task/two --no-fetch)"
  check "acquire reuses pool-1" [ "$second" = "$first" ]
  check "acquire keeps target/" [ "$(cat "$second/target/sentinel")" = warm ]
  check "acquire removes untracked files" [ ! -e "$second/untracked" ]

  "$tool" acquire task/three --no-fetch >"$TEST_DIR/a" 2>"$TEST_DIR/a.err" &
  a=$!
  "$tool" acquire task/four --no-fetch >"$TEST_DIR/b" 2>"$TEST_DIR/b.err" &
  b=$!
  wait "$a" || die "self-test failed: concurrent acquire: $(cat "$TEST_DIR/a.err")"
  wait "$b" || die "self-test failed: concurrent acquire: $(cat "$TEST_DIR/b.err")"
  third="$(sort "$TEST_DIR/a" "$TEST_DIR/b")"
  check "concurrent acquires get pool-2 and pool-3" [ "$third" = "$pool/pool-2
$pool/pool-3" ]
  check "acquire fails when all slots are taken" refuses "$tool" acquire task/five --slots 3 --no-fetch
  check "a branch in use elsewhere is refused" refuses "$tool" acquire task/two --no-fetch
  check "a failed acquire gives its lock back" [ ! -e "$pool/.pool-4.lock" ]
  check "status lists the slots" [ "$("$tool" status | grep -c "^pool-")" = 4 ]

  echo dirty >"$pool/pool-2/file"
  "$tool" release pool-2 --force 2>/dev/null
  check "release --force drops changes" [ "$(cat "$pool/pool-2/file")" = one ]
  check "release refuses other worktrees" refuses "$tool" release "$clone"

  mkdir "$pool/other"
  "$tool" prune 2>/dev/null
  check "prune keeps locks in use" [ -d "$pool/.pool-1.lock" ]
  # Taken by a process that ends, so that the lock counts as stale.
  bash -c '"$0" acquire task/six --no-fetch >/dev/null; exit' "$tool"
  DEJA_WT_STALE_HOURS=0 "$tool" prune 2>/dev/null
  check "prune frees stale locks" [ ! -e "$pool/.pool-2.lock" ]
  check "prune keeps the worktree" [ -d "$pool/pool-2" ]
  "$tool" prune --all 2>/dev/null
  check "prune --all deletes free slots" [ ! -e "$pool/pool-2" ]
  check "prune --all keeps slots in use" [ -d "$pool/pool-1" ]
  check "prune --all leaves other directories alone" [ -d "$pool/other" ]
  check "prune --all leaves the primary checkout alone" [ -f "$clone/file" ]
  echo "wt-pool: self-test passed"
}

main() {
  local command="${1:-}"
  if (($#)); then shift; fi
  case "$command" in
    --self-test) self_test; return ;;
    acquire | release | status | prune) ;;
    *) usage ;;
  esac
  locate_pool
  "cmd_$command" "$@"
}

main "$@"
