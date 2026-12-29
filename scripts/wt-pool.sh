#!/usr/bin/env bash
# Keeps a pool of git worktrees whose Cargo target/ directories stay warm between tasks.
#
#   scripts/wt-pool.sh acquire <branch> [--base <ref>] [--slots <N>] [--no-fetch] [--owner-pid <PID>]
#   scripts/wt-pool.sh release <slot-or-path> [--force]
#   scripts/wt-pool.sh status
#   scripts/wt-pool.sh prune [--all]
#   scripts/wt-pool.sh --self-test
#
# Slots are pool-1 .. pool-N (default 4) in a deja-wt directory next to the primary checkout, or in
# DEJA_WT_POOL_DIR. A slot is taken while .pool-<i>.lock exists. That directory holds the lease.
#
# acquire  Prints the path of the worktree, and nothing else, on stdout. A new branch starts at --base
#          (default origin/main). A branch that already exists locally is checked out as it is. A free
#          slot is skipped if it has unsaved work, or if this script did not make it.
# release  Refuses to drop uncommitted work, or commits that are on no branch, without --force. Even then it
#          refuses if there is another git repository, bare or not, in the slot outside of target/.
# prune    Frees leases that are older than DEJA_WT_STALE_HOURS (default 24), whose owner process is gone
#          and whose worktree is clean. --all also deletes the free slots with their target/ directories, but
#          not one that has other ignored files, such as .env.local.
#
# The owner is the shell that calls acquire, also from cd "$(scripts/wt-pool.sh acquire ...)". If that
# shell ends before the task does, name a process that lives longer with --owner-pid or
# DEJA_WT_OWNER_PID, for example --owner-pid $$. Otherwise the lease is safe only until it is too old.
# Where ps does not work, for example in a sandbox, acquire needs one of the two.
#
# Every change of a slot happens under a lock of the operating system on .pool-<i>.op-lock. It ends with
# the process, so it cannot become stale. The empty file stays. Needs git and perl.
set -euo pipefail
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR

SELF="$(CDPATH="" cd -- "$(dirname "$0")" && pwd -P)/$(basename "$0")"
CLAIMED="" # lock directory to give back if the script stops early
TEST_DIR=""
FOUND="" # result of nested_repository and ignored_file

# Without the slot lock (descriptor 9), so that no process that git leaves behind can hold it.
git() { command git "$@" 9>&-; }
say() { printf 'wt-pool: %s\n' "$*" >&2; }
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

# Whether this script made the slot. The marker is in the git directory, so it is never in the worktree.
is_pool_worktree() {
  is_our_worktree "$1" && [[ -f "$(git -C "$1" rev-parse --absolute-git-dir)/.pool-managed" ]]
}

# Waits up to a minute for the slot. Only one process at a time can change a slot or its lease.
lock_slot() {
  exec 9>>"$POOL_DIR/.pool-$1.op-lock"
  perl -MFcntl=:flock -e '
    open(my $lock, ">>&=", 9) or die "cannot use the slot lock: $!\n";
    exit 0 if flock($lock, LOCK_EX | LOCK_NB);
    print STDERR "wt-pool: waiting for $ARGV[0]\n";
    for (1 .. 600) {
      select(undef, undef, undef, 0.1);
      exit 0 if flock($lock, LOCK_EX | LOCK_NB);
    }
    exit 1;
  ' "pool-$1"
}
unlock_slot() { exec 9>&-; }

# Prints why taking the slot could lose work. Prints nothing if it could not. With "free", for a slot
# without a lease, commits of a checked-out branch also count until they are on a remote.
unsaved_work() {
  local slot="$1" mode="${2:-}" changes orphans git_dir state saved=(--branches --tags --remotes)
  changes="$(git -C "$slot" status --porcelain --untracked-files=normal)" \
    || { echo "a failing git status"; return; }
  if grep -qv '^?? target/$' <<<"${changes:-?? target/}"; then echo "uncommitted changes"; return; fi
  git_dir="$(git -C "$slot" rev-parse --absolute-git-dir)"
  for state in rebase-merge rebase-apply MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD BISECT_LOG; do
    if [[ -e "$git_dir/$state" ]]; then echo "an unfinished git operation"; return; fi
  done
  if [[ "$mode" == free ]] && git -C "$slot" symbolic-ref --quiet HEAD >/dev/null; then
    saved=(--tags --remotes)
  fi
  orphans="$(git -C "$slot" rev-list --max-count=1 HEAD --not "${saved[@]}")" \
    || { echo "a failing git rev-list"; return; }
  if [[ -n "$orphans" ]]; then echo "commits that are not saved elsewhere"; fi
}

# Drops all unsaved work, for release --force. Never moves a branch, and keeps target/.
# A single -f for clean, so that git leaves other repositories inside the slot alone.
discard_work() {
  local slot="$1"
  git -C "$slot" rebase --quit >/dev/null 2>&1 || true
  git -C "$slot" bisect reset HEAD >/dev/null 2>&1 || true
  # Detach first: a reset would otherwise act on the branch that is checked out.
  git -C "$slot" checkout --quiet --force --detach HEAD >&2
  git -C "$slot" reset --quiet --hard HEAD >&2
  git -C "$slot" clean -fdq --exclude=/target >&2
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

# Process numbers are signed 32-bit integers. 0 and larger numbers mean something else to kill.
is_pid() { [[ "$1" =~ ^[1-9][0-9]{0,9}$ ]] && (($1 <= 2147483647)); }

# Whether the process runs. Not with ps, which a sandbox can block. A process that this account may not
# signal runs too.
is_running() {
  local error
  is_pid "$1" || return 1
  if error="$(LC_ALL=C; export LC_ALL; kill -0 "$1" 2>&1)"; then return 0; fi
  [[ "$error" == *"peration not permitted"* ]]
}

# The shell that called this script. In $(...) the parent is a copy of that shell, which ends at once.
# A copy has the same command line as its own parent, so go up while they are equal. Fails without ps.
calling_shell() {
  local pid="$PPID" up args up_args
  while true; do
    up="$(ps -o ppid= -p "$pid" 2>/dev/null)" || return 1
    up="${up//[[:space:]]/}"
    # In a container the caller can be process 1, whose parent is 0. That is no process, so never go there.
    if [[ "$up" == 0 || "$up" == 1 ]]; then break; fi
    is_pid "$up" || return 1
    args="$(ps -ww -o args= -p "$pid" 2>/dev/null)" || return 1
    up_args="$(ps -ww -o args= -p "$up" 2>/dev/null)" || return 1
    if [[ "$args" != "$up_args" ]]; then break; fi
    pid="$up"
  done
  echo "$pid"
}

lock_field() { sed -n "s/^$2=//p" "$1/meta" 2>/dev/null || true; }

cmd_acquire() {
  local branch="" base="origin/main" slots=4 fetch=1 owner="${DEJA_WT_OWNER_PID:-}"
  while (($#)); do
    case "$1" in
      --base) [[ $# -ge 2 ]] || usage; base="$2"; shift 2 ;;
      --slots) [[ $# -ge 2 ]] || usage; slots="$2"; shift 2 ;;
      --owner-pid) [[ $# -ge 2 && -n "$2" ]] || usage; owner="$2"; shift 2 ;;
      --no-fetch) fetch=0; shift ;;
      -*) usage ;;
      *) [[ -z "$branch" ]] || usage; branch="$1"; shift ;;
    esac
  done
  [[ -n "$branch" ]] || usage
  [[ "$slots" =~ ^[1-9][0-9]*$ ]] || die "--slots needs a positive number"
  if [[ -z "$owner" ]]; then
    owner="$(calling_shell)" || {
      say "cannot find the calling shell, because ps does not work here: pass --owner-pid <PID> or set DEJA_WT_OWNER_PID"
      exit 2
    }
  fi
  is_pid "$owner" || { say "the owner is not a process number from 1 to 2147483647: $owner"; exit 2; }
  is_running "$owner" || die "the owner is not a running process: $owner"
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

  local i slot="" reason
  for ((i = 1; i <= slots; i++)); do
    # A leased slot needs no wait. For the others, the mkdir under the lock decides.
    if [[ -d "$(lock_of "$i")" ]]; then continue; fi
    lock_slot "$i" || { say "skipping pool-$i: it is busy"; continue; }
    if ! mkdir "$(lock_of "$i")" 2>/dev/null; then unlock_slot; continue; fi
    CLAIMED="$(lock_of "$i")"
    slot="$(slot_of "$i")"
    reason=""
    if [[ -e "$slot" || -L "$slot" ]]; then
      if is_pool_worktree "$slot"; then
        reason="$(unsaved_work "$slot" free)"
      else
        reason="a worktree or directory that wt-pool did not make"
      fi
    fi
    if [[ -z "$reason" ]]; then break; fi
    say "skipping pool-$i: it has $reason"
    rm -rf "$CLAIMED"
    CLAIMED=""
    slot=""
    unlock_slot
  done
  [[ -n "$slot" ]] || die "none of the $slots slots is free and clean (see: scripts/wt-pool.sh status)"

  printf 'lease_id=%s\nbranch=%s\npid=%s\nacquired_at=%s\n' "$(date +%s)-$$-$RANDOM$RANDOM" "$branch" \
    "$owner" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$CLAIMED/meta"

  if [[ -e "$slot" ]]; then
    # Without --force, so that git refuses to overwrite an edit made since the check.
    git -C "$slot" checkout --quiet --detach "$commit" >&2
  else
    # --force: the slot can still be registered after its directory was deleted by hand.
    git -C "$MAIN_REPO_ROOT" worktree add --quiet --force --detach "$slot" "$commit" >&2
    : >"$(git -C "$slot" rev-parse --absolute-git-dir)/.pool-managed"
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
  unlock_slot
  echo "$slot"
}

# Leaves the clean slot without a branch at origin/main, then frees it. Keeps target/. Needs the slot lock.
free_slot() {
  local i="$1" slot commit
  slot="$(slot_of "$i")"
  if [[ -e "$slot" ]]; then
    commit="$(git -C "$slot" rev-parse --verify --quiet "origin/main^{commit}")" \
      || commit="$(git -C "$slot" rev-parse HEAD)"
    git -C "$slot" checkout --quiet --detach "$commit" >&2
  fi
  rm -rf "$(lock_of "$i")"
}

cmd_release() {
  local target="" force=0 i slot lock lease reason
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
  lock="$(lock_of "$i")"
  # Without a lease another task may be about to take the slot, so leave it alone.
  if [[ ! -d "$lock" ]]; then say "$target is already free"; return; fi
  lease="$(lock_field "$lock" lease_id)"
  lock_slot "$i" || die "$target is busy"
  [[ -d "$lock" && "$(lock_field "$lock" lease_id)" == "$lease" ]] || die "$target has a new lease"
  if [[ -e "$slot" ]]; then
    is_pool_worktree "$slot" || die "$target is a worktree or directory that wt-pool did not make"
    reason="$(unsaved_work "$slot")"
    if [[ -n "$reason" ]]; then
      ((force)) || die "$target has $reason (use --force to drop them)"
      # git clean leaves a nested repository alone only if it has a .git, and would delete a bare one.
      nested_repository "$slot" target || die "cannot read all of $target; nothing was dropped"
      if [[ -n "$FOUND" ]]; then
        die "$target has a git repository in $FOUND; move or delete it first, nothing was dropped"
      fi
      discard_work "$slot"
      reason="$(unsaved_work "$slot")"
      if [[ -n "$reason" ]]; then say "$target still has $reason, so acquire will skip it"; fi
    fi
  fi
  free_slot "$i"
  unlock_slot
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

# Prints why the lease is still good. Prints nothing if it is stale.
lease_in_use() {
  local i="$1" hours="$2" seen="$3" lock slot pid
  lock="$(lock_of "$i")"
  slot="$(slot_of "$i")"
  pid="$(lock_field "$lock" pid)"
  if [[ "$(lock_field "$lock" lease_id)" != "$seen" ]]; then
    echo "a new lease"
  elif is_running "$pid"; then
    echo "a running owner (pid $pid)"
  elif ((hours > 0)) && [[ -z "$(find "$lock" -maxdepth 0 -mmin "+$((hours * 60))")" ]]; then
    echo "a lease that is younger than $hours hours"
  elif [[ -e "$slot" ]]; then
    unsaved_work "$slot"
  fi
}

# Sets FOUND to the first git repository, bare or not, inside the slot, or to nothing. Leaves out the directory
# "skip" of the slot, if there is one. Fails if a directory cannot be read.
# FOUND is no output, because $(...) would cut newlines off the end of a path, and so could miss one.
nested_repository() {
  local slot="$1" skip="${2:-}" entry dir complete=0
  FOUND=""
  # The empty entry at the end says that find could read everything.
  while IFS= read -r -d '' entry; do
    if [[ -z "$entry" ]]; then complete=1; break; fi
    if [[ -n "$skip" && "$entry" == "$slot/$skip/"* ]]; then continue; fi
    dir="${entry%/*}"
    if [[ "$entry" == */.git ]] || [[ -d "$dir/objects" && -d "$dir/refs" ]]; then
      FOUND="${dir#"$slot"/}"
      return
    fi
  done < <(find "$slot" -mindepth 2 \( -name .git -o -name HEAD \) -print0 9>&- && printf '\0')
  ((complete))
}

# Sets FOUND to the first ignored file or directory of the slot outside of target/, or to nothing. Fails if git
# does.
ignored_file() {
  local slot="$1" entry complete=0
  FOUND=""
  while IFS= read -r -d '' entry; do
    if [[ -z "$entry" ]]; then complete=1; break; fi
    if [[ "$entry" == '!! '* && "$entry" != '!! target/'* ]]; then
      FOUND="${entry#'!! '}"
      return
    fi
  done < <(git -C "$slot" status --ignored=matching --porcelain -z --untracked-files=normal && printf '\0')
  ((complete))
}

# Deletes a slot that has no unsaved work, with its target/. Fails, and says why, if it has to stay.
# Git would delete ignored files without a question, so repositories anywhere in the slot count.
delete_slot() {
  local slot="$1" name
  name="$(basename "$slot")"
  nested_repository "$slot" || { say "keeping $name: cannot read all of it"; return 1; }
  if [[ -n "$FOUND" ]]; then say "keeping $name: $FOUND is a git repository"; return 1; fi
  ignored_file "$slot" || { say "keeping $name: git cannot list its ignored files"; return 1; }
  if [[ -n "$FOUND" ]]; then say "keeping $name: $FOUND is ignored by git, so it is saved nowhere else"; return 1; fi
  # Git refuses to remove a worktree with untracked files, and target/ is one if no rule ignores it.
  if [[ -d "$slot/target" && ! -L "$slot/target" ]] \
    && [[ "$(git -C "$slot" status --porcelain --untracked-files=normal -- target)" == "?? target/" ]]; then
    rm -rf "$slot/target"
  fi
  git -C "$MAIN_REPO_ROOT" worktree remove "$slot" >&2 || { say "keeping $name: git cannot remove it"; return 1; }
}

# Runs under the slot lock. "seen" is the lease from before the wait for that lock.
prune_slot() {
  local i="$1" hours="$2" all="$3" seen="$4" slot lock reason
  slot="$(slot_of "$i")"
  lock="$(lock_of "$i")"
  if [[ -e "$slot" ]] && ! is_pool_worktree "$slot"; then
    say "keeping pool-$i: wt-pool did not make it"
    return
  fi
  if [[ -d "$lock" ]]; then
    reason="$(lease_in_use "$i" "$hours" "$seen")"
    if [[ -n "$reason" ]]; then say "keeping pool-$i: it has $reason"; return; fi
    free_slot "$i"
    say "freed the stale lease of pool-$i"
  fi
  if ((all)) && [[ -e "$slot" ]]; then
    reason="$(unsaved_work "$slot" free)"
    if [[ -n "$reason" ]]; then say "keeping pool-$i: it has $reason"; return; fi
    if delete_slot "$slot"; then say "deleted pool-$i"; fi
  fi
}

cmd_prune() {
  local all=0 i seen hours="${DEJA_WT_STALE_HOURS:-24}"
  case "${1:-}" in
    "") ;;
    --all) all=1; shift ;;
    *) usage ;;
  esac
  (($# == 0)) || usage
  [[ "$hours" =~ ^[0-9]+$ ]] || die "DEJA_WT_STALE_HOURS needs a number"
  for i in $(slot_numbers); do
    seen="$(lock_field "$(lock_of "$i")" lease_id)"
    lock_slot "$i" || { say "keeping pool-$i: it is busy"; continue; }
    prune_slot "$i" "$((10#$hours))" "$all" "$seen"
    unlock_slot
  done
}

self_test() {
  TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/deja-wt-pool.XXXXXX")"
  TEST_DIR="$(cd "$TEST_DIR" && pwd -P)"
  unset DEJA_WT_POOL_DIR DEJA_WT_STALE_HOURS DEJA_WT_OWNER_PID
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
  export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

  local clone="$TEST_DIR/repo" pool="$TEST_DIR/deja-wt" first second third a b i head log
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
  check "acquire marks the slot" [ -f "$(git -C "$first" rev-parse --absolute-git-dir)/.pool-managed" ]
  check "the marker is not in the worktree" [ -z "$(git -C "$first" status --porcelain)" ]
  check "in \$(...) the owner is the calling shell" grep -qx "pid=$$" "$pool/.pool-1.lock/meta"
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

  second="$("$tool" acquire task/two --no-fetch)"
  check "acquire reuses pool-1" [ "$second" = "$first" ]
  check "acquire keeps target/" [ "$(cat "$second/target/sentinel")" = warm ]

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
  # This shell takes a slot in $(...), and still runs when it prunes.
  bash -c 'cd "$("$0" acquire task/shell --no-fetch)" && DEJA_WT_STALE_HOURS=0 "$0" prune 2>/dev/null
    grep -qx "pid=$$" ../.pool-2.lock/meta && "$0" release pool-2 2>/dev/null' "$tool" \
    || die "self-test failed: prune keeps the lease of a shell that used \$(...)"
  # From here on, the owner is a process that has ended.
  sleep 0 &
  a=$!
  wait "$a"
  check "acquire refuses an owner that is gone" refuses "$tool" acquire task/six --no-fetch --owner-pid "$a"
  "$tool" acquire task/six --no-fetch --owner-pid "$$" >/dev/null
  set_meta() {
    sed "s/^$1=.*/$1=$2/" "$pool/.pool-2.lock/meta" >"$TEST_DIR/meta"
    cp "$TEST_DIR/meta" "$pool/.pool-2.lock/meta"
  }
  set_meta pid "$a"
  "$tool" prune 2>/dev/null
  check "prune keeps a young lease without an owner" [ -d "$pool/.pool-2.lock" ]
  echo edit >"$pool/pool-2/file"
  DEJA_WT_STALE_HOURS=0 "$tool" prune 2>/dev/null
  check "prune keeps unsaved work" [ "$(cat "$pool/pool-2/file")" = edit ]
  echo one >"$pool/pool-2/file"

  # Prune reads the lease and waits for the slot. Meanwhile the slot goes to another task.
  log="$TEST_DIR/prune.err"
  POOL_DIR="$pool"
  lock_slot 2
  DEJA_WT_STALE_HOURS=0 "$tool" prune 2>"$log" 9>&- &
  b=$!
  for ((i = 0; i < 100; i++)); do
    if grep -q "waiting for pool-2" "$log"; then break; fi
    sleep 0.1
  done
  check "prune waits for a slot that is being changed" grep -q "waiting for pool-2" "$log"
  set_meta lease_id another
  unlock_slot
  wait "$b"
  check "prune keeps a lease that changed" grep -qx lease_id=another "$pool/.pool-2.lock/meta"
  check "prune says why" grep -q "pool-2: it has a new lease" "$log"
  check "prune keeps the branch" [ "$(git -C "$pool/pool-2" symbolic-ref --short HEAD)" = task/six ]

  DEJA_WT_STALE_HOURS=0 "$tool" prune 2>/dev/null
  check "prune frees stale leases" [ ! -e "$pool/.pool-2.lock" ]
  check "prune keeps the worktree" [ -d "$pool/pool-2" ]
  "$tool" prune --all 2>/dev/null
  check "prune --all deletes free slots" [ ! -e "$pool/pool-2" ]
  check "prune --all keeps slots in use" [ -d "$pool/pool-1" ]
  check "prune --all leaves other directories alone" [ -d "$pool/other" ]
  check "prune --all leaves the primary checkout alone" [ -f "$clone/file" ]

  # Slots without a lease that hold the work of somebody else.
  export DEJA_WT_POOL_DIR="$TEST_DIR/pool2"
  pool="$DEJA_WT_POOL_DIR"
  mkdir "$pool"
  git -C "$clone" worktree add --quiet -b own/work "$pool/pool-1" main
  check "acquire skips a clean worktree that it did not make" \
    [ "$("$tool" acquire task/seven --no-fetch 2>/dev/null)" = "$pool/pool-2" ]
  "$tool" release pool-2 2>/dev/null
  echo precious >"$pool/pool-1/file"
  echo precious >"$pool/pool-1/new"
  echo later >"$pool/pool-2/new"
  check "acquire skips unsaved work" \
    [ "$("$tool" acquire task/eight --no-fetch 2>/dev/null)" = "$pool/pool-3" ]
  check "acquire fails if no slot is clean" refuses "$tool" acquire task/nine --slots 2 --no-fetch
  check "skipped slots get no lease" [ ! -e "$pool/.pool-1.lock" -a ! -e "$pool/.pool-2.lock" ]
  "$tool" prune --all 2>/dev/null
  check "edits of an unrelated worktree stay" [ "$(cat "$pool/pool-1/file" "$pool/pool-1/new")" = "precious
precious" ]
  check "its branch stays" [ "$(git -C "$pool/pool-1" symbolic-ref --short HEAD)" = own/work ]
  check "untracked files of a free slot stay" [ "$(cat "$pool/pool-2/new")" = later ]
  rm "$pool/pool-2/new"
  git -C "$pool/pool-2" switch --quiet -c own/two
  git -C "$pool/pool-2" commit --quiet --allow-empty -m local
  check "acquire skips commits that are only local" refuses "$tool" acquire task/ten --slots 2 --no-fetch
  check "the branch with them stays checked out" \
    [ "$(git -C "$pool/pool-2" symbolic-ref --short HEAD)" = own/two ]

  export DEJA_WT_POOL_DIR="$TEST_DIR/pool3"
  pool="$DEJA_WT_POOL_DIR"
  first="$("$tool" acquire task/nested --no-fetch)"
  git init --quiet "$first/nested"
  echo kept >"$first/nested/file"
  git -C "$first/nested" add file
  git -C "$first/nested" commit --quiet -m nested
  echo dropped >"$first/untracked"
  log="$TEST_DIR/nested.err"
  check "release --force refuses a nested repository" refuses "$tool" release pool-1 --force
  check "it keeps the files of a nested repository" [ "$(cat "$first/nested/file")" = kept ]
  check "it drops nothing" [ -e "$first/untracked" -a -d "$pool/.pool-1.lock" ]
  rm -rf "$first/nested"
  git clone --quiet --bare "$clone" "$first/a/bare" 2>/dev/null
  "$tool" release pool-1 --force 2>"$log" && die "self-test failed: release --force refuses a nested bare repository"
  check "release --force says why" grep -q "pool-1 has a git repository in a/bare;" "$log"
  check "release --force keeps a nested bare repository" [ "$(git -C "$first/a/bare" rev-parse main)" = "$head" ]
  rm -rf "$first/a"
  git init --quiet "$first/target/nested"
  "$tool" release pool-1 --force 2>/dev/null
  check "release --force drops untracked files" [ ! -e "$first/untracked" ]
  check "release --force keeps a repository in target/" [ -d "$first/target/nested/.git" ]
  rm -rf "$first/target"

  # In a container the caller can be process 1, and the parent of that is 0.
  mkdir "$TEST_DIR/container"
  printf '#!/bin/sh\necho 0\n' >"$TEST_DIR/container/ps"
  chmod +x "$TEST_DIR/container/ps"
  check "a parent 0 ends the search for the calling shell" \
    [ "$(PATH="$TEST_DIR/container:$PATH" calling_shell)" = "$PPID" ]
  PATH="$TEST_DIR/container:$PATH" "$tool" acquire task/container --no-fetch >/dev/null
  check "acquire in a container records the calling shell" grep -qx "pid=$$" "$pool/.pool-1.lock/meta"
  "$tool" release pool-1 2>/dev/null

  # A sandbox can block ps.
  mkdir "$TEST_DIR/bin"
  printf '#!/bin/sh\necho "ps: Operation not permitted" >&2\nexit 1\n' >"$TEST_DIR/bin/ps"
  chmod +x "$TEST_DIR/bin/ps"
  check "acquire works without ps" \
    env PATH="$TEST_DIR/bin:$PATH" "$tool" acquire task/no-ps --no-fetch --owner-pid "$$" >/dev/null
  check "acquire records the given owner" grep -qx "pid=$$" "$pool/.pool-1.lock/meta"
  env PATH="$TEST_DIR/bin:$PATH" DEJA_WT_STALE_HOURS=0 "$tool" prune 2>/dev/null
  check "prune without ps keeps the lease of a running owner" [ -d "$pool/.pool-1.lock" ]
  exits_2() {
    local status=0
    "$@" >/dev/null 2>"$TEST_DIR/err" || status=$?
    [[ "$status" == 2 ]]
  }
  check "acquire without ps needs an owner" exits_2 \
    env PATH="$TEST_DIR/bin:$PATH" "$tool" acquire task/no-ps-2 --no-fetch
  check "acquire without ps names --owner-pid" grep -q -e "--owner-pid <PID>" "$TEST_DIR/err"
  check "a refused acquire takes no slot" [ ! -e "$pool/.pool-2.lock" -a ! -e "$pool/pool-2" ]
  check "acquire without ps reads DEJA_WT_OWNER_PID" env DEJA_WT_OWNER_PID="$$" \
    PATH="$TEST_DIR/bin:$PATH" "$tool" acquire task/no-ps-2 --no-fetch >/dev/null
  check "acquire without ps refuses an owner that is gone" refuses \
    env PATH="$TEST_DIR/bin:$PATH" "$tool" acquire task/no-ps-3 --no-fetch --owner-pid "$a"
  for i in 0 -1 x 2147483648 4294967296 18446744073709551617; do
    check "acquire refuses owner $i" exits_2 "$tool" acquire task/bad-owner --no-fetch --owner-pid "$i"
    check "owner $i does not count as running" refuses is_running "$i"
  done
  check "a process of another user counts as running" is_running 1
  "$tool" release pool-1 2>/dev/null
  "$tool" release pool-2 2>/dev/null
  "$tool" acquire task/bare --slots 3 --no-fetch >/dev/null
  "$tool" acquire task/bare-2 --slots 3 --no-fetch >/dev/null
  "$tool" acquire task/bare-3 --slots 3 --no-fetch >/dev/null
  "$tool" release pool-1 2>/dev/null
  "$tool" release pool-2 2>/dev/null
  "$tool" release pool-3 2>/dev/null

  # No .gitignore in this repository has target/.
  mkdir "$pool/pool-1/target" "$pool/pool-2/target"
  echo cache >"$pool/pool-1/target/cache"
  git init --quiet "$pool/pool-2/target/nested"
  mkdir "$pool/pool-3/target"
  git clone --quiet --bare "$clone" "$pool/pool-3/target/cache/bare" 2>/dev/null
  "$tool" prune --all 2>"$log"
  check "prune --all keeps a bare repository in target/" \
    [ "$(git -C "$pool/pool-3/target/cache/bare" rev-parse main)" = "$head" ]
  check "prune --all says why" grep -q "keeping pool-3: target/cache/bare is a git repository" "$log"
  check "prune --all deletes a slot whose target/ is not ignored" [ ! -e "$pool/pool-1" ]
  check "prune --all unregisters the slot" refuses grep -q "$pool/pool-1\$" \
    <(git -C "$clone" worktree list --porcelain)
  check "prune --all keeps a repository in target/" [ -d "$pool/pool-2/target/nested/.git" ]

  # Names that are easy to lose. target/ is ignored here.
  export DEJA_WT_POOL_DIR="$TEST_DIR/pool4"
  pool="$DEJA_WT_POOL_DIR"
  printf '%s\n' /target/ .env.local >"$clone/.git/info/exclude"
  for i in 1 2 3 4 5 6; do "$tool" acquire "task/name-$i" --slots 6 --no-fetch >/dev/null; done
  for i in 1 2 3 4 5 6; do
    "$tool" release "pool-$i" 2>/dev/null
    mkdir "$pool/pool-$i/target"
  done
  a=$'two\nlines'
  git clone --quiet --bare "$clone" "$pool/pool-1/target/$a" 2>/dev/null
  git init --quiet "$pool/pool-2/target/"$'\n'
  git init --quiet "$pool/pool-3/target/-n"
  echo secret >"$pool/pool-4/.env.local"
  echo cache >"$pool/pool-5/target/cache"
  mkdir "$pool/pool-6/target/closed"
  chmod 000 "$pool/pool-6/target/closed"
  "$tool" prune --all 2>"$log"
  chmod 700 "$pool/pool-6/target/closed"
  check "prune --all keeps a repository whose path has a newline" \
    [ "$(git -C "$pool/pool-1/target/$a" rev-parse main)" = "$head" ]
  check "prune --all keeps a repository whose name is a newline" [ -d "$pool/pool-2/target/"$'\n'/.git ]
  check "prune --all keeps a repository called -n" [ -d "$pool/pool-3/target/-n/.git" ]
  check "prune --all keeps ignored files" [ "$(cat "$pool/pool-4/.env.local")" = secret ]
  check "prune --all names an ignored file" grep -q "keeping pool-4: .env.local is ignored by git" "$log"
  check "prune --all deletes an ignored target/" [ ! -e "$pool/pool-5" ]
  if ((EUID)); then
    check "prune --all keeps a slot that it cannot read" grep -q "keeping pool-6: cannot read all of it" "$log"
  fi
  nested_repository "$pool/pool-3/target"
  check "a directory called -n is reported" [ "$(say "$FOUND" 2>&1)" = "wt-pool: -n" ]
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
