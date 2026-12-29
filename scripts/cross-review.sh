#!/usr/bin/env bash
# Reviews the pushed head of a pull request with Codex in a detached checkout, and removes local
# paths from the review before anything is published.
#
#   scripts/cross-review.sh --pr <N> [options]
#   scripts/cross-review.sh --self-test
#
#   --base <ref>          Compare with this ref (default: origin/main)
#   --branch <branch>     Branch of the pull request (default: read with gh)
#   --title <title>       Title for the review (default: read with gh)
#   --out-dir <dir>       Keep the raw and the sanitized review here (default: a temporary directory)
#   --post                Post the sanitized review as a comment on the pull request
#   --receipt-dir <dir>   After posting, write the reviewed SHA to <dir>/build/cross-review-pr-<N>.sha.
#                         Needs --post
#   --fallback-claude     Review with claude-worker if Codex is unavailable: a usage limit, an outage, a
#                         network error or timeout, or a missing or logged-out CLI. No other failure counts.
#
# The raw output stays on this computer. The script stops before posting if the review holds something
# that looks like a secret, or a home path that could not be removed, or if the pull request has moved on. DEJA_REVIEW_TIMEOUT is the limit
# for Codex in seconds (default 1800), where the timeout command exists. Needs git, gh and perl.
set -euo pipefail
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
umask 077

SELF="$(CDPATH="" cd -- "$(dirname "$0")" && pwd -P)/$(basename "$0")"
ROOT="$(dirname "$(dirname "$SELF")")"
WORK="" # temporary directory with the detached checkout

say() { echo "cross-review: $*" >&2; }
die() { say "$*"; exit 1; }
usage() { sed -n '2,/^set -/p' "$SELF" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }

cleanup() {
  if [[ -n "$WORK" ]]; then
    if [[ -e "$WORK/review" ]]; then
      git -C "$ROOT" worktree remove --force "$WORK/review" >/dev/null 2>&1 || true
    fi
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Reads a review on stdin and prints it without local paths. The arguments are checkout directories,
# whose paths become relative to the repository. Exits with 3, and prints nothing on stdout, if a
# secret or a home path is left. Messages name the kind and line only, never the text itself.
IFS= read -r -d '' SANITIZER <<'PERL' || true
use strict;
use warnings;

local $/;
my $text = <STDIN>;
$text = '' unless defined $text;
$text =~ s/\e\[[0-9;?]*[ -\/]*[@-~]//g;    # terminal colours could split a secret or a path
$text =~ s/\r//g;

my @problems;
sub report {
    my ($label, $before) = @_;
    push @problems, "$label on line " . (1 + ($before =~ tr/\n//));
}

my @secrets = (
    ['a private key',         qr/BEGIN [A-Z ]*PRIVATE KEY/],
    ['a GitHub token',        qr/gh[opusr]_[A-Za-z0-9]{20,}/],
    ['a GitHub token',        qr/github_pat_[A-Za-z0-9_]{20,}/],
    ['an API key',            qr/(?<![A-Za-z0-9_])(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}/],
    ['an AWS key',            qr/(?:AKIA|ASIA)[A-Z0-9]{16}/],
    ['a Slack token',         qr/xox[abeprs]-[A-Za-z0-9-]{10,}/],
    ['a Google key',          qr/AIza[A-Za-z0-9_-]{35}/],
    ['an npm token',          qr/npm_[A-Za-z0-9]{36}/],
    ['a Linear key',          qr/lin_(?:api|oauth)_[A-Za-z0-9]{20,}/],
    ['a JSON web token',      qr/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}/],
    ['authorization details',
        qr/authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+[A-Za-z0-9._~+\/=-]{8,}/i],
    ['a URL with a password',  qr{://[^/\s:@]*:[^/\s@]+@}],
    ['a bearer token',        qr/bearer\s+[A-Za-z0-9._~+\/=-]{20,}/i],
);
sub scan_secrets {
    for (@secrets) {
        my ($label, $pattern) = @$_;
        report($label, substr($text, 0, $-[0])) if $text =~ $pattern;
    }
}
scan_secrets();

# Checkouts, longest first, because one can be inside another. macOS writes the same temporary
# directory with and without /private.
my %roots;
for my $root (@ARGV) {
    next unless $root =~ m{^/[^/]+/.};
    $roots{$root} = 1;
    (my $short = $root) =~ s{^/private/}{/};
    $roots{$short} = 1;
    $roots{"/private$short"} = 1;
}
for my $root (sort { length $b <=> length $a } keys %roots) {
    $text =~ s{(?:file://)?\Q$root\E/+(?=[\w.\x80-\xff-])}{}g;
    $text =~ s{(?:file://)?\Q$root\E/*(?![\w\x80-\xff-]|\.\w)}{.}g;
}

# Any other local path goes away as a whole. Placeholders such as /Users/<name>, /home/$USER and
# /Users/example stay, and so do web addresses. deja-repo-check has the same rules.
my $name  = qr/(?!(?:example|user)\.*(?![\w.\x80-\xff-]))[\w\x80-\xff]/;
my $start = qr{
    /Users/$name
  | (?:(?<![A-Za-z0-9])|(?<=-[A-Z]))/home/$name
  | (?<![A-Za-z0-9])/Volumes/[\w\x80-\xff]
  | (?<![A-Za-z0-9])/private/(?:tmp|var)/[\w\x80-\xff.]
  | (?<![A-Za-z0-9])/var/folders/[\w\x80-\xff]
}x;
if (($ENV{HOME} // '') =~ m{^/[^/]+/.}) {
    my $home = $ENV{HOME};
    $start = qr{\Q$home\E(?![\w\x80-\xff-])|$start};
}
my $url  = qr{https?://(?:[\w.-]+|\[[0-9a-f:.]+\])(?::\d+)?/[\w.~%/-]*}i;
my $tail = qr{(?:\\\ |[^\s"'`<>()\[\]\{\}|,;:*\\])*};
my $line = qr{(?::\d+(?:-\d+)?)*};
# With quotes or brackets around it, a path can have spaces.
$text =~ s{(["'`])(?:file://)?$start[^"'`\n:]*($line)\1}{$1<local-path>$2$1}g;
$text =~ s{\((?:file://)?$start[^()\n:]*($line)\)}{(<local-path>$1)}g;
$text =~ s{($url)|(?:file://)?$start$tail}{defined $1 ? $1 : '<local-path>'}ge;

# Look again, with wider rules than the ones above.
scan_secrets();
(my $rest = $text) =~ s{($url)}{my $u = $1; $u =~ tr{/}{ }; $u}ge;
report('a home path', substr($rest, 0, $-[0]))
    if $rest =~ m{(?:/Users/|(?<![A-Za-z0-9])/home/)$name};
report('an encoded home path', substr($text, 0, $-[0]))
    if $text =~ m{(?:%2F|\\+/)(?:Users|home)(?:%2F|\\+/)$name}i;
if (($ENV{HOME} // '') =~ m{^/[^/]+/.}) {
    my $at = index($text, $ENV{HOME});
    report('the home directory of this account', substr($text, 0, $at)) if $at >= 0;
}

if (@problems) {
    my %seen;
    print STDERR "cross-review: the review has $_\n" for grep { !$seen{$_}++ } @problems;
    exit 3;
}
print $text;
PERL

# sanitize <raw file> <sanitized file> <sha> <first line> [checkout directory...]
sanitize() {
  local raw="$1" out="$2" sha="$3" intro="$4"
  shift 4
  rm -f "$out"
  # The whole comment goes through the sanitizer, with the lines added here.
  if ! printf '%s\n\n%s\n\nReviewed head: %s\n' "$intro" "$(cat "$raw")" "$sha" \
    | perl -e "$SANITIZER" -- "$@" >"$out.partial"; then
    rm -f "$out.partial"
    return 3
  fi
  mv "$out.partial" "$out"
}

# Prints why Codex was unavailable, or fails if the error is of another kind. Only the errors of Codex at
# the end count: "ERROR: ..." or "Error: ...", maybe after a timestamp. The log also has the reviewed code,
# and git and the option parser write "error:". The answer is a fixed text, and so safe to publish.
unavailable_reason() {
  local status="$1" log="$2" errors
  if [[ "$status" == 124 ]]; then echo "timeout"; return; fi
  if [[ "$status" == 127 ]] || tail -n 20 "$log" | grep -qE '(^|[ :])codex: (command )?not found'; then
    echo "CLI not installed"
    return
  fi
  errors="$(tail -n 20 "$log" | grep -E '^([0-9][0-9TZ:.+-]* +)?(ERROR|Error)[: ]' | grep -vi 'disk quota')" \
    || return 1
  matches() { grep -qiE "$1" <<<"$errors"; }
  local http='(http|unexpected status|status code)( error| status| code)*:? *'
  if matches "usage limit|rate[ _-]?limit|insufficient_quota|quota exceeded|exceeded your current quota|too many requests|${http}429"; then
    echo "usage or rate limit"
  elif matches "not logged in|authentication required|codex login|401 unauthorized|${http}401"; then
    echo "not logged in"
  elif matches "service unavailable|bad gateway|gateway time-?out|internal server error|(server|model)[a-z ]* overloaded|${http}5(0[0234]|29)"; then
    echo "service outage"
  elif matches 'stream disconnected|connection (refused|reset|closed|failed|timed out)|(request|operation|stream|response) timed out|error sending request|dns error|network (error|is unreachable)'; then
    echo "network error or timeout"
  else
    return 1
  fi
}

# Runs this script on a repository of its own, with stand-ins for gh and codex.
self_test_posting() {
  local dir="$WORK/e2e" tool sha other status
  mkdir -p "$dir/bin"
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 STUB="$dir"
  export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
  export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
  cat >"$dir/bin/gh" <<'STUB_GH'
#!/usr/bin/env bash
case "$*" in
  *headRefOid*) cat "$STUB/head" ;;
  *title*) echo "A title" ;;
  "pr comment"*) echo "$*" >>"$STUB/posted" ;;
esac
STUB_GH
  cat >"$dir/bin/codex" <<'STUB_CODEX'
#!/usr/bin/env bash
if [[ -f "$STUB/next-head" ]]; then mv "$STUB/next-head" "$STUB/head"; fi
cat "$STUB/review"
STUB_CODEX
  chmod +x "$dir/bin/gh" "$dir/bin/codex"
  git init --quiet --bare "$dir/remote.git"
  git clone --quiet "$dir/remote.git" "$dir/repo" 2>/dev/null
  tool="$dir/repo/scripts/cross-review.sh"
  mkdir "$dir/repo/scripts"
  cp "$SELF" "$tool"
  git -C "$dir/repo" add .
  git -C "$dir/repo" commit --quiet -m one
  other="$(git -C "$dir/repo" rev-parse HEAD)"
  git -C "$dir/repo" push --quiet origin HEAD:refs/heads/main
  git -C "$dir/repo" commit --quiet --allow-empty -m two
  sha="$(git -C "$dir/repo" rev-parse HEAD)"
  git -C "$dir/repo" push --quiet origin HEAD:refs/heads/topic HEAD:refs/pull/7/head

  # posting <exit status> <posted: 0 or 1> <head at the start> <options...>
  posting() {
    local want="$1" posted="$2" receipt="$dir/repo/build/cross-review-pr-7.sha"
    count=$((count + 1))
    echo "$3" >"$dir/head"
    shift 3
    rm -f "$dir/posted" "$receipt"
    status=0
    PATH="$dir/bin:$PATH" "$tool" --pr 7 --out-dir "$dir/out" "$@" 2>"$dir/err" || status=$?
    [[ "$status" == "$want" ]] || die "self-test: case $count ended with $status: $(cat "$dir/err")"
    if ((posted)); then
      [[ -s "$dir/posted" && "$(cat "$receipt")" == "$sha" ]] || die "self-test: case $count has no receipt"
    else
      [[ ! -e "$dir/posted" && ! -e "$receipt" ]] || die "self-test: case $count posted or left a receipt"
    fi
  }
  local all=(--branch topic --title "A title" --post --receipt-dir "$dir/repo")
  echo "- [P2] A finding" >"$dir/review"
  posting 0 1 "$sha" "${all[@]}"
  posting 0 1 "$sha" --post --receipt-dir "$dir/repo"
  posting 0 0 "$sha"
  posting 2 0 "$sha" --receipt-dir "$dir/repo"
  posting 1 0 "$other" "${all[@]}"
  posting 1 0 "$other" --branch topic --title "A title"
  echo "$other" >"$dir/next-head" # a push during the review
  posting 1 0 "$sha" "${all[@]}"
  echo "postgres://app:""hunter2@db.example.com/x" >"$dir/review"
  posting 1 0 "$sha" "${all[@]}"
}

self_test() {
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/deja-cross-review.XXXXXX")"
  WORK="$(cd "$WORK" && pwd -P)"
  # Paths and secrets are put together here, so that this file passes deja-repo-check.
  local users="/Users" linux="/home" volumes="/Volumes" private="/private"
  local sha=0123456789abcdef0123456789abcdef01234567
  local checkout="$private/var/folders/zz/T/deja-cross-review.1/review"
  local repo="$users/alice/dev/deja" token=abcdefghijklmnopqrstuvwxyz0123456789 count=0
  export HOME="$users/alice"

  run() {
    printf '%s\n' "$1" >"$WORK/raw"
    sanitize "$WORK/raw" "$WORK/out" "$sha" "Intro" "$checkout" "$repo" 2>"$WORK/err"
  }
  becomes() {
    count=$((count + 1))
    run "$1" || die "self-test: case $count was refused: $(cat "$WORK/err")"
    [[ "$(cat "$WORK/out")" == "Intro

$2

Reviewed head: $sha" ]] || die "self-test: case $count is wrong: $(cat "$WORK/out")"
  }
  refused() {
    count=$((count + 1))
    if run "$1"; then die "self-test: case $count was not refused"; fi
    [[ ! -e "$WORK/out" && ! -e "$WORK/out.partial" ]] || die "self-test: case $count left a file"
    if grep -qF "$token" "$WORK/err"; then die "self-test: case $count shows the secret"; fi
  }

  becomes "- [P1] Bug — $checkout/crates/a/src/lib.rs:3-9" "- [P1] Bug — crates/a/src/lib.rs:3-9"
  becomes "${checkout#"$private"}/Cargo.toml" "Cargo.toml"
  becomes "[lib]($repo/src/lib.rs#L3) and file://$repo/README.md" "[lib](src/lib.rs#L3) and README.md"
  becomes "in $checkout, or $repo." "in ., or .."
  becomes "$repo-wt/other/src/a.rs:7" "<local-path>:7"
  becomes "$users/alice/.cargo/config.toml:4 fails" "<local-path>:4 fails"
  becomes "$users/bob and -I$linux/bob/include" "<local-path> and -I<local-path>"
  becomes "\`$volumes/My Disk/x.rs:12\` ($volumes/My Disk/y.rs) $volumes/ssd/a\\ b/c" \
    "\`<local-path>:12\` (<local-path>) <local-path>"
  becomes "$private/tmp/scratch/log.txt" "<local-path>"
  becomes $'\e[31m'"$users/al"$'\e[0m'"ice/x" "<local-path>"
  becomes "https://example.com$linux/page and http://[::1]:3000$linux/page" \
    "https://example.com$linux/page and http://[::1]:3000$linux/page"
  becomes "$users/example/app, $users/<name>/app, $linux/\$USER, $users/..." \
    "$users/example/app, $users/<name>/app, $linux/\$USER, $users/..."
  becomes "http://localhost:3000/a and ssh://git@example.com:22/x, me@example.com" \
    "http://localhost:3000/a and ssh://git@example.com:22/x, me@example.com"
  becomes "a task-list-that-has-a-long-name and Authorization: Bearer <token>" \
    "a task-list-that-has-a-long-name and Authorization: Bearer <token>"

  refused "-----BEGIN RSA PRIVATE"" KEY-----"
  refused "-----BEGIN PRIVATE"" KEY-----"
  refused "ghp""_$token"
  refused "gho""_$token"
  refused "github_""pat_$token"
  refused "key = \"sk""-proj-$token\""
  refused "Authorization: ""Bearer $token"
  refused "\"authorization\": \"""bearer $token\""
  refused "ghp"$'\e[0m'"_$token"
  refused "postgres://app:""$token@db.example.com/x"
  refused "https://user:""hunter2@example.com"
  refused "redis://:""hunter2@localhost:6379/0"
  refused "http://localhost:3000$users/alice/x"
  refused "?file=%2FUsers%2Fbob%2Fx"

  reason() {
    count=$((count + 1))
    printf '%s\n' "$3" >"$WORK/log"
    [[ "$(unavailable_reason "$2" "$WORK/log" || echo none)" == "$1" ]] \
      || die "self-test: case $count has the wrong reason"
  }
  reason "usage or rate limit" 1 "ERROR: You've hit your usage limit."
  reason "service outage" 1 "ERROR: unexpected status 503 Service Unavailable"
  reason "not logged in" 1 "ERROR: unexpected status 401 Unauthorized"
  reason "network error or timeout" 1 "ERROR: stream disconnected before completion"
  reason "timeout" 124 ""
  reason "CLI not installed" 127 ""
  reason "usage or rate limit" 1 "ERROR: unexpected status 429 Too Many Requests"
  reason "usage or rate limit" 1 "ERROR: Quota exceeded. Check your plan and billing details."
  reason "usage or rate limit" 1 "2026-01-02T03:04:05.678Z ERROR codex_core: rate limit reached"
  reason "service outage" 1 "Error: HTTP 502"
  reason "not logged in" 1 "Error: Not logged in"
  reason "network error or timeout" 1 "ERROR: connection refused"
  reason "network error or timeout" 1 "ERROR: request timed out"
  reason "CLI not installed" 1 "bash: codex: command not found"
  reason none 1 "ERROR: Disk quota exceeded"
  reason none 1 "ERROR: No space left on line 429"
  reason none 1 "ERROR: exit status 503"
  reason none 1 "error: RPC failed; curl 28 Operation timed out"
  reason none 1 "error: pathspec 'quota' did not match any file(s) known to git"
  reason none 1 "error: unexpected argument '--foo' found"
  reason none 1 "fatal: bad revision"
  reason none 1 "the code handles a rate limit"
  self_test_posting
  echo "cross-review: self-test passed ($count cases)"
}

run_codex() {
  local limit=()
  command -v codex >/dev/null 2>&1 || return 127
  if command -v timeout >/dev/null 2>&1; then limit=(timeout "${DEJA_REVIEW_TIMEOUT:-1800}"); fi
  # The final review goes to stdout, and progress to stderr.
  (cd "$CHECKOUT" && ${limit[@]+"${limit[@]}"} codex review --base "$BASE" --title "$TITLE") \
    </dev/null >"$OUT_DIR/review.raw.md" 2>"$OUT_DIR/codex.log"
}

run_claude() {
  local prompt status=0
  command -v claude-worker >/dev/null 2>&1 || die "claude-worker is not installed; leave the PR in draft"
  prompt="Review the changes of pull request #$PR ($TITLE) against $BASE. Report only real problems that
the changes cause: correctness, data loss, privacy, security, crashes and broken contracts. Give each
finding a priority from P0 to P3, a path relative to the repository with a line number, and a concrete
failure scenario. Never quote secrets or absolute local paths. If there are no findings, say so."
  claude-worker run --mode review --cwd "$CHECKOUT" --diff-base "$BASE" --human --prompt "$prompt" \
    </dev/null >"$OUT_DIR/claude.log" 2>&1 || status=$?
  if ((status != 0)) || ! grep -qx 'Status: ok' "$OUT_DIR/claude.log"; then
    die "claude-worker failed too (see $OUT_DIR/claude.log); leave the PR in draft"
  fi
  # The lines above the result name local log files.
  sed '1,/^--- Result ---$/d' "$OUT_DIR/claude.log" >"$OUT_DIR/review.raw.md"
}

main() {
  PR="" BASE="origin/main" BRANCH="" TITLE="" OUT_DIR="" CHECKOUT=""
  local post=0 receipt_dir="" fallback=0
  if [[ "${1:-}" == --self-test ]]; then
    (($# == 1)) || usage
    self_test
    return
  fi
  while (($#)); do
    case "$1" in
      --pr | --base | --branch | --title | --out-dir | --receipt-dir)
        [[ $# -ge 2 && -n "$2" ]] || usage
        case "$1" in
          --pr) PR="$2" ;;
          --base) BASE="$2" ;;
          --branch) BRANCH="$2" ;;
          --title) TITLE="$2" ;;
          --out-dir) OUT_DIR="$2" ;;
          --receipt-dir) receipt_dir="$2" ;;
        esac
        shift 2
        ;;
      --post) post=1; shift ;;
      --fallback-claude) fallback=1; shift ;;
      *) usage ;;
    esac
  done
  [[ "$PR" =~ ^[1-9][0-9]*$ ]] || usage
  [[ "$BASE" != -* ]] || usage
  if [[ -n "$receipt_dir" ]]; then
    ((post)) || { say "--receipt-dir needs --post: a receipt stands for a posted review"; exit 2; }
    receipt_dir="$(git -C "$receipt_dir" rev-parse --show-toplevel)" || die "--receipt-dir is not a worktree"
  fi
  if [[ -n "$OUT_DIR" ]]; then
    mkdir -p "$OUT_DIR"
  else
    OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/deja-cross-review-out.XXXXXX")"
  fi
  OUT_DIR="$(CDPATH="" cd -- "$OUT_DIR" && pwd -P)"
  rm -f "$OUT_DIR/review.raw.md" "$OUT_DIR/review.md" "$OUT_DIR/codex.log" "$OUT_DIR/claude.log"
  cd "$ROOT"

  local pr_head source sha
  pr_head="$(gh pr view "$PR" --json headRefOid --jq .headRefOid)" || die "gh cannot read PR $PR"
  [[ -n "$TITLE" ]] || TITLE="$(gh pr view "$PR" --json title --jq .title)"
  # The pull request ref also exists for forks. A branch given by hand is taken from origin.
  source="refs/pull/$PR/head"
  if [[ -n "$BRANCH" ]]; then source="refs/heads/$BRANCH"; fi
  git fetch --quiet origin || die "git fetch failed"
  git fetch --quiet --no-tags origin "$source" || die "origin has no $source"
  sha="$(git rev-parse --verify 'FETCH_HEAD^{commit}')"
  [[ "$pr_head" == "$sha" ]] || die "$source is at $sha, but the head of PR $PR is $pr_head"

  WORK="$(mktemp -d "${TMPDIR:-/tmp}/deja-cross-review.XXXXXX")"
  WORK="$(cd "$WORK" && pwd -P)"
  CHECKOUT="$WORK/review"
  git worktree add --quiet --detach "$CHECKOUT" "$sha"
  git -C "$CHECKOUT" rev-parse --verify --quiet "$BASE^{commit}" >/dev/null || die "unknown base: $BASE"

  say "reviewing PR $PR at $sha against $BASE"
  local status=0 reason intro="Cross-review by Codex"
  run_codex || status=$?
  if ((status != 0)); then
    touch "$OUT_DIR/codex.log"
    reason="$(unavailable_reason "$status" "$OUT_DIR/codex.log")" \
      || die "codex review failed with status $status (see $OUT_DIR/codex.log)"
    ((fallback)) || die "Codex is unavailable ($reason); --fallback-claude reviews with claude-worker"
    say "Codex is unavailable ($reason), so claude-worker reviews"
    intro="Self-review fallback (Codex limit/unavailable: $reason)"
    run_claude
  fi
  grep -q '[^[:space:]]' "$OUT_DIR/review.raw.md" || die "the review is empty (see $OUT_DIR)"
  [[ "$(git -C "$CHECKOUT" rev-parse HEAD)" == "$sha" ]] || die "the checkout moved during the review"

  # Paths into any worktree of this repository become relative.
  local roots=() entry
  while IFS= read -r entry; do
    roots+=("${entry#worktree }")
  done < <(git worktree list --porcelain | grep '^worktree ')
  sanitize "$OUT_DIR/review.raw.md" "$OUT_DIR/review.md" "$sha" "$intro" ${roots[@]+"${roots[@]}"} \
    || die "nothing was posted; the raw review is in $OUT_DIR"

  if ((post)); then
    # The review can take long enough for another push.
    pr_head="$(gh pr view "$PR" --json headRefOid --jq .headRefOid)" || die "gh cannot read PR $PR"
    [[ "$pr_head" == "$sha" ]] || die "nothing was posted: PR $PR moved to $pr_head during the review"
    gh pr comment "$PR" --body-file "$OUT_DIR/review.md" >&2 || die "gh could not post the review"
  fi
  if [[ -n "$receipt_dir" ]]; then
    mkdir -p "$receipt_dir/build"
    printf '%s\n' "$sha" >"$receipt_dir/build/cross-review-pr-$PR.sha"
    if [[ "$(git -C "$receipt_dir" rev-parse HEAD)" != "$sha" ]]; then
      say "warning: the receipt is for $sha, which is not the HEAD of --receipt-dir"
    fi
  fi
  say "sanitized review: $OUT_DIR/review.md"
}

main "$@"
