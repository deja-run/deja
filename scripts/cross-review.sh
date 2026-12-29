#!/usr/bin/env bash
# Reviews the pushed head of a pull request with Codex in a detached checkout, and removes local
# paths from the review before anything is published.
#
#   scripts/cross-review.sh --pr <N> [options]
#   scripts/cross-review.sh --self-test
#
#   --base <ref>          Compare with this ref (default: origin/main)
#   --commit <sha>        Review only the changes of this commit, in a checkout of it. It has to be in the
#                         pull request, and not in its base branch. Not together with --base
#   --branch <branch>     Branch of the pull request (default: read with gh)
#   --title <title>       Title for the review (default: read with gh)
#   --out-dir <dir>       Keep the raw and the sanitized review here (default: a temporary directory)
#   --post                Post the sanitized review as a comment on the pull request
#   --receipt-dir <dir>   After posting, write the reviewed SHA to <dir>/build/cross-review-pr-<N>.sha.
#                         Needs --post. With --commit, the commit has to be the head, not a merge, and either
#                         the only commit of the pull request or the next one after the SHA in the
#                         existing receipt
#   --fallback-claude     Review with claude-worker if Codex is unavailable: a usage limit, an outage, a
#                         network error or timeout, or a missing or logged-out CLI. No other failure counts.
#
# The raw output stays on this computer. The script stops before posting if the review holds something
# that looks like a secret, or a home path that could not be removed, or if the pull request has moved on. DEJA_REVIEW_TIMEOUT is the limit
# for Codex in seconds (default 1800), where the timeout command exists. Codex runs without RUSTC_WRAPPER,
# because a wrapper such as sccache fails in its read-only sandbox. Needs git, gh and perl.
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

# sanitize <raw file> <sanitized file> <last line> <first line> [checkout directory...]
sanitize() {
  local raw="$1" out="$2" outro="$3" intro="$4"
  shift 4
  rm -f "$out"
  # The whole comment goes through the sanitizer, with the lines added here.
  if ! printf '%s\n\n%s\n\n%s\n' "$intro" "$(cat "$raw")" "$outro" \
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
  local dir="$WORK/e2e" tool sha other outside next main_next merge after prior="" status
  mkdir -p "$dir/bin"
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 STUB="$dir"
  export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
  export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
  cat >"$dir/bin/gh" <<'STUB_GH'
#!/usr/bin/env bash
case "$*" in
  *headRefOid*) cat "$STUB/head" ;;
  *baseRefName*) cat "$STUB/base" ;;
  *title*) echo "A title" ;;
  "pr comment"*) echo "$*" >>"$STUB/posted" ;;
esac
STUB_GH
  cat >"$dir/bin/codex" <<'STUB_CODEX'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$STUB/codex-args"
git rev-parse HEAD >"$STUB/checkout"
if [[ -n "${RUSTC_WRAPPER+set}" ]]; then echo "error: RUSTC_WRAPPER is set" >&2; exit 1; fi
if [[ -f "$STUB/codex-error" ]]; then cat "$STUB/codex-error" >&2; exit 1; fi
if [[ -f "$STUB/next-head" ]]; then mv "$STUB/next-head" "$STUB/head"; fi
cat "$STUB/review"
STUB_CODEX
  cat >"$dir/bin/claude-worker" <<'STUB_CLAUDE'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$STUB/claude-args"
[[ "$4" == --cwd ]] && git -C "$5" rev-parse HEAD >"$STUB/checkout"
printf '%s\n' "Status: ok" "--- Result ---" "No findings"
STUB_CLAUDE
  chmod +x "$dir/bin/gh" "$dir/bin/codex" "$dir/bin/claude-worker"
  echo main >"$dir/base" # without this file, the stand-in for gh fails
  export RUSTC_WRAPPER=sccache # the stand-in for codex fails if it sees this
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
  outside="$(git -C "$dir/repo" commit-tree -p "$other" -m three "$other^{tree}")"

  # posting <exit status> <posted: 0 or 1> <head at the start> <options...>
  # A receipt with the text of $prior exists before, if that is set.
  posting() {
    local want="$1" posted="$2" head="$3" receipt="$dir/repo/build/cross-review-pr-7.sha"
    count=$((count + 1))
    echo "$head" >"$dir/head"
    shift 3
    rm -f "$dir/posted" "$dir/codex-args" "$dir/claude-args" "$dir/checkout" "$receipt"
    if [[ -n "$prior" ]]; then echo "$prior" >"$receipt"; fi
    status=0
    PATH="$dir/bin:$PATH" "$tool" --pr 7 --out-dir "$dir/out" "$@" 2>"$dir/err" || status=$?
    [[ "$status" == "$want" ]] || die "self-test: case $count ended with $status: $(cat "$dir/err")"
    if ((posted)); then
      [[ -s "$dir/posted" && "$(cat "$receipt")" == "$head" ]] || die "self-test: case $count has no receipt"
    else
      [[ ! -e "$dir/posted" ]] || die "self-test: case $count posted"
      [[ "$(cat "$receipt" 2>/dev/null)" == "$prior" ]] || die "self-test: case $count changed the receipt"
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

  # called_with <file> <arguments...>: a stand-in got these arguments, maybe among others.
  called_with() {
    local file="$dir/$1"
    shift
    [[ "$(tr '\n' ' ' <"$file")" == *"$* "* ]] || die "self-test: case $count: no '$*' in $(cat "$file")"
  }
  echo "- [P2] A finding" >"$dir/review"
  posting 0 1 "$sha" "${all[@]}"
  called_with codex-args review --base origin/main --title A title
  posting 0 1 "$sha" "${all[@]}" --commit "$sha"
  called_with codex-args review --commit "$sha" --title A title
  grep -qx "Reviewed head: $sha" "$dir/out/review.md" || die "self-test: --commit does not name the head"
  posting 0 1 "$sha" "${all[@]}" --commit "${sha:0:12}"
  called_with codex-args review --commit "$sha"
  # refuses <exit status> <message> <head> <options...>: nothing is reviewed or posted.
  refuses() {
    local want="$1" message="$2"
    shift 2
    posting "$want" 0 "$@"
    grep -qF -- "$message" "$dir/err" || die "self-test: case $count: no '$message' in: $(cat "$dir/err")"
    [[ ! -e "$dir/checkout" ]] || die "self-test: case $count ran a review"
  }
  # reviewed_at <commit>: the detached checkout was at this commit.
  reviewed_at() {
    [[ "$(cat "$dir/checkout")" == "$1" ]] || die "self-test: case $count reviewed the wrong checkout"
  }
  refuses 2 "exclude each other" "$sha" "${all[@]}" --commit "$sha" --base origin/main
  refuses 2 "exclude each other" "$sha" "${all[@]}" --base origin/main --commit "$sha"
  refuses 2 "--commit <sha>" "$sha" "${all[@]}" --commit --post
  refuses 2 "--commit <sha>" "$sha" "${all[@]}" --commit HEAD
  refuses 1 "unknown commit" "$sha" "${all[@]}" --commit 0123456789abcdef0123456789abcdef01234567
  refuses 1 "is not part of PR 7" "$sha" "${all[@]}" --commit "$outside"
  refuses 1 "is already in origin/main" "$sha" "${all[@]}" --commit "$other"
  refuses 1 "is already in origin/main" "$sha" --post --commit "$other"

  # A second commit on the branch, and then a merge of a newer main.
  # push_topic <commit>: makes this commit the head of the pull request.
  push_topic() { git -C "$dir/repo" push --quiet --force origin "$1:refs/heads/topic" "$1:refs/pull/7/head"; }
  local tree="$other^{tree}"
  next="$(git -C "$dir/repo" commit-tree -p "$sha" -m next "$tree")"
  push_topic "$next"
  refuses 1 "use --base origin/main" "$next" "${all[@]}" --commit "$next"
  refuses 1 "no receipt for $sha" "$next" "${all[@]}" --commit "$sha"
  prior="$sha"
  posting 0 1 "$next" "${all[@]}" --commit "$next"
  reviewed_at "$next"
  prior="$other"
  refuses 1 "use --base $other" "$next" "${all[@]}" --commit "$next"
  prior="${sha:0:12}"
  refuses 1 "use --base origin/main" "$next" "${all[@]}" --commit "$next"
  prior=""
  posting 0 0 "$next" --commit "$sha"
  reviewed_at "$sha"
  grep -qx "Reviewed commit: $sha" "$dir/out/review.md" || die "self-test: --commit names the wrong commit"
  if grep -q "Reviewed head" "$dir/out/review.md"; then die "self-test: an older commit counts as the head"; fi
  # With another base branch, the same head is the only commit.
  git -C "$dir/repo" push --quiet origin "$sha:refs/heads/stacked"
  echo stacked >"$dir/base"
  posting 0 1 "$next" "${all[@]}" --commit "$next"
  refuses 1 "is already in origin/stacked" "$next" --commit "$sha"
  : >"$dir/base"
  refuses 1 "gh names no base branch" "$next" --commit "$next"
  rm "$dir/base"
  refuses 1 "gh cannot read the base branch" "$next" --commit "$next"
  prior="$sha"
  refuses 1 "gh cannot read the base branch" "$next" "${all[@]}" --commit "$next"
  prior=""
  echo main >"$dir/base"

  main_next="$(git -C "$dir/repo" commit-tree -p "$other" -m main "$tree")"
  git -C "$dir/repo" push --quiet origin "$main_next:refs/heads/main"
  merge="$(git -C "$dir/repo" commit-tree -p "$next" -p "$main_next" -m merge "$tree")"
  after="$(git -C "$dir/repo" commit-tree -p "$merge" -m after "$tree")"
  prior="$next"
  push_topic "$merge"
  refuses 1 "is a merge or a root commit, which --commit cannot cover; use --base origin/main" \
    "$merge" "${all[@]}" --commit "$merge"
  posting 0 1 "$merge" "${all[@]}" --base origin/main
  push_topic "$after"
  refuses 1 "use --base origin/main" "$after" "${all[@]}" --commit "$after" # the merge is unreviewed
  prior="$merge"
  posting 0 1 "$after" "${all[@]}" --commit "$after"
  prior=""
  merge="$(git -C "$dir/repo" commit-tree -p "$other" -p "$main_next" -m merge "$tree")"
  push_topic "$merge" # all parents are in the base branch
  refuses 1 "is a merge or a root commit" "$merge" "${all[@]}" --commit "$merge"
  merge="$(git -C "$dir/repo" commit-tree -m root "$tree")"
  push_topic "$merge"
  refuses 1 "is a merge or a root commit" "$merge" "${all[@]}" --commit "$merge"
  push_topic "$sha"

  echo "ERROR: You've hit your usage limit." >"$dir/codex-error"
  posting 1 0 "$sha" "${all[@]}" --commit "$sha"
  posting 0 1 "$sha" "${all[@]}" --commit "$sha" --fallback-claude
  called_with claude-args --diff-base "$sha^1"
  posting 0 1 "$sha" "${all[@]}" --fallback-claude
  called_with claude-args --diff-base origin/main
  push_topic "$next"
  posting 0 0 "$next" --commit "$sha" --fallback-claude
  called_with claude-args --diff-base "$sha^1"
  reviewed_at "$sha"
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
    sanitize "$WORK/raw" "$WORK/out" "Reviewed head: $sha" "Intro" "$checkout" "$repo" 2>"$WORK/err"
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
  local limit=() scope=(--base "$BASE")
  if [[ -n "$COMMIT_SHA" ]]; then scope=(--commit "$COMMIT_SHA"); fi
  command -v codex >/dev/null 2>&1 || return 127
  if command -v timeout >/dev/null 2>&1; then limit=(timeout "${DEJA_REVIEW_TIMEOUT:-1800}"); fi
  # The final review goes to stdout, and progress to stderr.
  (cd "$CHECKOUT" && env -u RUSTC_WRAPPER ${limit[@]+"${limit[@]}"} \
    codex review "${scope[@]}" --title "$TITLE") \
    </dev/null >"$OUT_DIR/review.raw.md" 2>"$OUT_DIR/codex.log"
}

run_claude() {
  local prompt status=0 diff_base="$BASE" changes="the changes of pull request #$PR ($TITLE) against $BASE"
  if [[ -n "$COMMIT_SHA" ]]; then
    diff_base="$COMMIT_SHA^1"
    git -C "$CHECKOUT" rev-parse --verify --quiet "$diff_base^{commit}" >/dev/null \
      || die "claude-worker cannot review $COMMIT_SHA, because it has no parent"
    changes="only the changes of commit $COMMIT_SHA of pull request #$PR ($TITLE)"
  fi
  command -v claude-worker >/dev/null 2>&1 || die "claude-worker is not installed; leave the PR in draft"
  prompt="Review $changes. Report only real problems that
the changes cause: correctness, data loss, privacy, security, crashes and broken contracts. Give each
finding a priority from P0 to P3, a path relative to the repository with a line number, and a concrete
failure scenario. Never quote secrets or absolute local paths. If there are no findings, say so."
  claude-worker run --mode review --cwd "$CHECKOUT" --diff-base "$diff_base" --human --prompt "$prompt" \
    </dev/null >"$OUT_DIR/claude.log" 2>&1 || status=$?
  if ((status != 0)) || ! grep -qx 'Status: ok' "$OUT_DIR/claude.log"; then
    die "claude-worker failed too (see $OUT_DIR/claude.log); leave the PR in draft"
  fi
  # The lines above the result name local log files.
  sed '1,/^--- Result ---$/d' "$OUT_DIR/claude.log" >"$OUT_DIR/review.raw.md"
}

# check_coverage <base commit> <receipt file>: stops unless a review of only COMMIT_SHA, the head, leaves
# nothing of the pull request unreviewed.
check_coverage() {
  local base="$1" receipt="$2" previous="" parents merges instead="$PR_BASE"
  parents="$(git rev-parse "$COMMIT_SHA^@")" || die "cannot read the parents of $COMMIT_SHA"
  # A merge can undo changes of the base branch, and its diff to the first parent does not show that.
  [[ "$parents" =~ ^[0-9a-f]{40,64}$ ]] \
    || die "no receipt: $COMMIT_SHA is a merge or a root commit, which --commit cannot cover; use --base $PR_BASE"
  if git merge-base --is-ancestor "$parents" "$base"; then return; fi
  if [[ -f "$receipt" ]]; then previous="$(cat "$receipt")"; fi
  if [[ "$previous" =~ ^[0-9a-f]{40}$ ]]; then
    [[ "$parents" != "$previous" ]] || return 0
    # Comparing with the last receipt is enough if the commits after it have no merge.
    if git merge-base --is-ancestor "$previous" "$COMMIT_SHA" 2>/dev/null \
      && merges="$(git rev-list --merges "$previous..$COMMIT_SHA")" && [[ -z "$merges" ]]; then
      instead="$previous"
    fi
  fi
  die "no receipt: --commit does not cover the earlier unreviewed commits of PR $PR; use --base $instead"
}

main() {
  PR="" PR_BASE="" BASE="" COMMIT_SHA="" BRANCH="" TITLE="" OUT_DIR="" CHECKOUT=""
  local post=0 receipt_dir="" fallback=0 commit=""
  if [[ "${1:-}" == --self-test ]]; then
    (($# == 1)) || usage
    self_test
    return
  fi
  while (($#)); do
    case "$1" in
      --pr | --base | --commit | --branch | --title | --out-dir | --receipt-dir)
        [[ $# -ge 2 && -n "$2" ]] || usage
        case "$1" in
          --pr) PR="$2" ;;
          --base) BASE="$2" ;;
          --commit) commit="$2" ;;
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
  [[ "$BASE" != -* && "$commit" =~ ^([0-9a-fA-F]{4,64})?$ ]] || usage
  [[ -z "$BASE" || -z "$commit" ]] || { say "--base and --commit exclude each other"; exit 2; }
  BASE="${BASE:-origin/main}"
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

  local status=0 reason intro="Cross-review by Codex" outro="Reviewed head: $sha" base_sha
  if [[ -n "$commit" ]]; then
    COMMIT_SHA="$(git rev-parse --verify --quiet "$commit^{commit}")" || die "unknown commit: $commit"
    PR_BASE="$(gh pr view "$PR" --json baseRefName --jq .baseRefName)" \
      || die "gh cannot read the base branch of PR $PR"
    [[ -n "$PR_BASE" ]] || die "gh names no base branch for PR $PR"
    git fetch --quiet --no-tags origin "+refs/heads/$PR_BASE:refs/remotes/origin/$PR_BASE" \
      || die "origin has no branch $PR_BASE"
    PR_BASE="origin/$PR_BASE"
    base_sha="$(git rev-parse --verify "refs/remotes/$PR_BASE^{commit}")"
    git merge-base --is-ancestor "$COMMIT_SHA" "$sha" || die "$COMMIT_SHA is not part of PR $PR"
    if git merge-base --is-ancestor "$COMMIT_SHA" "$base_sha"; then
      die "$COMMIT_SHA is already in $PR_BASE, and so not part of PR $PR"
    fi
    if [[ "$COMMIT_SHA" != "$sha" ]]; then outro="Reviewed commit: $COMMIT_SHA"; fi
    # A receipt allows a merge of the head, so the reviews have to cover all commits.
    if [[ -n "$receipt_dir" ]]; then
      [[ "$COMMIT_SHA" == "$sha" ]] || die "no receipt for $COMMIT_SHA, because the head of PR $PR is $sha"
      check_coverage "$base_sha" "$receipt_dir/build/cross-review-pr-$PR.sha"
    fi
  fi

  WORK="$(mktemp -d "${TMPDIR:-/tmp}/deja-cross-review.XXXXXX")"
  WORK="$(cd "$WORK" && pwd -P)"
  CHECKOUT="$WORK/review"
  git worktree add --quiet --detach "$CHECKOUT" "${COMMIT_SHA:-$sha}"
  if [[ -n "$COMMIT_SHA" ]]; then
    say "reviewing commit $COMMIT_SHA of PR $PR"
  else
    git -C "$CHECKOUT" rev-parse --verify --quiet "$BASE^{commit}" >/dev/null || die "unknown base: $BASE"
    say "reviewing PR $PR at $sha against $BASE"
  fi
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
  if [[ -n "$COMMIT_SHA" ]]; then intro="$intro, only of commit $COMMIT_SHA"; fi
  grep -q '[^[:space:]]' "$OUT_DIR/review.raw.md" || die "the review is empty (see $OUT_DIR)"
  [[ "$(git -C "$CHECKOUT" rev-parse HEAD)" == "${COMMIT_SHA:-$sha}" ]] || die "the checkout moved during the review"

  # Paths into any worktree of this repository become relative.
  local roots=() entry
  while IFS= read -r entry; do
    roots+=("${entry#worktree }")
  done < <(git worktree list --porcelain | grep '^worktree ')
  sanitize "$OUT_DIR/review.raw.md" "$OUT_DIR/review.md" "$outro" "$intro" ${roots[@]+"${roots[@]}"} \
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
