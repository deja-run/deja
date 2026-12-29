#!/usr/bin/env bash
# Checks the changelog fragments in CHANGELOG.d/ and merges them into CHANGELOG.md.
#
#   scripts/changelog-assemble.sh --check   [--dir <dir>]
#   scripts/changelog-assemble.sh --preview [--dir <dir>] [--changelog <path>]
#   scripts/changelog-assemble.sh --apply   [--dir <dir>] [--changelog <path>]
#   scripts/changelog-assemble.sh --self-test
#
# --check    Validates every fragment: each *.md file of the directory, except README.md
# --preview  Prints the merged changelog, and changes nothing
# --apply    Merges the fragments into the [Unreleased] section, and deletes them. Without fragments, it
#            changes nothing
#
# --dir and --changelog default to CHANGELOG.d and CHANGELOG.md of the repository. Entries go to the end
# of their section, in the order of the fragment file names. Missing sections are created in the order of
# Keep a Changelog. "../" at the start of a link target goes away outside of code, because the changelog is one directory
# higher than the fragments. CHANGELOG.d/README.md describes the format. Needs perl.
set -euo pipefail
export LC_ALL=C # the same file order everywhere

SELF="$(CDPATH="" cd -- "$(dirname "$0")" && pwd -P)/$(basename "$0")"
ROOT="$(dirname "$(dirname "$SELF")")"
PARTIAL="" # new changelog that is not in place yet
TEST_DIR=""

say() { printf 'changelog-assemble: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }
usage() { sed -n '2,/^set -/p' "$SELF" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }

cleanup() {
  if [[ -n "$PARTIAL" ]]; then rm -f "$PARTIAL"; fi
  if [[ -n "$TEST_DIR" ]]; then rm -rf "$TEST_DIR"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Arguments: the changelog, or an empty string to validate only, and then the fragments. Prints the merged
# changelog. If anything is wrong, it reports every problem, prints nothing on stdout and exits with 1.
IFS= read -r -d '' ASSEMBLER <<'PERL' || true
use strict;
use warnings;

my @order = qw(Added Changed Deprecated Removed Fixed Security);
my %rank  = map { $order[$_] => $_ } 0 .. $#order;
my ($changelog, @fragments) = @ARGV;
my (@problems, %entries);

sub name_of { my ($name) = $_[0] =~ m{([^/]+)\z}; return $name }

sub lines_of {
    my ($path) = @_;
    open(my $file, '<:raw', $path) or die 'changelog-assemble: cannot read ' . name_of($path) . ": $!\n";
    local $/;
    my $text = <$file>;
    $text = '' unless defined $text;
    push @problems, name_of($path) . ': is not UTF-8' unless utf8::decode(my $copy = $text);
    $text =~ s/\r\n/\n/g;
    $text =~ s/\n\z//;
    return split /\n/, $text, -1;
}

sub trim_end { my ($lines) = @_; pop @$lines while @$lines && $lines->[-1] !~ /\S/ }

# Removes "../" from the start of link targets, also after spaces or a line break, but not in code.
sub rebase_links {
    my (@out, @prose, $fence);
    my $flush = sub {
        return unless @prose;
        my $text = join "\n", @prose;
        # In this order: escaped characters, code spans, other backticks, links.
        $text =~ s{(\\[\\`\]]|(`++)(?:.*?[^`])\2(?!`)|`++)|\]\((\s*<?[ \t]*)\.\./}
                  {defined $1 ? $1 : "]($3"}gse;
        push @out, split /\n/, $text;
        @prose = ();
    };
    for my $line (@_) {
        # A new entry also ends a fence that was not closed.
        if ($line =~ /^- /) { $flush->(); undef $fence }
        if (defined $fence) {
            push @out, $line;
            undef $fence if $line =~ /^[ \t]*(`{3,}|~{3,})[ \t]*$/ && index($1, $fence) == 0;
        }
        elsif ($line =~ /^[ \t]*(?:(?:[-*+]|\d+[.)])[ \t]+)*(`{3,}(?!.*`)|~{3,})/) {
            $fence = $1;
            $flush->();
            push @out, $line;
        }
        elsif ($line eq '') { $flush->(); push @out, $line }
        else                { push @prose, $line }
    }
    $flush->();
    return @out;
}

sub read_fragment {
    my ($path) = @_;
    my $name = name_of($path);
    if (-l $path || !-f _) { push @problems, "$name: is not a regular file"; return }
    my @lines = lines_of($path);
    if (!grep { /\S/ } @lines) { push @problems, "$name: is empty"; return }

    my ($section, $heading_line, $body, $early);
    my $finish = sub {
        return unless defined $section;
        push @problems, "$name:$heading_line: no \"- \" entry under ### $section" unless @$body;
        trim_end($body);
        push @{ $entries{$section} }, rebase_links(@$body);
    };
    for my $i (0 .. $#lines) {
        my ($line, $at) = ($lines[$i], "$name:" . ($i + 1));
        if ($line =~ /^#/) {
            if ($line =~ /^###[ \t]+(.*?)[ \t]*$/) {
                $finish->();
                ($section, $heading_line, $body) = ($1, $i + 1, []);
                push @problems, "$at: unknown section \"$1\"; use one of: @order" unless exists $rank{$1};
            }
            else {
                push @problems, "$at: only \"### <Section>\" headings are allowed";
            }
        }
        elsif ($line !~ /\S/) {
            push @$body, '' if $body && @$body;
        }
        elsif (!defined $section) {
            push @problems, "$at: text before the first \"### <Section>\" heading" unless $early++;
        }
        elsif ($line =~ /^- +\S/ || ($line =~ /^[ \t]/ && @$body)) {
            push @$body, $line;
        }
        else {
            push @problems, "$at: expected an entry that starts with \"- \", or its indented continuation";
        }
    }
    $finish->();
}

sub merge {
    my @lines = lines_of($changelog);
    my @starts = grep { $lines[$_] =~ /^## \[Unreleased\][ \t]*$/ } 0 .. $#lines;
    if (@starts != 1) {
        push @problems, name_of($changelog) . ': needs exactly one "## [Unreleased]" heading';
        return;
    }
    # The section ends at the next version, or at the link definitions that close the file.
    my $end = $starts[0] + 1;
    $end++ while $end < @lines && $lines[$end] !~ /^(?:## |\[[^\]]+\]: )/;
    my @after = splice @lines, $end;
    my @out   = splice @lines, 0, $starts[0];

    # The first block is the version heading. Each "### " heading starts another one.
    my @blocks = ({ name => '', lines => [] });
    for (@lines) {
        push @blocks, { name => $1, lines => [] } if /^### +(.*?)[ \t]*$/;
        push @{ $blocks[-1]{lines} }, $_;
    }
    for my $name (grep { $entries{$_} } @order) {
        my ($block) = grep { $_->{name} eq $name } @blocks;
        if (!$block) {
            my $at = 0;
            for (1 .. $#blocks) {
                my $other = $rank{ $blocks[$_]{name} };
                $at = $_ if defined $other && $other < $rank{$name};
            }
            $block = { name => $name, lines => ["### $name"] };
            splice @blocks, $at + 1, 0, $block;
        }
        my $body = $block->{lines};
        trim_end($body);
        push @$body, '' if @$body == 1;
        push @$body, @{ $entries{$name} };
        $block->{changed} = 1;
    }
    my $gap = 0;    # whether a blank line has to come next
    for my $block (@blocks) {
        push @out, '' if ($gap || $block->{changed}) && $out[-1] =~ /\S/;
        push @out, @{ $block->{lines} };
        $gap = $block->{changed};
    }
    push @out, '' if $gap && @after;
    return join("\n", @out, @after) . "\n";
}

read_fragment($_) for sort @fragments;
my $merged = $changelog ne '' && !@problems ? merge() : '';
if (@problems) {
    print STDERR "changelog-assemble: $_\n" for @problems;
    exit 1;
}
print $merged;
close(STDOUT) or die "changelog-assemble: cannot write: $!\n";
PERL

assemble() { perl -e "$ASSEMBLER" -- "$@"; }

# Sets FRAGMENTS to the fragments of a directory.
find_fragments() {
  local entry
  FRAGMENTS=()
  [[ -d "$1" && -r "$1" && -x "$1" ]] || die "cannot read the directory $1"
  for entry in "$1"/*.md; do
    [[ -e "$entry" || -L "$entry" ]] || continue # no match at all
    if [[ "${entry##*/}" != README.md ]]; then FRAGMENTS+=("$entry"); fi
  done
}

# In one step, so that the changelog is never half written.
apply() {
  local changelog="$1"
  [[ ! -L "$changelog" ]] || die "$changelog is a symbolic link"
  PARTIAL="$(mktemp "$changelog.XXXXXX")"
  cp -p "$changelog" "$PARTIAL" # for the file mode
  assemble "$changelog" "${FRAGMENTS[@]}" >"$PARTIAL" || die "nothing was changed"
  # A stop between the two would leave fragments that are already in the changelog.
  trap '' INT TERM
  mv -f "$PARTIAL" "$changelog"
  PARTIAL=""
  rm -f -- "${FRAGMENTS[@]}" || die "$changelog is updated, but fragments are left: delete them by hand"
}

self_test() {
  TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/deja-changelog.XXXXXX")"
  local dir="$TEST_DIR/CHANGELOG.d" log="$TEST_DIR/CHANGELOG.md" before="$TEST_DIR/before.md" count=0
  local tail_part='## [0.1.0] - 2026-01-01

### Added

- Old entry

### Security

- Old security entry

[Unreleased]: https://example.com/compare/v0.1.0...HEAD
[0.1.0]: https://example.com/v0.1.0'
  mkdir "$dir"
  echo "# Fragments" >"$dir/README.md"

  # tool <mode>: runs this script on the test directory.
  tool() { "$SELF" "$1" --dir "$dir" --changelog "$log"; }
  start() { printf '%s\n' "$1" >"$log"; cp "$log" "$before"; }
  fragment() { printf '%s\n' "$2" >"$dir/$1.md"; }
  # becomes <what> <changelog>: previews and applies the fragments.
  becomes() {
    local what="$1"
    count=$((count + 1))
    printf '%s\n' "$2" >"$TEST_DIR/want.md"
    "$SELF" --check --dir "$dir" 2>/dev/null || die "self-test: $what: --check failed"
    tool --preview >"$TEST_DIR/preview.md" || die "self-test: $what: --preview failed"
    diff -u "$TEST_DIR/want.md" "$TEST_DIR/preview.md" >&2 || die "self-test: $what: wrong preview"
    cmp -s "$log" "$before" || die "self-test: $what: --preview changed the changelog"
    tool --apply 2>/dev/null || die "self-test: $what: --apply failed"
    cmp -s "$log" "$TEST_DIR/want.md" || die "self-test: $what: --apply differs from --preview"
    [[ "$(ls -A "$dir")" == README.md ]] || die "self-test: $what: wrong files are left in the directory"
    [[ "$(ls -A "$TEST_DIR" | grep -c '^CHANGELOG.md')" == 1 ]] || die "self-test: $what: a partial file is left"
  }
  # refused <message> <fragment>: every mode fails and changes nothing.
  refused() {
    local mode options
    count=$((count + 1))
    fragment bad "$2"
    fragment good $'### Added\n\n- Good'
    for mode in --check --preview --apply; do
      options=("$mode" --dir "$dir")
      if [[ "$mode" != --check ]]; then options+=(--changelog "$log"); fi
      if "$SELF" "${options[@]}" >"$TEST_DIR/stdout" 2>"$TEST_DIR/err"; then
        die "self-test: $mode accepted a fragment that has the problem: $1"
      fi
      grep -qF -- "$1" "$TEST_DIR/err" || die "self-test: $mode: no \"$1\" in: $(cat "$TEST_DIR/err")"
      [[ ! -s "$TEST_DIR/stdout" ]] || die "self-test: $mode printed a changelog in spite of: $1"
    done
    cmp -s "$log" "$before" || die "self-test: the changelog changed in spite of: $1"
    [[ -e "$dir/bad.md" && -e "$dir/good.md" ]] || die "self-test: a fragment is gone in spite of: $1"
    rm "$dir/bad.md" "$dir/good.md"
  }

  start $'# Changelog\n\n## [Unreleased]\n\n'"$tail_part"
  becomes "no fragments" "$(cat "$log")"

  fragment one $'### Fixed\n\n- One\n  goes on\n\n  - nested\n\n'
  becomes "one fragment in an empty section" $'# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n- One\n  goes on\n\n  - nested\n\n'"$tail_part"

  start $'# Changelog\n\n## [Unreleased]\n\nIntro.\n\n### Added\n\n- First\n\n### Fixed\n\n- Fix\n\n'"$tail_part"
  fragment b $'### Security\n- S\n### Added\n- B, see [docs](../docs/CI.md) and [web](https://example.com/../x)'
  fragment a $'### Added\n\n- A1\n- A2 \xc3\xa9\n\n### Removed\n\n- R\n\n### Changed\r\n\r\n- C\r'
  fragment Z $'### Fixed\n\n- Upper case sorts first'
  fragment c $'### Fixed\n\n- Last\n\n### Deprecated\n\n- D'
  becomes "several fragments and sections" $'# Changelog\n\n## [Unreleased]\n\nIntro.\n\n### Added\n\n- First\n- A1\n- A2 \xc3\xa9\n- B, see [docs](docs/CI.md) and [web](https://example.com/../x)\n\n### Changed\n\n- C\n\n### Deprecated\n\n- D\n\n### Removed\n\n- R\n\n### Fixed\n\n- Fix\n- Upper case sorts first\n- Last\n\n### Security\n\n- S\n\n'"$tail_part"

  start $'## [Unreleased]\n[Unreleased]: https://example.com'
  fragment a $'### Added\n- A'
  becomes "link definitions right after the heading" $'## [Unreleased]\n\n### Added\n\n- A\n\n[Unreleased]: https://example.com'

  start $'## [Unreleased]'
  fragment a $'### Added\n- [CI]( ../docs/CI.md) [CI](<../docs/CI.md>) [CI](< ../docs/CI.md>) [CI]( <../docs/CI.md>)\n- [CI](\n  ../docs/CI.md) and ( ../docs/CI.md)'
  becomes "links with spaces before the target" $'## [Unreleased]\n\n### Added\n\n- [CI]( docs/CI.md) [CI](<docs/CI.md>) [CI](< docs/CI.md>) [CI]( <docs/CI.md>)\n- [CI](\n  docs/CI.md) and ( ../docs/CI.md)'

  local link='[CI]( ../docs/CI.md)' rebased='[CI]( docs/CI.md)' code
  # In code, with stray and escaped backticks around it, and in an open fence that the next entry ends.
  code="- \`$link\` LINK \`\` a\`$link \`\` LINK \\\` LINK \`\`\` LINK
  \`two
  $link\` LINK

  \`\`\`\`md
  $link
  \`\`\`

  $link
  \`\`\`\`
  LINK \`
  ~~~
  $link \`
  ~~~
  LINK
- \`\`\`
  $link
- LINK"
  start '## [Unreleased]'
  fragment a $'### Added\n'"${code//LINK/$link}"
  becomes "links in code" $'## [Unreleased]\n\n### Added\n\n'"${code//LINK/$rebased}"

  start $'## [Unreleased]\n\n### Changed'
  fragment a $'### Added\n- A\n\n### Changed\n- C'
  becomes "a section without entries at the end of the file" $'## [Unreleased]\n\n### Added\n\n- A\n\n### Changed\n\n- C'

  start $'## [Unreleased]\n\n'"$tail_part"
  refused 'bad.md:1: unknown section "Improved"' $'### Improved\n\n- X'
  refused 'bad.md:3: no "- " entry under ### Fixed' $'### Added\n- X\n### Fixed\n'
  refused 'bad.md:1: no "- " entry under ### Added' $'### Added\n\n### Fixed\n- X'
  refused 'bad.md:1: text before the first' $'Hello\n\n### Added\n- X'
  refused 'bad.md:1: text before the first' '- X'
  refused 'bad.md:1: only "### <Section>" headings' $'## [Unreleased]\n\n### Added\n- X'
  refused 'bad.md:3: only "### <Section>" headings' $'### Added\n- X\n# Title'
  refused 'bad.md:3: only "### <Section>" headings' $'### Added\n- X\n#### Added'
  refused 'bad.md:2: expected an entry' $'### Added\nX'
  refused 'bad.md:2: expected an entry' $'### Added\n  X\n- Y'
  refused 'bad.md:3: expected an entry' $'### Added\n- X\n[x]: https://example.com'
  refused 'bad.md: is empty' $' \n'
  refused 'bad.md: is not UTF-8' $'### Added\n- \xff'

  count=$((count + 1))
  start $'# Changelog\n\n'"$tail_part"
  fragment good $'### Added\n- Good'
  if tool --apply 2>"$TEST_DIR/err"; then die "self-test: applied without an [Unreleased] section"; fi
  grep -qF 'CHANGELOG.md: needs exactly one "## [Unreleased]" heading' "$TEST_DIR/err" \
    || die "self-test: wrong error without an [Unreleased] section: $(cat "$TEST_DIR/err")"
  cmp -s "$log" "$before" && [[ -e "$dir/good.md" ]] || die "self-test: a failed --apply changed something"
  say "self-test passed ($count cases)"
}

main() {
  local mode="${1:-}" dir="$ROOT/CHANGELOG.d" changelog="$ROOT/CHANGELOG.md"
  if (($#)); then shift; fi
  case "$mode" in
    --self-test)
      (($# == 0)) || usage
      self_test
      return
      ;;
    --check | --preview | --apply) ;;
    *) usage ;;
  esac
  while (($#)); do
    [[ $# -ge 2 && -n "$2" ]] || usage
    case "$1" in
      --dir) dir="$2" ;;
      --changelog) [[ "$mode" != --check ]] || usage; changelog="$2" ;;
      *) usage ;;
    esac
    shift 2
  done
  # A path that starts with "-" would be an option for other commands.
  [[ "$dir" != -* ]] || dir="./$dir"
  [[ "$changelog" != -* ]] || changelog="./$changelog"
  find_fragments "$dir"
  [[ "$mode" == --check || -f "$changelog" ]] || die "no such file: $changelog"

  if ((${#FRAGMENTS[@]} == 0)); then
    if [[ "$mode" == --preview ]]; then cat "$changelog"; else say "no fragments"; fi
    return
  fi
  case "$mode" in
    --check) assemble "" "${FRAGMENTS[@]}"; say "${#FRAGMENTS[@]} fragment(s) are valid" ;;
    --preview) assemble "$changelog" "${FRAGMENTS[@]}" ;;
    --apply) apply "$changelog"; say "merged ${#FRAGMENTS[@]} fragment(s)" ;;
  esac
}

main "$@"
