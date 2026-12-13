#!/usr/bin/env bash
# assert_clean_tree.sh [--self-test]
# Release-blocking check: after the build, no tracked file in this repo or in any submodule is modified, and no submodule holds
# an untracked file. `git describe --dirty`, which stamps the binary (Makefile GIT_VERSION), calls a submodule with ANY of these
# dirty, and a release stamped "-dirty" is not the tagged commit (v4.6.0 Windows builds, 11 Dec 2026: "v4.6.0-dirty").
# Counts lines with awk, and prints with `sed -n '1,20p'`, never `head` or `grep -q` (a closed pipe under pipefail reads as a failure).
# The outer repo's own untracked files (the sparse .release-tools checkout, ignored build output) are not a modification.
set -euo pipefail

if [ "${1:-}" = "--self-test" ]; then
  TMPB=${RUNNER_TEMP:-/tmp}; command -v cygpath >/dev/null 2>&1 && TMPB=$(cygpath -u "$TMPB")
  S=$(mktemp -d "$TMPB/cleantree-selftest.XXXXXX"); SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
  g() { git -c user.name=t -c user.email=t@t -c core.autocrlf=false "$@"; }
  mkdir -p "$S/sub" "$S/main"
  ( cd "$S/sub" && g init -q . && echo a > f.txt && g add f.txt && g commit -q -m s )
  ( cd "$S/main" && g init -q . && echo m > m.txt && g add m.txt && g commit -q -m m \
      && g -c protocol.file.allow=always submodule add -q "$S/sub" depends_sub && g commit -q -m sub )
  fail=0
  expect() { want=$1; label=$2; if (cd "${WHERE:-$S/main}" && GIT_CEILING_DIRECTORIES="$S" bash "$SELF" >/dev/null 2>&1); then got=pass; else got=fail; fi
    if [ "$got" = "$want" ]; then echo "self-test ok: $label ($want)"; else echo "self-test WRONG: $label expected $want got $got"; fail=1; fi; }
  expect pass "clean tree, outer untracked file ignored" ; echo x > "$S/main/untracked_outer.txt"
  expect pass "outer untracked file only"
  echo b >> "$S/main/m.txt";            expect fail "tracked outer file modified"; (cd "$S/main" && g checkout -q -- m.txt)
  echo b >> "$S/main/depends_sub/f.txt"; expect fail "tracked submodule file modified"; (cd "$S/main/depends_sub" && g checkout -q -- f.txt)
  mkdir -p "$S/main/depends_sub/build-windows"; echo o > "$S/main/depends_sub/build-windows/o.a"
  expect fail "untracked file inside a submodule"
  mkdir -p "$S/nogit"; WHERE="$S/nogit" expect fail "not a git repository (git errors must fail, never read as clean)"
  # A submodule whose git directory is broken: `git status` inside it errors, which must fail the check, not read as clean.
  mv "$S/main/depends_sub/build-windows" "$S/moved-build" 2>/dev/null || true
  mv "$S/main/.git/modules/depends_sub/HEAD" "$S/main/.git/modules/depends_sub/HEAD.bak"
  expect fail "git errors inside a submodule"
  mv "$S/main/.git/modules/depends_sub/HEAD.bak" "$S/main/.git/modules/depends_sub/HEAD"
  [ "$fail" -eq 0 ] && echo "assert_clean_tree.sh self-test: PASS" || { echo "assert_clean_tree.sh self-test: FAIL"; exit 1; }
  exit 0
fi

echo "describe: $(git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null || echo unavailable)"
# Every git call is captured with its own exit code: a git that errors (not a repository, a safe.directory refusal, a broken
# submodule) must FAIL the check, never read as "no changes" (review R1 M6). No `|| true` on git.
rc=0
STATUS=$(git status --porcelain --ignore-submodules=none) || rc=$?
[ "$rc" -eq 0 ] || { echo "CLEAN-TREE CHECK FAILED: git status exited $rc, so the tree state is unknown"; exit 1; }
# Outer repo, submodule state included (--ignore-submodules=none); outer-level untracked files are not counted.
OUTER=$(printf '%s\n' "$STATUS" | awk '!/^\?\?/ && NF')
NOUTER=$(printf '%s\n' "$OUTER" | awk 'NF{n++} END{print n+0}')
# Inside every submodule (recursive): any modified or untracked file. The command runs under sh (dash has no pipefail), so the
# status is captured on its own line and a failure exits the foreach non-zero.
rc=0
SUBS=$(git submodule foreach --recursive --quiet 'st=$(git status --porcelain) || exit 1; [ -z "$st" ] || printf "%s\n" "$st" | sed "s|^|$displaypath: |"') || rc=$?
[ "$rc" -eq 0 ] || { echo "CLEAN-TREE CHECK FAILED: git submodule foreach exited $rc, so a submodule's state is unknown"; exit 1; }
NSUBS=$(printf '%s\n' "$SUBS" | awk 'NF{n++} END{print n+0}')
if [ "$NOUTER" -ne 0 ] || [ "$NSUBS" -ne 0 ]; then
  echo "--- tracked files modified in the outer repo ($NOUTER) ---";  printf '%s\n' "$OUTER" | sed -n '1,20p'
  echo "--- modified or untracked files inside submodules ($NSUBS) ---"; printf '%s\n' "$SUBS" | sed -n '1,20p'
  echo "DIRTY TREE: the build left the source tree modified, so git describe stamps the binary '-dirty'"; exit 1
fi
echo "OK: no tracked file is modified in the repo or its submodules"
