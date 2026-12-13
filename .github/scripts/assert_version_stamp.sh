#!/usr/bin/env bash
# assert_version_stamp.sh <node binary> <release tag> [obj dir]
# assert_version_stamp.sh --self-test
# Release-blocking version check, shared by EVERY release workflow: Linux, Windows (MSYS2 mingw64) and macOS, DIL and DilV
# (v4.6.0 tag run 11 Dec 2026; one script, not a copy per platform).
#
# The old check was `strings <binary> | grep -Fx <tag>`. It fails on a correctly stamped binary: the stamp is used
# only by `return DILITHION_VERSION;` (src/core/version.cpp), and for a short tag such as "v4.6.0" g++ -O2 builds
# that std::string with immediate stores, so the text need not exist in the binary. This check proves the value
# instead: the stamp the Makefile compiled version.o with equals the tag, the binary was not linked before that object,
# the binary carries GetVersionString, and that same object, linked into a three-line program, returns the tag.
#
# Platform notes:
#   * Windows: pass the .exe name (dilithion-node.exe); CXX is the mingw64 g++ already on the MSYS2 PATH; RUNNER_TEMP is a
#     Windows path, so it goes through cygpath before mktemp.
#   * macOS: CXX defaults to clang++. Mach-O `nm` prints symbols with a leading underscore, and C++ names are mangled
#     (`__Z16GetVersionStringB5cxx11v`); the identifier itself is never mangled, so grepping the plain name matches on
#     every platform with or without the underscore, and no demangler (`nm -C` is GNU-only) is needed.
set -euo pipefail

if [ "${1:-}" = "--self-test" ]; then
  # Builds a tiny version.o + "node" and shows the check passes on a match and fails on each wrong case.
  # Run by CI (Linux) so the script itself cannot rot unseen between releases; a release workflow runs the real check.
  SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
  TMPB=${RUNNER_TEMP:-/tmp}; command -v cygpath >/dev/null 2>&1 && TMPB=$(cygpath -u "$TMPB")
  case "$(uname -s)" in Darwin) CXXS=${CXX:-clang++};; *) CXXS=${CXX:-g++};; esac
  EXE=""; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=.exe;; esac
  S=$(mktemp -d "$TMPB/vstamp-selftest.XXXXXX"); mkdir -p "$S/obj/core"
  printf '%s\n' '#include <string>' 'std::string GetVersionString() { return DILITHION_VERSION; }' > "$S/version.cpp"
  printf '%s\n' '#include <string>' 'std::string GetVersionString();' 'int main() { return GetVersionString().empty(); }' > "$S/main.cpp"
  "$CXXS" -std=c++17 -O2 "-DDILITHION_VERSION=\"v9.9.9\"" -c "$S/version.cpp" -o "$S/obj/core/version.o"
  printf '%s' "v9.9.9" > "$S/obj/version.stamp"
  "$CXXS" -std=c++17 "$S/main.cpp" "$S/obj/core/version.o" -o "$S/node"
  # Fixed times, not `sleep 1`: a clock that steps back between the two builds (seen under WSL2: 2 of 25 runs) made the
  # "all match" case read the binary as older. POSIX `touch -t` works with GNU, BSD/macOS and MSYS2 touch.
  touch -t 202601010000.00 "$S/obj/core/version.o"; touch -t 202601010000.10 "$S/node$EXE"
  "$CXXS" -std=c++17 -x c++ - -o "$S/nosym" <<< 'int main() { return 0; }'
  # A look-alike symbol (GetVersionStringX) must not satisfy the symbol check (review R1 L5).
  "$CXXS" -std=c++17 -x c++ - -o "$S/lookalike" <<< $'#include <string>\nstd::string GetVersionStringX() { return "x"; }\nint main() { return GetVersionStringX().empty(); }'
  fail=0
  expect() { # expect <pass|fail> <label> <args...>
    want=$1; label=$2; shift 2
    if bash "$SELF" "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [ "$got" = "$want" ]; then echo "self-test ok: $label ($want)"; else echo "self-test WRONG: $label expected $want got $got"; fail=1; fi
  }
  expect pass "stamp, symbol and returned value all match" "$S/node$EXE" v9.9.9 "$S/obj"
  expect fail "release tag differs from the stamp" "$S/node$EXE" v9.9.8 "$S/obj"
  expect fail "binary has no GetVersionString" "$S/nosym$EXE" v9.9.9 "$S/obj"
  printf '%s' "v9.9.8" > "$S/obj/version.stamp"
  expect fail "stamp file differs from the tag" "$S/node$EXE" v9.9.9 "$S/obj"
  printf '%s' "v9.9.9" > "$S/obj/version.stamp"
  expect fail "binary has only a look-alike symbol" "$S/lookalike$EXE" v9.9.9 "$S/obj"
  touch "$S/obj/core/version.o"
  expect fail "binary older than version.o" "$S/node$EXE" v9.9.9 "$S/obj"
  touch -r "$S/obj/core/version.o" "$S/node$EXE"
  expect pass "binary and version.o with equal modification times" "$S/node$EXE" v9.9.9 "$S/obj"
  [ "$fail" -eq 0 ] && echo "assert_version_stamp.sh self-test: PASS" || { echo "assert_version_stamp.sh self-test: FAIL"; exit 1; }
  exit 0
fi

BIN=${1:?node binary}; VERSION=${2:?release tag}; OBJ=${3:-build/obj}
STAMP=$(cat "$OBJ/version.stamp")
COMMIT=$(git rev-parse HEAD 2>/dev/null || echo unknown)
echo "tag=$VERSION stamp=$STAMP built_commit=$COMMIT"
if [ "$STAMP" != "$VERSION" ]; then
  echo "--- diagnostics: git describe / dirty paths ---"
  git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null || true
  git status --porcelain 2>/dev/null | sed -n '1,20p' || true
  echo "VERSION STAMP MISMATCH: $(basename "$BIN") stamped '$STAMP', release tag is '$VERSION'"; exit 1
fi
[ -f "$OBJ/core/version.o" ] || { echo "VERSION CHECK: $OBJ/core/version.o is missing"; exit 1; }
[ -f "$BIN" ] || { echo "VERSION CHECK: $BIN does not exist"; exit 1; }
# Refuse only a binary OLDER than version.o (equal modification times pass: a coarse-timestamp filesystem links both in one tick).
[ ! "$OBJ/core/version.o" -nt "$BIN" ] || { echo "VERSION CHECK: $BIN is older than $OBJ/core/version.o, so it may not contain it"; exit 1; }
# The EXACT symbol, not a substring: the global function `std::string GetVersionString()` mangles to _Z16GetVersionString[B5cxx11]v
# (one or two leading underscores on Mach-O / mingw). nm's output is captured and read whole by awk: no `grep -q` under pipefail
# (nm's SIGPIPE on a large binary read a present symbol as missing, fresh read SF-M1, 11 Dec), and no demangler is needed.
NMOUT=$(nm "$BIN") || { echo "VERSION CHECK: nm failed on $BIN"; exit 1; }
NSYM=$(printf '%s\n' "$NMOUT" | awk '$NF ~ /^_*Z16GetVersionString(B5cxx11)?v$/ { n++ } END { print n + 0 }')
[ "${NSYM:-0}" -ge 1 ] 2>/dev/null || { echo "VERSION CHECK: GetVersionString() is not in $BIN's symbols"; exit 1; }
TMPB=${RUNNER_TEMP:-/tmp}
if command -v cygpath >/dev/null 2>&1; then TMPB=$(cygpath -u "$TMPB"); fi
T=$(mktemp -d "$TMPB/vprobe.XXXXXX")
case "$(uname -s)" in Darwin) CXXP=${CXX:-clang++};; *) CXXP=${CXX:-g++};; esac
printf '%s\n' '#include <iostream>' '#include <string>' 'std::string GetVersionString();' \
  'int main() { std::cout << GetVersionString() << std::endl; return 0; }' > "$T/vprobe.cpp"
"$CXXP" -std=c++17 "$T/vprobe.cpp" "$OBJ/core/version.o" -o "$T/vprobe"
GOT=$("$T/vprobe" | tr -d '\r')
[ "$GOT" = "$VERSION" ] || { echo "VERSION STAMP WRONG: version.o returns '$GOT', release tag is '$VERSION'"; exit 1; }
echo "OK: $(basename "$BIN") version.o returns $GOT; built_commit=$COMMIT"
