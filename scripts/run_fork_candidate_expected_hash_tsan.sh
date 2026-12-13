#!/bin/bash
# ForkCandidate::GetExpectedHashAtHeight vs UpdateExpectedHash under ThreadSanitizer.
#
#   canary    two threads ++ one plain int, compiled twice from the same source: with -fsanitize=thread it MUST
#             exit non-zero and print "WARNING: ThreadSanitizer: data race"; plain it MUST exit 0 (10 of 10). The
#             race cannot corrupt memory, so the plain control is deterministic. It proves THIS toolchain's TSan
#             sees an unsynchronised plain-int race.
#   race      the harness arm (src/test/fork_candidate_expected_hash_tsan_tests.cpp): MUST exit 0, report 0 data
#             races, and print the full REACH counters.
#
#   --expect-race   the mutation arm: run against a tree whose GetExpectedHashAtHeight has its lock removed. The
#                   race arm must then report >= 1 data race whose report names GetExpectedHashAtHeight.
#
#   --self-test     proves the report classifier on fixtures (a clean stderr is 0 reports; a doctored report that
#                   names GetExpectedHashAtHeight is 1 report with the name found; an unrelated race is a report
#                   WITHOUT the name). Needs no binary and no TSan runtime. CI runs it first.
#
# Build first:  make TSAN=1 -j4 fork_candidate_expected_hash_tsan_tests
# Then:         scripts/run_fork_candidate_expected_hash_tsan.sh [--expect-race]    (Linux/WSL only)
# CI job:       sanitizer-tsan (.github/workflows/ci.yml), step 'ForkCandidate expected-hash read vs write arms
#               (TSan runner)': --self-test, then the build of this target, then this driver (canary + race arm).

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
B=./fork_candidate_expected_hash_tsan_tests

# classify <stderr file>: prints "<data race reports> <lines naming GetExpectedHashAtHeight>".
classify() {
  local dr named
  dr=$(grep -c 'WARNING: ThreadSanitizer: data race' "$1" 2>/dev/null); dr=${dr:-0}
  named=$(grep -c 'GetExpectedHashAtHeight' "$1" 2>/dev/null); named=${named:-0}
  echo "$dr $named"
}

if [ "${1:-}" = "--self-test" ]; then
  T=$(mktemp -d) || exit 2
  trap 'rm -rf "$T"' EXIT
  : > "$T/clean.err"
  cat > "$T/named.err" <<'EOF'
==================
WARNING: ThreadSanitizer: data race (pid=1)
  Write of size 8 at 0x1 by thread T1:
    #0 ForkCandidate::UpdateExpectedHash(int, uint256 const&) fork_manager.cpp:1
  Previous read of size 8 at 0x1 by thread T2:
    #0 ForkCandidate::GetExpectedHashAtHeight(int) const fork_manager.cpp:2
==================
EOF
  cat > "$T/other.err" <<'EOF'
WARNING: ThreadSanitizer: data race (pid=1)
  Write of size 4 at 0x1 by thread T1:
    #0 main::$_0::operator()() canary.cpp:5
EOF
  c=$(classify "$T/clean.err");  n=$(classify "$T/named.err");  o=$(classify "$T/other.err")
  echo "SELF-TEST clean='${c}' named='${n}' other='${o}'"
  [ "$c" = "0 0" ] || { echo "SELF-TEST FAIL: a clean stderr was classified as a report"; exit 1; }
  [ "$n" = "1 1" ] || { echo "SELF-TEST FAIL: a report naming GetExpectedHashAtHeight was not seen (false-ok)"; exit 1; }
  [ "$o" = "1 0" ] || { echo "SELF-TEST FAIL: an unrelated race was counted as naming GetExpectedHashAtHeight"; exit 1; }
  echo "SELF-TEST OK"
  exit 0
fi
EXPECT_RACE=0
[ "${1:-}" = "--expect-race" ] && EXPECT_RACE=1

if [ ! -x "$B" ]; then
  echo "FATAL: $B not built. Run: make TSAN=1 -j4 fork_candidate_expected_hash_tsan_tests"
  exit 2
fi
SYMS=$(nm -D "$B" 2>/dev/null | grep -c tsan)
LINKED=$(ldd "$B" 2>/dev/null | grep -c libtsan)
echo "TSAN_SYMS_DYNAMIC=${SYMS}  LIBTSAN_LINKED=${LINKED}"
if [ "$SYMS" -eq 0 ] && [ "$LINKED" -eq 0 ]; then
  echo "FATAL: no ThreadSanitizer runtime in this binary - any result would be meaningless"
  exit 2
fi
export TSAN_OPTIONS="detect_deadlocks=1:second_deadlock_stack=1:halt_on_error=0"

OUT=$(mktemp -d) || exit 2
trap 'rm -rf "$OUT"' EXIT
fail=0

# ---- canary (independent of the tree under test) ----
cat > "$OUT/canary.cpp" <<'CPP'
#include <thread>
int g_plain = 0;
int main() {
    std::thread a([] { for (int i = 0; i < 100000; ++i) ++g_plain; });
    std::thread b([] { for (int i = 0; i < 100000; ++i) ++g_plain; });
    a.join(); b.join();
    return 0;
}
CPP
CXXC=${CXX:-g++}
$CXXC -O1 -g -fsanitize=thread -o "$OUT/canary_tsan" "$OUT/canary.cpp" -pthread || { echo "FATAL: cannot build the TSan canary"; exit 2; }
$CXXC -O1 -g -o "$OUT/canary_plain" "$OUT/canary.cpp" -pthread || { echo "FATAL: cannot build the plain canary"; exit 2; }
tsan_hits=0
for i in 1 2 3; do
  setarch "$(uname -m)" -R "$OUT/canary_tsan" >/dev/null 2>"$OUT/canary_tsan.$i.err"; rc=$?
  if [ "$rc" -ne 0 ] && grep -q 'WARNING: ThreadSanitizer: data race' "$OUT/canary_tsan.$i.err"; then tsan_hits=$((tsan_hits+1)); fi
done
plain_ok=0
for i in 1 2 3 4 5 6 7 8 9 10; do
  "$OUT/canary_plain" >/dev/null 2>&1 && plain_ok=$((plain_ok+1))
done
echo "CANARY tsan_reported=${tsan_hits}/3 plain_exit0=${plain_ok}/10"
if [ "$tsan_hits" -ne 3 ] || [ "$plain_ok" -ne 10 ]; then
  echo "FAIL: the canary did not behave (TSan must report 3/3, plain must exit 0 10/10) - the race arm would prove nothing"
  exit 1
fi

# ---- the race arm ----
timeout -k 5 180 setarch "$(uname -m)" -R "$B" race >"$OUT/race.out" 2>"$OUT/race.err"
rc=$?
read -r dr named <<< "$(classify "$OUT/race.err")"
echo "EXIT=${rc}  DATA_RACE_REPORTS=${dr}  REPORTS_NAMING_GetExpectedHashAtHeight_LINES=${named}"
grep -E 'REACH' "$OUT/race.out"
if [ "$EXPECT_RACE" -eq 1 ]; then
  if [ "$dr" -ge 1 ] && [ "$named" -ge 1 ]; then
    echo "RESULT: MUTANT KILLED - TSan reported a data race naming GetExpectedHashAtHeight"
    exit 0
  fi
  echo "RESULT: FAIL - the mutation arm produced no data race naming GetExpectedHashAtHeight (exit ${rc})"
  exit 1
fi
[ "$rc" -eq 0 ] || { echo "FAIL: race arm exited ${rc} (3 = a reach counter fell short or a harness defect)"; fail=1; }
[ "$dr" -eq 0 ] || { echo "FAIL: race arm reported ${dr} data race(s)"; fail=1; }
if [ "$fail" -ne 0 ]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS - canary fired, race arm clean with full reach counters"
exit 0
