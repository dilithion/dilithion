#!/bin/bash
# Driver for the halt-reason PUBLICATION probe (activation-halt visibility,
# 2026-09-18). Linux / WSL only: needs a TSAN=1 build and
# `setarch -R` (ASLR off, or TSan aborts before main with a mapping error).
#
#   make check-halt-publication-tsan          (builds under TSAN=1, then runs this)
#   scripts/run_halt_reason_publication_tsan.sh
#
# WHAT IT PROVES. src/test/halt_reason_publication_tsan.cpp races two writers
# through CChainState::HaltActivation against a reader on GetActivationHalt.
# The property is "halted ==> the reason is complete", which rests ONLY on the
# reason being written BEFORE the latch's release-store and read AFTER an
# acquire-load. THE OBSERVABLE IS THE SANITISER REPORT: on the correct tree
# TSan is silent; with the latch store hoisted above the reason write it
# reports a data race on the reason string naming HaltActivation (positive
# control: 3 reports, exit 66).
#
# EXIT STATUS -- every non-pass is loud, and "did no work" is NOT a pass:
#   0  probe exit 0 AND zero ThreadSanitizer reports
#   1  any ThreadSanitizer report (checked FIRST, whatever the probe's exit
#      code) OR a probe assertion failure (exit 1)
#   2  could not build, or the binary carries no TSan runtime (a clean result
#      from an uninstrumented binary would be meaningless)
#   3  the probe's own reachability guard fired (reader never saw a halt, or
#      the claim was never contested) -- the harness did no work
#   124/137/143  the probe hung and was killed
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
B=./halt_reason_publication_tsan

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "[build] make TSAN=1 halt_reason_publication_tsan"
  make TSAN=1 -j"$(nproc 2>/dev/null || echo 4)" halt_reason_publication_tsan || {
    echo "FATAL: TSAN=1 build of halt_reason_publication_tsan failed"; exit 2; }
fi
[ -x "$B" ] || { echo "FATAL: $B not built"; exit 2; }

# "It ran" is not "it was instrumented". nm -C shows 0 on a correctly
# instrumented binary when libtsan is dynamic -- query nm -D, and ldd.
SYMS=$(nm -D "$B" 2>/dev/null | grep -c tsan)
LINKED=$(ldd "$B" 2>/dev/null | grep -c libtsan)
echo "TSAN_SYMS_DYNAMIC=${SYMS}  LIBTSAN_LINKED=${LINKED}"
if [ "$SYMS" -eq 0 ] && [ "$LINKED" -eq 0 ]; then
  echo "FATAL: no ThreadSanitizer runtime in this binary -- any result would be meaningless"
  exit 2
fi

OUT=/tmp/halt_reason_publication_tsan.out
ERR=/tmp/halt_reason_publication_tsan.err
export TSAN_OPTIONS="halt_on_error=0:report_bugs=1"
timeout -k 5 300 setarch "$(uname -m)" -R "$B" >"$OUT" 2>"$ERR"
rc=$?

# ANY report kind (data race, lock-order inversion, thread leak, ...), not just
# 'data race' -- the header and the roster row promise "any report", so the
# grep must match the promise.
REPORTS=$(grep -c 'WARNING: ThreadSanitizer:' "$ERR")
echo "PROBE_EXIT=${rc}  TSAN_REPORTS=${REPORTS}"
grep -E '^halt_reason_publication_tsan:' "$OUT"
grep -E '^(FAIL|UNREACHED)' "$ERR" | head -5

# Order matters: a sanitizer report is checked FIRST, so a run that both
# did no work (exit 3) and produced a report exits on the report rather than
# discarding it behind the UNREACHED branch.
if [ "$REPORTS" -ne 0 ]; then
  echo "VERDICT: FAIL (${REPORTS} ThreadSanitizer report(s); probe exit ${rc}; see ${ERR})"; exit 1
fi
if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ] || [ "$rc" -eq 143 ]; then
  echo "VERDICT: HUNG"; exit "$rc"
fi
if [ "$rc" -eq 3 ]; then
  echo "VERDICT: UNREACHED -- the harness did no work; this is NOT a pass"; exit 3
fi
if [ "$rc" -ne 0 ]; then
  echo "VERDICT: FAIL (probe exit ${rc})"; exit 1
fi
echo "VERDICT: PASS (reason published before the latch on every round; 0 TSan reports)"
exit 0
