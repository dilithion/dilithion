#!/bin/bash
# Run BOTH arms of the tx-index pnext-race TSan harness (contract
# tx-index-pnext-race AC-4; register rows TX-INDEX-UNLOCKED-PNEXT-READ and
# TX-INDEX-REORG-DURING-REINDEX-MAPS-TXID-TO-ORPHAN).
#
# Build first:  make TSAN=1 -j8 tx_index_pnext_race_tsan
# Then:         scripts/run_tx_index_pnext_race_tsan.sh [runs]
#
# EXPECTED ON THE PRE-PORT TREE (RED baseline, measured 11/11 on 27ddd54a):
#   production-writer -> TSan "data race" reports pairing
#                        CBlockIndex::IsOnMainChain (the sync thread's pnext
#                        read) with CChainState::DisconnectTip (the writer).
#   lock-only         -> 0 such reports (negative control).
# AFTER THE BaseIndex PORT: both arms 0 such reports, REACH guard passing.
#
# The verdict is read from the SUMMARY lines, not from a killed buffer:
# stdbuf -oL keeps the REACH line, which a SIGKILL would otherwise take.
#
# Exit 0 = every run of both arms had 0 IsOnMainChain/pnext reports AND
# passed its REACH guard. Exit 1 otherwise. Exit 2 = not built / not TSan.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
B=./tx_index_pnext_race_tsan
RUNS="${1:-10}"

if [ ! -x "$B" ]; then
  echo "FATAL: $B not built. Run: make TSAN=1 -j8 tx_index_pnext_race_tsan"
  exit 2
fi

# "It ran" is not "it was instrumented" (nm -D: the symbols are dynamic).
SYMS=$(nm -D "$B" 2>/dev/null | grep -c tsan)
LINKED=$(ldd "$B" 2>/dev/null | grep -c libtsan)
echo "TSAN_SYMS_DYNAMIC=${SYMS}  LIBTSAN_LINKED=${LINKED}"
if [ "$SYMS" -eq 0 ] && [ "$LINKED" -eq 0 ]; then
  echo "FATAL: no ThreadSanitizer runtime in this binary; any result would be meaningless"
  exit 2
fi
echo "BINARY_SHA256=$(sha256sum "$B" | cut -c1-16)"

export TSAN_OPTIONS="halt_on_error=0:history_size=7"
LOGDIR="${TSAN_LOG_DIR:-/tmp}"
fail=0
for arm in production-writer lock-only; do
  for i in $(seq 1 "$RUNS"); do
    out="${LOGDIR}/pnext_${arm}_${i}.out"
    err="${LOGDIR}/pnext_${arm}_${i}.err"
    timeout -k 5 300 setarch "$(uname -m)" -R stdbuf -oL -eL "$B" "$arm" >"$out" 2>"$err"
    rc=$?
    races=$(grep -c 'WARNING: ThreadSanitizer: data race' "$err")
    pnext=$(grep -c -E 'IsOnMainChain|pnext' "$err")
    reach=$(grep -E '^\[pnext-tsan\] REACH' "$out")
    printf '%-18s run %2d  EXIT=%-3s data_races=%-3s pnext_frames=%-3s %s\n' \
      "$arm" "$i" "$rc" "$races" "$pnext" "$reach"
    if [ "$rc" -eq 3 ] || [ -z "$reach" ]; then
      echo "  UNMEASURED: reach guard failed (exit $rc)"; fail=1; continue
    fi
    if [ "$pnext" -ne 0 ]; then
      echo "  RED: a report names IsOnMainChain / pnext"; fail=1
    fi
  done
done

if [ "$fail" -ne 0 ]; then
  echo "VERDICT: FAIL (see per-run lines above)"
  exit 1
fi
echo "VERDICT: PASS — 0 IsOnMainChain/pnext reports in ${RUNS}/${RUNS} runs of both arms, REACH guards passed"
exit 0
