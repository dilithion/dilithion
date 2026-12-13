#!/usr/bin/env bash
# check-lock-cites.sh -- guard the ONE cs_headers/cs_main lock rule against doc drift (L5 R3-2).
# Each site below must carry the canonical vocabulary phrase and none may carry the
# retracted sentences/cites. Comment-only invariant; wired into the fast tier.
# The canonical rule lives at chain.h MainLockGuard "LOCK ORDER".
cd "$(dirname "$0")/.." || exit 2
SITES="src/consensus/chain.h src/net/headers_manager.h src/net/headers_manager.cpp src/node/block_processing.cpp src/net/net.h"
PHRASE="FORWARD = cs_headers -> cs_main"
rc=0
for f in $SITES; do
    grep -qF "$PHRASE" "$f" || { echo "check-lock-cites: $f lacks canonical phrase '$PHRASE'"; rc=1; }
done
# D5: the socket-thread edge of the download clock is cited in net.h's LOCK ORDER block.
grep -qF "cs_vRecv -> clock" src/net/net.h || { echo "check-lock-cites: src/net/net.h lacks the 'cs_vRecv -> clock' citation"; rc=1; }
# Retracted text. chain.h keeps each only inside a [HISTORICAL] / "Historical, do not re-cite" quote,
# so its quoted forms are excluded by anchoring on the surrounding markers.
for f in $SITES; do
    grep -n "headers_manager.cpp:222\|ONE-DIRECTIONAL AS OF" "$f" && { echo "check-lock-cites: $f carries a retracted cite"; rc=1; }
    grep -n "exact inversion P2P-14/15 closed" "$f" | grep -v "an earlier version of this comment\|acquisition \"is the exact inversion" && { echo "check-lock-cites: $f carries the retracted inversion sentence"; rc=1; }
done
[ $rc -eq 0 ] && echo "check-lock-cites: OK"
exit $rc
