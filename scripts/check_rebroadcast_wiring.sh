#!/usr/bin/env bash
# ==============================================================================
# check_rebroadcast_wiring.sh - holds both node mains to the shared rebroadcast batch selection.
# ==============================================================================
# No unit test reaches the two node mains, so this guard pins, textually, that the periodic
# transaction rebroadcast block in EACH of dilithion-node.cpp and dilv-node.cpp:
#   (a) keeps a `static uint256 rebroadcast_cursor;` beside last_tx_rebroadcast;
#   (b) calls SelectRebroadcastBatch( exactly once, passing rebroadcast_cursor and MAX_REBROADCAST;
#   (c) loops over the batch it returns, not over the raw GetUnconfirmedOlderThan result, and has
#       no early "break at the first N" of its own (the old `++count >= MAX_REBROADCAST` cut).
# The block runs from the "Periodic transaction rebroadcast" comment to the "[TX-RELAY] Rebroadcast"
# log line. Comments are ignored; whitespace is normalised.
#
#   scripts/check_rebroadcast_wiring.sh --self-test   each check fires on a doctored copy
#   scripts/check_rebroadcast_wiring.sh               live tree

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MAINS="src/node/dilithion-node.cpp src/node/dilv-node.cpp"
FAILS=0

# The block text is taken from the raw file (the heading is a comment), then comments are stripped.
region() { # root file
    tr -d '\r' < "$1/$2" | awk '
        /Periodic transaction rebroadcast/ { on = 1 }
        on { print }
        on && /\[TX-RELAY\] Rebroadcast/ { exit }' | sed -E 's://.*$::' | sed -E 's/[[:space:]]+/ /g'
}

check_file() { # root file
    local root="$1" f="$2" r n
    if [ ! -f "$root/$f" ]; then echo "  FAIL  $f: file is MISSING"; FAILS=$((FAILS + 1)); return; fi
    r="$(region "$root" "$f")"
    if ! printf '%s\n' "$r" | grep -q 'TX-RELAY'; then echo "  FAIL  $f: no rebroadcast block found (the guard went blind)"; FAILS=$((FAILS + 1)); return; fi

    if printf '%s\n' "$r" | grep -qE 'static uint256 rebroadcast_cursor;'; then
        echo "  ok    $f: static uint256 rebroadcast_cursor is declared in the block"
    else echo "  FAIL  $f: no 'static uint256 rebroadcast_cursor;' in the block"; FAILS=$((FAILS + 1)); fi

    n="$(printf '%s\n' "$r" | grep -cE 'SelectRebroadcastBatch[[:space:]]*\(')"
    if [ "$n" = 1 ]; then echo "  ok    $f: exactly one SelectRebroadcastBatch( call"
    else echo "  FAIL  $f: $n SelectRebroadcastBatch( calls in the block (want exactly 1)"; FAILS=$((FAILS + 1)); fi

    if printf '%s\n' "$r" | grep -E 'SelectRebroadcastBatch[[:space:]]*\(' | grep -qE 'rebroadcast_cursor' \
       && printf '%s\n' "$r" | grep -E 'SelectRebroadcastBatch[[:space:]]*\(' | grep -qE 'MAX_REBROADCAST'; then
        echo "  ok    $f: the call passes rebroadcast_cursor and MAX_REBROADCAST"
    else echo "  FAIL  $f: the SelectRebroadcastBatch( call does not pass rebroadcast_cursor and MAX_REBROADCAST"; FAILS=$((FAILS + 1)); fi

    # the INV loop must run over the selected batch, not over the raw listing
    if printf '%s\n' "$r" | grep -qE 'for \(const auto& tx : (txs|batch)\)'; then
        if printf '%s\n' "$r" | grep -E 'for \(const auto& tx : ' | grep -qE ': batch\)'; then
            echo "  ok    $f: the INV loop runs over the selected batch"
        else echo "  FAIL  $f: the INV loop runs over the raw listing, not the selected batch"; FAILS=$((FAILS + 1)); fi
    else echo "  FAIL  $f: no INV loop found in the block"; FAILS=$((FAILS + 1)); fi

    n="$(printf '%s\n' "$r" | grep -cE '\+\+count >= MAX_REBROADCAST|break;')"
    if [ "$n" = 0 ]; then echo "  ok    $f: no first-N cut-off left in the loop"
    else echo "  FAIL  $f: $n first-N cut-off line(s) left in the block"; FAILS=$((FAILS + 1)); fi
}

run_rules() { local f; for f in $MAINS; do check_file "$1" "$f"; done; }

self_test() {
    FX="$(mktemp -d "${TMPDIR:-$LIVE_ROOT}/rebroadcast.XXXXXX")" || exit 2
    trap 'rm -rf "$FX"' EXIT
    mkdir -p "$FX/src/node"
    local f bad=0 n=0
    for f in $MAINS; do cp "$LIVE_ROOT/$f" "$FX/$f"; done
    echo "self-test: the real files must pass"
    FAILS=0; run_rules "$FX" > /dev/null
    if [ "$FAILS" != 0 ]; then echo "SELF-TEST FAIL: real files rejected ($FAILS)"; FAILS=0; run_rules "$FX"; exit 1; fi
    mut() { # file, label, sed-expr
        cp "$FX/$1" "$FX/$1.orig"
        sed -i -E "$3" "$FX/$1"
        if [ "$(sha256sum < "$FX/$1")" = "$(sha256sum < "$FX/$1.orig")" ]; then echo "  SELF-TEST FAIL: '$2' on $1 changed nothing"; bad=$((bad + 1)); fi
        FAILS=0; run_rules "$FX" > /dev/null
        if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: '$2' on $1 not detected"; bad=$((bad + 1)); else echo "  detected: $2 ($1)"; fi
        mv "$FX/$1.orig" "$FX/$1"; n=$((n + 1))
    }
    for f in $MAINS; do
        mut "$f" "the cursor declaration gone"   's/static uint256 rebroadcast_cursor;/uint256 rebroadcast_cursor;/'
        mut "$f" "the cursor argument dropped"   's/SelectRebroadcastBatch\(txs, rebroadcast_cursor, /SelectRebroadcastBatch(txs, uint256(), /'
        mut "$f" "the max argument replaced"     's/rebroadcast_cursor, MAX_REBROADCAST\)/rebroadcast_cursor, 8)/'
        mut "$f" "the selector renamed away"     's/SelectRebroadcastBatch\(/FirstRebroadcastBatch(/'
        mut "$f" "the loop over the raw listing" 's/for \(const auto& tx : batch\)/for (const auto\& tx : txs)/'
        mut "$f" "a first-N cut-off back"        's/^([[:space:]]*)(coll->on_tx_relayed)/\1if (++count >= MAX_REBROADCAST) break;\n\1\2/'
    done
    f="${MAINS%% *}"
    mv "$FX/$f" "$FX/$f.gone"
    FAILS=0; run_rules "$FX" > /dev/null
    if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: a missing file not detected"; bad=$((bad + 1)); else echo "  detected: a missing file fails closed"; fi
    if [ "$bad" != 0 ]; then echo "===== REBROADCAST wiring guard self-test: FAIL ($bad) ====="; exit 1; fi
    echo "===== REBROADCAST wiring guard self-test: OK ($n doctorings + missing-file) ====="
}

if [ "${1:-}" = "--self-test" ]; then self_test; exit 0; fi
echo "REBROADCAST wiring guard on $LIVE_ROOT"
FAILS=0
run_rules "$LIVE_ROOT"
if [ "$FAILS" != 0 ]; then echo "===== REBROADCAST wiring guard: FAIL ($FAILS) ====="; exit 1; fi
echo "===== REBROADCAST wiring guard: CLEAN ====="
