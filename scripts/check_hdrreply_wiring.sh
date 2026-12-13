#!/usr/bin/env bash
# ==============================================================================
# check_hdrreply_wiring.sh - holds both node mains to the shared GETHEADERS reply.
# ==============================================================================
# No unit test reaches the two node mains, so this guard pins, textually, that the
# GETHEADERS handler in EACH of dilithion-node.cpp and dilv-node.cpp:
#   (a) calls ServeGetHeaders( exactly once inside the handler region (from
#       SetGetHeadersHandler( to the next Set*Handler( registration);
#   (b) passes node.m_getheaders_brake and GetTime() in that call, and makes it
#       inside the WithPinnedNode( callable that owns the per-peer brake;
#   (c) builds no headers reply outside ServeGetHeaders: the old inline builder
#       (headers.push_back, GetAncestor walk, a second CreateHeadersMessage or
#       PushMessage) is gone, and the one CreateHeadersMessage/PushMessage pair sits
#       in the send callable that is handed to ServeGetHeaders.
# Comments are ignored; whitespace is normalised.
#
#   scripts/check_hdrreply_wiring.sh --self-test   each check fires on a doctored copy
#   scripts/check_hdrreply_wiring.sh               live tree

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MAINS="src/node/dilithion-node.cpp src/node/dilv-node.cpp"
FAILS=0

# region <root> <file>: comment-stripped, CR-free handler region, whitespace squeezed.
region() {
    tr -d '\r' < "$1/$2" | sed -E 's://.*$::' | awk '
        /SetGetHeadersHandler[[:space:]]*\(/ { on = 1; print; next }
        on && /message_processor[[:space:]]*\.[[:space:]]*Set[A-Za-z]*Handler[[:space:]]*\(/ { exit }
        on { print }' | sed -E 's/[[:space:]]+/ /g'
}

check_file() { # root file
    local root="$1" f="$2" r n m
    if [ ! -f "$root/$f" ]; then echo "  FAIL  $f: file is MISSING"; FAILS=$((FAILS + 1)); return; fi
    r="$(region "$root" "$f")"
    if [ -z "$r" ]; then echo "  FAIL  $f: no SetGetHeadersHandler( region found (the guard went blind)"; FAILS=$((FAILS + 1)); return; fi

    n="$(printf '%s\n' "$r" | grep -cE 'ServeGetHeaders[[:space:]]*\(')"
    if [ "$n" = 1 ]; then echo "  ok    $f: exactly one ServeGetHeaders( call in the handler"
    else echo "  FAIL  $f: $n ServeGetHeaders( calls in the handler (want exactly 1)"; FAILS=$((FAILS + 1)); fi

    if printf '%s\n' "$r" | grep -E 'ServeGetHeaders[[:space:]]*\(' | grep -qE 'node\.m_getheaders_brake'; then
        echo "  ok    $f: the call passes node.m_getheaders_brake"
    else echo "  FAIL  $f: the ServeGetHeaders( call does not pass node.m_getheaders_brake"; FAILS=$((FAILS + 1)); fi
    if printf '%s\n' "$r" | grep -E 'ServeGetHeaders[[:space:]]*\(' | grep -qE 'GetTime[[:space:]]*\(\)'; then
        echo "  ok    $f: the call passes GetTime()"
    else echo "  FAIL  $f: the ServeGetHeaders( call does not pass GetTime()"; FAILS=$((FAILS + 1)); fi

    # the call must sit after a WithPinnedNode( that supplies the node
    if printf '%s\n' "$r" | awk '/WithPinnedNode[[:space:]]*\(/ { w = 1 } /ServeGetHeaders[[:space:]]*\(/ { if (w) ok = 1 } END { exit ok ? 0 : 1 }'; then
        echo "  ok    $f: the call is inside WithPinnedNode("
    else echo "  FAIL  $f: the ServeGetHeaders( call is not inside a WithPinnedNode( callable"; FAILS=$((FAILS + 1)); fi

    # (c) no inline reply builder left in the handler
    n="$(printf '%s\n' "$r" | grep -cE 'headers[[:space:]]*\.[[:space:]]*(push_back|emplace_back)[[:space:]]*\(|GetAncestor[[:space:]]*\(|pForkWalk')"
    if [ "$n" = 0 ]; then echo "  ok    $f: no inline header-building loop in the handler"
    else echo "  FAIL  $f: $n line(s) of the old inline header builder in the handler"; FAILS=$((FAILS + 1)); fi
    n="$(printf '%s\n' "$r" | grep -cE 'CreateHeadersMessage[[:space:]]*\(')"
    m="$(printf '%s\n' "$r" | grep -cE 'PushMessage[[:space:]]*\(')"
    if [ "$n" = 1 ] && [ "$m" = 1 ]; then echo "  ok    $f: one CreateHeadersMessage and one PushMessage (the send callable)"
    else echo "  FAIL  $f: CreateHeadersMessage x$n, PushMessage x$m in the handler (want 1 and 1, in the send callable)"; FAILS=$((FAILS + 1)); fi
    # both must precede the ServeGetHeaders( call (they live in the callable handed to it)
    if printf '%s\n' "$r" | awk '/ServeGetHeaders[[:space:]]*\(/ { s = 1 } s && /CreateHeadersMessage|PushMessage[[:space:]]*\(/ { bad = 1 } END { exit bad ? 1 : 0 }'; then
        echo "  ok    $f: the reply is built only in the send callable ahead of the call"
    else echo "  FAIL  $f: a headers reply is built or pushed after/outside the ServeGetHeaders( call"; FAILS=$((FAILS + 1)); fi
}

run_rules() { local f; for f in $MAINS; do check_file "$1" "$f"; done; }

self_test() {
    FX="$(mktemp -d "${TMPDIR:-/tmp}/hdrreply.XXXXXX")" || exit 2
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
        mut "$f" "the brake argument dropped"    's/node\.m_getheaders_brake, GetTime\(\)/GetTime()/'
        mut "$f" "GetTime() replaced"            's/(ServeGetHeaders\(.*), GetTime\(\)/\1, 0/'
        mut "$f" "the shared call renamed away"  's/ServeGetHeaders\(/ServeHeadersLocal(/'
        mut "$f" "a second ServeGetHeaders call" 's/^([[:space:]]*)(auto send = )/\1ServeGetHeaders(pTip, pindex, msg.hashStop, node.m_getheaders_brake, GetTime(), send, nullptr);\n\1\2/'
        mut "$f" "an inline builder line back"   's/^([[:space:]]*)(auto send = )/\1std::vector<CBlockHeader> headers; headers.push_back(pindex->header);\n\1\2/'
        mut "$f" "a second CreateHeadersMessage" 's/^([[:space:]]*)(auto send = )/\1auto m2 = g_node_context.message_processor->CreateHeadersMessage({});\n\1\2/'
        mut "$f" "the handler registration gone" 's/SetGetHeadersHandler\(/SetGetHeadersHandlerX(/'
    done
    f="${MAINS%% *}"
    mv "$FX/$f" "$FX/$f.gone"
    FAILS=0; run_rules "$FX" > /dev/null
    if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: a missing file not detected"; bad=$((bad + 1)); else echo "  detected: a missing file fails closed"; fi
    if [ "$bad" != 0 ]; then echo "===== HDRREPLY wiring guard self-test: FAIL ($bad) ====="; exit 1; fi
    echo "===== HDRREPLY wiring guard self-test: OK ($n doctorings + missing-file) ====="
}

if [ "${1:-}" = "--self-test" ]; then self_test; exit 0; fi
echo "HDRREPLY wiring guard on $LIVE_ROOT"
FAILS=0
run_rules "$LIVE_ROOT"
if [ "$FAILS" != 0 ]; then echo "===== HDRREPLY wiring guard: FAIL ($FAILS) ====="; exit 1; fi
echo "===== HDRREPLY wiring guard: CLEAN ====="
