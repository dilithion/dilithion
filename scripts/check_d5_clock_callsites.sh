#!/usr/bin/env bash
# ==============================================================================
# check_d5_clock_callsites.sh - the census guard for the D5 download clock.
# ==============================================================================
# Two pins, both closed lists, so a NEW user of the clock (or a new lock edge into the
# node context) turns CI red before it can become a race or a cycle:
#
#  1. CALL-SITE INVENTORY. Every non-test source line that obtains the download clock
#     (`download_clock`, the tracker's `m_clock`, `AttachDownloadClock(`) or opens a
#     transaction on it (`<Clock>::Txn name(`) is counted per file. The per-file counts
#     below are the audited census (SEAM_CENSUS in the model repo). A file that is not
#     listed and gains a site, or a listed file whose count moves, FAILS, and the run
#     prints every site so the new one is visible. Adding a legitimate site means
#     auditing it and moving the number here in the same change.
#     (Comment text, `#include` lines and trailing `//` comments are not sites.)
#
#  2. LOCK GRAPH (LOCK_GRAPH_F7). The publication enqueues under cs_cmpct_in_flight, so
#     the connman locks it then takes (cs_vNodes, released, then the node's send lock)
#     must stay leaves with respect to the node context:
#       a. no `lock_guard/unique_lock/scoped_lock ... cs_vNodes` scope in
#          src/net/connman.cpp may name the node context, the clock, the tracker,
#          cs_cmpct_in_flight or a message handler;
#       b. src/net/node.cpp (the cs_vSendMsg holders) names none of those at all;
#       c. the `enqueue` callable is invoked in exactly one place (PublishCmpctRequest).
#
#   scripts/check_d5_clock_callsites.sh --self-test   the pins fire on a doctored fixture tree
#   scripts/check_d5_clock_callsites.sh               live tree

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CONNMAN_CPP=src/net/connman.cpp
NODE_CPP=src/net/node.cpp
NCTX_CPP=src/core/node_context.cpp

SITE_RE='(CPeerDownloadClock|SlotClock)::Txn[[:space:]]+[A-Za-z_]+[[:space:]]*\(|\bdownload_clock\b|\bm_clock\b|\bAttachDownloadClock\('
# Tokens that must never appear inside a connman lock scope or in node.cpp.
FORBID_RE='g_node_context|download_clock|cs_cmpct_in_flight|block_tracker|HandleCmpctBlock|HandleBlockTxn|ProcessMessage\(|MarkCmpctInFlight|PublishCmpctRequest|UnmarkCmpctInFlight|OnPeerDisconnectedAll|core/node_context\.h|node/block_processing\.h'

# The audited census: "<file> <count>". Anything else with a site FAILS.
EXPECT_SITES='
src/core/node_context.cpp 18
src/core/node_context.h 1
src/net/block_tracker.h 23
src/net/connman.cpp 1
src/node/ibd_coordinator.cpp 6
'

FAILS=0

# strip <root> <file>: CRs, trailing // comments, comment-only and #include lines.
strip() { tr -d '\r' < "$1/$2" | sed -E 's://.*$::' | grep -vE '^[[:space:]]*(\*|/\*|#[[:space:]]*include)'; }

list_sites() { # root -> "<file> <count>" for every non-test source file with a site
    local root="$1" f n
    ( cd "$root" && find src -type f \( -name '*.cpp' -o -name '*.h' \) ! -path 'src/test/*' ! -path 'src/net/peer_download_clock.h' | sort ) | while read -r f; do
        n="$(strip "$root" "$f" | grep -cE -- "$SITE_RE")"
        if [ "$n" != 0 ]; then echo "$f $n"; fi
    done
}

inventory_rule() {
    local root="$1" got want f n w bad=0
    got="$(list_sites "$root")"
    # every file that has sites must be listed with the same count
    while read -r f n; do
        [ -z "$f" ] && continue
        w="$(printf '%s\n' "$EXPECT_SITES" | awk -v f="$f" '$1 == f { print $2 }')"
        if [ -z "$w" ]; then
            echo "  FAIL  census: $f has $n clock site(s) and is NOT in the audited list"; bad=1
            strip "$root" "$f" | grep -nE -- "$SITE_RE" | sed 's/^/          /'
        elif [ "$w" != "$n" ]; then
            echo "  FAIL  census: $f has $n clock site(s), the audited census says $w"; bad=1
            strip "$root" "$f" | grep -nE -- "$SITE_RE" | sed 's/^/          /'
        fi
    done <<< "$got"
    # every listed file with a non-zero audited count must still have it
    while read -r f w; do
        [ -z "$f" ] && continue
        [ "$w" = 0 ] && continue
        n="$(printf '%s\n' "$got" | awk -v f="$f" '$1 == f { print $2 }')"
        if [ "${n:-0}" != "$w" ]; then echo "  FAIL  census: $f has ${n:-0} clock site(s), the audited census says $w"; bad=1; fi
    done <<< "$EXPECT_SITES"
    if [ "$bad" = 0 ]; then echo "  ok    census: every non-test clock site is in the audited list ($(printf '%s\n' "$got" | awk '{s+=$2} END {print s+0}') sites)"
    else FAILS=$((FAILS + 1)); fi
}

# connman_scopes <root>: for each cs_vNodes lock statement print the scope body (lines until the block closes).
connman_scopes() {
    strip "$1" "$CONNMAN_CPP" | awk '
        function opens(s,   t) { t = s; return gsub(/\{/, "{", t) }
        function closes(s,  t) { t = s; return gsub(/\}/, "}", t) }
        inscope {
            depth += opens($0) - closes($0)
            if (depth < 0) { inscope = 0; next }
            print "L" NR ": " $0
            next
        }
        /(lock_guard|unique_lock|scoped_lock)[^;]*cs_vNodes/ { inscope = 1; depth = 0; print "L" NR ": " $0 }
    '
}

lock_graph_rules() {
    local root="$1" bad
    if [ ! -f "$root/$CONNMAN_CPP" ] || [ ! -f "$root/$NODE_CPP" ] || [ ! -f "$root/$NCTX_CPP" ]; then
        echo "  FAIL  lock graph: an instrument file is MISSING"; FAILS=$((FAILS + 1)); return
    fi
    bad="$(connman_scopes "$root" | grep -E -- "$FORBID_RE")"
    if [ -z "$bad" ]; then echo "  ok    lock graph: no cs_vNodes scope names the node context, the clock, the tracker or a handler"
    else echo "  FAIL  lock graph: a cs_vNodes scope reaches the node context:"; printf '%s\n' "$bad" | sed 's/^/          /'; FAILS=$((FAILS + 1)); fi
    bad="$(strip "$root" "$NODE_CPP" | grep -nE -- "$FORBID_RE")"
    if [ -z "$bad" ]; then echo "  ok    lock graph: node.cpp (the cs_vSendMsg holders) never names the node context"
    else echo "  FAIL  lock graph: node.cpp reaches the node context:"; printf '%s\n' "$bad" | sed 's/^/          /'; FAILS=$((FAILS + 1)); fi
    local n
    n="$(strip "$root" "$NCTX_CPP" | grep -cE -- '[^A-Za-z_]enqueue\(\)')"
    if [ "$n" = 1 ]; then echo "  ok    lock graph: the enqueue callable is invoked in exactly one place"
    else echo "  FAIL  lock graph: $NCTX_CPP invokes enqueue() $n times (want exactly 1, inside PublishCmpctRequest)"; FAILS=$((FAILS + 1)); fi
    n="$(connman_scopes "$root" | grep -c . )"
    if [ "$n" -gt 0 ]; then echo "  ok    lock graph: the scope extractor sees the cs_vNodes scopes ($n lines)"
    else echo "  FAIL  lock graph: the scope extractor found no cs_vNodes scope (the guard went blind)"; FAILS=$((FAILS + 1)); fi
}

# F6-R9 (5): the writer key is a COMPILE-time gate. Compile small translation units against the LIVE header: a Txn or an OnFrame
# without the key, or with a key built outside the three owners, must be rejected; the keyed form must be accepted (positive
# control, so a broken include path cannot make every arm "fail to compile" and pass). No compiler -> fail closed.
key_compile_rule() {
    local root="$1" cxx="${CXX:-g++}" d rc
    if ! command -v "$cxx" > /dev/null 2>&1; then echo "  FAIL  writer key: no C++ compiler ($cxx) to run the negative-compile arms"; FAILS=$((FAILS + 1)); return; fi
    d="$(mktemp -d)" || { FAILS=$((FAILS + 1)); return; }
    local pre='#include <net/peer_download_clock.h>
using C = CPeerDownloadClock;
'
    try() { # name, body, expect(ok|reject)
        printf '%b%s
' "$pre" "$2" > "$d/t.cpp"
        "$cxx" -std=c++17 -fsyntax-only -I "$root/src" "$d/t.cpp" > "$d/out.txt" 2>&1; rc=$?
        if [ "$3" = ok ] && [ "$rc" != 0 ]; then echo "  FAIL  writer key: positive control '$1' did not compile"; sed 's/^/          /' "$d/out.txt" | head -5; FAILS=$((FAILS + 1))
        elif [ "$3" = reject ] && [ "$rc" = 0 ]; then echo "  FAIL  writer key: '$1' compiled (the key is not enforced)"; FAILS=$((FAILS + 1))
        else echo "  ok    writer key: $1 ($3)"; fi
    }
    try "a keyed Txn via ForTest"      'void f(C& c) { PeerDownloadClockTestMode::Enable(); C::Txn t(c, C::Held::CMPCT, C::WriterKey::ForTest()); }' ok
    try "a Txn without the key"        'void f(C& c) { C::Txn t(c, C::Held::CMPCT); }' reject
    try "a Txn with a forged key"      'void f(C& c) { C::Txn t(c, C::Held::CMPCT, C::WriterKey{}); }' reject
    try "an OnFrame without the key"   'void f(C& c, const C::FrameObs& o) { c.OnFrame(1, o, nullptr); }' reject
    try "an OnFrame with a forged key" 'void f(C& c, const C::FrameObs& o) { c.OnFrame(1, o, nullptr, C::WriterKey{}); }' reject
    rm -rf "$d"
}

run_rules() { inventory_rule "$1"; lock_graph_rules "$1"; }

self_test() {
    FX="$(mktemp -d)" || exit 2; fx="$FX"
    trap 'rm -rf "$FX"' EXIT
    mkdir -p "$fx/src/net" "$fx/src/core" "$fx/src/node"
    # clean fixture matching EXPECT_SITES
    { for i in $(seq 1 18); do echo "    SlotClock::Txn txn(*download_clock, SlotClock::Held::CMPCT, SlotClock::WriterKey{});"; done
      echo "    if (!enqueue()) {}"; } > "$fx/$NCTX_CPP"
    echo "std::shared_ptr<CPeerDownloadClock> download_clock;" > "$fx/src/core/node_context.h"
    { echo "#include <net/peer_download_clock.h>"; for i in $(seq 1 23); do echo "    x = m_clock->Now();"; done; } > "$fx/src/net/block_tracker.h"
    printf '%s\n' 'void F() {' '    {' '        std::lock_guard<std::mutex> lock(cs_vNodes);' '        n = m_nodes.size();' '    }' \
        'const auto& clock = g_node_context.download_clock;' > "$fx/$CONNMAN_CPP"
    printf '%s\n' 'const auto& a = m_node_context.download_clock;' 'const auto& b = m_node_context.download_clock;' 'const auto& c = m_node_context.download_clock;' 'const auto& d = m_node_context.download_clock;' 'const auto& e = m_node_context.download_clock;' 'const auto& f = m_node_context.download_clock;' > "$fx/src/node/ibd_coordinator.cpp"
    printf '%s\n' 'void CNode::PushSendMsg() { std::lock_guard<std::mutex> l(cs_vSendMsg); }' > "$fx/$NODE_CPP"
    echo "self-test: clean fixture must pass"
    FAILS=0; run_rules "$fx" > /dev/null
    if [ "$FAILS" != 0 ]; then echo "SELF-TEST FAIL: clean fixture rejected ($FAILS)"; FAILS=0; run_rules "$fx"; exit 1; fi
    local n=0 bad=0
    doctor() { # file, line, label
        local file="$1" line="$2" label="$3"
        cp "$fx/$file" "$fx/$file.orig"
        printf '%s\n' "$line" >> "$fx/$file"
        FAILS=0; run_rules "$fx" > /dev/null
        if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: '$label' not detected"; bad=$((bad + 1)); else echo "  detected: $label"; fi
        mv "$fx/$file.orig" "$fx/$file"; n=$((n + 1))
    }
    doctor "$NCTX_CPP"                 '    SlotClock::Txn t2(*download_clock, SlotClock::Held::CMPCT);' "a new Txn in a listed file"
    doctor "src/node/ibd_coordinator.cpp" 'auto c = m_node_context.download_clock;'                      "a new clock handle in a listed file"
    doctor "src/net/block_tracker.h"   '    CPeerDownloadClock::Txn txn(*m_clock, Held::TRACKER);'        "a new tracker clock site"
    printf '%s\n' 'auto c = g_node_context.download_clock;' > "$fx/src/net/new_user.cpp"
    FAILS=0; run_rules "$fx" > /dev/null
    if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: an unlisted file with a site not detected"; bad=$((bad + 1)); else echo "  detected: an unlisted file with a clock site"; fi
    rm -f "$fx/src/net/new_user.cpp"; n=$((n + 1))
    doctor "$NCTX_CPP"                 '    if (!enqueue()) {}'                                          "a second enqueue() call"
    # a cs_vNodes scope that reaches the node context
    cp "$fx/$CONNMAN_CPP" "$fx/$CONNMAN_CPP.orig"
    printf '%s\n' 'void G() {' '    {' '        std::lock_guard<std::mutex> lock(cs_vNodes);' '        g_node_context.peer_manager->Touch();' '    }' '}' >> "$fx/$CONNMAN_CPP"
    FAILS=0; run_rules "$fx" > /dev/null
    if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: a cs_vNodes scope reaching the node context not detected"; bad=$((bad + 1)); else echo "  detected: a cs_vNodes scope naming the node context"; fi
    mv "$fx/$CONNMAN_CPP.orig" "$fx/$CONNMAN_CPP"; n=$((n + 1))
    doctor "$NODE_CPP"                 'void H() { g_node_context.block_tracker->Touch(); }'          "node.cpp reaching the node context"
    # a blind extractor must fail closed
    cp "$fx/$CONNMAN_CPP" "$fx/$CONNMAN_CPP.orig"
    printf '%s\n' 'void F() {}' > "$fx/$CONNMAN_CPP"
    FAILS=0; run_rules "$fx" > /dev/null
    if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: a blind scope extractor not detected"; bad=$((bad + 1)); else echo "  detected: a blind scope extractor fails closed"; fi
    mv "$fx/$CONNMAN_CPP.orig" "$fx/$CONNMAN_CPP"; n=$((n + 1))
    mv "$fx/$NODE_CPP" "$fx/$NODE_CPP.gone"
    FAILS=0; run_rules "$fx" > /dev/null
    if [ "$FAILS" = 0 ]; then echo "  SELF-TEST FAIL: missing file not detected"; bad=$((bad + 1)); else echo "  detected: missing file fails closed"; fi
    mv "$fx/$NODE_CPP.gone" "$fx/$NODE_CPP"
    FAILS=0; key_compile_rule "$LIVE_ROOT"
    if [ "$FAILS" != 0 ]; then bad=$((bad + FAILS)); fi
    n=$((n + 5))
    if [ "$bad" != 0 ]; then echo "===== D5 clock call-site guard self-test: FAIL ($bad) ====="; exit 1; fi
    echo "===== D5 clock call-site guard self-test: OK ($n doctorings + missing-file) ====="
}

if [ "${1:-}" = "--self-test" ]; then self_test; exit 0; fi
echo "D5 clock call-site guard on $LIVE_ROOT"
FAILS=0
run_rules "$LIVE_ROOT"
if [ "$FAILS" != 0 ]; then echo "===== D5 clock call-site guard: FAIL ($FAILS) ====="; exit 1; fi
echo "===== D5 clock call-site guard: CLEAN ====="
