#!/usr/bin/env bash
# check_pollgap_guards.sh - structural pins for the per-peer GETHEADERS limiter (POLLGAP P1).
#
#   F-8c: BOTH node mains clear the sender's outstanding-request entry on an EMPTY headers message
#         (OnEmptyHeadersReply, exactly once each). Without it a peer that answers a request with an
#         empty HEADERS stays "outstanding" for the whole 120 s window.
#
#   P3:   BOTH node mains call RequestHeadersOnHandshake exactly once (in the verack handler), so every
#         peer that completes the handshake while the node is synced is asked once.  Not calling it leaves
#         a restarted node waiting for the next announcement; calling it twice only costs a refused request.
#
#   P5:   the regtest-only --regtest-mute-block-announce flag is refused without --regtest in BOTH mains (U-8), is
#         applied once in each, and the three BroadcastBlock overloads each test it (F-11).  Block announcements leave the
#         node only through the broadcaster (compact block: one call site; headers: the broadcaster plus the two GETHEADERS
#         replies in the mains), so the one boolean mutes every announcement and none of the replies.
#
#   D1-6: BOTH node mains send the INV-triggered header request through CHeadersManager::RequestHeadersOnAnnouncement
#         (behind the per-peer limiter) and neither calls SyncHeadersFromPeer with force=true, which reaches the ungated send.
#
#   scripts/check_pollgap_guards.sh --self-test   the rule fires on a doctored fixture tree
#   scripts/check_pollgap_guards.sh               live tree
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FAILS=0

count_in() { grep -cE -- "$3" "$1/$2" 2>/dev/null || true; }

rule() {  # <root> <label> <file> <ERE> <expected>
    local got; got=$(count_in "$1" "$3" "$4")
    if [ "${got:-0}" != "$5" ]; then
        echo "FAIL: $2 ($3: expected $5, found ${got:-0})"
        FAILS=$((FAILS + 1))
    fi
}

check_tree() {
    local root="$1"
    rule "$root" "F-8c empty-HEADERS clear in dilithion-node" src/node/dilithion-node.cpp 'headers_manager->OnEmptyHeadersReply\(' 1
    rule "$root" "F-8c empty-HEADERS clear in dilv-node"      src/node/dilv-node.cpp      'headers_manager->OnEmptyHeadersReply\(' 1
    rule "$root" "P3 handshake request in dilithion-node"     src/node/dilithion-node.cpp 'RequestHeadersOnHandshake\(' 1
    rule "$root" "P3 handshake request in dilv-node"          src/node/dilv-node.cpp      'RequestHeadersOnHandshake\(' 1
    rule "$root" "D1-6 INV request through the limiter in dilithion-node" src/node/dilithion-node.cpp 'headers_manager->RequestHeadersOnAnnouncement\(' 1
    rule "$root" "D1-6 INV request through the limiter in dilv-node"      src/node/dilv-node.cpp      'headers_manager->RequestHeadersOnAnnouncement\(' 1
    rule "$root" "D1-6 no forced SyncHeadersFromPeer in dilithion-node"   src/node/dilithion-node.cpp 'SyncHeadersFromPeer\(.*true' 0
    rule "$root" "D1-6 no forced SyncHeadersFromPeer in dilv-node"        src/node/dilv-node.cpp      'SyncHeadersFromPeer\(.*true' 0
    rule "$root" "U-8 mute flag refusal in dilithion-node"    src/node/dilithion-node.cpp 'only accepted together with --regtest' 1
    rule "$root" "U-8 mute flag refusal in dilv-node"         src/node/dilv-node.cpp      'only accepted together with --regtest' 1
    rule "$root" "P5 mute flag applied in dilithion-node"     src/node/dilithion-node.cpp 'SetRegtestMuteBlockAnnounce\(true\)' 1
    rule "$root" "P5 mute flag applied in dilv-node"          src/node/dilv-node.cpp      'SetRegtestMuteBlockAnnounce\(true\)' 1
    rule "$root" "F-11 three mute checks in the broadcaster"  src/net/async_broadcaster.cpp 'if \(s_mute_block_announce\.load' 3
    rule "$root" "F-11 compact-block push: one site"          src/net/async_broadcaster.cpp 'CreateCmpctBlockMessage\(' 1
    rule "$root" "F-11 headers push in the broadcaster"       src/net/async_broadcaster.cpp 'CreateHeadersMessage\(' 2
    rule "$root" "F-11 headers push (GETHEADERS reply) dilithion-node" src/node/dilithion-node.cpp 'CreateHeadersMessage\(' 1
    rule "$root" "F-11 headers push (GETHEADERS reply) dilv-node"      src/node/dilv-node.cpp      'CreateHeadersMessage\(' 1
}

if [ "${1:-}" = "--self-test" ]; then
    T="$(mktemp -d)"
    trap 'rm -rf "$T"' EXIT
    mkdir -p "$T/src/node" "$T/src/net"
    cp "$LIVE_ROOT/src/node/dilithion-node.cpp" "$LIVE_ROOT/src/node/dilv-node.cpp" "$T/src/node/"
    cp "$LIVE_ROOT/src/net/async_broadcaster.cpp" "$T/src/net/"
    sed -i '0,/if (s_mute_block_announce\.load/s//if (s_mute_block_announce_X.load/' "$T/src/net/async_broadcaster.cpp"
    sed -i 's/OnEmptyHeadersReply(/OnEmptyHeadersReplyX(/' "$T/src/node/dilv-node.cpp"
    sed -i 's/RequestHeadersOnHandshake(/RequestHeadersOnHandshakeX(/' "$T/src/node/dilithion-node.cpp"
    sed -i 's/headers_manager->RequestHeadersOnAnnouncement(peer_id, assumed_peer_height)/headers_manager->SyncHeadersFromPeer(peer_id, assumed_peer_height, true)/' "$T/src/node/dilv-node.cpp"
    FAILS=0
    check_tree "$T" >/dev/null
    if [ "$FAILS" -eq 0 ]; then echo "SELF-TEST FAIL: the doctored tree passed"; exit 1; fi
    echo "self-test ok ($FAILS rule(s) fired on the doctored tree)"
    exit 0
fi

check_tree "$LIVE_ROOT"
if [ "$FAILS" -ne 0 ]; then exit 1; fi
echo "check_pollgap_guards: ok"
