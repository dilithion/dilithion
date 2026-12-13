#!/usr/bin/env bash
# ============================================================================
# shutdown_unwind_order_test.sh -- v4.6.0 lane E fold (E1, E2): the UNWIND
# shutdown order, measured on BOTH real node binaries, for BOTH ways out of
# main's try-scope (an early `return` and an exception).
#
# What the fold requires:
#   E1  on an early return / exception, every heavy join (CConnman, the
#       validation queue, the mempool expiry thread) runs AFTER the shutdown
#       watchdog exists, so there is a deadline and a stage name.
#   E2  CConnman::Stop(), which FREES every CNode, runs only after the P2P
#       maintenance thread, the RPC workers and the async broadcaster -- all
#       holders of raw CNode* -- have been detached.
#
# How it is driven: `make shutdown_unwind_order_test` builds
# dilithion-node-unwindtest / dilv-node-unwindtest, the same mains compiled with
# DILITHION_SHUTDOWN_UNWIND_SEAM. With DILITHION_TEST_UNWIND=return|throw they
# leave main's try-scope right after the RPC server starts, with CConnman, the
# maintenance thread, the broadcaster and the RPC workers all live. No real
# input exits there and none throws, which is why a seam is needed.
#
# Asserted, per binary and per exit kind, on the node's own output (stdout,
# stderr and its log lines, one stream, in write order -- the completion
# markers and the free line are all LogPrintf lines, flushed per line):
#   1. exit code EXACTLY 1 within the deadline (a watchdog fire exits 4, a
#      crash or hang anything else), no watchdog banner, and the final stage's
#      "-- done" line (the sequence reached its last Disarm);
#   2. the stage sequence is EXACTLY the expected list below, in order -- an
#      unexpected, missing or reordered stage fails, so E1's "the unwind took
#      the watchdog BEFORE its first join" (the StopProducers stage is printed
#      only when the unwind owns the watchdog) is pinned, not grepped;
#   3. E2, on COMPLETION markers, not stage banners (round 2): every CNode*
#      holder logs "[Shutdown] joined: <holder> (J joined, R running when the
#      stop began)" AFTER its join returns, and ONLY when a join ran -- the RPC
#      server threads, the async broadcaster worker, the headers-manager
#      threads, the block validation queue worker; CConnman logs "Net threads stopped (J joined, R running ...)"
#      after its own joins; the P2P maintenance thread logs "[Shutdown] joined:
#      P2P maintenance thread" after its join. Each must appear AFTER the unwind
#      began, and its LAST occurrence must precede the FIRST "[CConnman]
#      freeing N CNode(s)" line, which StopNodes() logs IMMEDIATELY BEFORE the
#      first CNode is deleted (round 3: the "[CConnman] Stopped (" line is
#      logged AFTER the deletion, so "free, then a holder completes, then
#      Stopped" satisfied the old comparison; mutant MU-FREE is that shape).
#      The first "[CConnman] Stopped (N CNode(s) freed)" after it must follow
#      with the same N (the free completed; kept for non-vacuity);
#   3b. LIVENESS (round 3): a holder whose threads never started or had
#      already exited makes "joined before the free" hold vacuously, so each
#      holder must have been running when each stop began: J >= R >= 1 on
#      its first marker after the unwind began (R is read by its Stop()
#      before the stop is signalled; nothing on the unwind starts these
#      threads, so running then means running when that stop began). J >= R is
#      PER THREAD, not per component: every running thread is joinable and
#      the stop joins every joinable thread, so R > J means a live thread of
#      that holder was left for later -- e.g. one pool joined only after the
#      free while the marker still reports the rest (mutant MU-POOL). And, for the
#      P2P maintenance thread, its own "P2P maintenance thread stopping" line
#      comes after the unwind began. A holder that fails this is NOT MEASURED,
#      and the case FAILS;
#   3f. PER-THREAD JOIN PROOF (VE-UNWIND-ARM-JOIN-PROOF-IS-AGGREGATE): 3b is an
#      aggregate, so a stop that joins an exited thread and only some live ones
#      can still give J >= R. Each holder's J must EQUAL the number of threads
#      that ran: CConnman's five thread identities each log "started" and
#      "stopped" (equal counts, the last exit BEFORE the net-threads join marker
#      and the free) and J == the sum; the RPC pool J == the size it announces;
#      the broadcaster, validation queue and headers manager print the REAL
#      joined count J (counted from the joins that ran; the first two used to
#      print a literal "1 joined") and N ("spawned"), and J == N is required
#      (broadcaster and queue N == 1; headers manager N == R >= 2). Claim
#      scope: "LIVE AT THE STOP SNAPSHOT" -- R is the live count read when
#      each stop began, after a bounded startup barrier in the test seam
#      (30 s poll until each holder's live count equals its EXPECTED
#      population: CConnman 5, the RPC pool's announced size, the headers
#      manager's launch-time spawned count (>= 2), broadcaster 1, queue 1;
#      replacing the fixed 1 s settle; a timeout FAILS loudly). The barrier
#      proves those counts were reached at barrier time; the later stop-time
#      R is checked separately. NOT "expected population at the startup barrier" for every thread of
#      every pool;
#      WHAT THIS PROOF IS, AND ITS RESIDUAL: per-holder COUNT COMPLETENESS
#      under HONEST join-site instrumentation (each counter is incremented
#      beside the real join; N is counted at launch), plus the CConnman
#      per-identity ordering arms (each identity's own exit line precedes the
#      join marker and the free). A log-based proof CANNOT detect
#      instrumentation that lies: e.g. a join changed to a detach while
#      ++joined stays, where the thread exits before the marker, reads as a
#      correct join. The complement for real thread-lifetime / use-after-free
#      races is the sanitizer arms (ThreadSanitizer and AddressSanitizer
#      runs), not this script;
#   3c. with a live loopback peer (needs a Python; without one the run FAILS
#      unless UNWIND_TEST_ALLOW_NO_PEER=1 accepts an UNMEASURED result --
#      nothing in CI or the Makefile sets it), the free freed at least one
#      real CNode;
#   3d. ORDERING CONTROL (round 3): the assertions above read ONE merged
#      stream in write order. That holds because every line involved is
#      flushed as it is written: LogPrintf -> CLogger::Log takes m_logMutex
#      (src/util/logging.cpp:171) and CLogger::WriteToConsole does sputn +
#      sputc('\n') + pubsync() on the ORIGINAL std::cout / std::cerr streambuf
#      (logging.cpp:285-294); the stage banners are std::cout << ... <<
#      std::endl (src/util/shutdown_progress.h:138), whose TimestampedStreamBuf
#      forwards sync() to that same original streambuf (logging.cpp:397); no
#      source file turns off sync_with_stdio or calls setvbuf outside
#      src/test/, so pubsync() reaches the C stdio stream and flushes it. The
#      claim is also CHECKED, not only stated: pairs whose order the program
#      fixes -- a stage banner (std::cout), the completion marker its step
#      logs (LogPrintf, the same thread), the next stage banner; and, across
#      threads, the maintenance thread's own exit line before main's
#      "joined" line for it (a join returns only after the thread ends) --
#      must appear in that order. A buffered writer would displace one of
#      them and the case FAILS;
#   3e. the CENSUS below lists every CNode* holder, its source, and why it
#      is or is not in COMPLETIONS (the miners are holders this arm cannot
#      run: it never mines -- UNMEASURED, recorded as such);
#   4. the PRODUCTION binaries carry no seam (its marker string is absent)
#      while the -unwindtest binaries do (positive control); and every node
#      binary carries the watchdog banner literal this script greps for, so a
#      missing banner means "did not fire", not "spelled differently".
# A run whose markers are missing FAILS: "could not measure" is not a pass.
# UNWIND_TEST_SHUTDOWN_TIMEOUT (default 120) exists for the NEGATIVE control
# only: at 1 s the watchdog fires mid-unwind and this script must FAIL.
#
# SAFETY: every run is --regtest --relay-only with a scratch --datadir, an
# isolated HOME / USERPROFILE / APPDATA / LOCALAPPDATA / DILITHION_DATADIR,
# non-default P2P/RPC ports (UNWIND_TEST_PORT_BASE, default 29310), and
# --connect to a loopback listener this script starts (or, without a Python,
# a dead local address) -- never a real peer. Never --mine. The HTTP API port
# is not configurable (8334 DIL, 9334 DilV): a node already listening there
# makes the test node's HTTP start fail with a warning, which does not change
# what is asserted.
#
# Usage: bash scripts/shutdown_unwind_order_test.sh
#        (UNWIND_TEST_KEEP=<dir> keeps each node's log; UNWIND_TEST_PORT_BASE=<n>
#        moves the ports; UNWIND_TEST_SHUTDOWN_TIMEOUT=<s> is for the negative
#        control only)
# ============================================================================
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2

# Explicitly rooted path, .exe first (see wallet_load_guard_test.sh: a bare name
# passes -x on MSYS but is exec'd verbatim and fails with 127).
resolve_bin() {
    local cand
    for cand in "./$1.exe" "./$1"; do
        if [ -x "$cand" ] && [ -f "$cand" ]; then echo "$cand"; return 0; fi
    done
    return 1
}

PASS=0
FAIL=0
pass() { echo "  PASS  $*"; PASS=$((PASS+1)); }
fail() { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM
PORT_BASE="${UNWIND_TEST_PORT_BASE:-29310}"
SHUTDOWN_TIMEOUT="${UNWIND_TEST_SHUTDOWN_TIMEOUT:-120}"
MARK='[unwind-test]'
# The watchdog's banner, verbatim from src/util/shutdown_progress.h; checked
# to be present in every node binary below.
WATCHDOG_BANNER='==================== WATCHDOG ===================='

# The unwind's stage sequence, exactly (both binaries print the same list).
EXPECTED_STAGES='StopProducers (early-return / unwind path)
MIK registration worker
VDF miner
RandomX miner
RPC server
HTTP API server
CConnman net threads
block validation queue
headers-manager threads
async broadcaster
mempool expiration thread
quiesce guards + main-scope locals (early-return / unwind path)
NodeContext::Shutdown (early-return / unwind path)
randomx thread join (final, RAII guard)'
FINAL_DONE='[Shutdown] randomx thread join (final, RAII guard) -- done in'

# The CNode* holders' COMPLETION markers: each is logged after the join returns,
# only when a join ran. "<marker prefix>|<liveness evidence>", where the
# evidence is "counts" (the marker carries "J joined, R running when the stop
# began") or "self:<the thread's own exit line>". The CENSUS below says why
# these six are the list, and which holders are outside it and why.
COMPLETIONS='[Shutdown] joined: P2P maintenance thread|self:P2P maintenance thread stopping
[Shutdown] joined: RPC server threads (|counts
[Shutdown] joined: async broadcaster worker (|counts
[Shutdown] joined: headers-manager threads (|counts
[Shutdown] joined: block validation queue worker (|counts
[CConnman] Net threads stopped (|counts'
FREEING='[CConnman] freeing '
STOPPED='[CConnman] Stopped ('

# ORDERING CONTROLS (3d): "<A>|<B>|<C>" requires first(A) < first(B) < first(C).
# "stage:<name>" is the line "[Shutdown] -> <name>" exactly; anything else is a
# fixed string. Each triple's order is fixed by the program (see 3d).
ORDER_CONTROLS='stage:RPC server|[Shutdown] joined: RPC server threads (|stage:HTTP API server
stage:CConnman net threads|[CConnman] Net threads stopped (|stage:block validation queue
stage:block validation queue|[Shutdown] joined: block validation queue worker (|stage:headers-manager threads
stage:headers-manager threads|[Shutdown] joined: headers-manager threads (|stage:async broadcaster
stage:async broadcaster|[Shutdown] joined: async broadcaster worker (|stage:mempool expiration thread
stage:quiesce guards + main-scope locals (early-return / unwind path)|P2P maintenance thread stopping|[Shutdown] joined: P2P maintenance thread
stage:NodeContext::Shutdown (early-return / unwind path)|[CConnman] freeing |stage:randomx thread join (final, RAII guard)'

# CENSUS of every CNode* holder (lane E fold r7). A HOLDER is a thread that can
# use a raw CNode* after cs_vNodes is released. Built by grepping src/ (not
# src/test, src/fuzz, src/tools) for: CNode* (117 hits), CNode& (2), GetNode(
# (53), GetNodes( (12), ConnectNode( (11), node_refs (41), PushMessage( (89),
# m_nodes (55), cs_vNodes (59), ForEachNode/ForNode (0), every std::thread /
# emplace_back(& / std::async creation site, and every chain / block-found /
# tip callback registration, each followed to the thread that FIRES it. The
# negative greps were checked against a known positive (the getpeertrust site).
# Acquisition primitives -- each hands out a pointer used after the lock drops:
#   CConnman::GetNode / GetNodes / ConnectNode; CConnman::PushMessage(node id)
#   (GetNode, then pnode->PushSendMsg -- so EVERY sender by node id is a
#   holder); CPeerManager::GetNode and the node_refs readers (Misbehaving,
#   EvictPeersIfNeeded, PeriodicMaintenance, GetConnectionCount,
#   CheckForStallingPeers, OnPeerHandshakeComplete, AddPeerWithId), which take
#   cs_nodes only, and StopNodes() frees under cs_vNodes only; and
#   CAsyncBroadcaster::BroadcastBlock, which dereferences on its CALLER's thread.
# IN COMPLETIONS (joined before the free, measured live by this arm):
#   CConnman net threads (socket, message handler, open-connections, headers
#     and blocks workers): P2P message processing, ProcessNewBlock, ConnectNode,
#     PushMessage.                         -> "[CConnman] Net threads stopped ("
#   P2P maintenance thread (each main): PeriodicMaintenance, GetNodes,
#     PushMessage, BroadcastDNASample, feeler ConnectNode.
#                                          -> "[Shutdown] joined: P2P maintenance thread"
#   RPC accept thread, workers, cleanup thread, WebSocket thread: getpeerinfo,
#     getpeertrust, addnode, disconnectnode, setban, requestblocks, the
#     send-transaction announce. The WebSocket server is stopped inside
#     CRPCServer::Stop() before its marker (the arm configures no WebSocket
#     port, so that thread is covered in code but not exercised here).
#                                          -> "[Shutdown] joined: RPC server threads ("
#   Async broadcaster worker: GetNode + PushMessage in ProcessTask.
#                                          -> "[Shutdown] joined: async broadcaster worker ("
#   Headers-manager hash workers + header processor: Misbehaving, and
#     RequestHeaders -> PushMessage.       -> "[Shutdown] joined: headers-manager threads ("
#   Block validation queue worker: ActivateBestChain fires the block-connect
#     callbacks on this thread; the DNA one reaches the verification manager's
#     send-challenge -> PushMessage(node id) (only on a node whose wallet has a
#     MIK, at or above the DNA activation height). Added in r7.
#                                          -> "[Shutdown] joined: block validation queue worker ("
# HOLDERS NOT IN COMPLETIONS -- joined before the free, NOT MEASURED BY THIS ARM:
#   RandomX mining workers (DIL) and the VDF miner thread (DIL, DilV): their
#     block-found callbacks run on the miner thread and call BroadcastBlock
#     (CNode dereferenced there) and ActivateBestChain. StopProducers stops them
#     ("VDF miner", "RandomX miner" steps) long before the free, and the miners'
#     own destructors are a second backstop, still before it. This arm never
#     mines (--relay-only, never --mine), so neither is running at the seam and
#     a marker for them would be ABSENT: they stay OUT of COMPLETIONS, recorded
#     here as UNMEASURED, not as passed.
# NOT HOLDERS (traced; no CNode* use): the HTTP API threads and the cached-stats
#   thread (their handlers read CPeer state, atomics and the mempool; the REST
#   broadcast only adds to the mempool), the MIK registration worker, the
#   mempool expiration thread, the DNA collector thread, the resource and
#   chainstate-integrity monitors, the validation watchdog (no production
#   callback), the signature-verifier workers, the index sync threads, the
#   RandomX init threads, the shutdown watchdog, the detached RPC stop /
#   forcerebuild threads (flag stores), the signal handler (a flag store). The
#   verification manager owns no thread (its sends run on its callers, listed
#   above). The MAIN thread performs the free itself, and no main-scope local
#   stores a CNode* (the IBD coordinator keeps peer ids).
# KNOWN RESIDUAL: CPeerManager::node_refs dangles from the free until
#   peer_manager.reset() in NodeContext::Shutdown(); no caller was found in that
#   window on either path. Re-run this census when a thread, a callback or a
#   send-by-node-id path is added.

# ---- 4. seam presence: production has none, the test binaries do ----------
for b in dilithion-node dilv-node; do
    prod="$(resolve_bin "$b")" || { fail "$b is not built (a failure, not a skip)"; continue; }
    var="$(resolve_bin "$b-unwindtest")" || { fail "$b-unwindtest is not built (a failure, not a skip)"; continue; }
    # grep: 0 = found, 1 = absent, anything else = ERROR (fails; never read as "absent").
    # Both seam literals are checked: the [unwind-test] marker AND the env-var
    # name DILITHION_TEST_UNWIND (the getenv literal the seam reads).
    for lit in "$MARK" "DILITHION_TEST_UNWIND"; do
        grep -a -q -F "$lit" "$var"; rc=$?
        case $rc in
            0) pass "$b-unwindtest carries the unwind seam literal '$lit' (positive control)" ;;
            1) fail "$b-unwindtest has no '$lit' -- the absence check below proves nothing" ;;
            *) fail "$b-unwindtest: grep errored (rc=$rc) scanning for '$lit' -- positive control not established" ;;
        esac
        grep -a -q -F "$lit" "$prod"; rc=$?
        case $rc in
            0) fail "$b (PRODUCTION) carries the unwind test seam literal '$lit'" ;;
            1) pass "$b (production) carries no '$lit'" ;;
            *) fail "$b (PRODUCTION): grep errored (rc=$rc) scanning for '$lit' -- absence not established" ;;
        esac
    done
    if grep -a -q -F "$WATCHDOG_BANNER" "$var"; then
        pass "$b-unwindtest carries the watchdog banner this script greps for"
    else
        fail "$b-unwindtest does not carry \"$WATCHDOG_BANNER\" -- a watchdog fire could go unseen by the grep"
    fi
done

# First / last line number (1-based) of a fixed string in a file, or 0; count.
line_of() { grep -n -F -m1 -- "$2" "$1" | cut -d: -f1 | { read -r n; echo "${n:-0}"; }; }
last_line_of() { grep -n -F -- "$2" "$1" | tail -1 | cut -d: -f1 | { read -r n; echo "${n:-0}"; }; }
count_of() { grep -c -F -- "$2" "$1"; }
# First line number > $3 carrying fixed string $2, or 0.
# nth_line N FILE: the text of line N, or empty (no sed "line 0" error) when
# the marker was not found (N empty or 0).
nth_line() { case "$1" in ''|0|*[!0-9]*) return 0 ;; esac; sed -n "${1}p" "$2"; }
line_after() { grep -n -F -- "$2" "$1" | awk -F: -v a="$3" '$1 > a { print $1; exit }' | { read -r n; echo "${n:-0}"; }; }
# First line that is EXACTLY the stage banner "[Shutdown] -> <$2>" (after the
# timestamp prefix; a trailing CR tolerated), or 0.
stage_line_of() {
    awk -v want="[Shutdown] -> $2" '{ sub(/\r$/, "") } {
        i = index($0, "[Shutdown] -> "); if (i && substr($0, i) == want) { print NR; exit } }' "$1" |
        { read -r n; echo "${n:-0}"; }
}
# "stage:<name>" -> stage_line_of; anything else -> line_of.
control_line_of() {
    case "$2" in stage:*) stage_line_of "$1" "${2#stage:}" ;; *) line_of "$1" "$2" ;; esac
}

run_case() {   # $1 = binary base name, $2 = return|throw, $3 = port offset
    local b="$1" mode="$2" off="$3" bin W log rc
    bin="$(resolve_bin "$b-unwindtest")" || { fail "$b-unwindtest/$mode: binary not built"; return; }
    W="$WORK/$b.$mode"
    mkdir -p "$W/home" "$W/appdata" "$W/lad" "$W/dd" "$W/datadir"
    log="$W/node.log"
    # A LIVE loopback peer when a Python is available: a listener that never
    # accepts, so the node's outbound CNode stays connected (handshake pending,
    # 30 s+ timeout) and the free below frees a real node. Without one, the
    # connect goes to a dead address and the order is still asserted, but the
    # free may find no CNode (reported, and the live-CNode check is skipped).
    local peer_port=$((PORT_BASE + off + 5)) peer_pid="" connect="127.0.0.1:1" live=0
    if [ -n "$PY" ]; then
        "$PY" -c 'import socket,sys,time
s=socket.socket(); s.bind(("127.0.0.1",int(sys.argv[1]))); s.listen(16)
open(sys.argv[2],"w").write("up"); time.sleep(float(sys.argv[3]))' "$peer_port" "$W/peer.up" 400 >/dev/null 2>&1 &
        peer_pid=$!
        for _ in 1 2 3 4 5 6 7 8 9 10; do [ -f "$W/peer.up" ] && break; sleep 0.5; done
        if [ -f "$W/peer.up" ]; then connect="127.0.0.1:$peer_port"; live=1; fi
    fi
    (
        export HOME="$W/home" USERPROFILE="$W/home" APPDATA="$W/appdata" LOCALAPPDATA="$W/lad"
        export DILITHION_DATADIR="$W/dd" DILITHION_TEST_UNWIND="$mode"
        exec timeout -k 15 300 "$bin" --regtest --relay-only --datadir="$W/datadir" \
            --port=$((PORT_BASE + off)) --rpcport=$((PORT_BASE + off + 1)) \
            --connect="$connect" --no-upnp --shutdowntimeout="$SHUTDOWN_TIMEOUT" < /dev/null > "$log" 2>&1
    )
    rc=$?
    [ -n "$peer_pid" ] && kill "$peer_pid" 2>/dev/null
    local tag="$b/$mode"
    # UNWIND_TEST_KEEP=<dir>: keep each node's log as evidence.
    if [ -n "${UNWIND_TEST_KEEP:-}" ]; then
        mkdir -p "$UNWIND_TEST_KEEP" && cp "$log" "$UNWIND_TEST_KEEP/$b.$mode.log"
    fi
    if [ "$rc" = "124" ] || [ "$rc" = "137" ]; then
        fail "$tag: the node hung until the test timeout (rc=$rc)"; tail -20 "$log"; return
    fi
    # 1. Exactly exit 1 (the seam's own exit); a watchdog fire is exit 4.
    if [ "$rc" = "1" ]; then pass "$tag: exit code 1"; else fail "$tag: exit code $rc, expected exactly 1 (4 = the shutdown watchdog forced the exit)"; tail -20 "$log"; fi
    if grep -q -F -e "$WATCHDOG_BANNER" -e "STUCK IN STAGE" -e "FORCED AFTER TIMEOUT" "$log"; then
        fail "$tag: the shutdown watchdog fired ($(grep -F "STUCK IN STAGE" "$log" | head -1 | sed 's/^.*STUCK IN STAGE/stuck in/'))"
    fi
    if ! grep -q -F "$MARK" "$log"; then
        fail "$tag: the seam never fired ($MARK absent) -- the run did not reach the exit under test"
        tail -20 "$log"; return
    fi
    if grep -q -F "$FINAL_DONE" "$log"; then
        pass "$tag: the unwind reached its final stage and Disarm"
    else
        fail "$tag: the final stage never completed (\"$FINAL_DONE\" absent)"
    fi

    # 2. The stage sequence, exactly.
    local got
    got="$(sed -n 's/^.*\[Shutdown\] -> //p' "$log" | tr -d '\r')"
    if [ "$got" = "$EXPECTED_STAGES" ]; then
        pass "$tag: the stage sequence is exactly the expected $(printf '%s\n' "$EXPECTED_STAGES" | wc -l | tr -d ' ') stages (StopProducers owns the watchdog before the first join)"
    else
        fail "$tag: unexpected stage sequence -- an unexpected, missing or reordered stage:"
        diff <(printf '%s\n' "$EXPECTED_STAGES") <(printf '%s\n' "$got") | sed 's/^/          /'
    fi

    local S F ST
    S="$(line_of "$log" "[Shutdown] -> StopProducers (early-return / unwind path)")"
    F="$(line_of "$log" "$FREEING")"
    ST="$(line_after "$log" "$STOPPED" "$F")"
    echo "        lines: StopProducers=$S pre-free-marker=$F first-Stopped-after-it=$ST"
    local v
    for v in S F ST; do
        if [ "${!v}" = "0" ]; then fail "$tag: marker $v not found -- could not measure (not a pass)"; tail -30 "$log"; return; fi
    done
    # The free completed, and freed exactly what the pre-free marker announced.
    local nfree nstop
    nfree="$(nth_line "$F" "$log" | grep -o 'freeing [0-9]* CNode' | grep -o '[0-9][0-9]*')"
    nstop="$(nth_line "$ST" "$log" | grep -o '[0-9]* CNode(s) freed' | grep -o '^[0-9]*')"
    if [ -n "$nfree" ] && [ "$nfree" = "$nstop" ]; then
        pass "$tag: the free announced at line $F completed at line $ST ($nstop CNode(s) freed)"
    else
        fail "$tag: the pre-free marker (line $F: ${nfree:-?}) and the Stopped line (line $ST: ${nstop:-?}) disagree -- could not measure the free"
    fi

    # 3. E2: every holder's COMPLETION -- its LAST occurrence -- before the FIRST
    #    pre-free marker; 3b: each holder was LIVE when the unwind began.
    local entry c ev cn cfirst clast after jl J R X held=0 notlive=0
    while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        c="${entry%%|*}"; ev="${entry#*|}"
        cn="$(count_of "$log" "$c")"
        cfirst="$(line_of "$log" "$c")"
        clast="$(last_line_of "$log" "$c")"
        echo "        completion \"$c\": count=$cn first=$cfirst last=$clast (pre-free marker $F, Stopped $ST)"
        if [ "$cn" = "0" ]; then
            fail "$tag: completion marker \"$c\" absent -- no join of that holder was observed (could not measure is not a pass)"
            held=1; continue
        elif [ "$cfirst" -le "$S" ]; then
            fail "$tag: \"$c\" (line $cfirst) precedes the unwind (line $S) -- it does not show a join the unwind performed"
            held=1
        elif [ "$clast" -ge "$F" ]; then
            fail "$tag: \"$c\" (last at line $clast) comes AFTER the pre-free marker (line $F): that holder was still live when the first CNode was deleted (E2)"
            held=1
        fi
        # 3b. liveness
        case "$ev" in
            counts)
                after="$(line_after "$log" "$c" "$S")"
                jl="$(nth_line "$after" "$log")"
                J="$(printf '%s' "$jl" | grep -o '[0-9][0-9]* joined' | grep -o '^[0-9]*')"
                R="$(printf '%s' "$jl" | grep -o '[0-9][0-9]* running when the stop began' | grep -o '^[0-9]*')"
                if [ -z "$J" ] || [ -z "$R" ] || [ "$J" -lt 1 ] || [ "$R" -lt 1 ]; then
                    fail "$tag: \"$c\" was NOT MEASURED running when its stop began (line ${after}: joined=${J:-?} running=${R:-?}) -- a holder that never started or had already exited makes its order vacuous"
                    notlive=1
                elif [ "$R" -gt "$J" ]; then
                    fail "$tag: \"$c\" joined $J thread(s) but $R were running when its stop began (line $after) -- a live thread of this holder was NOT joined by the stop whose marker precedes the free"
                    notlive=1
                else
                    echo "        live: \"$c\" $J joined, $R running when its stop began (line $after)"
                fi ;;
            self:*)
                X="$(line_after "$log" "${ev#self:}" "$S")"
                if [ "$X" != "0" ] && [ "$(line_of "$log" "${ev#self:}")" = "$X" ]; then
                    echo "        live: \"$c\" -- the thread's own exit line \"${ev#self:}\" is at line $X, after the unwind began (line $S)"
                else
                    fail "$tag: \"$c\" was NOT MEASURED running when its stop began (its own exit line \"${ev#self:}\" is absent, or it first appears before line $S)"
                    notlive=1
                fi ;;
            *)
                fail "$tag: \"$c\" has no liveness evidence kind (\"$ev\") -- the arm itself is misconfigured"
                notlive=1 ;;
        esac
    done <<EOF
$COMPLETIONS
EOF
    if [ "$held" = "0" ]; then
        pass "$tag: every CNode* holder's join COMPLETED before the first CNode was deleted (pre-free marker, line $F)"
    fi
    if [ "$notlive" = "0" ]; then
        pass "$tag: every CNode* holder was running when its stop began (none holds its order vacuously)"
    fi

    # 3f. PER-THREAD JOIN PROOF (register row VE-UNWIND-ARM-JOIN-PROOF-IS-AGGREGATE).
    #     3b's "J >= R >= 1" is an AGGREGATE: a regression that joins an
    #     exited-but-joinable thread and only some of the live ones can still
    #     give J >= R. Here every holder's joined count J is held to the number of
    #     threads that RAN (N), and, where a thread logs its own start and exit,
    #     each IDENTITY is checked on its own. N comes from the node's own lines:
    #     CConnman's per-identity start/exit lines, the RPC pool's announced size,
    #     and the broadcaster / queue / headers-manager "spawned" counts, which the
    #     production code counts at LAUNCH (observability-only log fields, VEU
    #     fold R1; no join, notify, lock or free ordering changed).
    local NTL NTJ nstart nstop_t nlast tot=0 idbad=0 id sa sb
    NTL="$(line_after "$log" "[CConnman] Net threads stopped (" "$S")"
    NTJ="$(nth_line "$NTL" "$log" | grep -o '[0-9][0-9]* joined' | grep -o '^[0-9]*')"
    if [ "$NTL" = "0" ] || [ -z "$NTJ" ]; then
        fail "$tag: per-thread proof: the CConnman net-threads marker is absent -- could not measure"
        idbad=1
    else
        while IFS= read -r id; do
            [ -n "$id" ] || continue
            sa="[CConnman] $id started"; sb="[CConnman] $id stopped"
            nstart="$(count_of "$log" "$sa")"; nstop_t="$(count_of "$log" "$sb")"
            nlast="$(last_line_of "$log" "$sb")"
            tot=$((tot + nstop_t))
            if [ "$nstart" -lt 1 ]; then
                fail "$tag: per-thread: $id never started -- not measured"; idbad=1
            elif [ "$nstop_t" != "$nstart" ]; then
                fail "$tag: per-thread: $id started $nstart time(s) but its own exit line appears $nstop_t time(s) -- a thread of that identity was still live when the net-threads marker (line $NTL) was written"; idbad=1
            elif [ "$nlast" -ge "$NTL" ]; then
                fail "$tag: per-thread: $id exited at line $nlast, AT/AFTER the net-threads join marker (line $NTL) -- that thread was not joined by the stop whose marker precedes the free"; idbad=1
            elif [ "$nlast" -ge "$F" ]; then
                fail "$tag: per-thread: $id exited at line $nlast, AFTER the first CNode was deleted (line $F)"; idbad=1
            fi
        done <<EOF
ThreadSocketHandler
ThreadMessageHandler
ThreadOpenConnections
HeadersWorkerThread
BlocksWorkerThread
EOF
        if [ "$NTJ" != "$tot" ]; then
            fail "$tag: per-thread: CConnman joined $NTJ thread(s) but $tot thread(s) ran (sum of the per-identity exit lines) -- a thread that ran was not joined (J == N)"; idbad=1
        fi
    fi
    # Single-thread holders: N is exactly 1 (one std::thread member), so J and R
    # must both be exactly 1, not merely J >= R >= 1.
    local sh shl shj shr
    # VEU fold 1: J is the REAL count (the marker used to print a literal
    # "1 joined", which made this arm vacuous), and N is the node's own
    # "spawned" count: J == N == 1 and R == 1.
    local shn
    for sh in "[Shutdown] joined: async broadcaster worker (" "[Shutdown] joined: block validation queue worker ("; do
        shl="$(line_after "$log" "$sh" "$S")"
        shj="$(nth_line "$shl" "$log" | grep -o '[0-9][0-9]* joined' | grep -o '^[0-9]*')"
        shn="$(nth_line "$shl" "$log" | grep -o '[0-9][0-9]* spawned' | grep -o '^[0-9]*')"
        shr="$(nth_line "$shl" "$log" | grep -o '[0-9][0-9]* running when the stop began' | grep -o '^[0-9]*')"
        if [ -z "$shj" ] || [ "$shn" != "1" ] || [ "$shj" != "$shn" ] || [ "$shr" != "1" ]; then
            fail "$tag: per-thread: \"$sh\" single-thread holder reported joined=${shj:-?} spawned=${shn:-?} running=${shr:-?}, expected J == N == 1 and R == 1 (line $shl)"; idbad=1
        fi
    done
    # RPC worker pool: N is the pool size the server announces at start.
    local rpcn rpcl rpcj
    rpcn="$(grep -o 'Started thread pool with [0-9]* workers' "$log" | head -1 | grep -o '[0-9][0-9]*')"
    rpcl="$(line_after "$log" "[Shutdown] joined: RPC server threads (" "$S")"
    rpcj="$(nth_line "$rpcl" "$log" | grep -o '[0-9][0-9]* joined' | grep -o '^[0-9]*')"
    if [ -z "$rpcn" ] || [ "$rpcn" -lt 1 ] || [ "$rpcj" != "$rpcn" ]; then
        fail "$tag: per-thread: RPC server joined ${rpcj:-?} worker(s) but the pool announced ${rpcn:-?} at start (J == N)"; idbad=1
    fi
    # Headers manager: hash workers (>= 1) plus the header processor. Its
    # per-thread lines are verbose-only, so the NON-verbose marker carries N
    # ("spawned", a counter incremented where each thread is LAUNCHED, so an
    # earlier detach or removal cannot lower it) and J must equal it.
    local hml hmj hmr hmn
    hml="$(line_after "$log" "[Shutdown] joined: headers-manager threads (" "$S")"
    hmj="$(nth_line "$hml" "$log" | grep -o '[0-9][0-9]* joined' | grep -o '^[0-9]*')"
    hmr="$(nth_line "$hml" "$log" | grep -o '[0-9][0-9]* running when the stop began' | grep -o '^[0-9]*')"
    hmn="$(nth_line "$hml" "$log" | grep -o '[0-9][0-9]* spawned' | grep -o '^[0-9]*')"
    if [ -z "$hmj" ] || [ -z "$hmn" ] || [ "$hmn" -lt 2 ] || [ "$hmj" != "$hmn" ] || [ "$hmj" != "$hmr" ]; then
        fail "$tag: per-thread: headers-manager joined ${hmj:-?} of ${hmn:-?} spawned, ${hmr:-?} running at the stop (expected J == N == R >= 2: a hash worker and the processor; line $hml)"; idbad=1
    fi
    # Startup barrier (replaces the fixed 1 s settle): the seam polls, bounded,
    # for the expected live-thread population on every measured holder and says so
    # loudly if it never gets one.
    if grep -q -F "[unwind-test] STARTUP BARRIER TIMEOUT" "$log"; then
        fail "$tag: the startup barrier timed out -- a holder never reached its expected live population ($(grep -F '[unwind-test] STARTUP BARRIER TIMEOUT' "$log" | head -1))"; idbad=1
    elif ! grep -q -F "[unwind-test] startup barrier: every holder at its expected population after" "$log"; then
        fail "$tag: the startup barrier line is absent -- could not measure the live population at the stop"; idbad=1
    else
        echo "        $(grep -F '[unwind-test] startup barrier:' "$log" | head -1 | sed 's/^.*\[unwind-test\] //')"
    fi
    # Runtime UNMEASURED (VEU fold 5): never started in this arm, so never measured here.
    echo "        UNMEASURED: RandomX miner threads and the VDF miner thread (this arm never mines: --relay-only), not joined-before-free evidence"
    echo "        UNMEASURED: WebSocket server thread (rpcwebsocketport is not set in this arm, so it never starts)"
    if [ "$idbad" = "0" ]; then
        pass "$tag: per-thread join proof: CConnman $NTJ == $tot threads ran (5 identities each started == exited before the join marker), RPC J == N ($rpcn), broadcaster and validation queue J == N == 1 (real counts), headers-manager J == N == R ($hmj of $hmn)"
    fi

    # 3d. ORDERING CONTROL: known program-ordered triples, across the two writers
    #     (std::cout banners, LogPrintf lines) and across threads, are observed
    #     in order in this merged stream.
    local ctl A B C la lb lc bad_ctl=0
    while IFS= read -r ctl; do
        [ -n "$ctl" ] || continue
        A="${ctl%%|*}"; B="${ctl#*|}"; C="${B#*|}"; B="${B%%|*}"
        la="$(control_line_of "$log" "$A")"; lb="$(control_line_of "$log" "$B")"; lc="$(control_line_of "$log" "$C")"
        if [ "$la" = "0" ] || [ "$lb" = "0" ] || [ "$lc" = "0" ]; then
            fail "$tag: ORDERING CONTROL not measured: a line of \"$A\" ($la) < \"$B\" ($lb) < \"$C\" ($lc) is absent (0) -- could not measure is not a pass"
            bad_ctl=1
        elif [ "$la" -ge "$lb" ] || [ "$lb" -ge "$lc" ]; then
            fail "$tag: ORDERING CONTROL failed: \"$A\" ($la) < \"$B\" ($lb) < \"$C\" ($lc) does not hold -- a program-ordered triple is out of order (a buffered writer, or the step moved), so the stream's order cannot be trusted"
            bad_ctl=1
        fi
    done <<EOF
$ORDER_CONTROLS
EOF
    if [ "$bad_ctl" = "0" ]; then
        pass "$tag: ordering control: $(printf '%s\n' "$ORDER_CONTROLS" | grep -c .) program-ordered triples (cross-writer and cross-thread) observed in order"
    fi

    # 3c. With a live peer the free must have had a real CNode to free --
    #     otherwise the order above protected nothing (a vacuous pass).
    local freed="$nstop"
    if [ "$live" = "1" ]; then
        if [ "${freed:-0}" -ge 1 ]; then
            pass "$tag: the live loopback peer's CNode existed until that free ($freed freed)"
        else
            fail "$tag: a live peer was offered but the free found ${freed:-no} CNode -- the order was not exercised on a live node"
        fi
    elif [ "${UNWIND_TEST_ALLOW_NO_PEER:-0}" = "1" ]; then
        echo "  NOTE  $tag: no Python for a live peer; the free found ${freed:-?} CNode(s) -- live-CNode check UNMEASURED"
        UNMEASURED=$((UNMEASURED+1))
    else
        fail "$tag: no Python for a live loopback peer, so the live-CNode check could not run (could not measure is not a pass; set UNWIND_TEST_ALLOW_NO_PEER=1 to accept an UNMEASURED run)"
    fi
}

# A Python for the live loopback peer (python3 first; on Windows the python3
# name can be a Store stub that runs nothing, so the candidate must RUN).
PY=""
UNMEASURED=0
# The UNMEASURED escape hatch is for a developer box without a Python, never
# for CI (GitHub Actions sets CI=true): there it would turn the live-CNode proof
# into a silent pass.
if [ "${UNWIND_TEST_ALLOW_NO_PEER:-0}" = "1" ] && [ "${CI:-}" = "true" ]; then
    fail "UNWIND_TEST_ALLOW_NO_PEER=1 is set under CI=true -- refused: CI must measure the live-CNode free"
fi
for c in python3 python; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import socket' >/dev/null 2>&1; then PY="$c"; break; fi
done

off=0
for b in dilithion-node dilv-node; do
    for mode in return throw; do
        echo "  --- $b / $mode ---"
        run_case "$b" "$mode" "$off"
        off=$((off + 10))
    done
done

echo
echo "shutdown_unwind_order_test: $PASS passed, $FAIL failed, $UNMEASURED UNMEASURED"
if [ "$FAIL" -ne 0 ] || [ "$PASS" -eq 0 ]; then
    echo "===== shutdown unwind order: FAIL ====="
    exit 1
fi
if [ "$UNMEASURED" -ne 0 ]; then
    echo "===== shutdown unwind order: PASS WITH $UNMEASURED UNMEASURED live-CNode check(s) (UNWIND_TEST_ALLOW_NO_PEER=1) ====="
    exit 0
fi
echo "===== shutdown unwind order: PASS ====="
exit 0
