#!/usr/bin/env bash
# check_hostloop_startup_order.sh - HOSTLOOP C5 (A-19): where the startup re-judgement runs in the two node mains.
#
# RejudgeStampedTipChildren runs once, on the main thread, before anything else can move the tip. The claim holds only
# while the call sits in one place. In BOTH src/node/dilv-node.cpp and src/node/dilithion-node.cpp:
#
#   1. exactly one `RejudgeStampedTipChildren(` call;
#   2. its chainstate argument is `g_chainstate` (ProcessNewBlock activates g_chainstate, so the step's reads, its
#      clear and its judge must act on that object);
#   3. it is AFTER the last `g_node_context.cooldown_tracker = ` (the tracker the judge reads is installed);
#   4. it is AFTER the last `WarmVDFWindowFacts(` where the main has one (the window facts the judge reads are warm);
#   5. it is AFTER the last `RegisterBlockConnectCallback(` that precedes `connman->Start(` (every callback that a
#      connect runs is registered);
#   6. it is BEFORE `connman->Start(` (no network, so no other writer of chain state);
#   7. every `g_node_context.sync_coordinator = ` is AFTER it (so the judge reads "not in IBD" and the step is the
#      synced-node judge of contract sec 2.3.4).
#
#   scripts/check_hostloop_startup_order.sh --self-test   each rule fires on a doctored copy of each main
#   scripts/check_hostloop_startup_order.sh               live tree
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FAILS=0
CALL='RejudgeStampedTipChildren\('

fail() { echo "FAIL: $1"; FAILS=$((FAILS + 1)); }

# Line numbers (one per line) where ERE $2 matches in file $1; empty when none.
lines_of() { grep -nE -- "$2" "$1" 2>/dev/null | cut -d: -f1; }
last_of()  { lines_of "$1" "$2" | tail -n 1; }
first_of() { lines_of "$1" "$2" | head -n 1; }

check_main() {  # <file> <label> <requires WarmVDFWindowFacts: 0|1>
    local f="$1" label="$2" needwarm="$3"
    if [ ! -f "$f" ]; then fail "$label: file not found ($f)"; return; fi
    local ncall; ncall=$(lines_of "$f" "$CALL" | wc -l | tr -d ' ')
    if [ "$ncall" != "1" ]; then fail "$label: expected exactly one RejudgeStampedTipChildren( call, found $ncall"; return; fi
    local call; call=$(first_of "$f" "$CALL")
    if ! sed -n "${call}p" "$f" | grep -qE 'RejudgeStampedTipChildren\([^,]*,[^,]*,[[:space:]]*g_chainstate[[:space:]]*\)'; then
        fail "$label: the chainstate argument of the call (line $call) is not g_chainstate"
    fi
    local start; start=$(first_of "$f" 'connman->Start\(')
    if [ -z "$start" ]; then fail "$label: connman->Start( not found"; return; fi
    if [ "$call" -ge "$start" ]; then fail "$label: the call (line $call) is not before connman->Start( (line $start)"; fi

    local ck; ck=$(last_of "$f" 'g_node_context\.cooldown_tracker = ')
    if [ -z "$ck" ]; then fail "$label: no g_node_context.cooldown_tracker = line"
    elif [ "$call" -le "$ck" ]; then fail "$label: the call (line $call) is not after the last cooldown_tracker assignment (line $ck)"; fi

    local warm; warm=$(last_of "$f" 'WarmVDFWindowFacts\(')
    if [ -n "$warm" ]; then
        if [ "$call" -le "$warm" ]; then fail "$label: the call (line $call) is not after the last WarmVDFWindowFacts( (line $warm)"; fi
    elif [ "$needwarm" = "1" ]; then fail "$label: WarmVDFWindowFacts( not found"; fi

    local cb=""
    local n
    for n in $(lines_of "$f" 'RegisterBlockConnectCallback\('); do
        if [ "$n" -lt "$start" ]; then cb="$n"; fi
    done
    if [ -z "$cb" ]; then fail "$label: no RegisterBlockConnectCallback( before connman->Start("
    elif [ "$call" -le "$cb" ]; then fail "$label: the call (line $call) is not after the last RegisterBlockConnectCallback( before the network starts (line $cb)"; fi

    local sc_seen=0
    for n in $(lines_of "$f" 'g_node_context\.sync_coordinator ='); do
        sc_seen=1
        if [ "$n" -le "$call" ]; then fail "$label: g_node_context.sync_coordinator = (line $n) is not after the call (line $call)"; fi
    done
    if [ "$sc_seen" = "0" ]; then fail "$label: no g_node_context.sync_coordinator = line"; fi
}

check_tree() {
    local root="$1"
    check_main "$root/src/node/dilv-node.cpp"      "dilv-node"      1
    check_main "$root/src/node/dilithion-node.cpp" "dilithion-node" 0
}

if [ "${1:-}" = "--self-test" ]; then
    T="$(mktemp -d)"
    trap 'rm -rf "$T"' EXIT
    mkdir -p "$T/src/node"
    MAINS="dilv-node.cpp dilithion-node.cpp"

    # The untouched copies must pass, or every doctored failure below proves nothing.
    cp "$LIVE_ROOT/src/node/dilv-node.cpp" "$LIVE_ROOT/src/node/dilithion-node.cpp" "$T/src/node/"
    FAILS=0
    check_tree "$T" >/dev/null
    if [ "$FAILS" -ne 0 ]; then echo "SELF-TEST FAIL: the unmodified copies do not pass"; exit 1; fi

    # Move the call line to just before line $2 of copy $1 (the call is one line in the live tree).
    move_call_before() {  # <file> <ERE of the line to move it in front of> <last|first>
        local f="$1" anchor="$2" which="$3" cl tgt tmp
        cl=$(first_of "$f" "$CALL")
        sed -n "${cl}p" "$f" > "$T/callline"
        sed -i "${cl}d" "$f"
        if [ "$which" = "last" ]; then tgt=$(last_of "$f" "$anchor"); else tgt=$(first_of "$f" "$anchor"); fi
        [ -n "$tgt" ] || { echo "SELF-TEST FAIL: anchor '$anchor' not found in $f"; exit 1; }
        tmp="$T/moved"
        { head -n $((tgt - 1)) "$f"; cat "$T/callline"; tail -n +"$tgt" "$f"; } > "$tmp"
        cp "$tmp" "$f"
    }
    move_call_after() {  # <file> <ERE of the line to move it behind> <last|first>
        local f="$1" anchor="$2" which="$3" cl tgt tmp
        cl=$(first_of "$f" "$CALL")
        sed -n "${cl}p" "$f" > "$T/callline"
        sed -i "${cl}d" "$f"
        if [ "$which" = "last" ]; then tgt=$(last_of "$f" "$anchor"); else tgt=$(first_of "$f" "$anchor"); fi
        [ -n "$tgt" ] || { echo "SELF-TEST FAIL: anchor '$anchor' not found in $f"; exit 1; }
        tmp="$T/moved"
        { head -n "$tgt" "$f"; cat "$T/callline"; tail -n +$((tgt + 1)) "$f"; } > "$tmp"
        cp "$tmp" "$f"
    }

    expect_fire() {  # <mutation name> <main>  (the copy has been doctored)
        FAILS=0
        check_tree "$T" >/dev/null
        if [ "$FAILS" -eq 0 ]; then echo "SELF-TEST FAIL: '$1' on $2 was not caught"; exit 1; fi
        echo "self-test: '$1' on $2 caught ($FAILS rule(s))"
    }
    fresh() { cp "$LIVE_ROOT/src/node/dilv-node.cpp" "$LIVE_ROOT/src/node/dilithion-node.cpp" "$T/src/node/"; }

    for m in $MAINS; do
        F="$T/src/node/$m"
        fresh; move_call_before "$F" 'g_node_context\.cooldown_tracker = ' last;           expect_fire "call above the cooldown tracker" "$m"
        fresh; move_call_before "$F" 'connman->Start\(' first; move_call_after "$F" 'connman->Start\(' first; expect_fire "call after connman->Start" "$m"
        fresh; move_call_before "$F" 'RegisterBlockConnectCallback\(' first;                expect_fire "call above the callbacks" "$m"
        fresh; move_call_before "$F" 'g_node_context\.sync_coordinator =' last; move_call_after "$F" 'g_node_context\.sync_coordinator =' last; expect_fire "call after the sync coordinator is set" "$m"
        fresh; sed -i 's/RejudgeStampedTipChildren(\([^,]*\),\([^,]*\), g_chainstate)/RejudgeStampedTipChildren(\1,\2, other_chainstate)/' "$F"; expect_fire "wrong chainstate argument" "$m"
        # Just above the last callback registered before the network starts (rule 5 alone: after the tracker and the warm-up).
        fresh; st=$(first_of "$F" 'connman->Start\('); lastcb=""; for n in $(lines_of "$F" 'RegisterBlockConnectCallback\('); do [ "$n" -lt "$st" ] && lastcb="$n"; done
        cl=$(first_of "$F" "$CALL"); sed -n "${cl}p" "$F" > "$T/callline"; sed -i "${cl}d" "$F"; lastcb=$((lastcb - 0)); { head -n $((lastcb - 1)) "$F"; cat "$T/callline"; tail -n +"$lastcb" "$F"; } > "$T/moved"; cp "$T/moved" "$F"
        expect_fire "call above the last callback before the network starts" "$m"
        fresh; cl=$(first_of "$F" "$CALL"); sed -n "${cl}p" "$F" > "$T/callline"; sed -i "${cl}r $T/callline" "$F"; expect_fire "a second call" "$m"
        fresh; sed -i "$(first_of "$F" "$CALL")d" "$F";                                      expect_fire "no call" "$m"
    done
    # The warm-up rule only exists where the main has WarmVDFWindowFacts (dilv-node).
    fresh; F="$T/src/node/dilv-node.cpp"; move_call_before "$F" 'WarmVDFWindowFacts\(' last; expect_fire "call above WarmVDFWindowFacts" dilv-node.cpp
    echo "self-test ok"
    exit 0
fi

check_tree "$LIVE_ROOT"
if [ "$FAILS" -ne 0 ]; then exit 1; fi
echo "check_hostloop_startup_order: ok"
