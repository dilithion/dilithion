#!/usr/bin/env bash
# Driver for cnode_uaf_arms (CNODE-LIFETIME-WINDOW-IN-NORMAL-OPERATION).
#
# The verdict is a sanitizer report, so the binary must be built with one:
#   ASan: make clean; CXX=clang++ CC=clang \
#           CXXFLAGS="-std=c++17 -O1 -g -fsanitize=address -fno-omit-frame-pointer" \
#           CFLAGS="-O1 -g -fsanitize=address" LDFLAGS="-fsanitize=address" \
#           make -j"$(nproc)" cnode_uaf_arms
#   TSan: make clean; CXX=clang++ CC=clang CXXFLAGS="-std=c++17 -O1 -g" CFLAGS="-O1 -g" \
#           make TSAN=1 -j"$(nproc)" cnode_uaf_arms
# Linux only (the sanitizers are not available on MSYS2).
#
# usage: scripts/cnode_uaf_arms.sh <path-to-cnode_uaf_arms> [logdir]
#        scripts/cnode_uaf_arms.sh --self-test   (the judge on fixture files only)
#
# Expectations, per arm:
#   control     MUST be flagged. A raw CNode* used after the production reaper
#               freed it. If the sanitizer stays silent the build cannot see this
#               class and every "clean" below means nothing.
#   h2-forced   MUST be clean and REACH since C2 (ASan build only; ProcessVerackMessage now pins its CNode). Was flag. ProcessVerackMessage called
#               directly, outside ThreadMessageHandler's pin: the same build still
#               sees a use of a reaped node that nothing pinned.
#   h2-wire     MUST be clean and REACH. Production threads: the peer hangs up while
#   --close=hold  on_verack runs, and on_verack waits until the reaper has run
#               RemoveNode before ProcessVerackMessage reads node->addr. Flags on
#               a tree without the CNode pin (ThreadMessageHandler snapshot).
#   h2-wire-push  h2-wire with --handlers=push: on_version/on_verack also make the
#               production handlers' CConnman::PushMessage(int) calls (lane M F7).
#   h1-race     MUST be clean and REACH. Free-running PushMessage(int id) against
#               the production reaper. Flags on a tree whose PushMessage(int)
#               uses the node without pinning it.
#   h1-fornode  MUST be clean and REACH (negative control for h1-race).
#   f2-broadcast  MUST be clean and REACH. The production
#               CAsyncBroadcaster::BroadcastBlock (BlocksWorkerThread, after the
#               batch pins are released) against the reaper (lane M F2).
#   stop-drain  MUST be clean and REACH. A pin held across CConnman::Stop():
#               StopNodes waits for it (lane M F1). The holder releases only after
#               StopNodes reports the pin seen; REACH requires that (R3-3).
#   stop-leak   MUST be clean and REACH. A pin held past the drain bound: StopNodes
#               leaks the node instead of freeing it (lane M F1).
#   stop-closethrow  MUST be clean and REACH. Every CloseSocket in StopNodes throws
#               (test fault seam) while a node is pinned: each throw is contained,
#               Stop() returns, waits for the pin and leaks nothing (lane M R2-1;
#               same pin-seen handshake as stop-drain, R3-3).
#   stop-unwind MUST be clean and REACH. A throw after StopNodes' close loop: the
#               catch-all leaks every node it owns instead of freeing them (R2-1).
#   stop-unjoined  MUST be clean and REACH. StopNodes with the socket handler still
#               running does nothing: neither pool taken, listen socket left open,
#               while a CPeerManager::GetNode consumer uses an unpinned node (R2-4,
#               R3-1).
#   f4-throwlog MUST be clean and REACH. A throwing log sink inside DisconnectNodes'
#               catch handlers must not unwind into freeing a pinned node (F4).
#   pm-getnode-load, connect-reap-load (red-team M-1): concurrent lookups against a running
#               reaper; clean and REACH, and red under a mutant that takes the pin after the lock.
#   snap-getnodes, snap-getnode-load, pm-pin, pm-pin-ctl, connect-load (PR 2): a
#               lookup result used after the reaper ran; flag on a tree whose lookups
#               return raw CNode*. snap-locked (lookup and use under cs_vNodes) must be
#               clean and REACH on every tree. pm-pin-ctl drops its pin: flags on every
#               tree (the same-build proof for pm-pin).
#   stop-clean  MUST be clean and REACH, and its log MUST NOT contain "still pinned" (C4, A-006:
#               a clean shutdown computes a pinned count of 0). stop-held is its control:
#               clean and REACH, and the log MUST hold the "still pinned after" ERROR line.
#   release-underflow  MUST die of SIGABRT (exit 134) with the FATAL
#               refcount-underflow line and no sanitizer report (F8).
#
# "Flagged" means the intended class, in ONE report (lane M F5, R2-3): the log
# holds exactly one sanitizer report; that report is a heap-use-after-free (ASan
# or TSan), or a TSan data race whose report contains CNode::~CNode; the SAME
# report contains the arm's expected access site; and the arm's own marker comes
# before it. A second report, or class and site found in different places, FAILS.
#
# Every arm runs under `timeout` (ARM_TIMEOUT seconds, default 300); a timeout
# (exit 124) FAILS the arm whatever else the log says.
#
# The judge itself is checked first, on fixture logs (--self-test runs only that):
# a correct report passes, and an unrelated report, two reports, class and site
# in different places, and a FATAL line without SIGABRT each fail. A driver whose
# predicate cannot tell those apart gives no verdict.
#
# LeakSanitizer stays ON for every arm: a pin that is never released leaks a
# CNode, which is this fix's own failure mode; an unrelated leak can only turn an
# arm red, never green.
# Exit 0 only when every expectation holds.
set -u
ARM_TIMEOUT=${ARM_TIMEOUT:-300}

REPORT_HDR='(ERROR: AddressSanitizer|WARNING: ThreadSanitizer|ERROR: LeakSanitizer)'

# Number of sanitizer reports in a log.
report_count() { grep -cE "$REPORT_HDR" "$1"; }
# The first report: from its header line to its SUMMARY line (or the end).
first_report() {
    awk -v hdr="$REPORT_HDR" '
        !on && $0 ~ hdr { on = 1 }
        on { print }
        on && /^SUMMARY: (Address|Thread|Leak)Sanitizer/ { exit }
    ' "$1"
}

# judge <name> <expect> <site-regex> <marker-regex> <log> <rc>; prints the row,
# returns 0 for PASS and 1 for FAIL.
#   expect=flag:  rc!=0 and !=124, exactly one report, the class AND the site in
#                 that report, the marker before the report's first line
#   expect=clean: rc=0, no report, a ^REACH line
#   expect=abort: rc=134 (SIGABRT), no report, the marker
judge() {
    local name=$1 expect=$2 site=$3 marker=$4 f=$5 rc=$6
    local nrep klass=0 sited=0 marked=0 reach=0 order=0 rep
    nrep=$(report_count "$f")
    rep=$(first_report "$f")
    if [ "$nrep" -ge 1 ]; then
        if printf '%s\n' "$rep" | head -1 | grep -qE "$REPORT_HDR: heap-use-after-free"; then
            klass=1
        elif printf '%s\n' "$rep" | head -1 | grep -q "WARNING: ThreadSanitizer: data race" &&
             printf '%s\n' "$rep" | grep -q "CNode::~CNode"; then
            klass=1
        fi
        [ -n "$site" ] && printf '%s\n' "$rep" | grep -qE "$site" && sited=1
    fi
    [ -n "$marker" ] && grep -qE "$marker" "$f" && marked=1
    if [ $marked -eq 1 ] && [ "$nrep" -ge 1 ]; then
        local m_line r_line
        m_line=$(grep -nE "$marker" "$f" | head -1 | cut -d: -f1)
        r_line=$(grep -nE "$REPORT_HDR" "$f" | head -1 | cut -d: -f1)
        [ "$m_line" -lt "$r_line" ] && order=1
    fi
    grep -q "^REACH" "$f" && reach=1
    local verdict=FAIL
    case "$expect" in
        flag)  [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && [ "$nrep" -eq 1 ] && [ $klass -eq 1 ] &&
               [ $sited -eq 1 ] && [ $order -eq 1 ] && verdict=PASS ;;
        clean) [ "$rc" -eq 0 ] && [ "$nrep" -eq 0 ] && [ $reach -eq 1 ] && verdict=PASS ;;
        abort) [ "$rc" -eq 134 ] && [ "$nrep" -eq 0 ] && [ $marked -eq 1 ] && verdict=PASS ;;
    esac
    [ "$rc" -eq 124 ] && verdict="FAIL(TIMEOUT)"
    printf '%-18s expect=%-5s rc=%-3s reports=%s class=%s site=%s marker=%s before=%s reach=%s  %s\n' \
        "$name" "$expect" "$rc" "$nrep" "$klass" "$sited" "$marked" "$order" "$reach" "$verdict"
    [ "$verdict" = PASS ]
}

# ---- judge self-test on fixture logs (lane M R2-3) -------------------------
self_test() {
    local d bad=0
    d=$(mktemp -d)
    local uaf_site='==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 at pc 0x2
READ of size 8 at 0x1 thread T1
    #0 0x3 in CNode::PushSendMsg(CSerializedNetMsg&&) node.cpp:120
SUMMARY: AddressSanitizer: heap-use-after-free node.cpp:120 in CNode::PushSendMsg'
    local uaf_other='==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 at pc 0x2
    #0 0x3 in SomethingElse() other.cpp:7
SUMMARY: AddressSanitizer: heap-use-after-free other.cpp:7 in SomethingElse'
    local overflow_site='==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2
    #0 0x3 in CNode::PushSendMsg(CSerializedNetMsg&&) node.cpp:120
SUMMARY: AddressSanitizer: heap-buffer-overflow node.cpp:120 in CNode::PushSendMsg'
    local race_other='==================
WARNING: ThreadSanitizer: data race (pid=1)
  Write of size 8 at 0x1 by thread T2:
    #0 CreateInvMessage net.cpp:2883
SUMMARY: ThreadSanitizer: data race net.cpp:2883 in CreateInvMessage
=================='
    local mk='control: holder now pushes to the stale pointer'
    printf '%s\n%s\n' "$mk" "$uaf_site" > "$d/ok.log"
    printf '%s\n%s\n' "$mk" "$overflow_site" > "$d/unrelated.log"
    printf '%s\n%s\n%s\n' "$mk" "$race_other" "$uaf_site" > "$d/multi.log"
    printf '%s\n%s\n%s\n' "$mk" "$uaf_site" "$race_other" > "$d/multi2.log"
    printf '%s\n%s\nCNode::PushSendMsg mentioned outside any report\n' "$mk" "$uaf_other" > "$d/split.log"
    printf '%s\n%s\n' "$uaf_site" "$mk" > "$d/late_marker.log"
    printf 'release-underflow: Release()\n[CNode] FATAL: refcount underflow on node 0\n' > "$d/fatal.log"
    printf 'release-underflow: Release()\n' > "$d/nofatal.log"
    printf 'REACH: arm=x\n' > "$d/reach.log"
    printf 'REACH: arm=x\n==1==ERROR: LeakSanitizer: detected memory leaks\nSUMMARY: AddressSanitizer: 1 byte(s) leaked\n' > "$d/leak.log"
    # expect-PASS / expect-FAIL fixture rows: <want> <name> <expect> <site> <marker> <log> <rc>
    local rows=(
        "PASS fx-flag-ok         flag  CNode::PushSendMsg|$mk|ok.log|1"
        "FAIL fx-flag-unrelated  flag  CNode::PushSendMsg|$mk|unrelated.log|1"
        "FAIL fx-flag-multi      flag  CNode::PushSendMsg|$mk|multi.log|1"
        "FAIL fx-flag-multi2     flag  CNode::PushSendMsg|$mk|multi2.log|1"
        "FAIL fx-flag-split      flag  CNode::PushSendMsg|$mk|split.log|1"
        "FAIL fx-flag-latemark   flag  CNode::PushSendMsg|$mk|late_marker.log|1"
        "FAIL fx-flag-timeout    flag  CNode::PushSendMsg|$mk|ok.log|124"
        "PASS fx-abort-ok        abort |FATAL: refcount underflow|fatal.log|134"
        "FAIL fx-abort-noabort   abort |FATAL: refcount underflow|fatal.log|1"
        "FAIL fx-abort-exit6     abort |FATAL: refcount underflow|fatal.log|6"
        "FAIL fx-abort-nofatal   abort |FATAL: refcount underflow|nofatal.log|134"
        "PASS fx-clean-ok        clean ||reach.log|0"
        "FAIL fx-clean-leak      clean ||leak.log|1"
        "FAIL fx-clean-timeout   clean ||reach.log|124"
    )
    local row want name expect rest site marker log rc out got
    for row in "${rows[@]}"; do
        want=${row%% *}; row=${row#* }
        name=$(echo "$row" | awk '{print $1}'); expect=$(echo "$row" | awk '{print $2}')
        rest=$(echo "$row" | sed -E 's/^[^ ]+ +[^ ]+ +//')
        IFS='|' read -r site marker log rc <<< "$rest"
        if out=$(judge "$name" "$expect" "$site" "$marker" "$d/$log" "$rc"); then got=PASS; else got=FAIL; fi
        if [ "$got" = "$want" ]; then
            echo "  self-test ok   (want $want) $out"
        else
            echo "  self-test BAD  (want $want, got $got) $out"
            bad=1
        fi
    done
    rm -rf "$d"
    return $bad
}

if [ "${1:-}" = "--self-test" ]; then
    self_test; rc=$?
    [ $rc -eq 0 ] && echo "===== judge self-test: OK =====" || echo "===== judge self-test: FAILED ====="
    exit $rc
fi

BIN=${1:?usage: $0 <cnode_uaf_arms> [logdir] | --self-test}
LOG=${2:-$(mktemp -d)}
mkdir -p "$LOG"
# The driver's options come LAST so they win over an inherited environment (the
# CI TSan job exports halt_on_error=0; a later value overrides an earlier one).
export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}halt_on_error=1:detect_leaks=1"
export TSAN_OPTIONS="${TSAN_OPTIONS:+$TSAN_OPTIONS:}halt_on_error=1:exitcode=66"

echo "judge self-test:"
if ! self_test; then
    echo "===== NO VERDICT: the judge failed its own fixtures ====="
    exit 2
fi

san=$("$BIN" --arm=none 2>&1 | grep -o "ASAN PRESENT\|TSAN PRESENT\|ABSENT")
echo "sanitizer: ${san:-unknown}  logs: $LOG  arm timeout: ${ARM_TIMEOUT}s"
if [ "$san" != "ASAN PRESENT" ] && [ "$san" != "TSAN PRESENT" ]; then
    echo "===== NO VERDICT: built without a sanitizer ====="
    exit 2
fi

fail=0
# run <name> <expect> <site-regex> <marker-regex> <args...>
run() {
    local name=$1 expect=$2 site=$3 marker=$4; shift 4
    local f="$LOG/$name.log"
    timeout -k 10 "$ARM_TIMEOUT" "$BIN" "$@" > "$f" 2>&1
    local rc=$?
    judge "$name" "$expect" "$site" "$marker" "$f" "$rc" || fail=1
}

# logcheck <name> <absent|present> <regex>: a text check on an arm's log, for what the
# judge cannot see (a StopNodes diagnostic line). The row prints and sets fail.
logcheck() {
    local name=$1 want=$2 re=$3 f="$LOG/$1.log" got=absent verdict=FAIL
    grep -qE "$re" "$f" 2>/dev/null && got=present
    [ "$got" = "$want" ] && verdict=PASS
    printf '%-18s log-line %-7s /%s/ -> %-7s %s\n' "$name" "$want" "$re" "$got" "$verdict"
    [ "$verdict" = PASS ] || fail=1
}

run control      flag  "CNode::PushSendMsg" "control: holder now pushes to the stale pointer" --arm=control
if [ "$san" = "ASAN PRESENT" ]; then
    run h2-forced clean "" "" --arm=h2-forced   # clean since C2: ProcessVerackMessage pins its CNode via CNodeRef
fi
run h2-wire      clean "" "" --arm=h2-wire --close=hold --iters=50 --clients=1
run h2-wire-push clean "" "" --arm=h2-wire --close=hold --iters=50 --clients=1 --handlers=push
run h1-race      clean "" "" --arm=h1-race --seconds=20 --pushers=4
run h1-fornode   clean "" "" --arm=h1-fornode --seconds=10 --pushers=4
run f2-broadcast clean "" "" --arm=f2-broadcast --seconds=20 --pushers=4
run stop-drain   clean "" "" --arm=stop-pinned --hold-ms=300
run stop-leak    clean "" "" --arm=stop-pinned --hold-ms=2600
run stop-closethrow clean "" "" --arm=stop-closethrow --hold-ms=300
run stop-unwind  clean "" "" --arm=stop-unwind --hold-ms=300
run stop-unjoined clean "" "" --arm=stop-unjoined
run f4-throwlog  clean "" "" --arm=f4-throwlog
run release-underflow abort "" "FATAL: refcount underflow" --arm=release-underflow

# PR 2 (the pin handle). One source, both trees: the arms are written against `auto`.
# On a tree that returns raw CNode* (before C2) the four lookup rows FLAG; with every
# lookup returning the pinned handle (C2) they are clean and REACH. pm-pin-ctl (pin dropped) keeps flagging.
run snap-getnodes     clean "" "" --arm=snap-getnodes --seconds=15 --readers=4 --work-us=20
run snap-getnode-load clean "" "" --arm=snap-getnode-load --seconds=15 --readers=4 --work-us=0
run pm-pin            clean "" "" --arm=pm-pin
run pm-pin-ctl        flag  "ArmPmPin" "pm-pin-ctl: holder now reads" --arm=pm-pin-ctl
run connect-load      clean "" "" --arm=connect-load
# red-team M-1: the pin is taken inside the lookup's lock. Concurrent lookups against a running reaper;
# a pin taken after the lock is released (CPeerManager::GetNode, ConnectNode) turns these red under ASan.
run pm-getnode-load   clean "" "" --arm=pm-getnode-load --seconds=15 --readers=4
run connect-reap-load clean "" "" --arm=connect-reap-load --seconds=15 --readers=4
run snap-locked       clean "" "" --arm=snap-locked --seconds=15 --readers=4 --work-us=20
# C3 (A-009): the DNA broadcast releases its pin vector before the first message is built; dna-snap-ctl
# holds a vector of its own and must see the count above baseline (the arm returns 0 only when it does).
run dna-snap          clean "" "" --arm=dna-snap
run dna-snap-ctl      clean "" "" --arm=dna-snap-ctl

# C4 (A-006): at a clean shutdown the pinned count StopNodes computes is 0 (handles taken and
# dropped through GetNode, GetNodes and ConnectNode; no drain wait, no leak, no "still pinned"
# line). stop-held is the control: one handle kept across Stop() gives the ERROR line and a
# leak of exactly one. A CNodeRef destructor that skipped Release() turns stop-clean red.
run stop-clean        clean "" "" --arm=stop-clean
logcheck stop-clean   absent  "still pinned"
run stop-held         clean "" "" --arm=stop-held
logcheck stop-held    present "StopNodes: [0-9]+ CNode\(s\) still pinned after"

# Port-review F-1: the owner detaches the peer manager's node index before StopNodes. After the
# detach and Stop() every CPeerManager::GetNode is empty (clean); the control skips the detach and
# the lookup reads a freed node (flags). stop-pm-held keeps a handle taken before the detach across
# Stop(): ERROR line, exactly one node leaked, still readable.
run stop-pm-detached      clean "" "" --arm=stop-pm-detached
logcheck stop-pm-detached absent  "still pinned"
run stop-pm-detached-ctl  flag  "ArmStopPm" "stop-pm-detached-ctl: lookup of node" --arm=stop-pm-detached-ctl
run stop-pm-held          clean "" "" --arm=stop-pm-held
logcheck stop-pm-held     present "StopNodes: [0-9]+ CNode\(s\) still pinned after"

# C4b: DisconnectNodes parks a reaped node that a handle still pins, and logs it once
# (DEBUG). pm-pin holds the handle across the sweep; the later sweep that frees the node
# must not log again, so the count is exactly 1. This is the REACH line the behavioural
# validator greps for. No arm has every reaped node at count 0 deterministically, so
# there is no absent row.
run pm-pin-park       clean "" "" --arm=pm-pin
logcheck pm-pin-park  present "DisconnectNodes: parked node [0-9]+ with [1-9][0-9]* pin"
n_park=$(grep -c "DisconnectNodes: parked" "$LOG/pm-pin-park.log" 2>/dev/null)
if [ "${n_park:-0}" = 1 ]; then v=PASS; else v=FAIL; fail=1; fi
printf '%-18s log-line count of "DisconnectNodes: parked" is %s (want 1) %s\n' pm-pin-park "${n_park:-0}" "$v"

if [ $fail -eq 0 ]; then echo "===== cnode_uaf_arms: ALL EXPECTATIONS HOLD ====="; else echo "===== cnode_uaf_arms: FAILED ====="; fi
exit $fail
