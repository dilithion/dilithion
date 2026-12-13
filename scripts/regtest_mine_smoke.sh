#!/usr/bin/env bash
# Regtest mining smoke test (v4.6.0 REGTEST-MINE lane, fold R9).
#
# For each node binary (dilithion-node, dilv-node) it starts an ISOLATED regtest
# miner plus ONE idle peer connected to it, waits for MIK registration to reach
# READY and for block 1 (then height >= MIN_HEIGHT) to connect on BOTH nodes,
# verifies the two tips are equal AND are not the genesis block, proves the chain
# is THIS run's (see Provenance), stops both nodes through the authenticated
# `stop` RPC, checks every exit status, removes ONLY the scratch directory it
# created, and only then prints the verdict.
#
# A regtest miner needs at least one connected peer: IsInitialBlockDownload()
# is true while peerCount == 0, so a solo regtest node never mines.
#
# Usage:
#   scripts/regtest_mine_smoke.sh <scratch_root> [bin_dir] [dil|dilv|both]
#   scripts/regtest_mine_smoke.sh --selftest
#
#   scratch_root  REQUIRED. A directory under which a fresh per-run directory is
#                 created and, on exit, removed. There is deliberately no
#                 default. The root is resolved PHYSICALLY (symlinks, "..",
#                 Windows and Cygwin spellings; any resolution failure aborts)
#                 before the check, and /tmp, C:/tmp, C:\tmp, /cygdrive/c/tmp and
#                 the MSYS tmp are refused.
#   bin_dir       directory holding dilithion-node(.exe) and dilv-node(.exe)
#                 (default: the repository root).
#   which         default "both".
#
# Environment: MIN_HEIGHT (integer >= 1, default 3), READY_TIMEOUT (default
#              600 s: the RandomX registration PoW time varies), HEIGHT_TIMEOUT
#              (default 180 s), RPC_TIMEOUT (default 180 s), NODE_DEADLINE
#              (seconds, default 1200, >= 60: the hard lifetime of each node),
#              PYTHON (default: python3, then python), KEEP=1 (keep the scratch
#              dir).
#
# Isolation: HOME/USERPROFILE/APPDATA/LOCALAPPDATA/TMP/TEMP and --datadir all
# point inside the per-run scratch dir; every socket is on a non-default port.
# Each port must be POSITIVELY free (the probe itself failing counts as not
# free) before a node starts. Never touches ~/.dilithion*, any other wallet, or
# any process it did not start.
#
# Process control (R6/R8): NO SIGNALS AT ALL. This script never signals a process by
# number or by name (the self-test asserts there is no such command in it). Each
# node is launched as a background job of this shell through ONE wrapper,
# run_bounded, which runs the node under coreutils `timeout --foreground -k`:
#   * it is the ONLY place the supervisor is invoked: the self-test scans every
#     other non-comment line of this script for the word and fails if it is found;
#   * --foreground makes it CHILD-ONLY: without it GNU timeout puts itself in a
#     new process group and signals the whole group on expiry, so any process that
#     joined that group would be signalled too; with it only the node is signalled;
#   * the node's lifetime is hard-bounded by NODE_DEADLINE: when it expires the
#     node is terminated (-k adds a kill after a grace period) and the status is
#     124 (137 if the grace period was needed), which this script treats as a
#     FAILURE;
#   * the ONLY stop path is the authenticated `stop` RPC
#     ({"confirm":true}) on this run's verified-owned RPC port, followed by
#     `wait` on the job with its exit status checked.
# A node whose `stop` RPC cannot be sent is simply waited on until the deadline
# backstop ends it, and the run fails. Probe evidence that the supervisor
# terminates a native executable under MSYS2 and under Linux is recorded in the
# lane IMPL.
#
# Scan limit: the supervisor scan catches every textual spelling, but not a name
# assembled at runtime (string concatenation, a variable, a renamed link). It
# guards against accidents, not against an editor defeating their own selftest.
#
# PASS requires ALL of: a stop RPC success reply; the node's exit status 0; no
# deadline expiry (124/137 = FAIL); every wait status checked.
#
# Provenance: fresh datadir and a fresh random payout address per run; both nodes
# connect only to each other and getpeerinfo on each shows exactly the one
# expected loopback peer; genesis is queried on BOTH nodes; every height 0..tip
# has the same hash on both nodes and links to its predecessor; every coinbase
# pays this run's address; and every block hash 1..tip appears in the MINER's own
# production log (a 64-bit prefix correlation for the VDF line, which prints only
# the first 16 hex of the hash; the full hash for "Block hash:"). The P2P
# listener has no bind-address option and listens on all interfaces; the RPC
# listener is checked to be 127.0.0.1 only.
#
# PEER SET: POLLED, NOT CONTINUOUSLY ISOLATED. getpeerinfo is read on each node
# at every poll of the RPC-wait, P2P-wait, READY-wait and height-wait loops (about
# every 2 s) and once more, STRICTLY, right before shutdown (both nodes must answer
# and show exactly the one expected peer; a failed RPC fails the run). Blind
# windows, where an extra peer could connect and leave unseen:
#   1. startup, before a node is registered for polling (it is registered once its
#      authenticated RPC first answers);
#   2. the latency of each RPC and of each process or listener query between
#      polls (about 2 s plus the call time);
#   3. up to FIVE consecutive failed getpeerinfo calls per node, tolerated during
#      the wait loops for host load (the sixth fails the run);
#   4. the chain_evidence traversal (every height on both nodes), during which no
#      peer poll runs;
#   5. shutdown after the pre-stop assertion (the two stop RPCs and the waits).
# The loopback peer is NOT authenticated as the idle process: any process on this
# host that connects from 127.0.0.1 in the right direction is indistinguishable by
# address alone. That is the TRUSTED-HOST ASSUMPTION: the host is assumed to run no
# hostile local process during the run, and the network is assumed not to
# hostilely connect to the smoke ports (the P2P listener binds all interfaces;
# COORD decided against a bind option in this lane). The residual is bounded by
# the fresh payout address in every coinbase and by the binding of every block
# hash to the miner's own log, not eliminated.
# RPC replies are parsed by `python -I` json: exactly one object, id 1,
# `error` null, `result` present and of the expected type.
#
# Exit status: 0 = every selected binary passed AND the scratch dir was removed;
# 1 = a check failed; 2 = usage.

set -u

declare -A PID_DD=()   # pid -> Windows-form datadir of a node THIS run started and has not reaped
declare -A PID_PORT=() # pid -> its RPC port
declare -A PID_NAME=() # pid -> label

norm_path() { printf '%s' "$1" | tr 'A-Z\\' 'a-z/'; }

# child_running <pid>: 0 only if <pid> is a direct child of THIS shell that the
# shell's job table lists as RUNNING (reading the job table sends nothing).
child_running() {
    local x
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    for x in $(jobs -pr); do
        [ "$x" = "$1" ] && return 0
    done
    return 1
}

# ---- JSON-RPC parsing through `python -I` -----------------------------------
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
    if command -v python3 >/dev/null 2>&1; then PY=python3; elif command -v python >/dev/null 2>&1; then PY=python; fi
fi
PYJSON='
import sys, json, re
def die(m):
    sys.stderr.write(m + "\n"); sys.exit(1)
def nodup(pairs):
    d = {}
    for k, v in pairs:
        if k in d: die("duplicate key " + k)
        d[k] = v
    return d
def bad(c): die("non-finite number " + c)
cmd = sys.argv[1]
raw = sys.stdin.read()
try:
    doc = json.loads(raw, object_pairs_hook=nodup, parse_constant=bad)
except SystemExit:
    raise
except Exception as e:
    die("not exactly one JSON value: %s" % e)
def kind_ok(v, k):
    if k == "object": return isinstance(v, dict)
    if k == "array": return isinstance(v, list)
    if k == "string": return isinstance(v, str)
    if k == "int": return isinstance(v, int) and not isinstance(v, bool)
    if k == "bool": return isinstance(v, bool)
    if k == "hex64": return isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) is not None
    die("unknown kind " + k)
if cmd == "reply":
    want = sys.argv[2]
    if not isinstance(doc, dict): die("reply is not one JSON object")
    extra = set(doc) - {"jsonrpc", "result", "error", "id"}
    if extra: die("unexpected envelope keys " + ",".join(sorted(extra)))
    if doc.get("jsonrpc") != "2.0": die("jsonrpc is not 2.0")
    if "id" not in doc or doc["id"] != 1 or isinstance(doc["id"], bool): die("id is not 1")
    if doc.get("error") is not None: die("error is not null")
    if "result" not in doc: die("result is absent")
    if not kind_ok(doc["result"], want): die("result is not of type " + want)
    print(json.dumps(doc["result"], separators=(",", ":")))
elif cmd == "field":
    name, k = sys.argv[2], sys.argv[3]
    if not isinstance(doc, dict) or name not in doc: die("no field " + name)
    if not kind_ok(doc[name], k): die("field " + name + " is not " + k)
    print(doc[name])
elif cmd == "peerset":
    # a poll-time check: at most ONE peer and, if present, it is the expected one;
    # min_peers 1 once the pair has connected (then 0 peers is also a failure).
    want_port, want_inbound, min_peers = int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
    if not isinstance(doc, list): die("peer list is not an array")
    if len(doc) > 1: die("more than one peer: %d" % len(doc))
    if len(doc) < min_peers: die("expected %d peer(s), got %d" % (min_peers, len(doc)))
    for p in doc:
        if not isinstance(p, dict) or not isinstance(p.get("addr"), str): die("peer has no addr")
        ep = p["addr"].split(" ")[0]
        host, _, port = ep.rpartition(":")
        if host != "127.0.0.1": die("peer is not loopback: " + p["addr"])
        if not port.isdigit(): die("peer port is not numeric: " + p["addr"])
        if want_port and int(port) != want_port: die("peer port %s is not the expected %d" % (port, want_port))
        if not isinstance(p.get("inbound"), bool) or str(p["inbound"]).lower() != want_inbound: die("peer inbound flag is not " + want_inbound)
    print(len(doc))
elif cmd == "peers":
    want_port, want_inbound = int(sys.argv[2]), sys.argv[3]
    if not isinstance(doc, list) or len(doc) != 1: die("expected exactly one peer, got %s" % (len(doc) if isinstance(doc, list) else "non-array"))
    p = doc[0]
    if not isinstance(p, dict) or not isinstance(p.get("addr"), str): die("peer has no addr")
    ep = p["addr"].split(" ")[0]   # the node appends " (services=..., time=...)"
    host, _, port = ep.rpartition(":")
    if host != "127.0.0.1": die("peer is not loopback: " + p["addr"])
    if not port.isdigit(): die("peer port is not numeric: " + p["addr"])
    if want_port and int(port) != want_port: die("peer port %s is not the expected %d" % (port, want_port))
    if not isinstance(p.get("inbound"), bool) or str(p["inbound"]).lower() != want_inbound: die("peer inbound flag is not " + want_inbound)
    print("ok")
else:
    die("unknown command " + cmd)
'
pyj() { "$PY" -I -c "$PYJSON" "$@"; }

# parse_reply <type>: raw reply on stdin -> compact result JSON on stdout, rc 0 only for a valid success.
parse_reply() { pyj reply "$1" 2>/dev/null; }

# fresh_address: a new random, checksum-valid regtest address (SHA3-256 double
# checksum, version byte 0x1E).
PYADDR='
import os, sys, hashlib
A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def chk(d): return hashlib.sha3_256(hashlib.sha3_256(d).digest()).digest()[:4]
def enc(b):
    n = int.from_bytes(b, "big"); s = ""
    while n: n, r = divmod(n, 58); s = A[r] + s
    return A[0] * (len(b) - len(b.lstrip(b"\0"))) + s
def valid(s):
    try:
        n = 0
        for c in s: n = n * 58 + A.index(c)
        b = n.to_bytes(25, "big")
    except Exception: return False
    return b[0] == 0x1E and b[21:] == chk(b[:21])
if sys.argv[1] == "gen":
    p = b"\x1e" + os.urandom(20); print(enc(p + chk(p)))
else:
    sys.exit(0 if valid(sys.argv[2]) else 1)
'
fresh_address() { "$PY" -I -c "$PYADDR" gen; }
address_valid() { "$PY" -I -c "$PYADDR" check "$1"; }

# node_verdict <label> <stop_ok 0|1> <wait_rc>: the PASS rule. rc 0 only when the
# stop RPC succeeded AND the node exited 0. Prints the reason on failure.
node_verdict() {
    local label="$1" stop_ok="$2" wrc="$3"
    case "$wrc" in ''|*[!0-9]*) echo "  FAIL[$label]: wait status '$wrc' is not a number"; return 1 ;; esac
    if [ "$stop_ok" != "1" ]; then echo "  FAIL[$label]: the stop RPC did not return a success reply"; return 1; fi
    case "$wrc" in
        0) return 0 ;;
        124|137) echo "  FAIL[$label]: the node hit its hard deadline (supervisor exit $wrc)"; return 1 ;;
        *) echo "  FAIL[$label]: the node exited with status $wrc (not 0)"; return 1 ;;
    esac
}

# log_binds_hashes <log> <hash-per-line on stdin>: every chain hash must appear in
# the miner's own production log ("Block hash: <hash>" on DIL; on DilV and the DIL
# VDF path the complete marker "[VDF] Processing mined VDF block: <first 16 hex>...",
# so those blocks bind only by a 64-bit prefix). Prints the first missing hash.
log_binds_hashes() {
    local log="$1" h
    [ -s "$log" ] || { echo "  no miner log to bind the chain to"; return 1; }
    while IFS= read -r h; do
        [ -n "$h" ] || continue
        # FULL hash where the log prints it ("Block hash: <64 hex>"). The prefix
        # form is accepted ONLY for the one complete marker
        # "[VDF] Processing mined VDF block: <16 hex>..." (src/node/dilithion-node.cpp
        # and dilv-node.cpp print exactly that), a 64-bit prefix correlation.
        grep -Eq "Block hash: ${h}([^0-9A-Fa-f]|$)|\[VDF\] Processing mined VDF block: ${h:0:16}\.\.\." "$log" \
            || { echo "  block $h is not in the miner's production log"; return 1; }
    done
    return 0
}

# win_cmdline <winpid>: the command line of a Windows process (read-only query).
win_cmdline() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    powershell.exe -NoProfile -NonInteractive -Command \
        "(Get-CimInstance Win32_Process -Filter 'ProcessId=$1').CommandLine" 2>/dev/null | tr -d '\r'
}

# cmdline_has <cmdline> <datadir>: the command line holds this run's datadir.
cmdline_has() {
    [ -n "${1:-}" ] && [ -n "${2:-}" ] || return 1
    case "$(norm_path "$1")" in *"$(norm_path "$2")"*) return 0 ;; esac
    return 1
}

HAVE_CYGPATH=0
command -v cygpath >/dev/null 2>&1 && HAVE_CYGPATH=1
winpath() { if [ "$HAVE_CYGPATH" -eq 1 ]; then cygpath -w -- "$1"; else printf '%s' "$1"; fi; }

is_uint() { case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac; }
is_hex64() { case "${1:-}" in ''|*[!0-9a-f]*) return 1 ;; esac; [ "${#1}" -eq 64 ]; }

# rpc <datadir> <rpcport> <method> <params-json> <result-type> -> compact result JSON on stdout.
# rc != 0 unless the reply is a JSON-RPC success with a result of the expected type.
rpc() {
    local dd="$1" port="$2" method="$3" prm="${4:-[]}" want="${5:-object}" cookie out
    cookie="$({ tr -d '\r\n' < "$dd/.cookie"; } 2>/dev/null)"
    [ -n "$cookie" ] || return 1
    out="$(curl -s --max-time 4 --user "$cookie" \
        -H 'X-Dilithion-RPC: 1' -H 'content-type: application/json' \
        --data-binary "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":$prm}" \
        "http://127.0.0.1:$port/" 2>/dev/null)" || return 1
    printf '%s' "$out" | parse_reply "$want"
}
# stop_node <pid>: the ONLY stop path. Authenticated `stop` RPC, then `wait` on
# the child with its status captured. Sets STOP_OK (1 = a success reply) and
# WAIT_RC. If the RPC cannot be sent the node is not touched: the wait runs until
# the deadline backstop ends it (a FAIL). The pid is retired once reaped.
STOP_OK=0
WAIT_RC=""
stop_node() {
    local pid="$1" dd port
    dd="${PID_DD[$pid]:-}"; port="${PID_PORT[$pid]:-}"
    STOP_OK=0; WAIT_RC=""
    [ -n "$dd" ] || return 1
    if child_running "$pid"; then
        if rpc "$(unwin "$dd")" "$port" stop '{"confirm":true}' string >/dev/null 2>&1; then STOP_OK=1
        else echo "  NOTE: the stop RPC on port $port did not return a success reply; waiting for the node's hard deadline"; fi
    fi
    wait "$pid"; WAIT_RC=$?
    unset "PID_DD[$pid]" "PID_PORT[$pid]" "PID_NAME[$pid]"
    return 0
}
unwin() { if [ "$HAVE_CYGPATH" -eq 1 ]; then cygpath -u -- "$1"; else printf '%s' "$1"; fi; }

# THE ONLY place this script supervises a process with a deadline (R8). Every
# launch goes through run_bounded, which always passes --foreground (child-only:
# without it GNU supervision signals a whole process group) and -k (a kill grace
# period). The self-test scans every other non-comment line of this script for the
# word and fails if it appears anywhere outside this function.
run_bounded() { # <grace-seconds> <deadline-seconds> <command...>
    local g="$1" d="$2"
    shift 2
    timeout --foreground -k "$g" "$d" "$@"
}
# supervisor_outside_wrapper <file>: "<line>: <text>" for every non-comment line of
# <file>, outside the run_bounded function body, that contains the supervisor's
# name as a word (any case; a word ends at a character other than a letter, digit
# or underscore). The name is assembled so that this function does not match itself.
supervisor_outside_wrapper() {
    local w="time""out"
    awk -v w="$w" '
        /^run_bounded\(\) \{/ { inw = 1 }
        !inw && $0 !~ /^[[:space:]]*#/ && match(tolower($0), "(^|[^a-z0-9_])" w "([^a-z0-9_]|$)") { print NR ": " $0 }
        inw && /^\}/ { inw = 0 }' "$1"
}

# Peer-set polling (R7/R8). Every node that has answered authenticated RPC is
# registered with peer_watch_add; peer_guard <tag> is then called on every poll
# iteration of every wait loop and, in STRICT mode, once more right before
# shutdown. This is POLLING, not continuous isolation. Each call reads getpeerinfo
# on every registered node and fails the run if any node shows more than one peer,
# a peer that is not the expected loopback peer, or (once both nodes have shown
# exactly one peer) fewer than one. In the non-strict (poll) mode a getpeerinfo
# RPC that fails is tolerated for up to 5 consecutive polls per node (host load);
# more is a failure. In STRICT mode (the pre-stop assertion) a failed RPC on any
# node, or a node count other than two, fails the run, and each node must show
# EXACTLY the expected one peer. PEER_POLLS counts the assertions that ran.
GN_DD=(); GN_PORT=(); GN_WANT=(); GN_INB=(); GN_FAILS=()
PEER_ESTABLISHED=0; PEER_POLLS=0
peer_watch_reset() { GN_DD=(); GN_PORT=(); GN_WANT=(); GN_INB=(); GN_FAILS=(); PEER_ESTABLISHED=0; PEER_POLLS=0; }
peer_watch_add() { GN_DD+=("$1"); GN_PORT+=("$2"); GN_WANT+=("$3"); GN_INB+=("$4"); GN_FAILS+=(0); }
peer_guard() { # <tag> [strict]
    local i j n min=0 allone=1 bad=0 strict=0
    [ "${2:-}" = "strict" ] && strict=1
    if [ "$strict" -eq 1 ]; then
        min=1
        [ "${#GN_DD[@]}" -eq 2 ] || { echo "FAIL: strict peer assertion [$1] needs both nodes registered (have ${#GN_DD[@]})"; return 1; }
    elif [ "$PEER_ESTABLISHED" -eq 1 ]; then
        min=1
    fi
    for i in "${!GN_DD[@]}"; do
        if j="$(rpc "${GN_DD[$i]}" "${GN_PORT[$i]}" getpeerinfo '[]' array)"; then
            GN_FAILS[$i]=0
            if n="$(printf '%s' "$j" | pyj peerset "${GN_WANT[$i]}" "${GN_INB[$i]}" "$min" 2>&1)"; then
                PEER_POLLS=$((PEER_POLLS+1))
                [ "$n" = "1" ] || allone=0
            else
                echo "FAIL: peer set violated at [$1] on rpc port ${GN_PORT[$i]}: $n"
                echo "  peers: $j"
                bad=1
            fi
        else
            GN_FAILS[$i]=$((GN_FAILS[$i]+1)); allone=0
            if [ "$strict" -eq 1 ]; then
                echo "FAIL: strict peer assertion [$1]: getpeerinfo failed on rpc port ${GN_PORT[$i]}"; bad=1
            elif [ "${GN_FAILS[$i]}" -gt 5 ]; then
                echo "FAIL: getpeerinfo failed ${GN_FAILS[$i]} polls in a row on rpc port ${GN_PORT[$i]} [$1]"; bad=1
            fi
        fi
    done
    [ "$bad" -eq 0 ] || return 1
    if [ "${#GN_DD[@]}" -eq 2 ] && [ "$allone" -eq 1 ]; then PEER_ESTABLISHED=1; fi
    return 0
}



if [ "${1:-}" = "--selftest" ]; then
    [ -n "$PY" ] || { echo "SELFTEST FAIL: no python found"; exit 1; }
    fails=0
    chk() { # <label> <expected rc> <got rc>
        if [ "$2" = "$3" ]; then echo "  ok   $1 (rc=$3)"; else echo "  FAIL $1 (expected rc=$2, got rc=$3)"; fails=$((fails+1)); fi
    }
    echo "-- no signals anywhere in this script"
    # SELFTEST_ALLOW: this pipeline is the assertion itself
    n_sig="$(grep -Ev '^[[:space:]]*#|SELFTEST_ALLOW' "${BASH_SOURCE[0]}" | grep -Ecw '(kill|pkill|taskkill|killall|Stop-Process)')"
    chk "zero signalling commands" 0 "$n_sig"
    echo "-- JSON-RPC reply parsing"
    ok='{"jsonrpc":"2.0","result":{"blocks":3},"id":1}'
    printf '%s' "$ok" | parse_reply object >/dev/null; chk "valid object reply accepted" 0 $?
    printf '%s' '{"jsonrpc":"2.0","result":"x","id":1}' | parse_reply string >/dev/null; chk "valid string reply accepted" 0 $?
    printf '%s' '{"jsonrpc":"2.0","result":[],"id":1}' | parse_reply array >/dev/null; chk "valid array reply accepted" 0 $?
    printf '%s' '{"jsonrpc":"2.0","error":{"code":-1},"id":1}' | parse_reply object >/dev/null; chk "error reply rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":{},"error":{"code":-1},"id":1}' | parse_reply object >/dev/null; chk "error plus result rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":{},"error":null,"id":1}' | parse_reply object >/dev/null; chk "null error with result accepted" 0 $?
    printf '%s' "$ok garbage" | parse_reply object >/dev/null; chk "trailing garbage rejected" 1 $?
    printf '%s' "$ok$ok" | parse_reply object >/dev/null; chk "two objects rejected" 1 $?
    printf '%s' '[{"jsonrpc":"2.0","result":{},"id":1}]' | parse_reply object >/dev/null; chk "batch array rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":{},"id":2}' | parse_reply object >/dev/null; chk "id mismatch rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":{},"id":"1"}' | parse_reply object >/dev/null; chk "string id rejected" 1 $?
    printf '%s' '{"jsonrpc":"1.0","result":{},"id":1}' | parse_reply object >/dev/null; chk "wrong jsonrpc rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","id":1}' | parse_reply object >/dev/null; chk "missing result rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":null,"id":1}' | parse_reply object >/dev/null; chk "null result rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":"x","id":1}' | parse_reply object >/dev/null; chk "wrong result type rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":{},"id":1,"extra":1}' | parse_reply object >/dev/null; chk "unexpected envelope key rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":{},"result":{},"id":1}' | parse_reply object >/dev/null; chk "duplicate key rejected" 1 $?
    printf '%s' '{"jsonrpc":"2.0","result":{"error":null,"x":"result"},"id":1}text' | parse_reply object >/dev/null; chk "substring tricks do not pass" 1 $?
    printf '%s' '' | parse_reply object >/dev/null; chk "empty reply rejected" 1 $?
    printf '%s' '{"blocks":3,"x":"y"}' | pyj field blocks int >/dev/null 2>&1; chk "int field read" 0 $?
    printf '%s' '{"blocks":"3"}' | pyj field blocks int >/dev/null 2>&1; chk "string is not an int field" 1 $?
    printf '%s' '{"blocks":true}' | pyj field blocks int >/dev/null 2>&1; chk "bool is not an int field" 1 $?
    printf '%s' '{"h":"abc"}' | pyj field h hex64 >/dev/null 2>&1; chk "short hash rejected" 1 $?
    printf '%s' "{\"h\":\"$(printf 'a%.0s' $(seq 1 64))\"}" | pyj field h hex64 >/dev/null 2>&1; chk "64-hex hash accepted" 0 $?
    echo "-- peer evidence"
    printf '%s' '[{"addr":"127.0.0.1:19632","inbound":false}]' | pyj peers 19632 false >/dev/null 2>&1; chk "one expected loopback peer accepted" 0 $?
    printf '%s' '[{"addr":"127.0.0.1:19632 (services=0x0000000000000001, time=0)","inbound":false}]' | pyj peers 19632 false >/dev/null 2>&1; chk "node-style addr with a services suffix accepted" 0 $?
    printf '%s' '[{"addr":"10.0.0.5:19632 (services=0x1, time=0)","inbound":false}]' | pyj peers 19632 false >/dev/null 2>&1; chk "node-style non-loopback addr rejected" 1 $?
    printf '%s' '[]' | pyj peers 0 true >/dev/null 2>&1; chk "no peer rejected" 1 $?
    printf '%s' '[{"addr":"127.0.0.1:1","inbound":true},{"addr":"127.0.0.1:2","inbound":true}]' | pyj peers 0 true >/dev/null 2>&1; chk "two peers rejected" 1 $?
    printf '%s' '[{"addr":"10.0.0.5:19632","inbound":false}]' | pyj peers 19632 false >/dev/null 2>&1; chk "non-loopback peer rejected" 1 $?
    printf '%s' '[{"addr":"127.0.0.1:19999","inbound":false}]' | pyj peers 19632 false >/dev/null 2>&1; chk "wrong peer port rejected" 1 $?
    printf '%s' '[{"addr":"127.0.0.1:19632","inbound":true}]' | pyj peers 19632 false >/dev/null 2>&1; chk "wrong direction rejected" 1 $?
    echo "-- peer-set check (one poll)"
    printf '%s' '[]' | pyj peerset 0 true 0 >/dev/null 2>&1; chk "poll: no peer yet is fine before the pair is established" 0 $?
    printf '%s' '[]' | pyj peerset 0 true 1 >/dev/null 2>&1; chk "poll: no peer after establishment fails" 1 $?
    printf '%s' '[{"addr":"127.0.0.1:50000 (services=0x1, time=0)","inbound":true}]' | pyj peerset 0 true 1 >/dev/null 2>&1; chk "poll: the one expected inbound loopback peer passes" 0 $?
    printf '%s' '[{"addr":"127.0.0.1:50000","inbound":true},{"addr":"10.0.0.9:1","inbound":true}]' | pyj peerset 0 true 0 >/dev/null 2>&1; chk "poll: a second peer fails" 1 $?
    printf '%s' '[{"addr":"10.0.0.9:50000","inbound":true}]' | pyj peerset 0 true 0 >/dev/null 2>&1; chk "poll: a lone non-loopback peer fails" 1 $?
    echo "-- payout address"
    address_valid "DC9YB1938apu4Ei2rZw4L3V7Fwp5xTMjSA"; chk "checker accepts a known-good address" 0 $?
    address_valid "DC9YB1938apu4Ei2rZw4L3V7Fwp5xTMjSB"; chk "checker rejects a bad checksum" 1 $?
    a1="$(fresh_address)"; a2="$(fresh_address)"
    address_valid "$a1"; chk "fresh address is valid" 0 $?
    [ -n "$a1" ] && [ "$a1" != "$a2" ]; chk "two fresh addresses differ" 0 $?
    echo "-- PASS rule"
    node_verdict t 1 0 >/dev/null; chk "stop ok + exit 0 passes" 0 $?
    node_verdict t 0 0 >/dev/null; chk "no stop reply fails even with exit 0" 1 $?
    node_verdict t 1 1 >/dev/null; chk "exit 1 fails" 1 $?
    node_verdict t 1 124 >/dev/null; chk "deadline expiry 124 fails" 1 $?
    node_verdict t 1 137 >/dev/null; chk "deadline expiry 137 fails" 1 $?
    node_verdict t 1 "" >/dev/null; chk "unchecked wait status fails" 1 $?
    echo "-- miner-log binding"
    sd="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.regtest_selftest.$$"
    mkdir "$sd" || { echo "SELFTEST FAIL: cannot create $sd"; exit 1; }
    trap 'rm -rf "$sd"' EXIT
    st="$sd/miner.log"
    printf 'noise\nBlock hash: %s\n[VDF] Processing mined VDF block: %s...\n' "$(printf 'a%.0s' $(seq 1 64))" "$(printf 'b%.0s' $(seq 1 16))" > "$st"
    printf '%s\n%s\n' "$(printf 'a%.0s' $(seq 1 64))" "$(printf 'b%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "logged hashes bind" 0 $?
    printf '%s\n' "$(printf 'c%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "a hash the miner never logged is rejected" 1 $?
    printf 'Block hash: %s\n' "$(printf 'a%.0s' $(seq 1 16))$(printf 'f%.0s' $(seq 1 48))" > "$st"
    printf '%s\n' "$(printf 'a%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "a full-hash line sharing only the 16-hex prefix is rejected" 1 $?
    printf 'Block hash: %s0\n' "$(printf 'a%.0s' $(seq 1 64))" > "$st"
    printf '%s\n' "$(printf 'a%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "a longer hex run is not a match for the shorter hash" 1 $?
    printf 'Block hash: %s\n' "$(printf 'a%.0s' $(seq 1 64))" > "$st"
    printf '%s\n' "$(printf 'a%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "the exact full hash is accepted" 0 $?
    printf '[VDF] Processing mined VDF block: %s...\n' "$(printf 'b%.0s' $(seq 1 16))" > "$st"
    printf '%s\n' "$(printf 'b%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "the complete [VDF] Processing marker binds by its 64-bit prefix" 0 $?
    printf 'mined VDF block: %s...\n' "$(printf 'b%.0s' $(seq 1 16))" > "$st"
    printf '%s\n' "$(printf 'b%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "a prefix line without the [VDF] Processing marker is rejected" 1 $?
    printf 'xx [VDF] Processing mined VDF block: %s\n' "$(printf 'b%.0s' $(seq 1 16))" > "$st"
    printf '%s\n' "$(printf 'b%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "the marker without the literal ellipsis is rejected" 1 $?
    printf 'Block hash: %s...\n' "$(printf 'b%.0s' $(seq 1 16))" > "$st"
    printf '%s\n' "$(printf 'b%.0s' $(seq 1 64))" | log_binds_hashes "$st" >/dev/null; chk "a Block hash line must carry the full hash, not a prefix" 1 $?
    echo "-- command-line identity"
    cmdline_has 'C:\x\node.exe --datadir=C:\Run\1\miner --port=1' 'c:/run/1/miner'; chk "datadir found across case and slash styles" 0 $?
    cmdline_has 'C:\x\node.exe --datadir=C:\Run\2\miner' 'C:\Run\1\miner'; chk "another datadir does not match" 1 $?
    wp="$(cat /proc/$$/winpid 2>/dev/null)"
    [ -n "$(win_cmdline "$wp")" ]; chk "a process command line is readable" 0 $?
    echo "-- hard deadline: a bounded child that outlives its deadline ends with 124"
    if command -v ping.exe >/dev/null 2>&1; then fake=(ping.exe -n 60 127.0.0.1); else fake=(sleep 60); fi
    t0=$(date +%s)
    run_bounded 5 3 "${fake[@]}" >/dev/null 2>&1 &
    fp=$!
    wait "$fp"; frc=$?
    t1=$(date +%s)
    chk "deadline expiry reports 124" 124 "$frc"
    [ $((t1-t0)) -lt 15 ]; chk "child ended near its deadline, not at its natural end" 0 $?
    child_running "$fp"; chk "the bounded child is gone" 1 $?
    node_verdict t 1 "$frc" >/dev/null; chk "an expired child is a FAIL verdict" 1 $?
    if command -v cmd.exe >/dev/null 2>&1; then fast=(cmd.exe //c exit 0); else fast=(true); fi
    run_bounded 5 20 "${fast[@]}" >/dev/null 2>&1 & fp=$!; wait "$fp"; frc=$?
    chk "a fast-exiting child reports its own status 0" 0 "$frc"
    node_verdict t 1 "$frc" >/dev/null; chk "stop ok + that status passes" 0 $?
    echo "-- stop path: the wait status of a registered child is captured"
    if command -v cmd.exe >/dev/null 2>&1; then seven=(cmd.exe //c exit 7); else seven=(bash -c 'exit 7'); fi
    run_bounded 5 20 "${seven[@]}" >/dev/null 2>&1 & fp=$!
    PID_DD[$fp]="C:\selftest-nodir"; PID_PORT[$fp]=1; PID_NAME[$fp]=fake
    sleep 3
    stop_node "$fp"
    chk "stop_node returns the child's own exit status (7)" 7 "$WAIT_RC"
    chk "no stop reply was sent to an already-exited child" 0 "$STOP_OK"
    [ -z "${PID_DD[$fp]:-}" ]; chk "the reaped pid is retired" 0 $?
    node_verdict t "$STOP_OK" "$WAIT_RC" >/dev/null; chk "an unstopped, nonzero child is a FAIL verdict" 1 $?
    run_bounded 5 3 "${fake[@]}" >/dev/null 2>&1 & fp=$!
    PID_DD[$fp]="C:\selftest-nodir"; PID_PORT[$fp]=1; PID_NAME[$fp]=fake
    stop_node "$fp"
    chk "an unreachable stop RPC waits for the deadline backstop (124)" 124 "$WAIT_RC"
    chk "no stop success reply was recorded" 0 "$STOP_OK"
    echo "-- wiring: the checks are actually called from the run path"
    ro="$(sed -n '/^run_one()/,/^overall=0/p' "${BASH_SOURCE[0]}")"
    wiring() { # <label> <fixed-string in run_one>
        printf '%s' "$ro" | grep -Fq -- "$2"; chk "$1" 0 $?
    }
    sn="$(sed -n '/^start_node()/,/^}/p' "${BASH_SOURCE[0]}")"
    printf '%s' "$sn" | grep -Fq 'run_bounded 15 "$NODE_DEADLINE"'; chk "every node is launched through the one bounded-run wrapper" 0 $?
    echo "-- supervisor invocations: only inside the wrapper (token scan of this script)"
    wb="$(sed -n '/^run_bounded()/,/^}/p' "${BASH_SOURCE[0]}")"
    sup="time""out"
    printf '%s' "$wb" | grep -Fq -- "$sup --foreground -k "; chk "the wrapper passes --foreground and -k" 0 $?
    [ "$(printf '%s\n' "$wb" | grep -c "$sup")" -eq 1 ]; chk "the wrapper holds exactly one supervisor invocation" 0 $?
    outside="$(supervisor_outside_wrapper "${BASH_SOURCE[0]}")"
    [ -z "$outside" ]; chk "no supervisor invocation or mention outside the wrapper" 0 $?
    [ -z "$outside" ] || printf '%s\n' "$outside" | head -5
    fx="$sd/scan_fixture.sh"
    printf 'run_bounded() {\n    %s --foreground -k "$1" "$2" "$@"\n}\nrun_bounded 1 2 x\n' "$sup" > "$fx"
    [ -z "$(supervisor_outside_wrapper "$fx")" ]; chk "scan: the wrapper itself and wrapper callers are clean" 0 $?
    printf 'run_bounded() {\n    %s --foreground -k 1 2 "$@"\n}\n%s --signal=TERM 20 cmd &\n' "$sup" "$sup" > "$fx"
    [ -n "$(supervisor_outside_wrapper "$fx")" ]; chk "scan: a launch with unusual flags outside the wrapper is caught" 0 $?
    for form in "%s -k 5 9 x" "command %s 5 x" "x=\$(%s 5 y)" "/usr/bin/%s 5 x" "env %s 5 x" "T=%s" "\"%s\" 5 x" "A=1 %s.exe 5 x" "cmd; %s 5 x" "echo \${#a}; %s 5 x"; do
        # shellcheck disable=SC2059
        printf "$form\n" "$sup" > "$fx"
        [ -n "$(supervisor_outside_wrapper "$fx")" ]; chk "scan catches the form: $form" 0 $?
    done
    printf '# %s only in a comment\n    # %s 5 x\n' "$sup" "$sup" > "$fx"
    [ -z "$(supervisor_outside_wrapper "$fx")" ]; chk "scan: comment lines are ignored" 0 $?
    wiring "stop path used for the idle node" 'stop_node "$pidB"'
    wiring "stop path used for the miner" 'stop_node "$pidA"'
    wiring "PASS verdict applied to the idle node" 'node_verdict "${label}_idle"'
    wiring "PASS verdict applied to the miner" 'node_verdict "${label}_miner"'
    wiring "fresh payout address per run" 'MINING_ADDRESS="$(fresh_address)"'
    wiring "genesis queried on the idle node too" 'genesis_of "$dB"'
    wiring "genesis compared across nodes" '"$genesis" != "$genesisB"'
    wiring "getpeerinfo checked on the miner" 'peers_ok "$dA"'
    wiring "getpeerinfo checked on the idle node" 'peers_ok "$dB"'
    wiring "peer set asserted at every RPC-wait poll" 'peer_guard rpc-wait'
    wiring "peer set asserted at every P2P-wait poll" 'peer_guard p2p-wait'
    wiring "peer set asserted at every READY-wait poll" 'peer_guard ready-wait'
    wiring "peer set asserted at every height-wait poll" 'peer_guard height-wait'
    wiring "peer set asserted right before shutdown, strictly" 'peer_guard pre-stop strict'
    wiring "the two-node pair must have been established" 'PEER_ESTABLISHED" -ne 1'
    wiring "each answering node is registered for the guard" 'peer_watch_add'
    wiring "chain bound to the miner production log" 'log_binds_hashes "$RUN_DIR/${label}_miner.log"'
    wiring "loopback-only RPC listener required" 'port_owned "$port" "$ddw" 1 1'
    echo "-- peer_guard behaviour (rpc stubbed; poll mode tolerates 5 failed calls, strict mode none)"
    P1='[{"addr":"127.0.0.1:50000","inbound":true}]'
    P2='[{"addr":"127.0.0.1:19632","inbound":false}]'
    FAKE_A="$P1"; FAKE_B="$P2"
    rpc() { # stub: answers by rpc port; a value of FAIL makes the call fail
        local v; if [ "$2" = "1" ]; then v="$FAKE_A"; else v="$FAKE_B"; fi
        [ "$v" != "FAIL" ] || return 1
        printf '%s' "$v"
    }
    pgfresh() { peer_watch_reset; peer_watch_add d 1 0 true; peer_watch_add d 2 19632 false; }
    pgfresh; peer_guard t strict >/dev/null; chk "strict: both nodes answer with the one expected peer passes" 0 $?
    pgfresh; FAKE_A=FAIL; peer_guard t strict >/dev/null; chk "strict: a failed getpeerinfo on the miner fails" 1 $?
    FAKE_A="$P1"; FAKE_B=FAIL; pgfresh; peer_guard t strict >/dev/null; chk "strict: a failed getpeerinfo on the idle node fails" 1 $?
    FAKE_B='[]'; pgfresh; peer_guard t strict >/dev/null; chk "strict: zero peers fails even if the pair was never established" 1 $?
    FAKE_B="$P2"; peer_watch_reset; peer_watch_add d 1 0 true; peer_guard t strict >/dev/null; chk "strict: a single registered node fails" 1 $?
    FAKE_A=FAIL; pgfresh; peer_guard t >/dev/null; chk "poll: one failed call is tolerated" 0 $?
    for _i in 1 2 3; do peer_guard t >/dev/null; done; peer_guard t >/dev/null; chk "poll: the fifth consecutive failed call is still tolerated" 0 $?
    peer_guard t >/dev/null; chk "poll: the sixth consecutive failed call fails" 1 $?
    FAKE_A="$P1"; pgfresh; FAKE_A=FAIL; peer_guard t >/dev/null; FAKE_A="$P1"; peer_guard t >/dev/null
    FAKE_A=FAIL; for _i in 1 2 3 4 5; do peer_guard t >/dev/null; done; chk "poll: a success resets the failure streak" 0 $?
    FAKE_A='[{"addr":"127.0.0.1:50000","inbound":true},{"addr":"127.0.0.1:50001","inbound":true}]'; pgfresh; peer_guard t >/dev/null; chk "poll: an extra peer fails at once" 1 $?
    if [ "$fails" -eq 0 ]; then echo "SELFTEST PASS"; exit 0; fi
    echo "SELFTEST FAIL ($fails)"; exit 1
fi

SCRATCH_ROOT="${1:-}"
BIN_DIR="${2:-}"
WHICH="${3:-both}"
MIN_HEIGHT="${MIN_HEIGHT:-3}"
READY_TIMEOUT="${READY_TIMEOUT:-600}"
HEIGHT_TIMEOUT="${HEIGHT_TIMEOUT:-180}"
RPC_TIMEOUT="${RPC_TIMEOUT:-180}"
NODE_DEADLINE="${NODE_DEADLINE:-1200}"
MINING_ADDRESS=""

usage() { sed -n '2,/^set -u/p' "$0" | sed 's/^# \{0,1\}//' | head -90; exit 2; }
[ -n "$SCRATCH_ROOT" ] || usage
case "$WHICH" in dil|dilv|both) ;; *) usage ;; esac
case "$MIN_HEIGHT" in
    ''|*[!0-9]*|0|0[0-9]*)
        echo "MIN_HEIGHT must be an integer >= 1 (got '$MIN_HEIGHT'): a node stuck at genesis must not pass" >&2
        exit 2 ;;
esac
case "$NODE_DEADLINE" in
    ''|*[!0-9]*) echo "NODE_DEADLINE must be an integer number of seconds (got '$NODE_DEADLINE')" >&2; exit 2 ;;
esac
[ "$NODE_DEADLINE" -ge 60 ] || { echo "NODE_DEADLINE must be >= 60 seconds" >&2; exit 2; }
[ -n "$PY" ] || { echo "python3/python not found (needed to parse JSON-RPC replies); set PYTHON" >&2; exit 2; }
run_bounded 5 20 true || { echo "the deadline supervisor does not support --foreground and -k (GNU coreutils is required; the Windows one is not it)" >&2; exit 2; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || { echo "cannot resolve the repository root" >&2; exit 2; }
[ -n "$BIN_DIR" ] || BIN_DIR="$REPO_ROOT"

# Resolve a path PHYSICALLY without creating anything: walk up to the nearest
# existing ancestor, `pwd -P` it, and re-append the not-yet-existing tail.
# FAILS CLOSED: rc 1 (and no output) on any failure at any step.
phys_path() {
    local p="$1" tail="" parent b resolved
    [ -n "$p" ] || return 1
    while [ ! -d "$p" ]; do
        b="$(basename -- "$p")" || return 1
        [ -n "$b" ] || return 1
        tail="/$b$tail"
        parent="$(dirname -- "$p")" || return 1
        [ -n "$parent" ] || return 1
        [ "$parent" = "$p" ] && return 1   # reached a root that is not a directory
        p="$parent"
    done
    resolved="$(cd -- "$p" 2>/dev/null && pwd -P)" || return 1
    [ -n "$resolved" ] || return 1
    printf '%s%s' "$resolved" "$tail"
}

# Refuse the shared temp roots outright: check the spelling AND the resolved path.
refuse_if_tmp() { # <what> <path>
    local lc
    lc="$(printf '%s' "$2" | tr 'A-Z' 'a-z' | tr '\\' '/')"
    case "$lc" in
        /tmp|/tmp/*|/c/tmp|/c/tmp/*|c:/tmp|c:/tmp/*|/cygdrive/c/tmp|/cygdrive/c/tmp/*| \
        /c/msys64/tmp|/c/msys64/tmp/*|c:/msys64/tmp|c:/msys64/tmp/*| \
        /cygdrive/c/msys64/tmp|/cygdrive/c/msys64/tmp/*)
            echo "refusing scratch root '$SCRATCH_ROOT' ($1 form '$2'): the shared temp root is not allowed" >&2
            exit 2 ;;
    esac
}

refuse_if_tmp spelling "$SCRATCH_ROOT"
if [ "$HAVE_CYGPATH" -eq 1 ]; then
    norm_root="$(cygpath -u -- "$SCRATCH_ROOT")" || { echo "cannot normalise scratch root '$SCRATCH_ROOT'" >&2; exit 2; }
else
    norm_root="$SCRATCH_ROOT"
fi
[ -n "$norm_root" ] || { echo "cannot normalise scratch root '$SCRATCH_ROOT'" >&2; exit 2; }
refuse_if_tmp posix "$norm_root"
phys_root="$(phys_path "$norm_root")" || { echo "cannot resolve scratch root '$SCRATCH_ROOT' physically; refusing" >&2; exit 2; }
[ -n "$phys_root" ] || { echo "cannot resolve scratch root '$SCRATCH_ROOT' physically; refusing" >&2; exit 2; }
case "$phys_root" in
    /*|[A-Za-z]:/*) ;;
    *) echo "scratch root '$SCRATCH_ROOT' did not resolve to an absolute path ('$phys_root'); refusing" >&2; exit 2 ;;
esac
case "$phys_root" in
    */..|*/../*|*/.|*/./*)
        echo "refusing scratch root '$SCRATCH_ROOT': a '..' or '.' component in the not-yet-existing part cannot be resolved physically" >&2
        exit 2 ;;
esac
refuse_if_tmp physical "$phys_root"
if [ "$HAVE_CYGPATH" -eq 1 ]; then
    phys_win="$(cygpath -m -- "$phys_root")" || { echo "cannot form the Windows spelling of '$phys_root'; refusing" >&2; exit 2; }
else
    phys_win="$phys_root"
fi
refuse_if_tmp physical-windows "$phys_win"
mkdir -p "$phys_root" || { echo "cannot create scratch root $SCRATCH_ROOT" >&2; exit 2; }
RUN_DIR="$phys_root/regtest_mine_smoke.$$.$(date +%s)"
mkdir "$RUN_DIR" || { echo "cannot create $RUN_DIR" >&2; exit 2; }
RUN_DIR="$(cd "$RUN_DIR" && pwd -P)" || { echo "cannot resolve $RUN_DIR" >&2; exit 2; }

# remove_scratch: delete ONLY our own run directory. rc 0 = gone (or kept on request).
remove_scratch() {
    local i
    if [ "${KEEP:-0}" = "1" ]; then echo "kept: $RUN_DIR"; return 0; fi
    for i in 1 2 3 4 5; do rm -rf "$RUN_DIR" 2>/dev/null; [ -d "$RUN_DIR" ] || return 0; sleep 2; done
    echo "FAIL: could not fully remove $RUN_DIR" >&2
    return 1
}


# port_free <port>: 0 ONLY when positively free. netstat must work and show no
# listener on the port, and a connect must not succeed. rc 1 = busy, rc 2 = the
# probe itself failed (callers treat anything non-zero as NOT free).
port_free() {
    local port="$1" out
    is_uint "$port" || return 2
    out="$(netstat -an 2>/dev/null)" || return 2
    printf '%s\n' "$out" | grep -Eq 'LISTEN' || return 2   # a machine always has listeners: none seen = the probe is blind
    if printf '%s\n' "$out" | grep -Eq "^[[:space:]]*[Tt][Cc][Pp][46]?[[:space:]]+[^[:space:]]*[:.]$port[[:space:]].*LISTEN"; then return 1; fi
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then return 1; fi
    return 0
}

# listener_rows <port>: "<local-addr> <WinPID>" per LISTENING row on the port; rc 1 if netstat fails.
listener_rows() {
    local out
    out="$(netstat -ano 2>/dev/null)" || return 1
    printf '%s\n' "$out" | awk -v p="$1" '$1 ~ /^[Tt][Cc][Pp]/ && $4 == "LISTENING" { n = split($2, a, ":"); if (a[n] == p) print $2, $5 }' | sort -u
}

# port_owned <port> <datadir-windows-form> <required 0|1> <loopback_only 0|1>:
# there is exactly one listener on the port (or none, when not required), its
# process command line holds THIS run's unique datadir, and (loopback_only) its
# local address is 127.0.0.1.
port_owned() {
    local port="$1" ddw="$2" required="$3" lo="$4" rows pids addr wp
    rows="$(listener_rows "$port")" || return 1
    if [ -z "$rows" ]; then [ "$required" -eq 0 ]; return; fi
    pids="$(printf '%s
' "$rows" | awk '{print $2}' | sort -u)"
    [ "$(printf '%s
' "$pids" | wc -l)" -eq 1 ] || return 1   # one owning process (IPv4 and IPv6 rows may share it)
    if [ "$lo" -eq 1 ]; then
        while read -r addr wp; do [ "$addr" = "127.0.0.1:$port" ] || return 1; done <<< "$rows"
    fi
    cmdline_has "$(win_cmdline "$pids")" "$ddw"
}

chaininfo_field() { # <datadir> <rpcport> <field> <int|hex64>
    local j; j="$(rpc "$1" "$2" getblockchaininfo '[]' object)" || return 1
    printf '%s' "$j" | pyj field "$3" "$4" 2>/dev/null
}
height_of() { chaininfo_field "$1" "$2" blocks int; }
tip_of() { chaininfo_field "$1" "$2" bestblockhash hex64; }
hash_at() { # <datadir> <rpcport> <height> -> a 64-hex block hash from a valid RPC success, or nothing
    local j; j="$(rpc "$1" "$2" getblockhash "{\"height\":$3}" object)" || return 1
    printf '%s' "$j" | pyj field blockhash hex64 2>/dev/null
}
genesis_of() { hash_at "$1" "$2" 0; }
block_height() { # <datadir> <rpcport> <hash> -> the height of that block, from a valid RPC success
    local j; j="$(rpc "$1" "$2" getblock "{\"hash\":\"$3\"}" object)" || return 1
    printf '%s' "$j" | pyj field height int 2>/dev/null
}

# chain_evidence <label> <dA> <rpcA> <dB> <rpcB> <genesis> <height> <tip>
# For every height 0..<height> the miner and the idle node return the SAME hash,
# each block (1..) reports that height, links to the previous height's hash, and
# pays this run's mining address; height 0 is the genesis hash, <height> is the
# tip. The hashes 1..<height> are left in CHAIN_HASHES for the miner-log binding.
CHAIN_HASHES=""
chain_evidence() {
    local label="$1" dA="$2" rA="$3" dB="$4" rB="$5" genesis="$6" height="$7" tip="$8"
    local h prev hashA hashB blk
    CHAIN_HASHES=""
    prev="$(hash_at "$dA" "$rA" 0)"
    [ "$prev" = "$genesis" ] || { echo "FAIL[$label]: miner height-0 hash '$prev' != genesis"; return 1; }
    for h in $(seq 1 "$height"); do
        hashA="$(hash_at "$dA" "$rA" "$h")"; hashB="$(hash_at "$dB" "$rB" "$h")"
        is_hex64 "$hashA" && is_hex64 "$hashB" || { echo "FAIL[$label]: no valid block hash at height $h (miner='${hashA:-}' idle='${hashB:-}')"; return 1; }
        [ "$hashA" = "$hashB" ] || { echo "FAIL[$label]: miner and idle disagree at height $h"; return 1; }
        blk="$(rpc "$dA" "$rA" getblock "{\"hash\":\"$hashA\"}" object)" || { echo "FAIL[$label]: getblock failed at height $h"; return 1; }
        [ "$(printf '%s' "$blk" | pyj field hash hex64 2>/dev/null)" = "$hashA" ] || { echo "FAIL[$label]: getblock hash mismatch at height $h"; return 1; }
        [ "$(printf '%s' "$blk" | pyj field height int 2>/dev/null)" = "$h" ] || { echo "FAIL[$label]: getblock height mismatch at height $h"; return 1; }
        [ "$(printf '%s' "$blk" | pyj field previousblockhash hex64 2>/dev/null)" = "$prev" ] || { echo "FAIL[$label]: block $h does not link to the hash at height $((h-1))"; return 1; }
        [ "$(printf '%s' "$blk" | pyj field miner string 2>/dev/null)" = "$MINING_ADDRESS" ] || { echo "FAIL[$label]: block $h coinbase does not pay this run's address"; return 1; }
        CHAIN_HASHES="$CHAIN_HASHES$hashA"$'\n'
        prev="$hashA"
    done
    [ "$prev" = "$tip" ] || { echo "FAIL[$label]: hash at height $height is not the reported tip"; return 1; }
    echo "  chain evidence: heights 0..$height identical on both nodes, linked, every coinbase pays this run's address $MINING_ADDRESS"
    return 0
}

# peers_ok <datadir> <rpcport> <expected-peer-port or 0> <inbound true|false>
peers_ok() {
    local j
    j="$(rpc "$1" "$2" getpeerinfo '[]' array)" || return 1
    printf '%s' "$j" | pyj peers "$3" "$4" >/dev/null 2>&1
}

# start_node <name> <bin> <datadir> <p2p> <rpcport> <connect> [extra args...]
# Launches the node as a background job of this shell through run_bounded (the
# hard deadline backstop), registers it, and sets LAST_PID.
LAST_PID=""
start_node() {
    local name="$1" bin="$2" dd="$3" p2p="$4" rpcp="$5" connect="$6"; shift 6
    local home="$RUN_DIR/home_$name" ddw pid hw aw lw tw
    LAST_PID=""
    ddw="$(winpath "$dd")" || { echo "FAIL: cannot form the Windows path of $dd"; return 1; }
    [ -n "$ddw" ] || { echo "FAIL: empty Windows path for $dd"; return 1; }
    mkdir -p "$dd" "$home/AppData/Roaming" "$home/AppData/Local" "$home/tmp" || return 1
    [ -z "$(ls -A "$dd" 2>/dev/null)" ] || { echo "FAIL: datadir $dd is not fresh"; return 1; }
    hw="$(winpath "$home")"; aw="$(winpath "$home/AppData/Roaming")"
    lw="$(winpath "$home/AppData/Local")"; tw="$(winpath "$home/tmp")"
    HOME="$home" USERPROFILE="$hw" APPDATA="$aw" LOCALAPPDATA="$lw" \
        TMP="$tw" TEMP="$tw" TMPDIR="$home/tmp" \
        run_bounded 15 "$NODE_DEADLINE" \
        "$bin" --regtest --datadir="$ddw" --no-upnp --relay-only --yes \
        --connect="$connect" --port="$p2p" --rpcport="$rpcp" "$@" \
        >"$RUN_DIR/$name.log" 2>&1 &
    pid=$!
    PID_DD[$pid]="$ddw"; PID_PORT[$pid]="$rpcp"; PID_NAME[$pid]="$name"
    LAST_PID="$pid"
    echo "  started $name (launcher pid=$pid, hard deadline ${NODE_DEADLINE}s) p2p=$p2p rpc=$rpcp"
    return 0
}

# Safety net for ABNORMAL exits only. The normal path stops every node and
# removes the scratch dir BEFORE printing its verdict, then sets FINISHED=1. The
# abnormal path uses the same stop path (stop RPC, wait): it never signals.
FINISHED=0
on_exit() {
    local rc=$? p bad=0
    if [ "$FINISHED" -ne 1 ]; then
        for p in "${!PID_DD[@]}"; do
            stop_node "$p"
            node_verdict "${PID_NAME[$p]:-node}" "$STOP_OK" "$WAIT_RC" >&2 || bad=1
        done
        if [ "$bad" -eq 0 ]; then remove_scratch || bad=1; else echo "leaving $RUN_DIR in place" >&2; fi
        [ "$rc" -eq 0 ] && rc=1   # an abnormal path never reports success
    fi
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_one() { # <label> <exe> <p2p_base> <rpc_base>
    local label="$1" exe="$2" p2p="$3" rpcb="$4"
    local bin="$BIN_DIR/$exe"
    [ -x "$bin" ] || bin="$BIN_DIR/$exe.exe"
    if [ ! -x "$bin" ]; then echo "FAIL[$label]: binary not found: $BIN_DIR/$exe(.exe)"; return 1; fi

    local pp prc
    for pp in "$p2p" "$((p2p+1))" "$rpcb" "$((rpcb+1))"; do
        port_free "$pp"; prc=$?
        case "$prc" in
            0) ;;
            1) echo "FAIL[$label]: port $pp is already in use; refusing to start"; return 1 ;;
            *) echo "FAIL[$label]: could not determine whether port $pp is free (probe failed); refusing to start"; return 1 ;;
        esac
    done

    MINING_ADDRESS="$(fresh_address)"
    address_valid "$MINING_ADDRESS" || { echo "FAIL[$label]: could not generate a valid payout address"; return 1; }

    local t0 t1 dA="$RUN_DIR/$label/miner" dB="$RUN_DIR/$label/idle"
    t0=$(date +%s)
    echo "== $label: $bin (fresh payout address $MINING_ADDRESS)"
    local pidA="" pidB="" rc=0
    peer_watch_reset
    start_node "${label}_miner" "$bin" "$dA" "$p2p" "$rpcb" "127.0.0.1:0" \
        --mine --mining-address="$MINING_ADDRESS" || rc=1
    pidA="$LAST_PID"
    if [ "$rc" -eq 0 ]; then
        start_node "${label}_idle" "$bin" "$dB" "$((p2p+1))" "$((rpcb+1))" "127.0.0.1:$p2p" || rc=1
        pidB="$LAST_PID"
    fi

    local el=0 ready=0 hA="" hB="" tA="" tB="" genesis="" genesisB=""
    # 0) both RPC ports must answer OUR node's authenticated RPC (the cookie lives
    #    in our datadir), each RPC listener must be loopback-only and owned by a
    #    process whose command line holds our unique datadir, and the miner's P2P
    #    listener must be ours too.
    if [ "$rc" -eq 0 ]; then
        local k dd ddw port pid ok p2pport req
        for k in A B; do
            if [ "$k" = "A" ]; then dd="$dA"; port="$rpcb"; pid="$pidA"; p2pport="$p2p"; req=1
            else dd="$dB"; port="$((rpcb+1))"; pid="$pidB"; p2pport="$((p2p+1))"; req=0; fi
            ddw="${PID_DD[$pid]}"
            ok=0; el=0
            while [ "$el" -lt "$RPC_TIMEOUT" ]; do
                child_running "$pid" || break
                peer_guard rpc-wait || { rc=1; break; }
                if is_uint "$(height_of "$dd" "$port")"; then ok=1; break; fi
                sleep 2; el=$((el+2))
            done
            [ "$rc" -eq 0 ] || break
            if [ "$ok" -eq 1 ]; then
                if [ "$k" = "A" ]; then peer_watch_add "$dd" "$port" 0 true; else peer_watch_add "$dd" "$port" "$p2p" false; fi
            fi
            if [ "$ok" -ne 1 ]; then
                echo "FAIL[$label]: node (launcher pid $pid) never answered authenticated RPC on port $port"
                rc=1; break
            fi
            if ! port_owned "$port" "$ddw" 1 1; then echo "FAIL[$label]: RPC port $port is not a loopback-only listener owned by our process"; rc=1; break; fi
            ok=0; el=0
            while [ "$el" -lt 60 ]; do
                peer_guard p2p-wait || { rc=1; break; }
                if port_owned "$p2pport" "$ddw" "$req" 0; then ok=1; break; fi
                sleep 2; el=$((el+2))
            done
            [ "$rc" -eq 0 ] || break
            if [ "$ok" -ne 1 ]; then echo "FAIL[$label]: P2P port $p2pport is not listened on only by our process"; rc=1; break; fi
        done
        [ "$rc" -eq 0 ] && echo "  RPC authenticated; listener ownership verified (RPC loopback-only) on both nodes"
    fi

    # 1) MIK registration READY on the miner: the registration state machine
    #    logs "[mik-reg] state: <FROM> -> <TO> (...)" on every transition
    #    (CRegistrationManager::EnterState_). The READY token must END at a
    #    delimiter or end of line, so READY_PENDING does not match.
    el=0
    while [ "$rc" -eq 0 ] && [ "$el" -lt "$READY_TIMEOUT" ]; do
        peer_guard ready-wait || { rc=1; break; }
        if grep -Eq '\[mik-reg\] state: [A-Z_]+ -> READY([^A-Za-z0-9_]|$)' "$RUN_DIR/${label}_miner.log" 2>/dev/null; then ready=1; break; fi
        if ! child_running "$pidA"; then echo "FAIL[$label]: miner exited early"; tail -5 "$RUN_DIR/${label}_miner.log"; rc=1; break; fi
        sleep 2; el=$((el+2))
    done
    if [ "$rc" -eq 0 ] && [ "$ready" -ne 1 ]; then echo "FAIL[$label]: registration never reached READY in ${READY_TIMEOUT}s"; rc=1; fi
    [ "$rc" -eq 0 ] && echo "  registration READY after ~${el}s"

    # 2) genesis on BOTH nodes, then block 1 connects, then height >= MIN_HEIGHT on
    #    both with equal tips that are NOT the genesis block.
    local b1=0 ok2=0
    if [ "$rc" -eq 0 ]; then
        genesis="$(genesis_of "$dA" "$rpcb")"; genesisB="$(genesis_of "$dB" "$((rpcb+1))")"
        if ! is_hex64 "$genesis" || ! is_hex64 "$genesisB" || [ "$genesis" != "$genesisB" ]; then
            echo "FAIL[$label]: genesis hashes unreadable or different (miner='${genesis:-}' idle='${genesisB:-}')"
            rc=1
        fi
    fi
    if [ "$rc" -eq 0 ]; then
        el=0
        while [ "$el" -lt "$HEIGHT_TIMEOUT" ]; do
            peer_guard height-wait || { rc=1; break; }
            hA="$(height_of "$dA" "$rpcb")"; hB="$(height_of "$dB" "$((rpcb+1))")"
            if is_uint "$hA" && [ "$hA" -ge 1 ] && [ "$b1" -eq 0 ]; then b1=1; echo "  block 1 connected on miner after ~${el}s"; fi
            if is_uint "$hA" && is_uint "$hB" && [ "$hA" -ge "$MIN_HEIGHT" ] && [ "$hB" -ge "$MIN_HEIGHT" ]; then
                tA="$(tip_of "$dA" "$rpcb")"; tB="$(tip_of "$dB" "$((rpcb+1))")"
                if is_hex64 "$tA" && is_hex64 "$tB" && [ "$tA" = "$tB" ] && [ "$tA" != "$genesis" ]; then
                    # the miner keeps mining: pin the height to THIS tip block, on both nodes
                    hA="$(block_height "$dA" "$rpcb" "$tA")"; hB="$(block_height "$dB" "$((rpcb+1))" "$tA")"
                    if is_uint "$hA" && [ "$hA" = "$hB" ] && [ "$hA" -ge "$MIN_HEIGHT" ]; then ok2=1; break; fi
                fi
            fi
            sleep 2; el=$((el+2))
        done
        if [ "$rc" -eq 0 ] && [ "$ok2" -ne 1 ]; then
            echo "FAIL[$label]: no equal non-genesis tips at height >= $MIN_HEIGHT in ${HEIGHT_TIMEOUT}s (miner=${hA:-?} idle=${hB:-?})"
            grep -i "no MIK data\|error" "$RUN_DIR/${label}_miner.log" | tail -3
            rc=1
        fi
    fi

    # 3) provenance: exactly the one expected peer on each node; the chain is
    #    linked, identical on both, and pays this run's address.
    if [ "$rc" -eq 0 ]; then
        if peers_ok "$dA" "$rpcb" 0 true && peers_ok "$dB" "$((rpcb+1))" "$p2p" false; then
            echo "  getpeerinfo: each node has exactly one loopback peer (miner<-idle inbound, idle->miner outbound)"
        else
            echo "FAIL[$label]: getpeerinfo does not show exactly the one expected loopback peer on each node"
            echo "  miner: $(rpc "$dA" "$rpcb" getpeerinfo '[]' array)"
            echo "  idle:  $(rpc "$dB" "$((rpcb+1))" getpeerinfo '[]' array)"
            rc=1
        fi
    fi
    if [ "$rc" -eq 0 ]; then
        chain_evidence "$label" "$dA" "$rpcb" "$dB" "$((rpcb+1))" "$genesis" "$hA" "$tA" || rc=1
    fi
    # last peer-set assertion while both nodes are still running: STRICT (both
    # nodes must answer getpeerinfo successfully and show exactly the one expected
    # peer; a failed RPC fails the run) and the pair must have been established.
    if [ "$rc" -eq 0 ]; then
        peer_guard pre-stop strict || rc=1
        if [ "$rc" -eq 0 ] && [ "$PEER_ESTABLISHED" -ne 1 ]; then echo "FAIL[$label]: the two-node pair was never observed with exactly one peer each"; rc=1; fi
        [ "$rc" -ne 0 ] || echo "  peer set asserted at $PEER_POLLS polls across both nodes (none showed an extra peer; see the header for the blind windows)"
    fi

    # 4) shutdown FIRST (stop RPC, then wait with the status checked); the verdict
    #    is printed only after every child has been reaped.
    t1=$(date +%s)
    local sv=0
    if [ -n "$pidB" ]; then
        stop_node "$pidB"; node_verdict "${label}_idle" "$STOP_OK" "$WAIT_RC" || sv=1
    fi
    if [ -n "$pidA" ]; then
        stop_node "$pidA"; node_verdict "${label}_miner" "$STOP_OK" "$WAIT_RC" || sv=1
    fi
    [ "$sv" -eq 0 ] || rc=1
    # 5) the miner's own production log (flushed now the node has exited) must
    #    contain every block of the chain.
    if [ "$rc" -eq 0 ]; then
        if printf '%s' "$CHAIN_HASHES" | log_binds_hashes "$RUN_DIR/${label}_miner.log"; then
            echo "  provenance: every block 1..$hA is in the miner's own production log"
        else
            echo "FAIL[$label]: the chain is not bound to the miner's production log"; rc=1
        fi
    fi
    if [ "$rc" -eq 0 ]; then
        echo "  genesis=$genesis"
        echo "PASS[$label]: miner height=$hA idle height=$hB tip=$tA wall=$((t1-t0))s (stop RPC ok, both nodes exited 0, no deadline expiry, peer polls=$PEER_POLLS)"
    fi
    return "$rc"
}

overall=0
if [ "$WHICH" = "dil" ] || [ "$WHICH" = "both" ]; then
    run_one dil dilithion-node 19644 19632 || overall=1
fi
if [ "$WHICH" = "dilv" ] || [ "$WHICH" = "both" ]; then
    run_one dilv dilv-node 19744 19732 || overall=1
fi
# Final audit: every node must have been reaped by its own stop path. A failed
# run may still hold nodes; they are stopped the same way (stop RPC, then wait).
left=0
for p in "${!PID_DD[@]}"; do
    stop_node "$p"; node_verdict "${PID_NAME[$p]:-node}" "$STOP_OK" "$WAIT_RC" || overall=1
    left=1
done
if [ "$left" -eq 0 ] && [ -n "$(jobs -pr)" ]; then echo "FAIL: a background child is still running after shutdown"; overall=1; fi
if [ "$overall" -eq 0 ]; then
    remove_scratch || overall=1
else
    echo "failed run: scratch kept for inspection: $RUN_DIR"
fi
FINISHED=1
[ "$overall" -eq 0 ] && echo "SMOKE PASS" || echo "SMOKE FAIL"
exit "$overall"
