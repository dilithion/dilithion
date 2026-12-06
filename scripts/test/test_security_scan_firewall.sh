#!/bin/bash
# Tests for the firewall / RPC exposure decision in scripts/security-scan-2025-11-07.sh.
# Pure text tests: fixtures are `ufw status verbose`, `ss -ltn` and iptables output served by
# stub commands on PATH. No firewall, node or network needed.
#
#   bash scripts/test/test_security_scan_firewall.sh          # test the real script
#   FW_IMPL=old bash scripts/test/test_security_scan_firewall.sh
#       # run the verdict cases against an emulation of the OLD three-grep logic
#       # (shows the original defects: expected to FAIL)
#
# Design under test: firewall text alone NEVER proves an RPC port secure. PASS needs the port
# to be bound to loopback or not listening; a public listener is FAIL (UFW allows it, default
# allow, ...) or WARN (cannot rule out Docker / iptables / nftables / before.rules).
# Exit 0 only if every case passes.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCAN="$HERE/../security-scan-2025-11-07.sh"
FX="$HERE/fixtures/ufw"
SSFX="$HERE/fixtures/ss"
FW="$HERE/fixtures/fw"
FW_IMPL="${FW_IMPL:-new}"

# Emulates the pre-fix logic (old lines 196-208) on fixture text, port 8332 only.
old_logic() {
    local text; text="$(cat)"
    if printf '%s\n' "$text" | grep -q "8444"; then
        echo "PASS||P2P port 8444 allowed in firewall"
    else
        echo "WARN||P2P port 8444 not explicitly allowed in firewall"
    fi
    if printf '%s\n' "$text" | grep "8332" | grep -q "DENY"; then
        echo "PASS||RPC port 8332 blocked by firewall (secure)"
    elif ! printf '%s\n' "$text" | grep -q "8332"; then
        echo "PASS||RPC port 8332 not in firewall rules (default deny)"
    else
        echo "FAIL|CRITICAL|RPC port 8332 allowed in firewall (INSECURE!)"
    fi
}

PUBLIC="8332=public 18332=public 9332=public 19332=public"
LOOPBACK="8332=loopback 18332=loopback 9332=loopback 19332=loopback"
NONE="8332=none 18332=none 9332=none 19332=none"
UNKNOWN="8332=unknown 18332=unknown 9332=unknown 19332=unknown"

if [ "$FW_IMPL" = "old" ]; then
    verdicts() { old_logic < "$FX/$1"; }
else
    # SECURITY_SCAN_LIB_ONLY=1 makes a SOURCED script define its functions without running main
    # shellcheck source=/dev/null
    SECURITY_SCAN_LIB_ONLY=1 source "$SCAN"; set +e
    if ! declare -F ufw_rpc_verdicts > /dev/null; then
        echo "ufw_rpc_verdicts is not defined in $SCAN"
        verdicts() { echo "MISSING||ufw_rpc_verdicts not defined"; }
    else
        # $1 fixture, $2 docker reason, $3 iptables reason, $4 listener states
        verdicts() { ufw_rpc_verdicts "$2" "$3" "${4-$PUBLIC}" < "$FX/$1"; }
    fi
fi

PASSES=0
FAILS=0
ok()  { echo "ok   - $1"; PASSES=$((PASSES + 1)); }
bad() { echo "FAIL - $1"; FAILS=$((FAILS + 1)); }

# expect <name> <fixture> <docker> <iptables> <listeners> <port-token> <LEVEL>
expect() {
    local name="$1" fixture="$2" docker="$3" ipt="$4" lst="$5" token="$6" level="$7" out line
    out="$(verdicts "$fixture" "$docker" "$ipt" "$lst")"
    line="$(printf '%s\n' "$out" | grep -F -- "$token" | head -1)"
    if [ "${line%%|*}" = "$level" ]; then ok "$name  [$level]"
    else bad "$name: wanted $level for '$token', got: ${line:-<no line>}"; fi
}
expect_has() {
    if printf '%s\n' "$2" | grep -qF -- "$3"; then ok "$1"; else bad "$1: output lacks '$3': $2"; fi
}
expect_lacks() {
    if printf '%s\n' "$2" | grep -qF -- "$3"; then bad "$1: output has '$3': $2"; else ok "$1"; fi
}

R8332="RPC port 8332 "
R18332="RPC port 18332 "
R9332="RPC port 9332 "
R19332="RPC port 19332 "
P2P="P2P port 8444 "

echo "== implementation under test: $FW_IMPL =="

# ---- Verdict table: listener state x UFW text -------------------------------------------
# Public listener + UFW allows it from Anywhere (defect 1: DENY on another line must not mask)
expect "1 public + deny-one-ip + allow-anywhere on 8332"   a_deny_one_ip_allow_anywhere_8332.txt "" "" "$PUBLIC" "$R8332" FAIL
expect "1 public + v6-only allow on 8332"                  i_v6_only_allow_8332.txt "" "" "$PUBLIC" "$R8332" FAIL
expect "1 public + plain allow anywhere on 8332"           q_allow_anywhere_8332.txt "" "" "$PUBLIC" "$R8332" FAIL
expect "1 public + allow + docker: still FAIL"             a_deny_one_ip_allow_anywhere_8332.txt "docker is installed" "" "$PUBLIC" "$R8332" FAIL

# Defect 2: exact port matching
expect "2 only 18332 allowed: 8332 not confused"           b_only_18332_and_18444_allowed.txt "" "" "$PUBLIC" "$R8332" WARN
expect "2 only 18332 allowed: 18332 itself FAIL"           b_only_18332_and_18444_allowed.txt "" "" "$PUBLIC" "$R18332" FAIL
expect "2 only 18444 allowed: 8444 not credited"           b_only_18332_and_18444_allowed.txt "" "" "$PUBLIC" "$P2P" WARN
expect "2 comment mentioning 8332 is not a rule"           j_comment_mentions_rpc_port.txt "" "" "$LOOPBACK" "$R8332" PASS
expect "2 range 8000:9000 covers 8332"                     g_range_covers_rpc.txt "" "" "$PUBLIC" "$R8332" FAIL
expect "2 range 8000:9000 does not cover 9332"             g_range_covers_rpc.txt "" "" "$PUBLIC" "$R9332" WARN
expect "2 comma list 8332,8444/tcp covers 8332"            h_comma_list_covers_rpc.txt "" "" "$PUBLIC" "$R8332" FAIL
expect "2 udp-only 8332 does not cover tcp RPC"            l_udp_only_8332.txt "" "" "$PUBLIC" "$R8332" WARN

# Defect 3: default policy
expect "3 default allow, no 8332 line, public: FAIL"       c_default_allow_incoming.txt "" "" "$PUBLIC" "$R8332" FAIL
expect "3 default allow, unscoped v4+v6 DENY, public: WARN" m_default_allow_but_rpc_denied.txt "" "" "$PUBLIC" "$R8332" WARN
expect "H1 default allow + DENY on eth0 only: FAIL"        allow_eth0_deny.txt "" "" "$PUBLIC" "$R8332" FAIL
expect "H1 default allow + v6-only DENY: FAIL"             allow_v6_deny_only.txt "" "" "$PUBLIC" "$R8332" FAIL
expect "H1 default allow + v4-only DENY: FAIL"             allow_v4_deny_only.txt "" "" "$PUBLIC" "$R8332" FAIL

# Defect 4 and the new design: public + nothing in UFW allowing it is WARN, never PASS
expect "4 public + clean UFW: WARN not PASS"               e_clean_default_deny.txt "" "" "$PUBLIC" "$R8332" WARN
expect "4 public + clean UFW + docker: WARN"               e_clean_default_deny.txt "docker is installed" "" "$PUBLIC" "$R8332" WARN
expect "4 public + clean UFW + iptables doubt: WARN"       e_clean_default_deny.txt "" "iptables INPUT has non-ufw rules" "$PUBLIC" "$R8332" WARN
expect "4 public + explicit DENY: WARN (other layers)"     k_rpc_denied_explicitly.txt "" "" "$PUBLIC" "$R8332" WARN
expect "4 public + DENY on eth0 only (default deny): WARN" p_default_deny_scoped_deny_eth0.txt "" "" "$PUBLIC" "$R8332" WARN
expect "4 public + real ufw 0.36.2 output: WARN"           n_real_ufw_0_36_2_verbose.txt "" "" "$PUBLIC" "$R8332" WARN
expect "f public + RPC allowed from one IP: WARN"          f_rpc_allowed_from_one_ip.txt "" "" "$PUBLIC" "$R8332" WARN
expect "public + empty UFW text: WARN"                     empty_input.txt "" "" "$PUBLIC" "$R8332" WARN
expect "public + empty UFW text: 19332 WARN"               empty_input.txt "" "" "$PUBLIC" "$R19332" WARN
expect "public + 9332 + docker: WARN"                      e_clean_default_deny.txt "docker is installed" "" "$PUBLIC" "$R9332" WARN

# PASS only when loopback or not listening
expect "loopback only + clean UFW: PASS"                   e_clean_default_deny.txt "" "" "$LOOPBACK" "$R8332" PASS
expect "loopback only + docker present: PASS"              e_clean_default_deny.txt "docker is installed" "" "$LOOPBACK" "$R8332" PASS
expect "loopback only + 18332: PASS"                       e_clean_default_deny.txt "" "" "$LOOPBACK" "$R18332" PASS
expect "loopback only + 9332: PASS"                        e_clean_default_deny.txt "" "" "$LOOPBACK" "$R9332" PASS
expect "loopback only + 19332: PASS"                       e_clean_default_deny.txt "" "" "$LOOPBACK" "$R19332" PASS
expect "not listening + clean UFW: PASS"                   e_clean_default_deny.txt "" "" "$NONE" "$R8332" PASS
expect "not listening + default allow: PASS"               c_default_allow_incoming.txt "" "" "$NONE" "$R8332" PASS
# mixed per-port states
expect "mixed: 8332 loopback, 18332 public"                e_clean_default_deny.txt "" "" "8332=loopback 18332=public 9332=none 19332=none" "$R18332" WARN
# listeners unreadable
expect "listeners unknown + clean UFW: WARN not PASS"      e_clean_default_deny.txt "" "" "$UNKNOWN" "$R8332" WARN
expect "listeners unknown + allow anywhere: FAIL"          q_allow_anywhere_8332.txt "" "" "$UNKNOWN" "$R8332" FAIL
expect "no listener argument at all: WARN not PASS"        e_clean_default_deny.txt "" "" "" "$R8332" WARN

# P2P keeps its pre-PR behaviour (exact port match only)
expect "P2P real ufw output: PASS"                         n_real_ufw_0_36_2_verbose.txt "" "" "$PUBLIC" "$P2P" PASS

if [ "$FW_IMPL" != "old" ]; then
    # ---- M3: fail closed when the parser gives nothing ----------------------------------
    out="$( hash -r; PATH="$HERE/stubs_awkfail:$PATH"; ufw_rpc_verdicts "" "" "$LOOPBACK" < "$FX/e_clean_default_deny.txt" )"
    for p in 8332 18332 9332 19332; do
        line="$(printf '%s\n' "$out" | grep -F "RPC port $p " | head -1)"
        if [ "${line%%|*}" = "WARN" ]; then ok "M3 broken awk: $p WARN even with loopback"
        else bad "M3 broken awk: $p wanted WARN, got: ${line:-<no line>}"; fi
    done

    # ---- Listener detection (stub ss / netstat on PATH) ----------------------------------
    # Hermetic PATH. The scan PROBES the host for tools (ss, netstat, docker, iptables, ufw,
    # ...). A test PATH that includes /usr/bin or /bin lets the CI runner's real tools leak in:
    # on 6 Dec 2026 the Ubuntu runner's ss/netstat and docker turned two "tool absent" tests
    # red. So tests only ever see (a) a stub dir and (b) HERMETIC: wrapper scripts for an
    # ALLOWLIST of plain utilities, none of them a tool the scan probes.
    HERMETIC="$(mktemp -d "$HERE/.hermetic_bin.XXXXXX")"
    ALLOWED_TOOLS="awk basename bash cat chmod cut date df dirname env expr file find grep head id ls mkdir mktemp printf readlink rm sed sh sleep sort stat tail tee touch tr true false uname uniq wc whoami xargs"
    PROBED_TOOLS="apt-get docker firewall-cmd getenforce ip6tables iptables ldd lsof netstat nft pgrep ss strings sudo systemctl ufw dilithion-node"
    for t in $ALLOWED_TOOLS; do
        real="$(PATH=/usr/bin:/bin command -v "$t" 2>/dev/null)" || continue
        case "$real" in /*) ;; *) continue ;; esac   # skip shell builtins with no binary
        printf '#!/bin/bash\nexec "%s" "$@"\n' "$real" > "$HERMETIC/$t"; chmod +x "$HERMETIC/$t"
    done
    SAFEPATH="$HERE/stubs:$HERMETIC"
    # The scan also probes one absolute path, the Docker socket. A hermetic PATH cannot hide
    # it (the CI runner has /var/run/docker.sock; 6 Dec 2026 run 47601938275 failed "no
    # docker" on it), so every test, end-to-end runs included, points it at a missing path.
    export SECURITY_SCAN_DOCKER_SOCK="$HERMETIC/no-docker.sock"
    # Guard: every host path the scan probes must be overridable. The socket literal may
    # appear only as the override's default; a new bare probe of it fails here.
    socklits="$(grep -n '/var/run/docker.sock' "$SCAN" | grep -v 'SECURITY_SCAN_DOCKER_SOCK:-/var/run/docker.sock}')"
    [ -z "$socklits" ] && ok "hermetic guard: docker socket probed only through its override" \
        || bad "hermetic guard: bare docker socket probe in the scan: $socklits"
    # Guard: no probed tool may resolve to a real binary on any test PATH. On HERMETIC alone
    # it must not resolve at all; on SAFEPATH only to the stub dir.
    for t in $PROBED_TOOLS; do
        case " $ALLOWED_TOOLS " in *" $t "*) bad "hermetic guard: probed tool '$t' is in ALLOWED_TOOLS" ;; esac
        got="$( hash -r; PATH="$HERMETIC"; command -v "$t" 2>/dev/null )"
        [ -z "$got" ] && ok "hermetic guard: $t absent on HERMETIC" || bad "hermetic guard: $t visible on HERMETIC: $got"
        got="$( hash -r; PATH="$SAFEPATH"; command -v "$t" 2>/dev/null )"
        case "$got" in ""|"$HERE"/stubs/*) ok "hermetic guard: $t on SAFEPATH is stub or absent" ;;
                       *) bad "hermetic guard: $t on SAFEPATH resolves to a real binary: $got" ;; esac
    done
    # Static guard: no test line may put a system bin dir on PATH (the builder above reads
    # /usr/bin:/bin only to locate the allowlisted tools).
    leaks="$(grep -nE 'PATH="[^"]*(/usr/s?bin|[":]/bin|/usr/local)' "${BASH_SOURCE[0]}" | grep -v 'PATH=/usr/bin:/bin command -v' | grep -v 'leaks=')"
    [ -z "$leaks" ] && ok "hermetic guard: no test sets PATH to a system bin dir" || bad "hermetic guard: system bin dir on a test PATH: $leaks"
    clean_env() {
        export STUB_IPT_INPUT="$FW/input_clean.txt" STUB_IPT_NAT="$FW/nat_clean.txt" \
               STUB_IP6_INPUT="$FW/input_clean.txt" STUB_NFT="$FW/nft_compat.txt" \
               STUB_SS_OUT="$SSFX/loopback.txt" STUB_NETSTAT_OUT="$SSFX/loopback.txt"
        unset STUB_IPT_FAIL STUB_IP6_FAIL STUB_NFT_FAIL STUB_SS_FAIL STUB_NETSTAT_FAIL
    }
    states() { ( hash -r; clean_env; "$@"; PATH="$SAFEPATH"; rpc_listener_states ); }

    echo "-- rpc_listener_states (stub ss / netstat)"
    out="$( hash -r; clean_env; PATH="$SAFEPATH"; rpc_listener_states )"
    expect_has "ss loopback: 8332 loopback" "$out" "8332=loopback"
    expect_has "ss loopback: [::1]:18332 loopback" "$out" "18332=loopback"
    expect_has "ss loopback: 9332 not listening" "$out" "9332=none"
    out="$( hash -r; clean_env; export STUB_SS_OUT="$SSFX/public.txt"; PATH="$SAFEPATH"; rpc_listener_states )"
    expect_has "ss public: 0.0.0.0:8332 public" "$out" "8332=public"
    expect_has "ss public: [::]:18332 public" "$out" "18332=public"
    expect_has "ss public: *:9332 public" "$out" "9332=public"
    expect_has "ss public: 28332 is not 8332" "$out" "19332=none"
    out="$( hash -r; clean_env; export STUB_SS_OUT="$SSFX/both.txt"; PATH="$SAFEPATH"; rpc_listener_states )"
    expect_has "L5 both 127.0.0.1 and 0.0.0.0 on 8332: public" "$out" "8332=public"
    out="$( hash -r; clean_env; export STUB_SS_OUT="$SSFX/none.txt"; PATH="$SAFEPATH"; rpc_listener_states )"
    expect_has "nothing on RPC ports: none" "$out" "8332=none"
    out="$( hash -r; clean_env; export STUB_SS_FAIL=1 STUB_NETSTAT_OUT="$SSFX/netstat_mixed.txt"; PATH="$SAFEPATH"; rpc_listener_states )"
    expect_has "ss fails, netstat fallback: 0.0.0.0:8332 public" "$out" "8332=public"
    expect_has "netstat fallback: :::18332 public" "$out" "18332=public"
    expect_has "netstat fallback: ::1:9332 loopback" "$out" "9332=loopback"
    out="$( hash -r; clean_env; export STUB_SS_FAIL=1 STUB_NETSTAT_FAIL=1; PATH="$SAFEPATH"; rpc_listener_states )"
    expect_has "ss and netstat both fail: unknown" "$out" "8332=unknown"
    out="$( hash -r; PATH="$HERMETIC"; rpc_listener_states )"
    expect_has "no ss and no netstat installed: unknown" "$out" "8332=unknown"

    # ---- detect_* wiring: they only shape WARN text now ----------------------------------
    echo "-- detect_* wiring (stub commands)"
    out="$( hash -r; clean_env; PATH="$SAFEPATH"; detect_firewall_doubts )"
    [ -z "$out" ] && ok "clean stubs: no doubt" || bad "clean stubs: doubt '$out'"
    out="$( hash -r; clean_env; export STUB_IPT_INPUT="$FW/input_extra_accept.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "iptables extra ACCEPT rule -> doubt" "$out" "outside UFW"
    out="$( hash -r; clean_env; export STUB_IPT_INPUT="$FW/input_evade.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "L1 -j ufw- inside a comment does not hide the ACCEPT" "$out" "outside UFW"
    out="$( hash -r; clean_env; export STUB_IPT_INPUT="$FW/input_policy_accept.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "-P INPUT ACCEPT -> doubt" "$out" "policy"
    out="$( hash -r; clean_env; export STUB_IPT_FAIL=1; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "iptables unreadable -> doubt" "$out" "could not be read"
    out="$( hash -r; clean_env; export STUB_IPT_NAT="$FW/nat_dnat.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "nat DNAT rule -> doubt" "$out" "DNAT"
    out="$( hash -r; clean_env; export STUB_IP6_INPUT="$FW/input_extra_accept.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "ip6tables extra ACCEPT -> doubt" "$out" "ip6tables"
    out="$( hash -r; clean_env; export STUB_NFT="$FW/nft_native.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "native nft table -> doubt" "$out" "nftables"
    out="$( hash -r; PATH="$HERMETIC"; detect_firewall_doubts )"
    expect_has "iptables not installed -> doubt" "$out" "not installed"
    out="$( hash -r; PATH="$HERE/stubs_docker:$HERMETIC"; detect_docker_reason )"
    expect_has "docker on PATH -> reason" "$out" "Docker"
    out="$( hash -r; PATH="$HERMETIC"; detect_docker_reason )"
    [ -z "$out" ] && ok "no docker: no reason" || bad "no docker: '$out'"
    # The override must really be read: a socket at the override path, no docker binary.
    SOCKDIR="$(mktemp -d "$HERE/.sock.XXXXXX")"
    if python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$SOCKDIR/d.sock" 2>/dev/null; then
        out="$( hash -r; SECURITY_SCAN_DOCKER_SOCK="$SOCKDIR/d.sock"; PATH="$HERMETIC"; detect_docker_reason )"
        expect_has "docker socket at override path -> reason" "$out" "Docker"
    else
        echo "skip - docker socket at override path (no AF_UNIX python3 on this host)"
    fi
    rm -rf "$SOCKDIR"

    # ---- check_ufw_firewall end to end (current shell, so counters are real) --------------
    echo "-- check_ufw_firewall wiring and counters"
    CHECK_OUT="$(mktemp "$HERE/.check_out.XXXXXX")"; trap 'rm -f "$CHECK_OUT"; rm -rf "$HERMETIC"' EXIT
    CLEAN_UFW="$(cat "$FX/e_clean_default_deny.txt")"
    ALLOW_UFW="$(cat "$FX/q_allow_anywhere_8332.txt")"
    run_check() {   # $1 = ufw text; env for stubs already set by the caller; runs in THIS shell
        local saved="$PATH"
        hash -r; PATH="$SAFEPATH"
        check_ufw_firewall "$1" > "$CHECK_OUT" 2>&1
        PATH="$saved"; hash -r
        LAST_OUT="$(cat "$CHECK_OUT")"
    }
    reset_counters() { TOTAL_CHECKS=0; PASSED_CHECKS=0; FAILED_CHECKS=0; WARNING_CHECKS=0; CRITICAL_ISSUES=0; HIGH_ISSUES=0; MEDIUM_ISSUES=0; }

    # H1: counters must survive (reporter must not run in a pipeline subshell)
    clean_env; export STUB_SS_OUT="$SSFX/public.txt"; reset_counters
    run_check "$ALLOW_UFW"
    [ "$FAILED_CHECKS" -ge 1 ] && ok "H1 counters: FAILED_CHECKS rose ($FAILED_CHECKS) for open RPC" || bad "H1 counters: FAILED_CHECKS=$FAILED_CHECKS after an open RPC port"
    [ "$CRITICAL_ISSUES" -ge 1 ] && ok "H1 counters: CRITICAL_ISSUES rose ($CRITICAL_ISSUES)" || bad "H1 counters: CRITICAL_ISSUES=$CRITICAL_ISSUES after an open RPC port"
    expect_has "H1 output names the open port" "$LAST_OUT" "RPC port 8332"

    clean_env; export STUB_SS_OUT="$SSFX/public.txt"; reset_counters
    run_check "$CLEAN_UFW"
    [ "$WARNING_CHECKS" -ge 1 ] && ok "counters: WARNING_CHECKS rose ($WARNING_CHECKS)" || bad "counters: WARNING_CHECKS=$WARNING_CHECKS for public listener, clean UFW"
    expect_lacks "public listener + clean UFW never says secure" "$LAST_OUT" "secure)"
    expect_has "public listener + clean UFW names other layers" "$LAST_OUT" "cannot be proven"

    clean_env; export STUB_SS_OUT="$SSFX/loopback.txt"; reset_counters
    run_check "$CLEAN_UFW"
    expect_has "loopback listener + clean UFW: not exposed PASS" "$LAST_OUT" "RPC port 8332 (DIL mainnet RPC) not exposed"
    [ "$FAILED_CHECKS" -eq 0 ] && ok "loopback: no failures counted" || bad "loopback: FAILED_CHECKS=$FAILED_CHECKS"

    clean_env; export STUB_SS_OUT="$SSFX/both.txt"; reset_counters
    run_check "$CLEAN_UFW"
    expect_lacks "loopback AND 0.0.0.0 on 8332: not 'not exposed'" "$(printf '%s\n' "$LAST_OUT" | grep 'RPC port 8332 ')" "not exposed"

    clean_env; export STUB_SS_OUT="$SSFX/public.txt" STUB_IPT_NAT="$FW/nat_dnat.txt"; reset_counters
    run_check "$CLEAN_UFW"
    expect_lacks "public + nat DNAT: never says secure" "$LAST_OUT" "secure)"
    expect_has "public + nat DNAT: reason kept in WARN text" "$LAST_OUT" "DNAT"

    clean_env; export STUB_SS_FAIL=1 STUB_NETSTAT_FAIL=1; reset_counters
    run_check "$CLEAN_UFW"
    expect_has "listeners unreadable: UNKNOWN" "$LAST_OUT" "UNKNOWN"
    expect_lacks "listeners unreadable: never PASS" "$(printf '%s\n' "$LAST_OUT" | grep 'RPC port 8332 ')" "[PASS]"

    clean_env; export STUB_SS_OUT="$SSFX/public.txt"; reset_counters
    run_check "ERROR: You need to be root to run this script"
    expect_has "ufw unreadable: UNKNOWN" "$LAST_OUT" "could not be read"
    expect_lacks "ufw unreadable + public listener: not secure" "$LAST_OUT" "secure)"

    clean_env; export STUB_SS_OUT="$SSFX/public.txt"; reset_counters
    run_check "Status: inactive"
    [ "$FAILED_CHECKS" -ge 1 ] && ok "UFW inactive + public RPC: FAIL counted" || bad "UFW inactive + public RPC: FAILED_CHECKS=$FAILED_CHECKS"
    clean_env; export STUB_SS_OUT="$SSFX/loopback.txt"; reset_counters
    run_check "Status: inactive"
    expect_has "UFW inactive + loopback RPC: not exposed" "$LAST_OUT" "RPC port 8332 (DIL mainnet RPC) not exposed"
    [ "$FAILED_CHECKS" -eq 0 ] && ok "UFW inactive + loopback: no failure" || bad "UFW inactive + loopback: FAILED_CHECKS=$FAILED_CHECKS"

    # ---- Round 4: check_network_security end to end (stub pgrep, ss, netstat) -------------
    echo "-- check_network_security end to end"
    run_net() {   # runs in THIS shell so counters are real; output in LAST_OUT
        local saved="$PATH"
        hash -r; PATH="$SAFEPATH"
        check_network_security > "$CHECK_OUT" 2>&1
        PATH="$saved"; hash -r
        LAST_OUT="$(cat "$CHECK_OUT")"
    }
    rpc_line() { printf '%s\n' "$LAST_OUT" | grep -F "$1" | head -1; }
    net_case() {  # <name> <ss fixture> <netstat fixture or ""> <port-token>
        clean_env; export STUB_SS_OUT="$SSFX/$2"
        if [ -n "$3" ]; then export STUB_NETSTAT_OUT="$SSFX/$3"; else export STUB_NETSTAT_FAIL=1; fi
        reset_counters; run_net
    }

    net_case "r4a" r4_8332_public_18332_loopback.txt "" ""
    line="$(rpc_line 'RPC port 8332 ')"
    expect_lacks "R4 8332 public + 18332 loopback: 8332 is never PASS" "$line" "[PASS]"
    # No UFW and no firewalld on this host: a public listener is WARN, the same verdict R5 gives
    # 9332 (firewall unknown, not proven either way). Until 6 Dec 2026 these lines pinned an old
    # listener-only 8332 check that ran beside the per-port verdict and said CRITICAL; it was
    # removed so each RPC port gets one verdict (round 7).
    expect_has   "R4 8332 public + 18332 loopback, no UFW: 8332 WARN" "$line" "[WARN]"
    expect_has   "R4 8332 public + 18332 loopback, no UFW: names the public listener" "$line" "listening on a public address"
    [ "$CRITICAL_ISSUES" -eq 0 ] && ok "R4 8332 public, no UFW: WARN not CRITICAL (as 9332 in R5)" || bad "R4 8332 public, no UFW: CRITICAL_ISSUES=$CRITICAL_ISSUES"

    net_case "r4b" r4_8332_none_18332_public.txt "" ""
    line="$(rpc_line 'RPC port 8332 ')"
    expect_has   "R4 8332 none + 18332 public: 8332 reported not listening" "$line" "not listening"
    expect_lacks "R4 8332 none + 18332 public: no false exposed claim" "$line" "exposed to network"
    [ "$CRITICAL_ISSUES" -eq 0 ] && ok "R4 8332 none + 18332 public: no false CRITICAL" || bad "R4 8332 none + 18332 public: CRITICAL_ISSUES=$CRITICAL_ISSUES"

    net_case "r4b2" r4_8332_loopback_18332_public_18444.txt "" ""
    line="$(rpc_line 'RPC port 8332 ')"
    expect_has   "R4 8332 loopback + 18332 public: 8332 PASS" "$line" "[PASS]"
    [ "$CRITICAL_ISSUES" -eq 0 ] && ok "R4 8332 loopback + 18332 public: no false CRITICAL" || bad "R4 8332 loopback + 18332 public: CRITICAL_ISSUES=$CRITICAL_ISSUES"
    line="$(rpc_line 'P2P port 8444 ')"
    expect_has   "R4 only 18444 listening: 8444 reported not listening" "$line" "not listening"
    expect_has   "R5 18444 public listening: PASS" "$(rpc_line 'P2P port 18444 ')" "[PASS]"

    net_case "r4c" r4_clean_node.txt "" ""
    expect_has   "R4 clean node: 8332 localhost PASS" "$(rpc_line 'RPC port 8332 ')" "[PASS]"
    expect_has   "R4 clean node: 8444 listening PASS" "$(rpc_line 'P2P port 8444 ')" "[PASS]"
    [ "$FAILED_CHECKS" -eq 0 ] && ok "R4 clean node: no failures" || bad "R4 clean node: FAILED_CHECKS=$FAILED_CHECKS"

    # 9332 vs 19332 through the UFW path, both listener orders
    for f in r4_9332_public_19332_loopback.txt r4_9332_public_19332_loopback_reversed.txt; do
        clean_env; export STUB_SS_OUT="$SSFX/$f"; reset_counters
        run_check "$CLEAN_UFW"
        expect_lacks "R4 $f: 9332 never PASS" "$(printf '%s\n' "$LAST_OUT" | grep -F 'RPC port 9332 ')" "[PASS]"
        expect_has   "R4 $f: 19332 loopback PASS" "$(printf '%s\n' "$LAST_OUT" | grep -F 'RPC port 19332 ')" "[PASS]"
    done

    # ss exits 0 with no output must not read as "nothing listens"
    net_case "r4d" empty.txt "" ""
    expect_lacks "R4 ss empty, netstat unreadable: 8332 never PASS" "$(rpc_line 'RPC port 8332 ')" "[PASS]"
    expect_has   "R4 ss empty, netstat unreadable: UNKNOWN" "$(rpc_line 'RPC port 8332 ')" "UNKNOWN"
    net_case "r4e" empty.txt r4_8332_public_18332_loopback.txt
    expect_has   "R4 ss empty falls through to netstat (public 8332)" "$(rpc_line 'RPC port 8332 ')" "listening on a public address"
    out="$( hash -r; clean_env; export STUB_SS_OUT="$SSFX/empty.txt" STUB_NETSTAT_FAIL=1; PATH="$SAFEPATH"; rpc_listener_states )"
    expect_has   "R4 ss empty + netstat unreadable: states unknown" "$out" "8332=unknown"

    # ---- Round 5 -------------------------------------------------------------------------
    echo "-- round 5: every host gets the four-port listener check; address parsing; P2P/Prometheus"
    net_env() { clean_env; export STUB_SS_OUT="$SSFX/$1"; unset STUB_PGREP_FAIL; }
    # no firewall at all, node process not matched by pgrep (e.g. a dilv-node host), 9332 on 0.0.0.0
    net_env r5_9332_public.txt; export STUB_PGREP_FAIL=1; reset_counters; run_net
    expect_has   "R5 no firewall + 9332 on 0.0.0.0: WARN line for 9332" "$(rpc_line 'RPC port 9332 ')" "[WARN]"
    expect_has   "R5 no firewall + 9332 public: names the exposure" "$(rpc_line 'RPC port 9332 ')" "public"
    expect_has   "R5 no firewall: 8332 loopback PASS (not gated on pgrep)" "$(rpc_line 'RPC port 8332 ')" "[PASS]"
    expect_has   "R5 no firewall: 18332 checked (not listening PASS)" "$(rpc_line 'RPC port 18332 ')" "[PASS]"
    [ "$FAILED_CHECKS" -eq 0 ] && ok "R5 no firewall + public 9332: WARN not FAIL" || bad "R5 no firewall + public 9332: FAILED_CHECKS=$FAILED_CHECKS"
    # firewalld host
    net_env r5_9332_public.txt; export STUB_PGREP_FAIL=1; reset_counters
    ( hash -r; PATH="$HERE/stubs_firewalld:$SAFEPATH"; check_network_security > "$CHECK_OUT" 2>&1 ); LAST_OUT="$(cat "$CHECK_OUT")"
    expect_has   "R5 firewalld host: firewalld seen" "$LAST_OUT" "firewalld is active"
    expect_has   "R5 firewalld host + 9332 on 0.0.0.0: WARN" "$(rpc_line 'RPC port 9332 ')" "[WARN]"
    expect_has   "R5 firewalld host: 19332 checked" "$(rpc_line 'RPC port 19332 ')" "[PASS]"
    # listeners unreadable on a host without UFW
    net_env r5_9332_public.txt; export STUB_PGREP_FAIL=1 STUB_SS_FAIL=1 STUB_NETSTAT_FAIL=1; reset_counters; run_net
    expect_has   "R5 no firewall, listeners unreadable: 9332 UNKNOWN" "$(rpc_line 'RPC port 9332 ')" "UNKNOWN"
    # address forms
    out="$( hash -r; clean_env; export STUB_SS_OUT="$SSFX/r5_brackets_zones.txt"; PATH="$SAFEPATH"; rpc_listener_states )"
    expect_has   "R5 [::1]%lo is loopback" "$out" "8332=loopback"
    expect_has   "R5 [::ffff:127.0.0.1] is loopback" "$out" "18332=loopback"
    expect_has   "R5 127.0.0.1%lo is loopback" "$out" "9332=loopback"
    expect_has   "R5 [fe80::1]%eth0 is public" "$out" "19332=public"
    # P2P wording
    net_env r5_p2p_loopback_testnet_public.txt; reset_counters; run_net
    expect_has   "R5 8444 loopback only: WARN, says loopback" "$(rpc_line 'P2P port 8444 ')" "loopback"
    expect_lacks "R5 8444 loopback only: not a PASS" "$(rpc_line 'P2P port 8444 ')" "[PASS]"
    expect_has   "R5 18444 public: PASS" "$(rpc_line 'P2P port 18444 ')" "[PASS]"
    net_env r4_clean_node.txt; reset_counters; run_net
    expect_lacks "R5 18444 not listening: no warning" "$LAST_OUT" "P2P port 18444"
    # Prometheus
    net_env r5_prom_loopback.txt; reset_counters
    out="$( hash -r; PATH="$SAFEPATH"; check_monitoring_security 2>&1 )"
    expect_has   "R5 Prometheus loopback: PASS" "$(printf '%s\n' "$out" | grep Prometheus)" "localhost only"
    net_env r5_prom_loopback.txt; export STUB_SS_FAIL=1 STUB_NETSTAT_FAIL=1
    out="$( hash -r; PATH="$SAFEPATH"; check_monitoring_security 2>&1 )"
    expect_has   "R5 Prometheus unknown state: WARN UNKNOWN" "$(printf '%s\n' "$out" | grep Prometheus)" "UNKNOWN"

    # ---- Round 6: the real script under `set -e`, exit code and summary counters -----------
    echo "-- round 6: bash \$SCAN end to end (exit code and summary)"
    E2E_HOME="$(mktemp -d "$HERE/.e2e_home.XXXXXX")"
    trap 'rm -f "$CHECK_OUT"; rm -rf "$E2E_HOME" "$HERMETIC"' EXIT
    scan_e2e() {  # <ss fixture> <ufw fixture>; sets E2E_RC, E2E_OUT, E2E_CRIT
        ( clean_env; export STUB_SS_OUT="$SSFX/$1" STUB_UFW_OUT="$FX/$2" STUB_PGREP_FAIL=1 \
              HOME="$E2E_HOME" DILITHION_BINARY_PATH="$HERE/stubs_bin/dilithion-node"
          hash -r; PATH="$HERE/stubs_ufw:$SAFEPATH"
          env -u SECURITY_SCAN_LIB_ONLY bash "$SCAN" --quick > "$CHECK_OUT" 2>&1 ); E2E_RC=$?
        E2E_OUT="$(sed 's/\x1b\[[0-9;]*m//g' "$CHECK_OUT")"
        E2E_CRIT="$(printf '%s\n' "$E2E_OUT" | sed -n 's/^  Critical: *//p')"
    }
    scan_e2e r4_clean_node.txt e_clean_default_deny.txt
    [ "$E2E_RC" -eq 0 ] && ok "R6c everything loopback: exit 0" || bad "R6c everything loopback: exit $E2E_RC, critical=$E2E_CRIT: $(printf '%s\n' "$E2E_OUT" | grep -F '[FAIL]')"
    [ "$E2E_CRIT" = "0" ] && ok "R6c summary: 0 critical" || bad "R6c summary: critical='$E2E_CRIT'"
    scan_e2e r4_8332_public_18332_loopback.txt c_default_allow_incoming.txt
    [ "$E2E_RC" -ne 0 ] && ok "R6a default allow + public 8332: non-zero exit ($E2E_RC)" || bad "R6a default allow + public 8332: exit $E2E_RC (expected non-zero)"
    [ "${E2E_CRIT:-0}" -ge 1 ] && ok "R6a default allow + public 8332: CRITICAL counted ($E2E_CRIT)" || bad "R6a default allow + public 8332: critical='$E2E_CRIT'"
    expect_has "R6a summary says FAIL" "$E2E_OUT" "Overall Assessment: FAIL"
    scan_e2e r4_8332_public_18332_loopback.txt q_allow_anywhere_8332.txt
    [ "$E2E_RC" -ne 0 ] && ok "R6b ALLOW Anywhere + public 8332: non-zero exit ($E2E_RC)" || bad "R6b ALLOW Anywhere + public 8332: exit $E2E_RC"
    [ "${E2E_CRIT:-0}" -ge 1 ] && ok "R6b CRITICAL counted ($E2E_CRIT)" || bad "R6b critical='$E2E_CRIT'"
    # not listening: PASS text says forwarding was not inspected
    scan_e2e r4_clean_node.txt e_clean_default_deny.txt
    expect_has "R6 'not listening' PASS notes Docker/iptables forwarding not inspected" "$(printf '%s\n' "$E2E_OUT" | grep -F 'RPC port 9332 ')" "Docker/iptables forwarding not inspected"

    # ---- Round 7: whole script with the node RUNNING (the seed case) -----------------------
    # Round 6 stubs pgrep to fail, so the "node is running" branch of check_network_security
    # never ran under test. On every seed it does run, and an old firewall-blind 8332 check
    # there turned a firewall-blocked public listener into CRITICAL / exit 1 (seed scan
    # 6 Dec 2026). Rule under test: anything that drives the exit code is tested through the
    # whole script, and each RPC port gets exactly ONE verdict line.
    echo "-- round 7: bash \$SCAN end to end, node running (exit code, one verdict per port)"
    scan_e2e_running() {  # <ss fixture> <ufw fixture> [firewall stub dir, "" = none]; pgrep succeeds
        local fwdir="${3-$HERE/stubs_ufw}"
        ( clean_env; export STUB_SS_OUT="$SSFX/$1" STUB_UFW_OUT="$FX/$2" \
              HOME="$E2E_HOME" DILITHION_BINARY_PATH="$HERE/stubs_bin/dilithion-node"
          unset STUB_PGREP_FAIL
          hash -r; PATH="${fwdir:+$fwdir:}$SAFEPATH"
          env -u SECURITY_SCAN_LIB_ONLY bash "$SCAN" --quick > "$CHECK_OUT" 2>&1 ); E2E_RC=$?
        E2E_OUT="$(sed 's/\x1b\[[0-9;]*m//g' "$CHECK_OUT")"
        E2E_CRIT="$(printf '%s\n' "$E2E_OUT" | sed -n 's/^  Critical: *//p')"
    }
    # verdict lines for one RPC port: PASS/WARN/FAIL lines naming "RPC port <p> " or "RPC port <p> ("
    rpc_verdicts_for() {
        printf '%s\n' "$E2E_OUT" | grep -E '\[(PASS|WARN|FAIL)\]' | grep -E "RPC port $1( |\()"
    }
    one_verdict_each() {  # <case name>
        local p n
        for p in 8332 18332 9332 19332; do
            n="$(rpc_verdicts_for "$p" | grep -c .)"
            [ "$n" -eq 1 ] && ok "$1: one verdict for RPC port $p" \
                || bad "$1: $n verdicts for RPC port $p: $(rpc_verdicts_for "$p" | tr '\n' '|')"
        done
    }
    # R7a: public listeners on 8332 and 9332, UFW DENY IN Anywhere for both, default deny
    scan_e2e_running r7_8332_9332_public_node.txt r_rpc_8332_9332_denied.txt
    [ "$E2E_RC" -eq 0 ] && ok "R7a public 8332+9332, UFW denies both: exit 0" \
        || bad "R7a public 8332+9332, UFW denies both: exit $E2E_RC, critical=$E2E_CRIT: $(printf '%s\n' "$E2E_OUT" | grep -F '[FAIL]' | tr '\n' '|')"
    [ "$E2E_CRIT" = "0" ] && ok "R7a summary: 0 critical" || bad "R7a summary: critical='$E2E_CRIT'"
    expect_lacks "R7a no 'exposed to network' FAIL" "$E2E_OUT" "exposed to network (INSECURE!)"
    expect_has   "R7a 8332 verdict is WARN" "$(rpc_verdicts_for 8332)" "[WARN]"
    expect_has   "R7a 9332 verdict is WARN" "$(rpc_verdicts_for 9332)" "[WARN]"
    one_verdict_each "R7a"
    # R7b: the live seed shape: RPC allowed only from listed addresses, default deny
    scan_e2e_running r7_8332_9332_public_node.txt s_seed_allowlist_8332_9332.txt
    [ "$E2E_RC" -eq 0 ] && ok "R7b seed allowlist, public 8332+9332: exit 0" \
        || bad "R7b seed allowlist: exit $E2E_RC, critical=$E2E_CRIT: $(printf '%s\n' "$E2E_OUT" | grep -F '[FAIL]' | tr '\n' '|')"
    expect_has   "R7b 8332 verdict is WARN" "$(rpc_verdicts_for 8332)" "[WARN]"
    expect_has   "R7b 9332 verdict is WARN" "$(rpc_verdicts_for 9332)" "[WARN]"
    one_verdict_each "R7b"
    # R7c: the opposite: ALLOW IN Anywhere on both, public listeners: must stay CRITICAL, exit 1
    scan_e2e_running r7_8332_9332_public_node.txt t_allow_anywhere_8332_9332.txt
    [ "$E2E_RC" -eq 1 ] && ok "R7c ALLOW Anywhere, public 8332+9332: exit 1" \
        || bad "R7c ALLOW Anywhere, public 8332+9332: exit $E2E_RC (expected 1)"
    [ "${E2E_CRIT:-0}" -ge 2 ] && ok "R7c CRITICAL counted for both ports ($E2E_CRIT)" || bad "R7c critical='$E2E_CRIT' (expected >= 2)"
    expect_has   "R7c 8332 verdict is FAIL" "$(rpc_verdicts_for 8332)" "[FAIL]"
    expect_has   "R7c 9332 verdict is FAIL" "$(rpc_verdicts_for 9332)" "[FAIL]"
    expect_has   "R7c summary says FAIL" "$E2E_OUT" "Overall Assessment: FAIL"
    one_verdict_each "R7c"
    # R7d: node running, every RPC port on loopback: exit 0, one verdict each
    scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ "$E2E_RC" -eq 0 ] && ok "R7d node running, all loopback: exit 0" || bad "R7d all loopback: exit $E2E_RC"
    one_verdict_each "R7d"
    # R7e: node running, UFW inactive, public 8332+9332: CRITICAL, exit 1, one verdict each
    scan_e2e_running r7_8332_9332_public_node.txt u_inactive.txt
    [ "$E2E_RC" -eq 1 ] && ok "R7e UFW inactive, public 8332+9332: exit 1" || bad "R7e UFW inactive: exit $E2E_RC (expected 1)"
    one_verdict_each "R7e"
    # R7f/g/h (review LOW): the other firewall paths, node running, public 8332+9332
    scan_e2e_running r7_8332_9332_public_node.txt e_clean_default_deny.txt ""
    expect_has "R7f no firewall tool: 8332 WARN" "$(rpc_verdicts_for 8332)" "[WARN]"
    [ "$E2E_RC" -eq 0 ] && ok "R7f no firewall tool: exit 0 (WARN)" || bad "R7f no firewall tool: exit $E2E_RC"
    one_verdict_each "R7f"
    scan_e2e_running r7_8332_9332_public_node.txt empty_input.txt
    expect_lacks "R7g UFW unreadable: 8332 never PASS" "$(rpc_verdicts_for 8332)" "[PASS]"
    one_verdict_each "R7g"
    scan_e2e_running r7_8332_9332_public_node.txt e_clean_default_deny.txt "$HERE/stubs_firewalld"
    expect_has "R7h firewalld: 9332 WARN" "$(rpc_verdicts_for 9332)" "[WARN]"
    one_verdict_each "R7h"

    # ---- Round 8: the config check must only judge settings the node reads -----------------
    # The node never reads rpcbind or rpcallowip (grep src/ finds neither). RPC binds 127.0.0.1
    # unless the node runs with --public-api (src/rpc/server.cpp:510-516). A CRITICAL for a
    # setting the binary ignores is a false verdict that drives exit 1. Real exposure is judged
    # by the firewall section (listener + firewall), once per RPC port.
    echo "-- round 8: config check (rpcbind/rpcallowip ignored by the node; --public-api)"
    write_conf() {  # <extra conf lines...>; conf lives under the test HOME inside the worktree
        mkdir -p "$E2E_HOME/.dilithion"
        { echo "rpcuser=scanuser"; echo "rpcpassword=0123456789abcdefghij"; for l in "$@"; do echo "$l"; done
        } > "$E2E_HOME/.dilithion/dilithion.conf"
        chmod 600 "$E2E_HOME/.dilithion/dilithion.conf"
    }
    clear_conf() { rm -f "$E2E_HOME/.dilithion/dilithion.conf"; rmdir "$E2E_HOME/.dilithion" 2>/dev/null; }
    cfg_verdicts() {  # PASS/WARN/FAIL lines about the rpcbind/rpcallowip subject
        printf '%s\n' "$E2E_OUT" | grep -E '\[(PASS|WARN|FAIL)\]' | grep -E 'rpcbind|rpcallowip|RPC configuration'
    }
    api_verdicts() {  # PASS/WARN/FAIL lines about the --public-api flag
        printf '%s\n' "$E2E_OUT" | grep -E '\[(PASS|WARN|FAIL)\]' | grep -F 'RPC is offered on all interfaces'
    }
    # R8a: ignored settings, plain node (no --public-api), all loopback: WARN, exit 0
    write_conf "rpcbind=0.0.0.0" "rpcallowip=0.0.0.0/0"
    scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ "$E2E_RC" -eq 0 ] && ok "R8a rpcbind/rpcallowip in conf, no --public-api: exit 0" \
        || bad "R8a exit $E2E_RC (expected 0), critical=$E2E_CRIT: $(printf '%s\n' "$E2E_OUT" | grep -F '[FAIL]' | tr '\n' '|')"
    [ "$E2E_CRIT" = "0" ] && ok "R8a summary: 0 critical" || bad "R8a summary: critical='$E2E_CRIT'"
    expect_has   "R8a config verdict is WARN" "$(cfg_verdicts)" "[WARN]"
    expect_has   "R8a config verdict says ignored by this node" "$(cfg_verdicts)" "ignored by this node"
    expect_has   "R8a config verdict cites server.cpp" "$(cfg_verdicts)" "src/rpc/server.cpp"
    [ "$(cfg_verdicts | grep -c .)" -eq 1 ] && ok "R8a one verdict for the config subject" \
        || bad "R8a $(cfg_verdicts | grep -c .) config verdicts: $(cfg_verdicts | tr '\n' '|')"
    [ "$(api_verdicts | grep -c .)" -eq 0 ] && ok "R8a no --public-api verdict (flag absent)" || bad "R8a unexpected --public-api verdict: $(api_verdicts)"
    one_verdict_each "R8a"
    # R8b: same conf, node started with --public-api, public listeners, UFW ALLOW Anywhere: still CRITICAL
    STUB_PGREP_CMDLINE="/usr/local/bin/dilithion-node --public-api --relay-only" \
        scan_e2e_running r7_8332_9332_public_node.txt t_allow_anywhere_8332_9332.txt
    [ "$E2E_RC" -eq 1 ] && ok "R8b --public-api + public + ALLOW Anywhere: exit 1" || bad "R8b exit $E2E_RC (expected 1)"
    [ "${E2E_CRIT:-0}" -ge 2 ] && ok "R8b CRITICAL counted for both ports ($E2E_CRIT)" || bad "R8b critical='$E2E_CRIT' (expected >= 2)"
    expect_has   "R8b 8332 verdict is FAIL" "$(rpc_verdicts_for 8332)" "[FAIL]"
    expect_lacks "R8b config subject itself is not a FAIL" "$(cfg_verdicts)" "[FAIL]"
    [ "$(api_verdicts | grep -c .)" -eq 1 ] && ok "R8b exactly one --public-api verdict" || bad "R8b $(api_verdicts | grep -c .) --public-api verdicts"
    expect_has   "R8b --public-api verdict is WARN (the firewall section holds the CRITICAL)" "$(api_verdicts)" "[WARN]"
    one_verdict_each "R8b"
    # R8c: --public-api, RPC on loopback / firewalled, clean conf: no PASS claiming RPC is private
    write_conf
    STUB_PGREP_CMDLINE="/usr/local/bin/dilithion-node --public-api" \
        scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ "$E2E_RC" -eq 0 ] && ok "R8c --public-api, loopback listeners: exit 0" || bad "R8c exit $E2E_RC"
    expect_lacks "R8c no PASS that claims the RPC config is secure" "$(printf '%s\n' "$E2E_OUT" | grep -F '[PASS]')" "RPC configuration appears secure"
    [ "$(api_verdicts | grep -c .)" -eq 1 ] && ok "R8c exactly one --public-api verdict" || bad "R8c $(api_verdicts | grep -c .) --public-api verdicts"
    expect_has   "R8c --public-api verdict is WARN" "$(api_verdicts)" "[WARN]"
    expect_has   "R8c --public-api verdict defers to the firewall verdict" "$(api_verdicts)" "firewall"
    one_verdict_each "R8c"
    # R8d: clean conf, plain node: PASS stays, one config verdict, no --public-api verdict
    STUB_PGREP_CMDLINE="/usr/local/bin/dilithion-node --mine" \
        scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    expect_has   "R8d clean conf, plain node: config PASS" "$(cfg_verdicts)" "[PASS]"
    [ "$(cfg_verdicts | grep -c .)" -eq 1 ] && ok "R8d one verdict for the config subject" || bad "R8d $(cfg_verdicts | grep -c .) config verdicts"
    [ "$(api_verdicts | grep -c .)" -eq 0 ] && ok "R8d no --public-api verdict" || bad "R8d unexpected --public-api verdict"
    # R8e: only rpcallowip set (the other half of the old grep)
    write_conf "rpcallowip=192.168.1.0/24"
    scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ "$E2E_RC" -eq 0 ] && ok "R8e rpcallowip only: exit 0" || bad "R8e exit $E2E_RC"
    expect_has   "R8e rpcallowip only: WARN ignored" "$(cfg_verdicts)" "ignored by this node"
    clear_conf

    # ---- Round 8 fold (review of PR 235): detection must fail closed; DilV; conf parsing ----
    echo "-- round 8 fold: tri-state --public-api detection, dilv-node, conf parsing"
    unk_verdicts() { printf '%s\n' "$E2E_OUT" | grep -E '\[(PASS|WARN|FAIL)\]' | grep -F 'could not read the node command line'; }
    secure_pass() { printf '%s\n' "$E2E_OUT" | grep -F '[PASS]' | grep -F 'RPC configuration appears secure'; }
    write_conf
    # F1: node process exists, `pgrep -xa` prints an empty command line, no /proc cmdline: UNKNOWN
    STUB_PGREP_CMDLINE="" scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ "$(unk_verdicts | grep -c .)" -eq 1 ] && ok "F1 empty command line: exactly one UNKNOWN WARN" || bad "F1 $(unk_verdicts | grep -c .) UNKNOWN verdicts"
    expect_has   "F1 UNKNOWN WARN says RPC not proven private" "$(unk_verdicts)" "RPC not proven private"
    [ -z "$(secure_pass)" ] && ok "F1 no 'RPC configuration appears secure' PASS" || bad "F1 secure PASS printed: $(secure_pass)"
    [ "$E2E_RC" -eq 0 ] && ok "F1 exit 0 (WARN only)" || bad "F1 exit $E2E_RC"
    one_verdict_each "F1"
    # F2: pgrep -a fails outright (old procps / busybox)
    STUB_PGREP_A_FAIL=1 scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ "$(unk_verdicts | grep -c .)" -eq 1 ] && ok "F2 pgrep -a failing: exactly one UNKNOWN WARN" || bad "F2 $(unk_verdicts | grep -c .) UNKNOWN verdicts"
    [ -z "$(secure_pass)" ] && ok "F2 no secure PASS" || bad "F2 secure PASS printed"
    # F3: no node process found while the config check runs: no secure PASS
    scan_e2e r4_clean_node.txt e_clean_default_deny.txt
    [ -z "$(secure_pass)" ] && ok "F3 node not running: no secure PASS" || bad "F3 secure PASS printed with no node found"
    [ "$(unk_verdicts | grep -c .)" -eq 1 ] && ok "F3 node not running: exactly one UNKNOWN WARN" || bad "F3 $(unk_verdicts | grep -c .) UNKNOWN verdicts"
    # F3b: unknown plus ignored settings: still exactly one config verdict, still no PASS
    write_conf "rpcbind=0.0.0.0"
    STUB_PGREP_CMDLINE="" scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ "$(cfg_verdicts | grep -c .)" -eq 1 ] && ok "F3b unknown + rpcbind: one config verdict" || bad "F3b $(cfg_verdicts | grep -c .) config verdicts"
    [ -z "$(secure_pass)" ] && ok "F3b no secure PASS" || bad "F3b secure PASS printed"
    # F4: DilV node with --public-api: one WARN naming dilv-node
    write_conf
    STUB_PGREP_DILV_CMDLINE="/usr/local/bin/dilv-node --relay-only --public-api" \
        scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ "$(api_verdicts | grep -c .)" -eq 1 ] && ok "F4 dilv-node --public-api: exactly one verdict" || bad "F4 $(api_verdicts | grep -c .) --public-api verdicts"
    expect_has   "F4 verdict is WARN" "$(api_verdicts)" "[WARN]"
    expect_has   "F4 verdict names dilv-node" "$(api_verdicts)" "dilv-node"
    expect_lacks "F4 verdict does not blame dilithion-node" "$(api_verdicts)" "dilithion-node"
    [ -z "$(secure_pass)" ] && ok "F4 no secure PASS" || bad "F4 secure PASS printed"
    one_verdict_each "F4"
    # F5: plain dilithion-node plus a plain dilv-node: definite no, PASS, and it names only the DIL conf
    STUB_PGREP_DILV_CMDLINE="/usr/local/bin/dilv-node --relay-only" \
        scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ -n "$(secure_pass)" ] && ok "F5 both nodes readable, no flag: PASS" || bad "F5 no secure PASS"
    expect_has   "F5 PASS says DilV conf is not checked" "$(secure_pass)" "DilV conf not checked"
    [ "$(api_verdicts | grep -c .)" -eq 0 ] && ok "F5 no --public-api verdict" || bad "F5 unexpected verdict"
    # F6: WARN says REST is public too
    STUB_PGREP_CMDLINE="/usr/local/bin/dilithion-node --public-api" \
        scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    expect_has   "F6 --public-api WARN mentions REST" "$(api_verdicts)" "REST"
    expect_has   "F6 --public-api WARN names dilithion-node" "$(api_verdicts)" "dilithion-node"
    # F7: commented lines are not settings; `rpcbind = ::` (spaces, other address) is
    write_conf "#rpcbind=0.0.0.0" "  # rpcallowip=10.0.0.0/8"
    scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    [ -n "$(secure_pass)" ] && ok "F7 commented rpcbind/rpcallowip: PASS" || bad "F7 commented lines treated as settings: $(cfg_verdicts)"
    write_conf "rpcbind = ::"
    scan_e2e_running r4_clean_node.txt e_clean_default_deny.txt
    expect_has   "F7 'rpcbind = ::' (any address): WARN ignored" "$(cfg_verdicts)" "ignored by this node"
    clear_conf

    # ---- M1/L4: how the script is run -------------------------------------------------
    echo "-- invocation modes"
    out="$( cat "$SCAN" | env -u SECURITY_SCAN_LIB_ONLY bash -s -- --help 2>&1 )"
    expect_has "M1 cat script | bash -s -- --help prints usage" "$out" "Usage"
    out="$( env -u SECURITY_SCAN_LIB_ONLY bash -c "$(cat "$SCAN")" _ --help 2>&1 )"
    expect_has "M1 bash -c \"\$(cat script)\" --help prints usage" "$out" "Usage"
    out="$( SECURITY_SCAN_LIB_ONLY=1 bash "$SCAN" --help 2>&1 )"
    expect_has "L4 SECURITY_SCAN_LIB_ONLY ignored when the script is run directly" "$out" "Usage"
    out="$( cat "$SCAN" | SECURITY_SCAN_LIB_ONLY=1 bash -s -- --help 2>&1 )"
    expect_has "L4 SECURITY_SCAN_LIB_ONLY ignored when the script is piped" "$out" "Usage"
fi

echo "== $PASSES passed, $FAILS failed =="
[ "$FAILS" -eq 0 ]
