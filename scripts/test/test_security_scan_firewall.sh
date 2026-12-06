#!/bin/bash
# Tests for the UFW firewall decision in scripts/security-scan-2025-11-07.sh.
# Pure text tests: fixtures are `ufw status verbose` output, no firewall or node needed.
#
#   bash scripts/test/test_security_scan_firewall.sh          # test the real script
#   FW_IMPL=old bash scripts/test/test_security_scan_firewall.sh
#       # run the same cases against an emulation of the OLD three-grep logic
#       # (shows the defects: expected to FAIL)
#
# Exit 0 only if every case passes.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCAN="$HERE/../security-scan-2025-11-07.sh"
FX="$HERE/fixtures/ufw"
FW_IMPL="${FW_IMPL:-new}"

# Emulates the pre-fix logic (lines 196-208 of the old script) on fixture text.
# Prints the same "LEVEL|SEVERITY|message" format as the new function, for port 8332 only.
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

if [ "$FW_IMPL" = "old" ]; then
    verdicts() { old_logic < "$FX/$1"; }
else
    # shellcheck source=/dev/null
    # the pre-fix script runs main when sourced only if it lacks a guard; it has one (BASH_SOURCE), so this is safe
    # SECURITY_SCAN_LIB_ONLY=1 makes the script define its functions without running main
    SECURITY_SCAN_LIB_ONLY=1 source "$SCAN"; set +e
    if ! declare -F ufw_rpc_verdicts > /dev/null; then
        echo "ufw_rpc_verdicts is not defined in $SCAN"
        verdicts() { echo "MISSING||ufw_rpc_verdicts not defined"; }
    else
        # $1 fixture, $2 docker reason, $3 iptables reason
        verdicts() { ufw_rpc_verdicts "$2" "$3" < "$FX/$1"; }
    fi
fi

PASSES=0
FAILS=0

# expect <name> <fixture> <docker reason> <iptables reason> <port-token> <LEVEL>
#   asserts the verdict line mentioning "<port-token>" has LEVEL.
#   port-token is "port 8332 " style text, matched as a fixed string.
expect() {
    local name="$1" fixture="$2" docker="$3" ipt="$4" token="$5" level="$6"
    local out line
    out="$(verdicts "$fixture" "$docker" "$ipt")"
    line="$(printf '%s\n' "$out" | grep -F -- "$token" | head -1)"
    if [ "${line%%|*}" = "$level" ]; then
        echo "ok   - $name  [$level]"
        PASSES=$((PASSES + 1))
    else
        echo "FAIL - $name: wanted $level for '$token', got: ${line:-<no line>}"
        FAILS=$((FAILS + 1))
    fi
}

R8332="RPC port 8332 "
R18332="RPC port 18332 "
R9332="RPC port 9332 "
R19332="RPC port 19332 "
P2P="P2P port 8444 "

echo "== implementation under test: $FW_IMPL =="

# Defect 1: ALLOW from Anywhere must not be masked by a DENY on another 8332 line
expect "1 deny-one-ip + allow-anywhere on 8332 fails"  a_deny_one_ip_allow_anywhere_8332.txt "" "" "$R8332" FAIL
expect "1 v6-only allow on 8332 fails"                 i_v6_only_allow_8332.txt "" "" "$R8332" FAIL

# Defect 2: word-boundary port matching
expect "2 only 18332 allowed: 8332 not confused (PASS)" b_only_18332_and_18444_allowed.txt "" "" "$R8332" PASS
expect "2 only 18332 allowed: 18332 itself fails"       b_only_18332_and_18444_allowed.txt "" "" "$R18332" FAIL
expect "2 only 18444 allowed: 8444 not credited"        b_only_18332_and_18444_allowed.txt "" "" "$P2P" WARN
expect "2 comment mentioning 8332 is not a rule"        j_comment_mentions_rpc_port.txt "" "" "$R8332" PASS
expect "2 range 8000:9000 covers 8332"                  g_range_covers_rpc.txt "" "" "$R8332" FAIL
expect "2 range 8000:9000 covers DilV 9332? no (9332>9000)" g_range_covers_rpc.txt "" "" "$R9332" PASS
expect "2 comma list 8332,8444/tcp covers 8332"         h_comma_list_covers_rpc.txt "" "" "$R8332" FAIL
expect "2 udp-only 8332 does not cover tcp RPC"         l_udp_only_8332.txt "" "" "$R8332" PASS
expect "2 explicit DENY on 8332 passes"                 k_rpc_denied_explicitly.txt "" "" "$R8332" PASS

# Defect 3: default policy
expect "3 default allow, no 8332 line: not PASS"        c_default_allow_incoming.txt "" "" "$R8332" FAIL
expect "3 default allow but 8332 denied: PASS"          m_default_allow_but_rpc_denied.txt "" "" "$R8332" PASS

# Defect 4: docker / raw iptables bypass UFW -> cannot prove safe
expect "4 docker present: clean UFW is WARN not PASS"   e_clean_default_deny.txt "docker is installed" "" "$R8332" WARN
expect "4 iptables rules outside ufw: WARN not PASS"    e_clean_default_deny.txt "" "iptables INPUT has non-ufw rules" "$R8332" WARN
expect "4 docker present: explicit DENY still WARN"     k_rpc_denied_explicitly.txt "docker is installed" "" "$R8332" WARN
expect "4 docker present: ALLOW anywhere still FAIL"    a_deny_one_ip_allow_anywhere_8332.txt "docker is installed" "" "$R8332" FAIL

# Clean and specific-source cases
expect "e clean default-deny, no docker: PASS"          e_clean_default_deny.txt "" "" "$R8332" PASS
expect "e real ufw 0.36.2 output: PASS"                 n_real_ufw_0_36_2_verbose.txt "" "" "$R8332" PASS
expect "e real ufw 0.36.2 output: P2P 8444 PASS"        n_real_ufw_0_36_2_verbose.txt "" "" "$P2P" PASS
expect "f RPC allowed from one IP: WARN"                f_rpc_allowed_from_one_ip.txt "" "" "$R8332" WARN

# Other chains' RPC ports use the same logic
expect "testnet 18332 clean: PASS"                      e_clean_default_deny.txt "" "" "$R18332" PASS
expect "DilV 9332 clean: PASS"                          e_clean_default_deny.txt "" "" "$R9332" PASS
expect "DilV testnet 19332 clean: PASS"                 e_clean_default_deny.txt "" "" "$R19332" PASS
expect "DilV 9332 under docker: WARN"                   e_clean_default_deny.txt "docker is installed" "" "$R9332" WARN

# H1: under default allow, a narrower DENY (interface-scoped or one IP family) is not a block
expect "H1 default allow + DENY on eth0 only: not PASS"        allow_eth0_deny.txt "" "" "$R8332" WARN
expect "H1 default allow + v6-only DENY: not PASS"             allow_v6_deny_only.txt "" "" "$R8332" WARN
expect "H1 default allow + v4-only DENY: not PASS"             allow_v4_deny_only.txt "" "" "$R8332" WARN
expect "H1 default allow + unscoped DENY for v4 and v6: PASS"  allow_v4_v6_deny.txt "" "" "$R8332" PASS
expect "H1 default allow + v4 and v6 DENY, docker: WARN"       allow_v4_v6_deny.txt "docker is installed" "" "$R8332" WARN

# M3: fail closed when the parser gives nothing
empty_in() { printf '' > "$FX/empty_input.txt"; }
empty_in
expect "M3 empty input: RPC 8332 WARN"                         empty_input.txt "" "" "$R8332" WARN
expect "M3 empty input: RPC 19332 WARN"                        empty_input.txt "" "" "$R19332" WARN
if [ "$FW_IMPL" != "old" ]; then
    out="$( hash -r; PATH="$HERE/stubs_awkfail:$PATH"; ufw_rpc_verdicts "" "" < "$FX/e_clean_default_deny.txt" )"
    for p in 8332 18332 9332 19332; do
        line="$(printf '%s\n' "$out" | grep -F "RPC port $p " | head -1)"
        if [ "${line%%|*}" = "WARN" ]; then echo "ok   - M3 broken awk: $p WARN"; PASSES=$((PASSES + 1))
        else echo "FAIL - M3 broken awk: $p wanted WARN, got: ${line:-<no line>}"; FAILS=$((FAILS + 1)); fi
    done
fi

# expect_contains <name> <haystack> <needle> / expect_not_contains
expect_has() {
    if printf '%s\n' "$2" | grep -qF -- "$3"; then echo "ok   - $1"; PASSES=$((PASSES + 1))
    else echo "FAIL - $1: output lacks '$3': $2"; FAILS=$((FAILS + 1)); fi
}
expect_lacks() {
    if printf '%s\n' "$2" | grep -qF -- "$3"; then echo "FAIL - $1: output has '$3': $2"; FAILS=$((FAILS + 1))
    else echo "ok   - $1"; PASSES=$((PASSES + 1)); fi
}

if [ "$FW_IMPL" != "old" ]; then
    FW="$HERE/fixtures/fw"
    SAFEPATH="$HERE/stubs:/usr/bin:/bin"
    # clean stub environment, then override one thing per case
    clean_env() {
        export STUB_IPT_INPUT="$FW/input_clean.txt" STUB_IPT_NAT="$FW/nat_clean.txt" \
               STUB_IP6_INPUT="$FW/input_clean.txt" STUB_NFT="$FW/nft_compat.txt"
        unset STUB_IPT_FAIL STUB_IP6_FAIL STUB_NFT_FAIL
    }
    docker_reason() { ( hash -r; PATH="$1"; detect_docker_reason ); }

    echo "-- detect_* wiring (stub commands)"
    out="$( hash -r; clean_env; PATH="$SAFEPATH"; detect_firewall_doubts )"
    [ -z "$out" ] && { echo "ok   - clean stubs: no doubt"; PASSES=$((PASSES + 1)); } || { echo "FAIL - clean stubs: doubt '$out'"; FAILS=$((FAILS + 1)); }
    out="$( hash -r; clean_env; export STUB_IPT_INPUT="$FW/input_extra_accept.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "iptables extra ACCEPT rule -> doubt" "$out" "outside UFW"
    out="$( hash -r; clean_env; export STUB_IPT_INPUT="$FW/input_evade.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "L1 -j ufw- inside a comment does not hide the ACCEPT" "$out" "outside UFW"
    out="$( hash -r; clean_env; export STUB_IPT_INPUT="$FW/input_policy_accept.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "M2 -P INPUT ACCEPT -> doubt" "$out" "policy"
    out="$( hash -r; clean_env; export STUB_IPT_FAIL=1; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "iptables unreadable -> doubt" "$out" "could not be read"
    out="$( hash -r; clean_env; export STUB_IPT_NAT="$FW/nat_dnat.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "M2 nat DNAT rule -> doubt" "$out" "DNAT"
    out="$( hash -r; clean_env; export STUB_IP6_INPUT="$FW/input_extra_accept.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "M2 ip6tables extra ACCEPT -> doubt" "$out" "ip6tables"
    out="$( hash -r; clean_env; export STUB_IP6_FAIL=1; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "M2 ip6tables unreadable -> doubt" "$out" "ip6tables"
    out="$( hash -r; clean_env; export STUB_NFT="$FW/nft_native.txt"; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "M2 native nft table -> doubt" "$out" "nftables"
    out="$( hash -r; clean_env; export STUB_NFT_FAIL=1; PATH="$SAFEPATH"; detect_firewall_doubts )"
    expect_has "M2 nft unreadable -> doubt" "$out" "nftables"
    out="$( hash -r; PATH="/usr/bin:/bin"; detect_firewall_doubts )"
    expect_has "iptables not installed -> doubt" "$out" "not installed"
    out="$( docker_reason "$HERE/stubs_docker:/usr/bin:/bin" )"
    expect_has "docker on PATH -> reason" "$out" "Docker"
    out="$( docker_reason "/usr/bin:/bin" )"
    [ -z "$out" ] && { echo "ok   - no docker: no reason"; PASSES=$((PASSES + 1)); } || { echo "FAIL - no docker: '$out'"; FAILS=$((FAILS + 1)); }

    echo "-- live path wiring: check_ufw_firewall (stub commands)"
    CLEAN_UFW="$(cat "$FX/e_clean_default_deny.txt")"
    out="$( hash -r; clean_env; PATH="$SAFEPATH"; check_ufw_firewall "$CLEAN_UFW" )"
    expect_has "wiring: clean stubs + clean ufw -> secure PASS" "$out" "RPC port 8332 (DIL mainnet RPC) not allowed by UFW"
    out="$( hash -r; clean_env; export STUB_IPT_NAT="$FW/nat_dnat.txt"; PATH="$SAFEPATH"; check_ufw_firewall "$CLEAN_UFW" )"
    expect_lacks "wiring: nat DNAT -> never says secure" "$out" "(secure)"
    out="$( hash -r; clean_env; PATH="$SAFEPATH"; check_ufw_firewall "ERROR: You need to be root to run this script" )"
    expect_has "wiring: unreadable ufw -> UNKNOWN" "$out" "could not be read"
    expect_lacks "wiring: unreadable ufw -> not secure" "$out" "(secure)"

    echo "-- M1: running the script piped must run main, not exit silently"
    out="$( cat "$SCAN" | env -u SECURITY_SCAN_LIB_ONLY bash -s -- --help 2>&1 )"
    expect_has "M1 cat script | bash -s -- --help prints usage" "$out" "Usage"
    out="$( env -u SECURITY_SCAN_LIB_ONLY bash -c "$(cat "$SCAN")" _ --help 2>&1 )"
    expect_has "M1 bash -c \"\$(cat script)\" --help prints usage" "$out" "Usage"
fi

echo "== $PASSES passed, $FAILS failed =="
[ "$FAILS" -eq 0 ]
