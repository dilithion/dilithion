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
    # the pre-fix script has no source guard and would run the whole scan, so do not source it
    if grep -q "BASH_SOURCE" "$SCAN"; then source "$SCAN"; set +e; fi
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

echo "== $PASSES passed, $FAILS failed =="
[ "$FAILS" -eq 0 ]
