#!/bin/bash
# Dilithion Mainnet - Automated Security Scan
# Copyright (c) 2025 The Dilithion Core developers
# Distributed under the MIT software license
#
# Usage:
#   ./scripts/security-scan-2025-11-07.sh                    # Full security scan
#   ./scripts/security-scan-2025-11-07.sh --quick            # Quick scan (skip intensive checks)
#   ./scripts/security-scan-2025-11-07.sh --report          # Generate detailed report
#   ./scripts/security-scan-2025-11-07.sh --fix             # Auto-fix fixable issues (with prompts)
#
# Version: 1.0.0
# Created: 2025-11-07

set -e  # Exit on error

# ==============================================================================
# Configuration
# ==============================================================================

SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2025-11-07"

# Scan mode
SCAN_MODE="full"  # full, quick
GENERATE_REPORT=false
AUTO_FIX=false

# Paths
DATA_DIR="$HOME/.dilithion"
BINARY_PATH="${DILITHION_BINARY_PATH:-/usr/local/bin/dilithion-node}"   # override for non-standard installs and tests
CONFIG_FILE="$DATA_DIR/dilithion.conf"
WALLET_FILE="$DATA_DIR/wallet.dat"

# Scan results
TOTAL_CHECKS=0
PASSED_CHECKS=0
FAILED_CHECKS=0
WARNING_CHECKS=0
CRITICAL_ISSUES=0
HIGH_ISSUES=0
MEDIUM_ISSUES=0

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Report file
REPORT_FILE="security-scan-report-$(date +%Y%m%d-%H%M%S).txt"

# ==============================================================================
# Helper Functions
# ==============================================================================

print_header() {
    echo ""
    echo "╔════════════════════════════════════════════════════════════════╗"
    echo "║                                                                ║"
    echo "║   Dilithion Security Scan v$SCRIPT_VERSION                           ║"
    echo "║   $(date '+%Y-%m-%d %H:%M:%S %Z')                                       ║"
    echo "║                                                                ║"
    echo "╚════════════════════════════════════════════════════════════════╝"
    echo ""
}

print_section() {
    echo ""
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

check_pass() {
    echo -e "${GREEN}[PASS]${NC} $1"
    PASSED_CHECKS=$((PASSED_CHECKS + 1))
    TOTAL_CHECKS=$((TOTAL_CHECKS + 1))
    [ "$GENERATE_REPORT" = true ] && echo "[PASS] $1" >> "$REPORT_FILE"
}

check_fail() {
    local severity="$2"  # CRITICAL, HIGH, MEDIUM
    echo -e "${RED}[FAIL]${NC} $1 ${RED}[$severity]${NC}"
    FAILED_CHECKS=$((FAILED_CHECKS + 1))
    TOTAL_CHECKS=$((TOTAL_CHECKS + 1))

    case "$severity" in
        CRITICAL)
            CRITICAL_ISSUES=$((CRITICAL_ISSUES + 1))
            ;;
        HIGH)
            HIGH_ISSUES=$((HIGH_ISSUES + 1))
            ;;
        MEDIUM)
            MEDIUM_ISSUES=$((MEDIUM_ISSUES + 1))
            ;;
    esac

    [ "$GENERATE_REPORT" = true ] && echo "[FAIL] [$severity] $1" >> "$REPORT_FILE"
}

check_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
    WARNING_CHECKS=$((WARNING_CHECKS + 1))
    TOTAL_CHECKS=$((TOTAL_CHECKS + 1))
    [ "$GENERATE_REPORT" = true ] && echo "[WARN] $1" >> "$REPORT_FILE"
}

# ------------------------------------------------------------------------------
# UFW firewall decision (pure function, testable with fixtures)
#
# Reads the text of `ufw status verbose` on stdin and prints one verdict per line:
#     LEVEL|SEVERITY|message        (LEVEL = PASS, WARN or FAIL)
# Args:
#   $1  docker reason (non-empty when Docker is present: published ports are DNAT'd
#       ahead of UFW's INPUT rules, so UFW output cannot prove a port is closed)
#   $2  iptables reason (non-empty when INPUT has rules outside UFW's own chains,
#       or iptables could not be read)
# $3 = listener states, "8332=loopback 18332=public ..." (loopback|public|none|unknown)
# from rpc_listener_states. Firewall text alone NEVER yields PASS: an RPC port is PASS only
# when it is bound to loopback or not listening. A public listener is FAIL (UFW allows it from
# Anywhere, default allow without full DENY) or WARN (other firewall layers cannot be proven).
# Known limit: rule order is not simulated (an ALLOW shadowed by an earlier DENY
# still reports FAIL), and application-profile rules are flagged as unparsed.
# ------------------------------------------------------------------------------
ufw_rpc_verdicts() {
    local docker_reason="${1:-}" ipt_reason="${2:-}" listeners="${3:-}" out p
    out="$(awk -v docker_reason="$docker_reason" -v ipt_reason="$ipt_reason" -v listeners="$listeners" '
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    function covers(spec, port,    n, items, i, lo, hi, r) {
        sub(/\/(tcp|udp)$/, "", spec)
        n = split(spec, items, ",")
        for (i = 1; i <= n; i++) {
            if (index(items[i], ":") > 0) { split(items[i], r, ":"); lo = r[1] + 0; hi = r[2] + 0 }
            else { lo = items[i] + 0; hi = lo }
            if (port >= lo && port <= hi) return 1
        }
        return 0
    }
    function is_scoped(    i) {
        for (i = 1; i <= n; i++) if (t[i] == "on") return 1
        return 0
    }
    function is_v6(    i) {
        for (i = 1; i <= n; i++) if (t[i] == "(v6)") return 1
        return 0
    }
    function is_anywhere(f) {
        return (f ~ /^Anywhere/ || f ~ /^0\.0\.0\.0\/0/ || f ~ /^::\/0/ || f ~ /\/0( |$)/)
    }
    BEGIN {
        np = split("8332:RPC:DIL mainnet RPC|18332:RPC:DIL testnet RPC|9332:RPC:DilV mainnet RPC|19332:RPC:DilV testnet RPC|8444:P2P:DIL mainnet P2P", defs, "|")
        for (k = 1; k <= np; k++) {
            split(defs[k], d, ":")
            pnum[k] = d[1]; pkind[k] = d[2]; plabel[k] = d[3]
        }
        policy = "unknown"; unparsed = 0
        # listener states from rpc_listener_states: "8332=loopback 18332=public ..."
        nl = split(listeners, LS, /[ ,]+/)
        for (i = 1; i <= nl; i++) { split(LS[i], kv, "="); if (kv[1] != "") lst[kv[1]] = kv[2] }
    }
    /^Default:/ {
        line = $0; sub(/^Default:[ \t]*/, "", line)
        if (match(line, /[a-z]+ \(incoming\)/)) {
            policy = substr(line, RSTART, RLENGTH); sub(/ .*/, "", policy)
        }
        next
    }
    {
        line = $0
        sub(/[ \t]*#.*$/, "", line)
        n = split(line, t, /[ \t]+/)
        # drop empty leading field
        s = 1; if (t[1] == "") s = 2
        ai = 0
        for (i = s; i <= n; i++) if (t[i] ~ /^(ALLOW|DENY|REJECT|LIMIT)$/) { ai = i; break }
        if (ai == 0) next
        act = t[ai]
        fi = ai + 1
        dir = "IN"
        if (t[fi] ~ /^(IN|OUT|FWD)$/) { dir = t[fi]; fi++ }
        if (dir != "IN") next
        from = ""
        for (i = fi; i <= n; i++) from = from (from == "" ? "" : " ") t[i]
        from = trim(from)
        # To column: find a port spec token; an address or Anywhere with no port covers all ports
        portspec = ""; allports = 0; known = 0
        for (i = s; i < ai; i++) {
            if (t[i] ~ /^[0-9]+([:,][0-9]+)*(\/(tcp|udp))?$/) { portspec = t[i]; known = 1 }
        }
        if (portspec == "") {
            if (t[s] ~ /^Anywhere/ || t[s] ~ /^[0-9a-fA-F:.]+(\/[0-9]+)?$/) { allports = 1; known = 1 }
        }
        if (!known) { if (act == "ALLOW" || act == "LIMIT") unparsed++; next }
        udp = (portspec ~ /\/udp$/)
        any = is_anywhere(from)
        for (k = 1; k <= np; k++) {
            hit = 0
            if (allports) hit = 1
            else if (!udp && covers(portspec, pnum[k])) hit = 1
            if (!hit) continue
            if (act == "ALLOW" || act == "LIMIT") {
                if (any) anyallow[k] = 1
                else spec[k] = spec[k] (spec[k] == "" ? "" : ", ") from
            } else if (any) {
                # a DENY only blocks everywhere if it has no "on <iface>" and exists for both IP families
                denyany[k] = 1
                if (!is_scoped()) { if (is_v6()) blk6[k] = 1; else blk4[k] = 1 }
            }
        }
    }
    END {
        doubt = ""
        if (docker_reason != "") doubt = docker_reason
        if (ipt_reason != "") doubt = doubt (doubt == "" ? "" : "; ") ipt_reason
        if (unparsed > 0) doubt = doubt (doubt == "" ? "" : "; ") unparsed " UFW allow rule(s) could not be parsed (application profiles?)"
        for (k = 1; k <= np; k++) {
            lbl = plabel[k]; p = pnum[k]
            if (pkind[k] == "P2P") {
                if (anyallow[k] || spec[k] != "") printf "PASS||P2P port %d allowed in firewall\n", p
                else printf "WARN||P2P port %d not explicitly allowed in firewall\n", p
                continue
            }
            st = lst[p]; if (st == "") st = "unknown"
            if (st == "loopback" || st == "none") {
                note = anyallow[k] ? " (note: UFW allows it from Anywhere, so it would be open if the node bound publicly)" : ""
                printf "PASS||RPC port %d (%s) not exposed: %s%s\n", p, lbl, (st == "loopback" ? "bound to loopback only" : "not listening (Docker/iptables forwarding not inspected)"), note
            } else if (anyallow[k]) {
                printf "FAIL|CRITICAL|RPC port %d (%s) allowed from Anywhere in UFW and %s (INSECURE!)\n", p, lbl, (st == "public" ? "listening on a public address" : "listener state unknown")
            } else if (policy == "allow" && !(blk4[k] && blk6[k])) {
                # default allow needs an unscoped DENY for BOTH v4 and v6; a scoped or one-family DENY is not enough
                printf "FAIL|CRITICAL|RPC port %d (%s) is listening publicly and UFW default incoming policy is allow without an unscoped DENY for both IPv4 and IPv6 (INSECURE!)\n", p, lbl
            } else if (spec[k] != "") {
                printf "WARN||RPC port %d (%s) listening publicly, allowed in UFW from specific source(s) only: %s (verify these are trusted)\n", p, lbl, spec[k]
            } else if (policy != "deny" && policy != "reject" && policy != "allow") {
                printf "WARN||RPC port %d (%s): UFW default incoming policy could not be read (UNKNOWN, not proven safe)\n", p, lbl
            } else if (st == "unknown") {
                printf "WARN||RPC port %d (%s): listeners could not be read (run the scan as root, needs ss or netstat) (UNKNOWN, not proven safe)\n", p, lbl
            } else {
                printf "WARN||RPC port %d (%s) is listening on a public address; UFW shows no rule allowing it, but other firewall layers (Docker, iptables, nftables, ufw before.rules) cannot be proven%s\n", p, lbl, (doubt != "" ? " (" doubt ")" : "")
            }
        }
    }')" || true
    # fail closed: a port with no verdict (parser error, empty output) is UNKNOWN, never silently absent
    for p in 8332 18332 9332 19332; do
        case "$out" in
            *"RPC port $p "*) ;;
            *) out="$out"$'\n'"WARN||RPC port $p (verdict unavailable): firewall verdict could not be computed (UNKNOWN, not proven safe)" ;;
        esac
    done
    printf '%s\n' "$out" | sed '/^$/d'
}

# Feed ufw_rpc_verdicts output through the check_* helpers.
report_ufw_verdicts() {
    local level severity msg
    while IFS='|' read -r level severity msg; do
        case "$level" in
            PASS) check_pass "$msg" ;;
            WARN) check_warn "$msg" ;;
            FAIL) check_fail "$msg" "${severity:-HIGH}" ;;
        esac
    done
}

# Reasons (empty = no doubt) why UFW output cannot be trusted for exposure.
# SECURITY_SCAN_DOCKER_SOCK exists only so the tests can point the socket probe away from
# the host's real socket (a CI runner has one); unset, it is the standard path.
detect_docker_reason() {
    local sock="${SECURITY_SCAN_DOCKER_SOCK:-/var/run/docker.sock}"
    if command -v docker &> /dev/null || [ -S "$sock" ]; then
        echo "Docker is present: published container ports bypass UFW"
    fi
}

# stdin: iptables-save style rules. Prints each -A rule whose LAST "-j" target is not a
# ufw-* chain (the last -j is the real jump; an earlier "-j ufw-x" inside a comment is ignored).
non_ufw_jumps() {
    awk '$1 == "-A" { t = ""; for (i = 1; i < NF; i++) if ($i == "-j") t = $(i + 1)
                      if (t != "" && t !~ /^ufw-/) print }'
}

# $1 = iptables or ip6tables. Reasons for INPUT policy, non-ufw rules, or unreadable.
inspect_input_chain() {
    local cmd="$1" rules extra
    if ! rules="$("$cmd" -S INPUT 2>/dev/null)" || [ -z "$rules" ]; then
        echo "$cmd INPUT could not be read (run the scan as root to verify)"
        return 0
    fi
    if printf '%s\n' "$rules" | grep -q '^-P INPUT ACCEPT'; then
        echo "$cmd INPUT policy is ACCEPT"
    fi
    extra="$(printf '%s\n' "$rules" | non_ufw_jumps | head -3)"
    if [ -n "$extra" ]; then
        echo "$cmd INPUT has rules outside UFW's chains, which can override it"
    fi
}

detect_iptables_reason() {
    if ! command -v iptables &> /dev/null; then
        echo "iptables could not be inspected (not installed)"
        return 0
    fi
    inspect_input_chain iptables
    if command -v ip6tables &> /dev/null; then
        inspect_input_chain ip6tables
    fi
}

# nat DNAT/REDIRECT rules (port forwards from Docker, podman, LXC, libvirt, k8s...) and
# nftables tables beyond the iptables-nft compatibility ones. Unreadable counts as doubt.
detect_nat_nft_reason() {
    local nat tables
    if command -v iptables &> /dev/null; then
        if ! nat="$(iptables -t nat -S 2>/dev/null)"; then
            echo "iptables nat table could not be read (run the scan as root to verify)"
        elif printf '%s\n' "$nat" | awk '$1 == "-A" { t = ""; for (i = 1; i < NF; i++) if ($i == "-j") t = $(i + 1); if (t == "DNAT" || t == "REDIRECT") f = 1 } END { exit !f }'; then
            echo "nat table has DNAT/REDIRECT port forwards that bypass UFW"
        fi
    fi
    if command -v nft &> /dev/null; then
        if ! tables="$(nft list ruleset 2>/dev/null)"; then
            echo "nftables ruleset could not be read (run the scan as root to verify)"
        elif printf '%s\n' "$tables" | awk '$1 == "table" && $3 !~ /^(filter|nat|mangle|raw|security)$/ { f = 1 } END { exit !f }'; then
            echo "nftables has tables beyond the iptables compatibility ones, which can override UFW"
        fi
    fi
}

# All non-Docker doubt reasons, joined with "; " (empty = none).
detect_firewall_doubts() {
    local r joined=""
    while IFS= read -r r; do
        [ -n "$r" ] && joined="$joined${joined:+; }$r"
    done < <(detect_iptables_reason; detect_nat_nft_reason)
    printf '%s' "$joined"
}

# Prints the listening-socket table (local address in field 4) from ss, else netstat.
# A tool is trusted only if it exits 0 AND printed something (header or a row): `ss` that
# exits 0 with no output must not read as "nothing is listening". Fails if neither works.
listener_table() {
    local out
    if command -v ss &> /dev/null && out="$(ss -ltn 2>/dev/null)" && [ -n "$out" ]; then
        printf '%s\n' "$out"
    elif command -v netstat &> /dev/null && out="$(netstat -ltn 2>/dev/null)" && [ -n "$out" ]; then
        printf '%s\n' "$out"
    else
        return 1
    fi
}

# $1 = space-separated ports. Prints "<port>=<state> ..." where state is
#   loopback  every listener on the port is 127.x or ::1
#   public    at least one listener is on any other address (0.0.0.0, ::, *, a LAN IP)
#   none      nothing listens on the port
#   unknown   neither ss nor netstat could be read
# Ports are compared as whole numbers, never as substrings (8332 is not 18332).
port_listener_states() {
    local ports="$1" table p out=""
    if ! table="$(listener_table)"; then
        for p in $ports; do out="$out${out:+ }$p=unknown"; done
        echo "$out"
        return 0
    fi
    printf '%s\n' "$table" | awk -v ports="$ports" '
        BEGIN { np = split(ports, P, " ") }
        {
            a = $4
            if (a !~ /:[0-9]+$/) next
            port = a; sub(/.*:/, "", port)
            host = a; sub(/:[0-9]+$/, "", host)
            sub(/%[^:]*$/, "", host)         # drop a %zone / %interface suffix
            gsub(/[\[\]]/, "", host)         # drop IPv6 brackets
            for (i = 1; i <= np; i++) if (port == P[i]) {
                if (host ~ /^(::ffff:)?127\./ || host == "::1") lo[i] = 1
                else pub[i] = 1
            }
        }
        END {
            for (i = 1; i <= np; i++)
                printf "%s=%s%s", P[i], (pub[i] ? "public" : (lo[i] ? "loopback" : "none")), (i < np ? " " : "\n")
        }'
}

rpc_listener_states() { port_listener_states "8332 18332 9332 19332"; }

# $1 = port, $2 = states string from port_listener_states. Prints that port's state.
# Whole-field comparison: asking for 8332 can never return the state of 18332.
state_of() {
    local entry
    for entry in $2; do
        if [ "${entry%%=*}" = "$1" ]; then echo "${entry##*=}"; return 0; fi
    done
    echo unknown
}

# Four-port listener check for hosts where UFW rules cannot be relied on.
# $2 = "inactive" (UFW installed but inactive: public listener is a FAIL) or
#      "none" (no UFW on this host, e.g. firewalld or no firewall: public listener is a WARN).
report_rpc_without_ufw() {
    local states="$1" mode="${2:-inactive}" entry port state why
    if [ "$mode" = inactive ]; then why="UFW is inactive"; else why="there is no UFW on this host to rely on"; fi
    for entry in $states; do
        port="${entry%%=*}"; state="${entry##*=}"
        case "$port" in
            8332)  port="8332 (DIL mainnet RPC)" ;;
            18332) port="18332 (DIL testnet RPC)" ;;
            9332)  port="9332 (DilV mainnet RPC)" ;;
            19332) port="19332 (DilV testnet RPC)" ;;
        esac
        case "$state" in
            public)
                if [ "$mode" = inactive ]; then
                    check_fail "RPC port $port is listening on a public address and $why (INSECURE!)" "CRITICAL"
                else
                    check_warn "RPC port $port is listening on a public address and $why; verify the host firewall (iptables, nftables, firewalld, cloud rules)"
                fi ;;
            unknown) check_warn "RPC port $port: listeners could not be read and $why (UNKNOWN, not proven safe)" ;;
            *)       check_pass "RPC port $port not exposed: $([ "$state" = loopback ] && echo 'bound to loopback only' || echo 'not listening (Docker/iptables forwarding not inspected)')" ;;
        esac
    done
}

# UFW section of the network check. $1 = text of `ufw status verbose`.
check_ufw_firewall() {
    local ufw_text="$1" doubts states
    states="$(rpc_listener_states)"
    if printf '%s\n' "$ufw_text" | grep -q "Status: active"; then
        check_pass "UFW firewall is active"
        doubts="$(detect_firewall_doubts)"
        # process substitution, not a pipe: the reporter must run in THIS shell so the
        # PASS/WARN/FAIL/CRITICAL counters survive
        report_ufw_verdicts < <(printf '%s\n' "$ufw_text" | ufw_rpc_verdicts "$(detect_docker_reason)" "$doubts" "$states")
    elif printf '%s\n' "$ufw_text" | grep -q "Status: inactive"; then
        check_warn "UFW firewall is inactive"
        report_rpc_without_ufw "$states" inactive
    else
        check_warn "UFW status could not be read (run the scan as root): firewall exposure UNKNOWN, not proven safe"
        report_ufw_verdicts < <(ufw_rpc_verdicts "" "" "$states" < /dev/null)
    fi
}

# ==============================================================================
# Security Checks
# ==============================================================================

# 1. Binary Verification
check_binary_security() {
    print_section "1. Binary Security"

    # Check binary exists
    if [ -f "$BINARY_PATH" ]; then
        check_pass "Binary exists: $BINARY_PATH"
    else
        check_fail "Binary not found: $BINARY_PATH" "CRITICAL"
        return 1
    fi

    # Check binary permissions
    local perms=$(stat -c %a "$BINARY_PATH" 2>/dev/null || stat -f %OLp "$BINARY_PATH" 2>/dev/null)
    if [ "$perms" = "755" ] || [ "$perms" = "555" ]; then
        check_pass "Binary permissions correct: $perms"
    else
        check_warn "Binary permissions unusual: $perms (expected 755 or 555)"
    fi

    # Check binary ownership
    local owner=$(stat -c %U "$BINARY_PATH" 2>/dev/null || stat -f %Su "$BINARY_PATH" 2>/dev/null)
    if [ "$owner" = "root" ] || [ "$owner" = "$USER" ]; then
        check_pass "Binary ownership: $owner"
    else
        check_warn "Binary owned by: $owner (unexpected)"
    fi

    # Check if binary is executable
    if [ -x "$BINARY_PATH" ]; then
        check_pass "Binary is executable"
    else
        check_fail "Binary is not executable" "HIGH"
    fi

    # Test binary execution
    if "$BINARY_PATH" --help &> /dev/null; then
        check_pass "Binary executes successfully"
    else
        check_fail "Binary fails to execute" "CRITICAL"
    fi
}

# 2. Network Configuration
check_network_security() {
    print_section "2. Network Security"

    # Check if node is running
    if pgrep -x "dilithion-node" > /dev/null || systemctl is-active --quiet dilithion 2>/dev/null; then
        check_pass "Node is running"

        # Check listening ports (ss or netstat); states are matched per whole port
        local net_states p2p_state
        net_states="$(port_listener_states "8444 18444")"
        p2p_state="$(state_of 8444 "$net_states")"
        case "$p2p_state" in
            public)   check_pass "P2P port 8444 listening on a public address" ;;
            loopback) check_warn "P2P port 8444 is bound to loopback only (the node will not accept inbound connections)" ;;
            none)     check_warn "P2P port 8444 not listening (node may not accept connections)" ;;
            *)        check_warn "P2P port 8444 listeners could not be read (UNKNOWN)" ;;
        esac
        # testnet P2P: silent when not listening (a mainnet node does not use it)
        case "$(state_of 18444 "$net_states")" in
            public)   check_pass "P2P port 18444 listening on a public address" ;;
            loopback) check_warn "P2P port 18444 is bound to loopback only (the node will not accept inbound connections)" ;;
            unknown)  check_warn "P2P port 18444 listeners could not be read (UNKNOWN)" ;;
        esac
        # RPC ports get no verdict here. Each RPC port (8332/18332/9332/19332) gets exactly
        # ONE verdict, from the firewall section below, which weighs the listener AND the
        # firewall. A listener-only verdict here once failed every seed whose firewall
        # blocked a public RPC listener (seed scan, 6 Dec 2026).
    else
        check_warn "Node is not running (some checks skipped)"
    fi

    # Check firewall status
    if command -v ufw &> /dev/null; then
        # P2P and all RPC ports (DIL/DilV, mainnet/testnet) are decided by ufw_rpc_verdicts
        check_ufw_firewall "$(ufw status verbose 2>&1 || true)"
    elif command -v firewall-cmd &> /dev/null; then
        if systemctl is-active --quiet firewalld; then
            check_pass "firewalld is active"

            # Check P2P port
            if firewall-cmd --list-ports | grep -Eq '(^|[[:space:]])8444/tcp([[:space:]]|$)'; then
                check_pass "P2P port 8444 allowed in firewall"
            else
                check_warn "P2P port 8444 not explicitly allowed in firewall"
            fi
        else
            check_warn "firewalld is inactive"
        fi
        report_rpc_without_ufw "$(rpc_listener_states)" none
    else
        check_warn "No firewall detected (ufw or firewalld)"
        report_rpc_without_ufw "$(rpc_listener_states)" none
    fi
}

# 3. Wallet Security
check_wallet_security() {
    print_section "3. Wallet Security"

    # Check if wallet exists
    if [ -f "$WALLET_FILE" ]; then
        check_pass "Wallet file exists: $WALLET_FILE"

        # Check wallet file permissions
        local perms=$(stat -c %a "$WALLET_FILE" 2>/dev/null || stat -f %OLp "$WALLET_FILE" 2>/dev/null)
        if [ "$perms" = "600" ]; then
            check_pass "Wallet file permissions correct: $perms (owner read/write only)"
        else
            check_fail "Wallet file permissions insecure: $perms (should be 600)" "HIGH"

            if [ "$AUTO_FIX" = true ]; then
                echo "  Fixing: chmod 600 $WALLET_FILE"
                chmod 600 "$WALLET_FILE"
                check_pass "Wallet file permissions fixed"
            fi
        fi

        # Check wallet encryption (heuristic)
        if command -v strings &> /dev/null; then
            if strings "$WALLET_FILE" | grep -q "mkey"; then
                check_pass "Wallet appears to be encrypted"
            else
                check_fail "Wallet may not be encrypted (CRITICAL SECURITY RISK!)" "CRITICAL"
                echo "       Action: Encrypt wallet immediately with RPC command encryptwallet"
            fi
        else
            check_warn "Cannot verify wallet encryption (strings command not available)"
        fi

        # Check for wallet backups
        BACKUP_DIR="$HOME/dilithion-backups"
        if [ -d "$BACKUP_DIR" ] && [ "$(ls -A "$BACKUP_DIR"/wallet-backup-* 2>/dev/null | wc -l)" -gt 0 ]; then
            local backup_count=$(ls -1 "$BACKUP_DIR"/wallet-backup-* 2>/dev/null | wc -l)
            check_pass "Wallet backups found: $backup_count backup(s) in $BACKUP_DIR"
        else
            check_warn "No wallet backups found (run scripts/backup-wallet-2025-11-07.sh)"
        fi
    else
        check_warn "Wallet file does not exist (not created yet)"
    fi
}

# 4. Data Directory Security
check_data_directory_security() {
    print_section "4. Data Directory Security"

    # Check if data directory exists
    if [ -d "$DATA_DIR" ]; then
        check_pass "Data directory exists: $DATA_DIR"

        # Check permissions
        local perms=$(stat -c %a "$DATA_DIR" 2>/dev/null || stat -f %OLp "$DATA_DIR" 2>/dev/null)
        if [ "$perms" = "700" ]; then
            check_pass "Data directory permissions correct: $perms (owner access only)"
        else
            check_warn "Data directory permissions: $perms (recommended: 700)"

            if [ "$AUTO_FIX" = true ]; then
                read -p "  Fix permissions to 700? (y/n): " -n 1 -r
                echo
                if [[ $REPLY =~ ^[Yy]$ ]]; then
                    chmod 700 "$DATA_DIR"
                    check_pass "Data directory permissions fixed"
                fi
            fi
        fi

        # Check disk space
        local available_gb=$(df -BG "$DATA_DIR" | tail -1 | awk '{print $4}' | sed 's/G//')
        if [ "$available_gb" -ge 20 ]; then
            check_pass "Disk space available: ${available_gb}GB (sufficient)"
        elif [ "$available_gb" -ge 10 ]; then
            check_warn "Disk space available: ${available_gb}GB (low, minimum 20GB recommended)"
        else
            check_fail "Disk space critical: ${available_gb}GB (minimum 10GB required)" "HIGH"
        fi
    else
        check_warn "Data directory does not exist: $DATA_DIR (will be created on first run)"
    fi
}

# 5. RPC Security
check_rpc_security() {
    print_section "5. RPC Security"
    detect_public_api

    # Check if config file exists
    if [ -f "$CONFIG_FILE" ]; then
        check_pass "Configuration file exists: $CONFIG_FILE"

        # Check for RPC authentication
        if grep -q "rpcuser=" "$CONFIG_FILE" && grep -q "rpcpassword=" "$CONFIG_FILE"; then
            check_pass "RPC authentication configured"

            # Check password strength (basic check)
            local rpc_pass=$(grep "rpcpassword=" "$CONFIG_FILE" | cut -d= -f2)
            if [ ${#rpc_pass} -ge 12 ]; then
                check_pass "RPC password length adequate: ${#rpc_pass} characters"
            else
                check_warn "RPC password short: ${#rpc_pass} characters (recommend 12+)"
            fi
        else
            check_warn "RPC authentication not configured (recommended if RPC enabled)"
        fi

        # RPC bind settings. This node NEVER reads rpcbind or rpcallowip (grep src/ finds
        # neither): the RPC server binds 127.0.0.1 unless the node runs with --public-api
        # (src/rpc/server.cpp:510-516; REST: src/api/http_server.cpp:127-132). A check of a
        # setting the binary ignores is a false verdict, so these settings are a WARN (stale
        # config), never a FAIL. Real exposure is judged once per RPC port by the firewall
        # section (listener + firewall). The "secure" PASS needs a DEFINITE "no --public-api".
        # Only uncommented lines count; rpcbind with any address counts. Only the DIL conf is
        # read here: the scan has no DilV (dilv.conf) path.
        if grep -Eq '^[[:space:]]*(rpcbind|rpcallowip)[[:space:]]*=' "$CONFIG_FILE"; then
            check_warn "rpcbind/rpcallowip set in $CONFIG_FILE: ignored by this node (RPC binds 127.0.0.1 unless --public-api; src/rpc/server.cpp:510-516)"
        elif [ "$PUBLIC_API_STATE" = "no" ]; then
            check_pass "RPC configuration appears secure (no rpcbind/rpcallowip in the DIL conf; the node ignores them anyway; DilV conf not checked)"
        fi
    else
        check_warn "Configuration file does not exist (using defaults)"
    fi

    # --public-api makes the RPC and REST servers listen on all interfaces. One WARN here; the
    # CRITICAL, if the port is really reachable, comes from the firewall section (one verdict
    # per RPC port). Unknown never reads as safe.
    case "$PUBLIC_API_STATE" in
        yes) check_warn "Node started with --public-api ($PUBLIC_API_WHO): RPC is offered on all interfaces (REST is public too); exposure depends on the firewall verdict for each RPC port" ;;
        unknown) check_warn "could not read the node command line: --public-api unknown, RPC not proven private" ;;
    esac
}

# Sets PUBLIC_API_STATE (yes|no|unknown) and PUBLIC_API_WHO (binaries that have the flag).
# Both dilithion-node and dilv-node parse the flag as an exact string (dilithion-node.cpp, and
# dilv-node.cpp:784). The command line comes from `pgrep -xa`, else /proc/<pid>/cmdline.
# "no" only when at least one node is found and every found node's command line was read.
detect_public_api() {
    PUBLIC_API_STATE="no"; PUBLIC_API_WHO=""
    local name pids pid cmd found=0 unreadable=0
    for name in dilithion-node dilv-node; do
        pids="$(pgrep -x "$name" 2>/dev/null)" || pids=""
        [ -n "$pids" ] || continue
        found=1
        cmd="$(pgrep -xa "$name" 2>/dev/null | sed 's/^[0-9]* *//')" || cmd=""
        if [ -z "${cmd//[[:space:]]/}" ]; then
            cmd=""
            for pid in $pids; do
                [ -r "/proc/$pid/cmdline" ] && cmd="$cmd $(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)"
            done
        fi
        if [ -z "${cmd//[[:space:]]/}" ]; then
            unreadable=1
        elif printf '%s\n' "$cmd" | grep -qE '(^|[[:space:]])--public-api([[:space:]]|$)'; then
            PUBLIC_API_WHO="${PUBLIC_API_WHO:+$PUBLIC_API_WHO, }$name"
        fi
    done
    if [ -n "$PUBLIC_API_WHO" ]; then PUBLIC_API_STATE="yes"
    elif [ "$found" -eq 0 ] || [ "$unreadable" -eq 1 ]; then PUBLIC_API_STATE="unknown"
    fi
}

# 6. System Security
check_system_security() {
    print_section "6. System Security"

    # Check if running as root (bad practice)
    if [ "$EUID" -eq 0 ]; then
        check_fail "Running as root (INSECURE! Create dedicated user)" "HIGH"
    else
        check_pass "Not running as root user: $USER"
    fi

    # Check system updates (Debian/Ubuntu)
    if command -v apt-get &> /dev/null; then
        if [ -f /var/lib/apt/periodic/update-success-stamp ]; then
            local days_since_update=$(( ($(date +%s) - $(stat -c %Y /var/lib/apt/periodic/update-success-stamp)) / 86400 ))
            if [ "$days_since_update" -le 7 ]; then
                check_pass "System updates recent (${days_since_update} days ago)"
            else
                check_warn "System updates old (${days_since_update} days ago, run: sudo apt-get update && sudo apt-get upgrade)"
            fi
        else
            check_warn "Cannot determine system update status"
        fi
    fi

    # Check SELinux status (if available)
    if command -v getenforce &> /dev/null; then
        local selinux_status=$(getenforce)
        if [ "$selinux_status" = "Enforcing" ]; then
            check_pass "SELinux is enforcing"
        elif [ "$selinux_status" = "Permissive" ]; then
            check_warn "SELinux is permissive (recommend enforcing)"
        else
            check_warn "SELinux is disabled"
        fi
    fi
}

# 7. Dependency Verification
check_dependencies() {
    print_section "7. Dependencies"

    # Check required libraries
    if command -v ldd &> /dev/null && [ -f "$BINARY_PATH" ]; then
        # Check for RandomX library
        if ldd "$BINARY_PATH" | grep -q "librandomx"; then
            check_pass "RandomX library linked"
        else
            check_warn "RandomX library not detected in ldd output"
        fi

        # Check for LevelDB library
        if ldd "$BINARY_PATH" | grep -q "libleveldb"; then
            check_pass "LevelDB library linked"
        else
            check_fail "LevelDB library not found (required dependency)" "CRITICAL"
        fi
    else
        check_warn "ldd not available or binary not found, skipping library checks"
    fi
}

# 8. Process Security
check_process_security() {
    print_section "8. Process Security"

    # Check if node is running
    if pgrep -x "dilithion-node" > /dev/null; then
        local node_pid=$(pgrep -x "dilithion-node")
        check_pass "Node process running (PID: $node_pid)"

        # Check process limits
        if [ -f "/proc/$node_pid/limits" ]; then
            local max_files=$(grep "Max open files" /proc/$node_pid/limits | awk '{print $4}')
            if [ "$max_files" -ge 4096 ]; then
                check_pass "File descriptor limit adequate: $max_files"
            else
                check_warn "File descriptor limit low: $max_files (recommend 4096+)"
            fi
        fi

        # Check if process is running under systemd
        if systemctl is-active --quiet dilithion 2>/dev/null; then
            check_pass "Node managed by systemd"

            # Check systemd security features
            if systemctl show dilithion -p NoNewPrivileges | grep -q "yes"; then
                check_pass "Systemd: NoNewPrivileges enabled"
            else
                check_warn "Systemd: NoNewPrivileges not enabled"
            fi

            if systemctl show dilithion -p PrivateTmp | grep -q "yes"; then
                check_pass "Systemd: PrivateTmp enabled"
            else
                check_warn "Systemd: PrivateTmp not enabled"
            fi
        else
            check_warn "Node not managed by systemd (manual execution)"
        fi
    else
        check_warn "Node is not running"
    fi
}

# 9. Monitoring Security
check_monitoring_security() {
    print_section "9. Monitoring Security"

    # Check if Prometheus is running and bound correctly
    if pgrep -x "prometheus" > /dev/null; then
        check_pass "Prometheus is running"

        case "$(state_of 9090 "$(port_listener_states 9090)")" in
            loopback) check_pass "Prometheus bound to localhost only (secure)" ;;
            public)   check_warn "Prometheus exposed to network (consider restricting access)" ;;
            none)     ;;
            *)        check_warn "Prometheus port 9090 listeners could not be read (UNKNOWN)" ;;
        esac
    else
        check_warn "Prometheus not running (monitoring recommended)"
    fi

    # Check if Grafana is running
    if pgrep -x "grafana-server" > /dev/null || pgrep -f "grafana" > /dev/null; then
        check_warn "Grafana is running (ensure authentication is enabled)"
    fi
}

# ==============================================================================
# Report Generation
# ==============================================================================

generate_summary() {
    print_section "Security Scan Summary"

    echo ""
    echo "Total Checks:      $TOTAL_CHECKS"
    echo -e "Passed:            ${GREEN}$PASSED_CHECKS${NC}"
    echo -e "Failed:            ${RED}$FAILED_CHECKS${NC}"
    echo -e "Warnings:          ${YELLOW}$WARNING_CHECKS${NC}"
    echo ""
    echo "Issue Severity:"
    echo -e "  Critical:        ${RED}$CRITICAL_ISSUES${NC}"
    echo -e "  High:            ${YELLOW}$HIGH_ISSUES${NC}"
    echo -e "  Medium:          ${YELLOW}$MEDIUM_ISSUES${NC}"
    echo ""

    # Overall assessment
    if [ "$CRITICAL_ISSUES" -eq 0 ] && [ "$HIGH_ISSUES" -eq 0 ]; then
        echo -e "${GREEN}Overall Assessment: PASS${NC}"
        echo "Security posture is good. Address warnings for optimal security."
        OVERALL_STATUS=0
    elif [ "$CRITICAL_ISSUES" -eq 0 ]; then
        echo -e "${YELLOW}Overall Assessment: PASS WITH WARNINGS${NC}"
        echo "Security is acceptable but improvements recommended."
        OVERALL_STATUS=0
    else
        echo -e "${RED}Overall Assessment: FAIL${NC}"
        echo "Critical security issues detected. Address immediately before launch."
        OVERALL_STATUS=1
    fi

    echo ""

    if [ "$GENERATE_REPORT" = true ]; then
        echo "Detailed report saved to: $REPORT_FILE"
    fi

    return $OVERALL_STATUS
}

# ==============================================================================
# Main
# ==============================================================================

main() {
    # Parse arguments
    for arg in "$@"; do
        case $arg in
            --quick)
                SCAN_MODE="quick"
                ;;
            --report)
                GENERATE_REPORT=true
                ;;
            --fix)
                AUTO_FIX=true
                ;;
            --help)
                echo "Dilithion Security Scan v$SCRIPT_VERSION"
                echo ""
                echo "Usage: $0 [options]"
                echo ""
                echo "Options:"
                echo "  --quick       Quick scan (skip intensive checks)"
                echo "  --report      Generate detailed report file"
                echo "  --fix         Auto-fix fixable issues (with prompts)"
                echo "  --help        Show this help message"
                echo ""
                echo "Exit codes:"
                echo "  0 = No critical issues"
                echo "  1 = Critical issues detected"
                echo ""
                exit 0
                ;;
            *)
                echo "Unknown option: $arg"
                echo "Run with --help for usage information"
                exit 1
                ;;
        esac
    done

    # Print header
    print_header

    # Initialize report file
    if [ "$GENERATE_REPORT" = true ]; then
        echo "Dilithion Security Scan Report" > "$REPORT_FILE"
        echo "Date: $(date)" >> "$REPORT_FILE"
        echo "Scan Mode: $SCAN_MODE" >> "$REPORT_FILE"
        echo "" >> "$REPORT_FILE"
    fi

    # Run security checks
    check_binary_security || true
    check_network_security || true
    check_wallet_security || true
    check_data_directory_security || true
    check_rpc_security || true
    check_system_security || true
    check_dependencies || true
    check_process_security || true

    if [ "$SCAN_MODE" = "full" ]; then
        check_monitoring_security || true
    fi

    # Generate summary
    if generate_summary; then
        exit 0
    else
        exit 1
    fi
}

# Run main function. Only the test suite sets SECURITY_SCAN_LIB_ONLY to load the
# functions without running a scan; every other invocation (direct, piped, bash -c) scans.
# The switch is honoured only when the file is really sourced (BASH_SOURCE[0] set and not
# $0); run directly, piped or via bash -c it is ignored and the scan runs.
if [ -n "${SECURITY_SCAN_LIB_ONLY:-}" ] && [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "$0" ]; then
    :
else
    main "$@"
fi
