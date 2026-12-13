#!/bin/bash
# ============================================================================
# Regression (K-WF v14 Q5): a wallet file made by a NEWER Dilithion (magic
# DILWLT08, the v4.6.1 format) must stop the node with one plain message, and
# must change nothing.
#
# Before this arm, the node treated that file as "unreadable", copied it aside
# and told the user to rerun with --restore-mnemonic or --force-new-wallet,
# both of which REPLACE wallet.dat. Someone going back to this version in a hurry
# could follow that advice.
#
# Asserts, against the real binaries (both nodes), through the real start path:
#   1. the exact message is printed
#   2. exit code is exactly 1
#   3. wallet.dat is byte-identical (sha256 before and after)
#   4. no other wallet file appears (no new wallet, no .unreadable copy)
#   5. no mining-identity file (mik.dat or anything named *mik*) appears
#   6. neither --force-new-wallet nor --restore-mnemonic is suggested
#   7. the same holds when the user DOES pass --force-new-wallet
#   8. CONTROL: a garbage file (not a newer magic) keeps today's message and
#      still suggests the flags
#
# Isolation: the node runs with --datadir AND HOME, USERPROFILE, APPDATA,
# LOCALAPPDATA and XDG_* pointed inside a throwaway work dir, loopback peers only
# (--connect to a dead local address), non-default ports, never --mine.
#
# Usage: WALLET_NEWER_TEST_WORK=<dir> bash scripts/wallet_newer_format_test.sh [node ...]
# ============================================================================
set -u

resolve_node() {
    case "$1" in
        /*|./*|../*) prefix="" ;;
        *)           prefix="./" ;;
    esac
    for cand in "${prefix}$1.exe" "${prefix}$1"; do
        if [ -x "$cand" ] && [ -f "$cand" ]; then echo "$cand"; return 0; fi
    done
    return 1
}

if [ "$#" -gt 0 ]; then REQUESTED=("$@"); else REQUESTED=(dilithion-node dilv-node); fi
NODES=()
for want in "${REQUESTED[@]}"; do
    if resolved=$(resolve_node "$want"); then NODES+=("$resolved")
    else echo "FAIL: node binary not found or not executable: $want" >&2; exit 1; fi
done

FAILED=0
pass() { echo "    [PASS] $1"; }
fail() { echo "    [FAIL] $1"; FAILED=1; }

WORK="${WALLET_NEWER_TEST_WORK:-}"
if [ -z "$WORK" ]; then WORK="$(mktemp -d 2>/dev/null || echo /tmp/wallet_newer_$$)"; fi
mkdir -p "$WORK"

MSG="This wallet was made by a newer Dilithion. Nothing was changed. Install 4.6.1 or later."

# run_node <node> <home-dir> <datadir> <port-pair> [extra args...]
run_node() {
    local node="$1" home="$2" dd="$3" ports="$4"; shift 4
    mkdir -p "$home/appdata" "$home/local" "$home/xdg-config" "$home/xdg-data" "$home/xdg-cache"
    env HOME="$home" USERPROFILE="$home" APPDATA="$home/appdata" LOCALAPPDATA="$home/local" \
        XDG_CONFIG_HOME="$home/xdg-config" XDG_DATA_HOME="$home/xdg-data" XDG_CACHE_HOME="$home/xdg-cache" \
        timeout -k 15 "${RUN_TMO:-120}" "$node" --datadir="$dd" --connect=127.0.0.1:1 --no-upnp $ports "$@" \
        < /dev/null > "$dd/node.log" 2>&1
    return $?
}

# Every node start goes through run_node (the only line that launches a node).
# With stdin at EOF the UPnP prompt answers YES and asks the local router for a
# port mapping, which an early return would never remove. So every start line
# must carry --no-upnp; fail if any launch line lacks it.
LAUNCH_LINES=$(grep -c -- '"\$node" --datadir=' "$0")
SAFE_LINES=$(grep -- '"\$node" --datadir=' "$0" | grep -c -- '--no-upnp')
if [ "$LAUNCH_LINES" -ge 1 ] && [ "$LAUNCH_LINES" -eq "$SAFE_LINES" ]; then
    pass "every node start line carries --no-upnp ($SAFE_LINES of $LAUNCH_LINES)"
else
    fail "a node start line lacks --no-upnp ($SAFE_LINES of $LAUNCH_LINES)"
fi

n=0
for NODE in "${NODES[@]}"; do
    n=$((n + 1))
    NAME="$(basename "$NODE")"
    echo "  --- $NAME ---"

    # ---- main arm and --force-new-wallet arm: a DILWLT08 file --------------
    arm=0
    for MODE in plain force restore relay; do
        # Arguments as an array so the 24-word phrase stays ONE argument.
        # The phrase is the standard public BIP39 test vector (abandon x23 + art),
        # synthetic, and valid so the argument parser accepts it.
        case "$MODE" in
            plain)   EXTRA_ARGS=() ;;
            force)   EXTRA_ARGS=(--force-new-wallet) ;;
            restore) EXTRA_ARGS=("--restore-mnemonic=abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art") ;;
            # relay-only keeps running without a wallet, so it is stopped by the
            # timeout (45 s), not by the node.
            relay)   EXTRA_ARGS=(--relay-only) ;;
        esac
        if [ "$MODE" = relay ]; then RUN_TMO=45; else RUN_TMO=120; fi
        arm=$((arm + 1))
        H="$WORK/$NAME.home.$arm"
        D="$WORK/$NAME.newer.$arm"
        mkdir -p "$D"
        printf 'DILWLT08\x00\x00\x00\x08synthetic-newer-format-body-0123456789' > "$D/wallet.dat"
        BEFORE=$(sha256sum "$D/wallet.dat" | awk '{print $1}')
        P1=$((19100 + n * 10 + arm))
        P2=$((19200 + n * 10 + arm))
        run_node "$NODE" "$H" "$D" "--rpcport=$P1 --port=$P2" "${EXTRA_ARGS[@]}"
        RC=$?
        L="newer/$MODE"

        if grep -qF "$MSG" "$D/node.log"; then pass "$L: exact newer-wallet message printed"
        else fail "$L: newer-wallet message missing"; fi

        if [ "$MODE" = relay ]; then
            # Must keep running (killed only by our timeout: 124, or 137 after -k)
            # and must have got past wallet init to relay.
            if [ "$RC" -eq 124 ] || [ "$RC" -eq 137 ]; then pass "$L: node kept running (stopped by timeout, rc $RC)"
            else fail "$L: node exited on its own with rc $RC; a relay node must keep running"; fi
            if grep -qE "P2P networking started|chain notification callbacks registered" "$D/node.log"; then
                pass "$L: continued past wallet init to relay"
            else fail "$L: never got past wallet init"; fi
        else
            if [ "$RC" -eq 1 ]; then pass "$L: exit code 1"
            else fail "$L: exit code $RC, expected exactly 1"; fi
        fi

        AFTER=$(sha256sum "$D/wallet.dat" 2>/dev/null | awk '{print $1}')
        if [ -n "$AFTER" ] && [ "$BEFORE" = "$AFTER" ]; then pass "$L: wallet.dat byte-identical"
        else fail "$L: wallet.dat changed or missing"; fi

        # Recursive, dotfiles included, over the datadir AND the redirected HOME.
        OTHER=$(ls -RA "$D" "$H" 2>/dev/null | grep -v ':$' | grep -iE 'wallet' | grep -vx 'wallet.dat' | head -3)
        if [ "$(ls -RA "$D" "$H" 2>/dev/null | grep -cx 'wallet.dat')" -ne 1 ]; then
            OTHER="$OTHER (wallet.dat count is not exactly 1)"
        fi
        if [ -z "$OTHER" ]; then pass "$L: no new or copied wallet file"
        else fail "$L: unexpected wallet file(s): $OTHER"; fi

        MIK=$(ls -RA "$D" "$H" 2>/dev/null | grep -i 'mik' | head -3)
        if [ -z "$MIK" ]; then pass "$L: no mining identity file"
        else fail "$L: mining identity file appeared: $MIK"; fi

        if grep -qE -- "--force-new-wallet|--restore-mnemonic" "$D/node.log"; then
            fail "$L: output still names --force-new-wallet or --restore-mnemonic"
        else pass "$L: neither flag is suggested"; fi
    done

    # ---- control: garbage keeps today's behaviour and text ------------------
    RUN_TMO=120
    G="$WORK/$NAME.garbage"
    mkdir -p "$G"
    printf 'NOT A VALID WALLET FILE - corrupt on purpose\x00\x01\x02\x03' > "$G/wallet.dat"
    G_BEFORE=$(sha256sum "$G/wallet.dat" | awk '{print $1}')
    run_node "$NODE" "$WORK/$NAME.home.g" "$G" "--rpcport=$((19100 + n * 10 + 9)) --port=$((19200 + n * 10 + 9))"
    G_RC=$?
    if grep -q "Refusing to start" "$G/node.log" && grep -q -- "--force-new-wallet" "$G/node.log" \
       && grep -q -- "--restore-mnemonic" "$G/node.log" && ! grep -qF "$MSG" "$G/node.log"; then
        pass "control: garbage file keeps today's message and flags"
    else fail "control: garbage file message changed"; fi
    if [ "$G_RC" -eq 1 ] && [ "$G_BEFORE" = "$(sha256sum "$G/wallet.dat" | awk '{print $1}')" ]; then
        pass "control: garbage file exit 1, byte-identical"
    else fail "control: garbage file rc=$G_RC or bytes changed"; fi

    if [ "$FAILED" -ne 0 ]; then
        echo "--- $NAME newer log ---" >&2
        tail -20 "$WORK/$NAME.newer.1/node.log" >&2
    fi
done

exit "$FAILED"
