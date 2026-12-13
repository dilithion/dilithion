#!/usr/bin/env bash
# ============================================================================
# dilcrash_v452_arms.sh - coinbase-form arms, one OS process per arm.
#
# Runs every mode of
# the four standalone harnesses (build them first:
#   make dilcrash_v452_harnesses)
# as its own OS process, so an abnormal termination cannot take the driver
# down, and scores each arm against the expectation column for the tree under
# test:
#   --expect hotfix  (default) the tree carries the decoder rule
#                    (CBlockValidator::DeserializeBlockTransactions refuses a
#                    first transaction that is not coinbase-form) AND the
#                    ForkManager::ValidateMIK IsCoinBase() guard. Every
#                    empty-vin arm is refused cleanly with the decoder's text.
#   --expect e18     an earlier base tree (e18dd399) without the decoder rule
#                    and the ValidateMIK guard; its expectation column below
#                    records that tree's per-site outcomes (abnormal exit where
#                    the column says CRASH). The hotfix and m01
#                    columns describe THIS tree, where the v4.6.0 activation
#                    discipline (D-15) makes the identity half of the arrival
#                    verdict authoritative (refused, exit 1).
#   --expect m01     mutant M01: the decoder rule removed, the ValidateMIK guard
#                    kept. Every site is refused by its own guard (site B by the
#                    ValidateMIK guard's text); nothing may terminate abnormally.
#
# The hotfix and m01 columns are derived from the rule texts; they are
# confirmed only by a run on the tree they name.
#
# SITE B, FIRST TRANSACTION WITH INPUTS BUT NOT COINBASE-FORM. The modes
# two-input-cb (two inputs, each with a null prevout) and nonnull-prevout-cb
# (one input, prevout not null) carry a MIK registration signed for the block in
# vin[0].scriptSig; mik-control-cb is the same block with a well-formed coinbase.
# Every other site-B negative has an empty vin, which a vin.empty() predicate
# would refuse as well as IsCoinBase() does. These two are refused by the
# decoder rule on the hotfix tree and by the ValidateMIK guard's IsCoinBase()
# predicate on the m01 tree (needle carries vin.size()). Past that guard the
# signed MIK verifies and the block is pre-validated (exit 0), as a
# vin.empty() guard would on the m01 tree. mik-control-cb is pre-validated on every tree.
#
# SCORING. Each arm's output (stdout and stderr, combined in write order; the
# harnesses write unbuffered) is captured to its own file before anything else
# runs, and kept. An arm PASSES only if:
#   expected CRASH  : exit status is exactly 139 (signal 11; the MSYS2 runtime
#                     reports a native access fault the same way), AND the
#                     harness's ARM-START line is present, AND its CRASH-SITE
#                     line for this site and mode is present, AND there is no
#                     RESULT line. Any other status >= 128 is a FAIL, not a crash.
#   expected 0 / 1  : exit status equals it, AND the ARM-START line and the
#                     RESULT line are present (positive proof the arm ran to the
#                     end), AND the needle appears in the output.
# A harness binary that cannot be found (as <name> or <name>.exe) or cannot
# be executed (status 126/127) is reported "could not run" and counted as
# UNMEASURED. UNMEASURED is never a PASS: the driver exits non-zero.
#
# Exit 0 = every selected arm PASSED; 1 = at least one FAIL or UNMEASURED;
# 2 = usage error (including an --arm that selects nothing).
# ============================================================================
set -u

EXPECT=hotfix
ROOT=.
ONLY=""
OUTDIR=""
usage() {
    echo "usage: $0 [--expect hotfix|e18|m01] [--root <dir with the harness exes>]"
    echo "          [--arm <harness>:<mode>]   run one arm only (mode '-' for the decoder harness)"
    echo "          [--out <dir>]              keep per-arm output files here (default: a new temp dir)"
}
while [ $# -gt 0 ]; do
    case "$1" in
        --expect) [ $# -ge 2 ] || { usage; exit 2; }; EXPECT="$2"; shift 2 ;;
        --root)   [ $# -ge 2 ] || { usage; exit 2; }; ROOT="$2"; shift 2 ;;
        --arm)    [ $# -ge 2 ] || { usage; exit 2; }; ONLY="$2"; shift 2 ;;
        --out)    [ $# -ge 2 ] || { usage; exit 2; }; OUTDIR="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage; exit 2 ;;
    esac
done
case "$EXPECT" in hotfix|e18|m01) ;; *) echo "bad --expect $EXPECT"; usage; exit 2 ;; esac

if [ -n "$OUTDIR" ]; then
    WORK="$OUTDIR"
else
    WORK=$(mktemp -d 2>/dev/null || echo "${TMPDIR:-/tmp}/dilcrash_v452_$$")
fi
mkdir -p "$WORK" || { echo "cannot create output dir $WORK"; exit 2; }

CHOKE='First transaction is not coinbase-form'
POW_GUARD='[DFMP] Block 2: first transaction is not coinbase-form (vin.size()=0)'
MIK_GUARD='[ForkManager] Block 2: first transaction is not coinbase-form (vin.size()=0)'
MIK_GUARD_VIN2='[ForkManager] Block 2: first transaction is not coinbase-form (vin.size()=2)'
MIK_GUARD_VIN1='[ForkManager] Block 2: first transaction is not coinbase-form (vin.size()=1)'
PREVALIDATED='ok=true status=PREVALIDATED'
CHECK0='ConnectBlockChecks: first transaction is not coinbase-form'

# exe|mode|needs_db|e18_class|e18_needle|hotfix_class|hotfix_needle|m01_class|m01_needle
# class: 0 / 1 = clean exit with that code; CRASH = abnormal exit (139) with the evidence above.
# A needle may not contain '|'.
ARMS="
dilcrash_v452_tests|correct-nbits|0|0|$POW_GUARD|1|[DFMP] Failed to deserialize transactions: $CHOKE|1|$POW_GUARD
dilcrash_v452_tests|wrong-nbits|0|1|has wrong difficulty|1|has wrong difficulty|1|has wrong difficulty
dilcrash_v452_tests|control-honest|0|0|queued=true|0|queued=true|0|queued=true
dilcrash_v452_tests|dilv-empty-vin|0|0|DECODE ok=1 err=|0|DECODE ok=0 err=$CHOKE|0|DECODE ok=1 err=
dilcrash_v452_fork_tests|correct-nbits|0|CRASH||1|[ForkManager] Block 2 body does not commit to its header ($CHOKE)|1|$MIK_GUARD
dilcrash_v452_fork_tests|correct-nbits-vdf|0|CRASH||1|[ForkManager] Block 2 body does not commit to its header ($CHOKE)|1|$MIK_GUARD
dilcrash_v452_fork_tests|dilv-empty-vin|0|CRASH||1|[ForkManager] Block 2 body does not commit to its header ($CHOKE)|1|$MIK_GUARD
dilcrash_v452_fork_tests|wrong-nbits|0|1|Wrong difficulty (nBits mismatch)|1|Wrong difficulty (nBits mismatch)|1|Wrong difficulty (nBits mismatch)
dilcrash_v452_fork_tests|control-honest|0|1|reason=\"Invalid MIK signature\"|1|reason=\"Invalid MIK signature\"|1|reason=\"Invalid MIK signature\"
dilcrash_v452_fork_tests|dilv-control-honest|0|1|reason=\"Invalid MIK signature\"|1|reason=\"Invalid MIK signature\"|1|reason=\"Invalid MIK signature\"
dilcrash_v452_fork_tests|two-input-cb|0|0|$PREVALIDATED|1|[ForkManager] Block 2 body does not commit to its header ($CHOKE)|1|$MIK_GUARD_VIN2
dilcrash_v452_fork_tests|nonnull-prevout-cb|0|0|$PREVALIDATED|1|[ForkManager] Block 2 body does not commit to its header ($CHOKE)|1|$MIK_GUARD_VIN1
dilcrash_v452_fork_tests|mik-control-cb|0|0|$PREVALIDATED|0|$PREVALIDATED|0|$PREVALIDATED
dilcrash_v452_connect_tests|empty-vin|1|1|$CHECK0|1|failed to deserialize block transactions: $CHOKE|1|$CHECK0
dilcrash_v452_connect_tests|control-honest|1|0|[callback] fired|0|[callback] fired|0|[callback] fired
dilcrash_v452_connect_tests|dilv-empty-vin-ibd|1|1|$CHECK0|1|failed to deserialize block transactions: $CHOKE|1|$CHECK0
dilcrash_v452_connect_tests|dilv-control-honest-ibd|1|0|[callback] fired|0|[callback] fired|0|[callback] fired
dilcrash_v452_connect_tests|dilv-empty-vin-live|1|1|$CHECK0|1|failed to deserialize block transactions: $CHOKE|1|$CHECK0
dilcrash_v452_choke_tests|-|0|1|arms=36 failures=30 SOME_FAIL|0|arms=36 failures=0 ALL_PASS|1|arms=36 failures=30 SOME_FAIL
"

# <name> or <name>.exe, whichever exists; empty if neither.
resolve_exe() {
    if [ -f "$ROOT/$1" ]; then echo "$ROOT/$1"
    elif [ -f "$ROOT/$1.exe" ]; then echo "$ROOT/$1.exe"
    else echo ""
    fi
}

site_of() {
    case "$1" in
        dilcrash_v452_tests) echo A ;;
        dilcrash_v452_fork_tests) echo B ;;
        dilcrash_v452_connect_tests) echo C ;;
        *) echo choke ;;
    esac
}

sha_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
    else echo "(no sha256 tool)"
    fi
}

echo "dilcrash_v452_arms: expect=$EXPECT root=$ROOT output=$WORK${ONLY:+ arm=$ONLY}"
for h in dilcrash_v452_tests dilcrash_v452_fork_tests dilcrash_v452_connect_tests dilcrash_v452_choke_tests; do
    p=$(resolve_exe "$h")
    if [ -n "$p" ]; then echo "  binary $p sha256=$(sha_of "$p")"; else echo "  binary $h: NOT FOUND (as $h or $h.exe under $ROOT)"; fi
done

fails=0
unmeasured=0
n=0
printf '%-28s %-24s %-8s %-10s %s\n' "HARNESS" "MODE" "EXPECT" "GOT" "VERDICT"
while IFS='|' read -r exe mode needs_db e_class e_needle h_class h_needle m_class m_needle; do
    [ -z "$exe" ] && continue
    if [ -n "$ONLY" ] && [ "$ONLY" != "$exe:$mode" ]; then continue; fi
    n=$((n + 1))
    case "$EXPECT" in
        e18)    want="$e_class"; needle="$e_needle" ;;
        hotfix) want="$h_class"; needle="$h_needle" ;;
        m01)    want="$m_class"; needle="$m_needle" ;;
    esac
    site=$(site_of "$exe")
    tag="${exe}__${mode}"; [ "$mode" = "-" ] && tag="$exe"
    out="$WORK/$tag.txt"
    bin=$(resolve_exe "$exe")
    if [ -z "$bin" ]; then
        printf '%-28s %-24s %-8s %-10s %s\n' "$exe" "$mode" "$want" "-" "UNMEASURED (could not run: no $exe or $exe.exe under $ROOT)"
        unmeasured=$((unmeasured + 1))
        continue
    fi
    args=()
    [ "$mode" != "-" ] && args+=("$mode")
    if [ "$needs_db" = 1 ]; then
        db="$WORK/$tag.db"; rm -rf "$db"; mkdir -p "$db"; args+=("$db")
    fi
    "$bin" "${args[@]}" >"$out" 2>&1
    rc=$?
    echo "$rc" > "$out.rc"
    if [ "$rc" = 126 ] || [ "$rc" = 127 ]; then
        printf '%-28s %-24s %-8s %-10s %s\n' "$exe" "$mode" "$want" "$rc" "UNMEASURED (could not run: exec status $rc)"
        unmeasured=$((unmeasured + 1))
        continue
    fi
    if [ "$rc" -ge 128 ]; then got="CRASH($rc)"; else got="$rc"; fi

    has_start=0; grep -q "^ARM-START site=$site mode=$mode\$" "$out" && has_start=1
    has_result=0; grep -q '^RESULT ' "$out" && has_result=1
    ok=1; why=""
    if [ "$want" = CRASH ]; then
        [ "$rc" = 139 ] || { ok=0; why="$why status $rc is not 139;"; }
        [ "$has_start" = 1 ] || { ok=0; why="$why no ARM-START line;"; }
        grep -q "^CRASH-SITE site=$site mode=$mode " "$out" || { ok=0; why="$why no CRASH-SITE line;"; }
        [ "$has_result" = 0 ] || { ok=0; why="$why RESULT line present (it returned);"; }
    else
        [ "$rc" = "$want" ] || { ok=0; why="$why status $rc is not $want;"; }
        [ "$has_start" = 1 ] || { ok=0; why="$why no ARM-START line;"; }
        [ "$has_result" = 1 ] || { ok=0; why="$why no RESULT line;"; }
    fi
    if [ -n "$needle" ] && ! grep -qF -- "$needle" "$out"; then ok=0; why="$why needle absent;"; fi
    if [ "$ok" = 1 ]; then verdict=PASS; else verdict="FAIL:$why"; fails=$((fails + 1)); fi
    printf '%-28s %-24s %-8s %-10s %s\n' "$exe" "$mode" "$want" "$got" "$verdict"
    echo "    $(grep -m1 '^RESULT ' "$out" || echo '(no RESULT line)')"
    if [ "$ok" != 1 ]; then
        echo "  --- tail of $out (needle: ${needle:-<none>}) ---"
        sed 's/^/  | /' "$out" | tail -25
    fi
done <<EOF
$ARMS
EOF

if [ "$n" = 0 ]; then
    echo "no arm matched${ONLY:+ --arm $ONLY}"
    exit 2
fi
echo "SUMMARY expect=$EXPECT arms=$n failed=$fails unmeasured=$unmeasured output=$WORK"
[ "$fails" = 0 ] && [ "$unmeasured" = 0 ]
