#!/bin/bash
# P2P-14/15 structural guard: every NotifyTipUpdate must be drained.
#
# WHY THIS EXISTS, AND WHY IT IS NOT FOUR RUNTIME TESTS.
#
# The fix for the cs_main <-> cs_headers lock-order cycle is a single choke
# point: NotifyTipUpdate SNAPSHOTS into m_pendingTipNotifications under cs_main,
# and one TipNotifyDrain -- declared before the lock_guard in ActivateBestChain,
# so it destructs after it -- fires them with the lock released.
#
# All four call sites (Case 2, Case 2.5, Case 3, and the opt-in chain-selector
# path) funnel through that ONE queue and ONE drain. Driving all four at runtime
# would exercise the same mechanism four times; it would not test four things.
# What it would NOT catch is the failure that actually threatens this design:
#
#   someone adds a FIFTH NotifyTipUpdate call site, in a scope that has no
#   TipNotifyDrain. That notification is queued and never fired. A tip update is
#   silently dropped, the queue grows without bound, and nothing fails -- no
#   crash, no red test, just a consumer that quietly stops being told about new
#   tips.
#
# That is a structural property, so it gets a structural check. The runtime half
# is the growth canary in NotifyTipUpdate (chain.cpp), which makes the symptom
# loud if this guard is ever bypassed.
#
# Exit 0 = invariant holds. Exit 1 = it does not.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

CHAIN_CPP="src/consensus/chain.cpp"
fail=0

# 1. NotifyTipUpdate is called ONLY from chain.cpp. A call from another
#    translation unit cannot be covered by ActivateBestChain's drain.
outside=$(grep -rn "NotifyTipUpdate(" src/ --include=*.cpp --include=*.h 2>/dev/null \
          | grep -v "^src/consensus/chain.cpp:" \
          | grep -v "^src/consensus/chain.h:" \
          | grep -v "src/test/")
if [ -n "$outside" ]; then
    echo "FAIL: NotifyTipUpdate called outside chain.cpp — it cannot be drained there:"
    echo "$outside"
    fail=1
fi

# 2. Exactly ONE TipNotifyDrain instantiation. More than one means a second
#    drain point exists and this guard's reasoning no longer holds; zero means
#    the fix has been reverted and every notification leaks.
# ⚠️ TYPE-coupled, not NAME-coupled (confirmation-read MEDIUM-3, demonstrated).
#
# This used to be `grep -c "TipNotifyDrain drain("` — it counted only
# instantiations literally named `drain` and constructed with `(`. A reviewer
# mutation placed a SECOND drain named `d2` INSIDE a cs_main scope at
# chain.cpp:2018 — which fires the callbacks with cs_main HELD and restores the
# exact deadlock this branch removes — and this check printed
# "PASS: ... exactly one TipNotifyDrain". The guard's stated claim was not the
# property it enforced, in the line the branch itself calls the most fragile in
# the fix.
#
# Now matches any identifier and both `(` and `{` initialisation, so a second
# drain under any name is counted wherever it appears.
drains=$(grep -cE 'TipNotifyDrain[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[({]' "$CHAIN_CPP" 2>/dev/null)
if [ "$drains" -ne 1 ]; then
    echo "FAIL: expected exactly 1 TipNotifyDrain instantiation in $CHAIN_CPP, found $drains"
    echo "      (0 = fix reverted, notifications leak; >1 = re-verify the reasoning in this script)"
    fail=1
fi

# 3. The drain must be declared BEFORE the cs_main lock_guard in
#    ActivateBestChain. C++ destroys locals in reverse declaration order, so if
#    these two lines are swapped the drain fires while cs_main is still held and
#    the deadlock returns -- silently, with every test still green. This is the
#    single most fragile line in the fix.
drain_line=$(grep -nE "TipNotifyDrain[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[({]" "$CHAIN_CPP" | head -1 | cut -d: -f1)
abc_line=$(grep -n "bool CChainState::ActivateBestChain" "$CHAIN_CPP" | head -1 | cut -d: -f1)
if [ -n "$drain_line" ] && [ -n "$abc_line" ]; then
    guard_line=$(awk -v s="$abc_line" 'NR>s && /lock_guard<std::recursive_mutex> lock\(cs_main\)/ {print NR; exit}' "$CHAIN_CPP")
    if [ -z "$guard_line" ]; then
        echo "FAIL: could not locate ActivateBestChain's cs_main guard — check this script against the source"
        fail=1
    elif [ "$drain_line" -ge "$guard_line" ]; then
        echo "FAIL: TipNotifyDrain (line $drain_line) is declared AT OR AFTER the cs_main guard (line $guard_line)."
        echo "      Reverse-order destruction means the drain would fire with cs_main STILL HELD."
        echo "      That silently restores the deadlock while every test stays green. See P2P-14/15."
        fail=1
    fi
fi

# 4. The callback must not carry a CBlockIndex*. Reverting to a pointer
#    reintroduces the use-after-free (CBlockIndex objects are destroyed by
#    EvictLowestWorkLeafNotPinned, driven by the headers thread) and re-opens
#    the cycle the moment a consumer takes a lock.
if grep -q "using TipUpdateCallback = std::function<void(const CBlockIndex\*)>" src/consensus/chain.h 2>/dev/null; then
    echo "FAIL: TipUpdateCallback passes a CBlockIndex* again. It must pass VALUES."
    echo "      A pointer handed to a callback that runs after the lock is released is a UAF."
    fail=1
fi

# 5. THE CENSUS PREMISE: the three locks must stay PRIVATE with no friends.
#
#    docs/p2p14-lock-inversion/CENSUS_cs_headers_edges.md argues that every edge
#    into cs_headers is accounted for, and that argument is "complete by
#    construction" ONLY because cs_vNodes, cs_peers and cs_main are private
#    members with zero friend declarations — so only connman.cpp, peers.cpp and
#    chain.cpp can hold them, and no other translation unit can create an
#    inverted edge.
#
#    Add a `friend` or a public accessor returning one of these mutexes and the
#    census silently stops being complete: any TU could then hold the lock and
#    reach cs_headers, and nothing else in this repo would notice. That is the
#    failure this check exists for — the premise is load-bearing and invisible.
#
#    RE-TECHNIQUED 2026-09-13 (reconcile main<->r8). The premise is about what a
#    PRODUCTION binary sees. The positive control (fdset_guard_tests.cpp)
#    needs ONE friend, `CConnmanFdSetTestAccess`, to exercise descriptor-range handling
#    through the private CConnman::SocketEventsSelect; it is compiled only under
#    DILITHION_CONNMAN_FDSET_TEST_ACCESS, which only the Makefile's *_fdsettest.o
#    recompiles define. A textual grep cannot tell that from a live friend, so
#    the check is now three layers, each fail-closed, and each proves in THIS run
#    (controls below) that it can report RED:
#      S  STRUCTURAL: every `friend` token (// comments stripped) must be exactly
#         `friend struct CConnmanFdSetTestAccess;`, in connman.h only, directly
#         inside `#ifdef DILITHION_CONNMAN_FDSET_TEST_ACCESS` and not in an
#         #else/#elif branch. A friend under ANY OTHER condition is RED — _WIN32,
#         NDEBUG, a platform or config macro: production defines some of those on
#         some platform, and layer P only sees THIS host's predefines.
#      P  PRODUCTION VIEW: preprocess each header without the test macro and count
#         `friend` tokens on lines originating in that header. Must be 0. Catches
#         what S cannot read: a friend spelled through a macro or split over lines.
#         A preprocessor failure is RED ("could not measure" never reads as pass).
#      M  MACRO CONFINEMENT: nothing under src/ may #define the test macro, and in
#         the Makefile only recipes building a *_fdsettest.o target may pass it.
CENSUS_TEST_MACRO="DILITHION_CONNMAN_FDSET_TEST_ACCESS"
CENSUS_SEAM_DECL="friend struct CConnmanFdSetTestAccess;"
CENSUS_CXX="${CXX:-g++}"
CENSUS_PP_INCLUDES="${CENSUS_PP_INCLUDES:--I src}"

# S: prints one line per violating `friend`. $1=file, $2=1 if the seam is allowed there.
census_struct_violations() {
    awk -v allow="$2" -v mac="$CENSUS_TEST_MACRO" -v decl="$CENSUS_SEAM_DECL" '
        function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
        {
            line = $0; sub(/\/\/.*/, "", line); t = trim(line)
            if (t ~ /^#[ \t]*if/)             { sp++; stk[sp] = t; els[sp] = 0; next }
            if (t ~ /^#[ \t]*(else|elif)/)    { if (sp > 0) els[sp] = 1; next }
            if (t ~ /^#[ \t]*endif/)          { if (sp > 0) sp--; next }
            if (line ~ /(^|[^A-Za-z0-9_])friend([^A-Za-z0-9_]|$)/) {
                ok = (allow == 1 && sp > 0 && els[sp] == 0 &&
                      stk[sp] ~ ("^#[ \t]*ifdef[ \t]+" mac "$") && t == decl)
                if (!ok) printf "      %s:%d: %s\n", FILENAME, NR, $0
            }
        }' "$1"
}

# P: echoes the number of `friend` tokens the preprocessor leaves on lines that
# originate in $1; returns 2 if preprocessing fails. Extra args = extra flags.
census_pp_friend_count() {
    local hdr="$1"; shift
    local out
    # shellcheck disable=SC2086  # CENSUS_PP_INCLUDES is a flag list
    out=$("$CENSUS_CXX" -x c++ -std=c++17 -E $CENSUS_PP_INCLUDES "$@" "$hdr" 2>/dev/null) || return 2
    # Keep only lines whose most recent line marker names the MAIN file. The main
    # file is taken from the FIRST marker, never compared to "$hdr": a native
    # (MinGW) compiler rewrites an MSYS path, and a string mismatch here silently
    # counted 0 on every input (caught by the controls below, 2026-09-13).
    printf '%s\n' "$out" \
        | awk '/^# [0-9]+ "/ { s = $0; sub(/^# [0-9]+ "/, "", s); sub(/".*$/, "", s);
                               if (main == "") main = s; cur = s; next }
               main != "" && cur == main' \
        | grep -oE '(^|[^A-Za-z0-9_])friend([^A-Za-z0-9_]|$)' | wc -l | tr -d ' '
}

# --- In-run controls: each layer must demonstrate it can go RED before its
# GREEN on the real headers is believed.
census_ctl=$(mktemp -d 2>/dev/null) || { echo "FAIL: census controls: mktemp failed — cannot prove the instrument"; fail=1; }
if [ -n "${census_ctl:-}" ]; then
    printf 'class A {\n public:\n    friend struct CConnmanFdSetTestAccess;\n};\n' > "$census_ctl/unguarded.h"
    printf 'class A {\n public:\n#ifdef %s\n    friend struct CConnmanFdSetTestAccess;\n#endif\n};\n' "$CENSUS_TEST_MACRO" > "$census_ctl/guarded.h"
    printf 'class A {\n public:\n#ifdef _WIN32\n    friend struct CConnmanFdSetTestAccess;\n#endif\n};\n' > "$census_ctl/othermacro.h"
    printf 'class A {\n public:\n#ifdef %s\n    int x;\n#else\n    friend struct CConnmanFdSetTestAccess;\n#endif\n};\n' "$CENSUS_TEST_MACRO" > "$census_ctl/elsebranch.h"
    printf '#define BEFRIEND friend\nclass A {\n public:\n    BEFRIEND struct Y;\n};\n' > "$census_ctl/hidden.h"
    ctl_bad=""
    [ -n "$(census_struct_violations "$census_ctl/unguarded.h" 1)" ]  || ctl_bad="$ctl_bad S-unguarded-not-red"
    [ -z "$(census_struct_violations "$census_ctl/guarded.h" 1)" ]    || ctl_bad="$ctl_bad S-guarded-not-green"
    [ -n "$(census_struct_violations "$census_ctl/guarded.h" 0)" ]    || ctl_bad="$ctl_bad S-guarded-in-other-header-not-red"
    [ -n "$(census_struct_violations "$census_ctl/othermacro.h" 1)" ] || ctl_bad="$ctl_bad S-othermacro-not-red"
    [ -n "$(census_struct_violations "$census_ctl/elsebranch.h" 1)" ] || ctl_bad="$ctl_bad S-else-branch-not-red"
    [ "$(census_pp_friend_count "$census_ctl/unguarded.h")" = "1" ]   || ctl_bad="$ctl_bad P-unguarded-not-1"
    [ "$(census_pp_friend_count "$census_ctl/guarded.h")" = "0" ]     || ctl_bad="$ctl_bad P-guarded-not-0"
    [ "$(census_pp_friend_count "$census_ctl/guarded.h" "-D$CENSUS_TEST_MACRO")" = "1" ] || ctl_bad="$ctl_bad P-macro-does-not-gate"
    [ "$(census_pp_friend_count "$census_ctl/hidden.h")" = "1" ]      || ctl_bad="$ctl_bad P-macro-hidden-not-1"
    rm -rf "$census_ctl"
    if [ -n "$ctl_bad" ]; then
        echo "FAIL: census-premise instrument failed its own controls:$ctl_bad"
        echo "      (compiler used: $CENSUS_CXX). A check that cannot go red proves nothing."
        fail=1
    fi
fi

for hdr in src/net/connman.h src/net/peers.h src/consensus/chain.h; do
    if [ ! -f "$hdr" ]; then
        echo "FAIL: $hdr missing — census premise cannot be checked"
        fail=1
        continue
    fi
    allow=0; [ "$hdr" = "src/net/connman.h" ] && allow=1
    viol=$(census_struct_violations "$hdr" "$allow")
    if [ -n "$viol" ]; then
        echo "FAIL: $hdr introduces a 'friend' declaration outside the one sanctioned test seam."
        echo "$viol"
        echo "      The cs_headers edge census is 'complete by construction' ONLY while"
        echo "      cs_vNodes / cs_peers / cs_main are unreachable outside their own class."
        echo "      A friend breaks that premise — re-run the census before proceeding."
        echo "      Only '$CENSUS_SEAM_DECL' directly under '#ifdef $CENSUS_TEST_MACRO'"
        echo "      in connman.h is permitted (it is absent from every production object)."
        echo "      See docs/p2p14-lock-inversion/CENSUS_cs_headers_edges.md §1."
        fail=1
    fi
    n=$(census_pp_friend_count "$hdr"); rc=$?
    if [ "$allow" -eq 1 ]; then
        # Positive control ON THE REAL HEADER: with the test macro the seam must be
        # visible (exactly 1). Proves the 0 below was measured on connman.h's own
        # lines, not produced by a pipeline that sees nothing.
        n_test=$(census_pp_friend_count "$hdr" "-D$CENSUS_TEST_MACRO")
        if [ "$n_test" != "1" ]; then
            echo "FAIL: $hdr with -D$CENSUS_TEST_MACRO shows '${n_test}' friend(s), expected exactly 1 —"
            echo "      the production-view count cannot be trusted (or the seam moved/multiplied)."
            fail=1
        fi
    fi
    if [ "$rc" -ne 0 ] || [ -z "$n" ]; then
        echo "FAIL: could not preprocess $hdr ($CENSUS_CXX $CENSUS_PP_INCLUDES) — production friend count UNMEASURED"
        fail=1
    elif [ "$n" -ne 0 ]; then
        echo "FAIL: $hdr as PRODUCTION compiles it (no $CENSUS_TEST_MACRO) still declares $n friend(s)."
        echo "      See docs/p2p14-lock-inversion/CENSUS_cs_headers_edges.md §1."
        fail=1
    fi
done

# M: the test macro must never reach a production object.
if grep -rnE "^[[:space:]]*#[[:space:]]*define[[:space:]]+$CENSUS_TEST_MACRO([^A-Za-z0-9_]|$)" src/ 2>/dev/null; then
    echo "FAIL: $CENSUS_TEST_MACRO is #defined in source — the friend seam would reach production objects."
    fail=1
fi
mk_leak=$(awk -v mac="$CENSUS_TEST_MACRO" '
    /^[^\t#][^=]*:([^=]|$)/ { tgt = $0; sub(/:.*/, "", tgt) }
    /^[ \t]*#/ { next }
    index($0, mac) || index($0, "FDSET_TEST_ACCESS_DEFINE)") {
        if ($0 ~ ("^FDSET_TEST_ACCESS_DEFINE[ \t]*:=[ \t]*-D" mac "[ \t]*$")) next
        if (substr($0, 1, 1) == "\t" && tgt ~ /_fdsettest\.o\)?$/) next
        printf "      Makefile:%d: %s\n", NR, $0
    }' Makefile 2>/dev/null)
if grep -rn "$CENSUS_TEST_MACRO" .github/ 2>/dev/null; then
    echo "FAIL: $CENSUS_TEST_MACRO appears in a CI workflow — it must reach no build but the *_fdsettest.o recompiles."
    fail=1
fi
if [ -n "$mk_leak" ]; then
    echo "FAIL: $CENSUS_TEST_MACRO used in the Makefile outside a *_fdsettest.o recipe:"
    echo "$mk_leak"
    fail=1
fi

# A public accessor handing out one of the mutexes breaks the premise the same way.
# LOW-2: match BOTH `&` and `*`. A mutex handed out by POINTER escaped the
# original reference-only regex (reviewer mutation M12 survived it).
if grep -nE '(std::)?(recursive_)?mutex[[:space:]]*[&*][[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*\(' \
        src/net/connman.h src/net/peers.h src/consensus/chain.h 2>/dev/null; then
    echo "FAIL: a header above appears to expose a mutex by reference."
    echo "      Same premise break as a friend declaration — see CENSUS §1."
    fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "PASS: tip-notification drain invariant holds"
    echo "  - census premise intact: cs_vNodes / cs_peers / cs_main private, not exposed, no friend in the"
    echo "    production view (sole friend = test seam, only under $CENSUS_TEST_MACRO; controls went red)"
    echo "  - NotifyTipUpdate confined to chain.cpp"
    echo "  - exactly one TipNotifyDrain, declared before the cs_main guard"
    echo "  - TipUpdateCallback passes values, not a CBlockIndex*"
fi
exit "$fail"
