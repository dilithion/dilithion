#!/usr/bin/env bash
# ==============================================================================
# check_chainparams_leak_guard.sh -- prove test_dilithion's g_chainParams leak
# guard is LIVE: it goes RED on planted leaks, names each one, keeps the next
# case from inheriting a leak, and stays GREEN on a unit that leaks nothing.
# ==============================================================================
#
# Register row FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-CHAINPARAMS. Two
# suites left a value-initialised ChainParams (halvingInterval == 0) in the
# process-wide Dilithion::g_chainParams; the unfiltered Windows run then died of
# an integer divide by zero in CalculateBlockSubsidy entering
# consensus_validation_tests, with no Boost summary, and no suite after that
# point had ever run on Windows. Every leaking suite passed when run by name.
#
# The guard (ChainParamsLeakGuard + ChainParamsLeakObserver, in
# src/test/test_dilithion.cpp) checks g_chainParams at every suite and case
# boundary. This script runs its RED arm -- the two DISABLED-by-default suites
# chainparams_leak_guard_selftest (a case that aims the global at a dying local)
# and chainparams_leak_guard_selftest_suite_level (a suite fixture that installs
# and never restores) -- and asserts, from the process exit code and its output:
#
#   R1  the run FAILS (non-zero exit)                      -- the guard can fail
#   R2  the case-level plant is NAMED as a leaking case    -- per-case boundary
#   R3  the suite-level plant is NAMED as a leaking suite  -- per-suite boundary
#   R4  the leaks are reported as ERRORS by Boost          -- teardown assertion
#   R5  the case after the case-level plant PASSES         -- the pointer is restored
#   R6  the RED run did not crash (Boost summary printed)  -- R1 is the guard, not a crash
#   G1  a GREEN control (sanity_tests + scoped_chain_params_tests) exits 0
#   G2  ...and reports no leak                             -- no false positive
#
# R6 matters: a crash also exits non-zero, and a RED arm that "passes" because
# the process died would prove nothing about the guard.
#
# Usage: bash scripts/check_chainparams_leak_guard.sh   (from any directory;
#        needs a built test_dilithion / test_dilithion.exe in the repo root)
# Exit:  0 all assertions hold; 1 an assertion failed; 2 binary missing.
# ==============================================================================
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." || exit 2

BIN=""
for candidate in ./test_dilithion ./test_dilithion.exe; do
    if [ -x "$candidate" ]; then BIN="$candidate"; break; fi
done
if [ -z "$BIN" ]; then
    echo "check_chainparams_leak_guard: FAIL -- no test_dilithion binary in $(pwd) (build it first)"
    exit 2
fi

TMP="$(mktemp -d 2>/dev/null || mktemp -d -t chainparams_leak_guard)"
trap 'rm -rf "$TMP"' EXIT
fail=0
check() {  # check <id> <description> <condition-exit-status>
    if [ "$3" -eq 0 ]; then
        echo "  PASS $1: $2"
    else
        echo "  FAIL $1: $2"
        fail=1
    fi
}

echo "check_chainparams_leak_guard: RED arm (planted leaks) with $BIN"
"$BIN" --run_test=chainparams_leak_guard_selftest \
       --run_test=chainparams_leak_guard_selftest_suite_level \
       --log_level=test_suite --report_level=short > "$TMP/red.log" 2>&1
red_rc=$?
echo "    RED run exit code: $red_rc"

[ "$red_rc" -ne 0 ]; check R1 "RED run exits non-zero" $?
grep -q 'g_chainParams LEAK: test case "chainparams_leak_guard_selftest/planted_leak_of_a_dying_local"' "$TMP/red.log"
check R2 "case-level plant named as a leaking case" $?
grep -q 'g_chainParams LEAK: test suite "chainparams_leak_guard_selftest_suite_level"' "$TMP/red.log"
check R3 "suite-level plant named as a leaking suite" $?
[ "$(grep -c 'error: in "Dilithion Test Suite": g_chainParams LEAK:' "$TMP/red.log")" -eq 2 ]
check R4 "exactly 2 leaks reported as Boost errors" $?
grep -q 'Leaving test case "next_case_does_not_inherit_the_leak"' "$TMP/red.log" \
    && ! grep -q 'error: in "chainparams_leak_guard_selftest/next_case_does_not_inherit_the_leak"' "$TMP/red.log"
check R5 "case after the plant ran and did not inherit the leak" $?
# Boost prints one of two summary forms depending on the log/report levels.
grep -Eq '(Test module "Dilithion Test Suite" has failed with|failures? (is|are) detected in the test module "Dilithion Test Suite")' "$TMP/red.log"
check R6 "RED run finished with a Boost summary (failed by assertion, not by crash)" $?

echo "check_chainparams_leak_guard: GREEN control (no leaks)"
"$BIN" --run_test=sanity_tests --run_test=scoped_chain_params_tests \
       --log_level=test_suite --report_level=short > "$TMP/green.log" 2>&1
green_rc=$?
echo "    GREEN run exit code: $green_rc"
[ "$green_rc" -eq 0 ]; check G1 "GREEN control exits 0" $?
! grep -q 'g_chainParams LEAK' "$TMP/green.log"; check G2 "GREEN control reports no leak" $?

if [ "$fail" -ne 0 ]; then
    echo "check_chainparams_leak_guard: FAIL"
    echo "---- RED run output (tail) ----";   tail -40 "$TMP/red.log"
    echo "---- GREEN run output (tail) ----"; tail -20 "$TMP/green.log"
    exit 1
fi
echo "check_chainparams_leak_guard: PASS (RED arm goes red on both planted leaks and names them; GREEN control clean)"
exit 0
