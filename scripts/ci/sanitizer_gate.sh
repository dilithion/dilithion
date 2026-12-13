#!/usr/bin/env bash
# Sanitizer leg gate (TSan and ASan legs): runs the sanitizer-built test binary
# and fails on ANY of
#
#   (a) a test case that failed or aborted, or a run that never reached Boost's
#       "has passed" summary (a crash, an early exit, a killed process);
#   (b) any sanitizer output:
#         tsan  any ThreadSanitizer report (data race, lock-order inversion,
#               heap-use-after-free, thread leak, signal-unsafe call, mutex
#               misuse, ...) or ThreadSanitizer runtime error;
#         asan  any AddressSanitizer report (use-after-free, overflow,
#               double-free, ...) or LeakSanitizer report, or a runtime error
#               of either;
#   (c) a non-zero exit status (each sanitizer exits non-zero when it reported
#       anything: see the options below).
#
# Each signal is read on its own and printed, so a red run names every reason,
# and no half of the verdict rests on one mechanism: a report fails the run
# through the exit status AND through the count of sanitizer lines.
#
# Both test steps carried `|| true` from the day their jobs were added
# (e3e4f9c2, 2025-12-02) until v4.6.0, so neither leg could fail on a failing
# case or on a sanitizer report.
#
# usage:  sanitizer_gate.sh <tsan|asan> <log file> <test binary> [test arguments...]
# env:    tsan  TSAN_OPTIONS (required; the job sets it once for this script
#               and the positive control, so the two cannot drift).
#         asan  ASAN_GATE_OPTIONS (required; exported here as ASAN_OPTIONS).
#               A separate name because the job's UAF-arm driver inherits any
#               ASAN_OPTIONS in the environment and runs its arms with leak
#               detection off by design; a job-wide ASAN_OPTIONS would change it.
set -uo pipefail

usage="usage: sanitizer_gate.sh <tsan|asan> <log file> <test binary> [test arguments...]"
mode="${1:?$usage}"
log="${2:?$usage}"
bin="${3:?$usage}"
shift 3

err() { echo "::error title=${mode^^} gate::$*"; }

case "$mode" in
  tsan)
    : "${TSAN_OPTIONS:?TSAN_OPTIONS must be set (the TSan job sets it)}"
    options="TSAN_OPTIONS=$TSAN_OPTIONS"
    runtime_sym=' __tsan_init$'
    runtime_lib='libtsan'
    any_line='ThreadSanitizer'
    report='WARNING: ThreadSanitizer: [a-z -]*'
    ;;
  asan)
    : "${ASAN_GATE_OPTIONS:?ASAN_GATE_OPTIONS must be set (the ASan job sets it)}"
    export ASAN_OPTIONS="$ASAN_GATE_OPTIONS"
    options="ASAN_OPTIONS=$ASAN_OPTIONS"
    runtime_sym=' __asan_init$'
    runtime_lib='libasan'
    any_line='AddressSanitizer|LeakSanitizer'
    report='ERROR: (AddressSanitizer|LeakSanitizer): [a-z -]*'
    ;;
  *)
    echo "$usage"
    exit 1
    ;;
esac

# A binary without the sanitizer runtime reports nothing and would read as clean.
[ -x "$bin" ] || { err "$bin is missing or not executable"; exit 1; }
runtime_syms=$(nm "$bin" 2>/dev/null | grep -c "$runtime_sym")
runtime_dyn=$(ldd "$bin" 2>/dev/null | grep -c "$runtime_lib")
if [ "${runtime_syms:-0}" -eq 0 ] && [ "${runtime_dyn:-0}" -eq 0 ]; then
  err "$bin carries no $mode runtime; a clean log from it would prove nothing"
  exit 1
fi

echo "$options"
# Judge only output from THIS run: no earlier log may survive to be read, and
# a tee that could not write the log fails the gate (a stale or partial log
# must never be scored as clean).
rm -f "$log"
"$bin" "$@" 2>&1 | tee "$log"
statuses=("${PIPESTATUS[@]}")
rc=${statuses[0]}
[ "${statuses[1]}" -eq 0 ] || { err "tee could not write $log (status ${statuses[1]}); nothing to judge"; exit 1; }

[ -s "$log" ] || { err "no output was captured in $log; nothing to judge"; exit 1; }
# Every grep reads the log as text (-a): the suite prints a NUL byte
# (rpc_envelope_tests echoes a ban address containing one), after which grep
# treats the log as binary and prints "binary file matches" instead of the
# lines. Counts (-c) are complete either way; -a keeps the printed lines too.
san_lines=$(grep -acE "$any_line" "$log")
reports=$(grep -acE "$report" "$log")
pass_pattern=${GATE_PASS_PATTERN:-'^Test module ".*" has passed with:'}
passed=$(grep -acE "$pass_pattern" "$log")
for n in "$san_lines" "$reports" "$passed"; do
  case "$n" in ''|*[!0-9]*) err "could not count the log ($n); refusing to call it clean"; exit 1 ;; esac
done

echo
echo "================ ${mode^^} gate ================"
echo "test binary exit status:            $rc"
echo "Boost 'has passed' summary lines:   $passed (1 required)"
grep -aE '^ +[0-9]+ (test cases?|assertions?) out of [0-9]+ (failed|aborted)' "$log" | sed 's/^ */Boost: /'
echo "sanitizer reports:                  $reports"
echo "lines mentioning the sanitizer:     $san_lines (0 required)"

problems=0
if [ "$rc" -ne 0 ]; then
  err "the test binary exited $rc"
  problems=$((problems + 1))
fi
if [ "$passed" -ne 1 ]; then
  err "Boost did not report the test module as passed"
  grep -aE '(fatal )?error: in "' "$log" | head -50
  problems=$((problems + 1))
fi
if [ "$san_lines" -ne 0 ]; then
  err "the sanitizer reported $reports problem(s); every report fails this leg"
  grep -aoE "$report" "$log" | sort | uniq -c
  problems=$((problems + 1))
fi
if [ "$problems" -ne 0 ]; then
  echo "${mode^^} gate FAILED: $problems of 3 checks."
  exit 1
fi
echo "${mode^^} gate passed: the module passed, the binary exited 0, and the sanitizer reported nothing."
