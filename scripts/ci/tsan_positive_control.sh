#!/usr/bin/env bash
# TSan leg positive control: proves the sanitizer-tsan job CAN fail on a data race.
#
# A sanitizer leg that cannot fail reads green whatever it finds; this one carried
# `|| true` on its test step until v4.6.0. This control compiles a two-thread counter
# with the SAME compiler, flags and TSAN_OPTIONS as the leg's test binary and requires:
#
#   CLEAN arm (increments under a mutex)  exit 0 and no ThreadSanitizer output
#                                         <- a control that always fails proves nothing
#   RACE arm  (unsynchronised increments) a data race report AND a non-zero exit
#                                         <- a report fails the process, so the leg can go red
#
# If a flag or option change ever stops TSan reporting, or stops a report failing the
# process, this step goes red instead of the test step reading green.
#
# Required env: CXX, CXXFLAGS, LDFLAGS (the leg's) and TSAN_OPTIONS (the job's).
# Missing input is a failure, never a pass.
set -euo pipefail

SRC="${SRC:-scripts/ci/tsan_positive_control.cpp}"
: "${CXX:?CXX must be set to the TSan leg compiler}"
: "${CXXFLAGS:?CXXFLAGS must be set to the TSan leg flags}"
: "${LDFLAGS:?LDFLAGS must be set to the TSan leg link flags}"
: "${TSAN_OPTIONS:?TSAN_OPTIONS must be set (the TSan job sets it)}"
[ -f "$SRC" ] || { echo "::error title=TSan control::control source not found: $SRC"; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Flag strings are word-split on purpose.
# shellcheck disable=SC2086
"$CXX" $CXXFLAGS "$SRC" -o "$work/ctl" $LDFLAGS -pthread

clean_rc=0
race_rc=0
"$work/ctl" clean >"$work/clean.out" 2>&1 || clean_rc=$?
"$work/ctl" race  >"$work/race.out"  2>&1 || race_rc=$?
clean_lines=$(grep -c 'ThreadSanitizer' "$work/clean.out" || true)
race_reports=$(grep -c 'WARNING: ThreadSanitizer: data race' "$work/race.out" || true)
echo "TSAN_OPTIONS=$TSAN_OPTIONS"
echo "CLEAN arm: exit=$clean_rc ThreadSanitizer lines=$clean_lines | RACE arm: exit=$race_rc data race reports=$race_reports"

failures=0
if [ "$clean_rc" -ne 0 ] || [ "$clean_lines" -ne 0 ]; then
  echo "::error title=TSan control::the CLEAN arm failed, so the control proves nothing"
  cat "$work/clean.out"
  failures=$((failures + 1))
fi
if [ "$race_reports" -eq 0 ]; then
  echo "::error title=TSan control::a data race produced no report: ThreadSanitizer is not active with these flags"
  cat "$work/race.out"
  failures=$((failures + 1))
elif [ "$race_rc" -eq 0 ]; then
  echo "::error title=TSan control::a data race was reported but the process exited 0: this leg cannot fail on a report"
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "TSan positive control FAILED with $failures problem(s)."
  exit 1
fi
echo "TSan positive control passed: a data race is reported and fails the process, and clean code passes."
