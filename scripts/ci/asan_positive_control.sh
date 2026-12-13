#!/usr/bin/env bash
# ASan leg positive control: proves the sanitizer-asan job's test step CAN fail on a
# memory error and on a leak.
#
# A sanitizer leg that cannot fail reads green whatever it finds; this one carried
# `|| true` on its test step until v4.6.0. This control compiles a small program with
# the SAME compiler, flags and ASan options as the leg's test binary (the options the
# gate script exports as ASAN_OPTIONS) and requires:
#
#   CLEAN arm (malloc, use, free)        exit 0 and no sanitizer output
#                                        <- a control that always fails proves nothing
#   UAF arm   (read after delete[])      an AddressSanitizer heap-use-after-free report
#                                        AND a non-zero exit
#   LEAK arm  (16 dropped heap blocks)   a LeakSanitizer report AND a non-zero exit
#                                        <- leak detection is on with these options
#
# It does not replace the deferred-reclamation UAF arms step, which proves that the
# project's own fixture reaches the free; this proves the gate's options report and fail.
#
# Required env: CXX, CXXFLAGS, LDFLAGS (the leg's) and ASAN_GATE_OPTIONS (the job's).
# Missing input is a failure, never a pass.
set -euo pipefail

SRC="${SRC:-scripts/ci/asan_positive_control.cpp}"
: "${CXX:?CXX must be set to the ASan leg compiler}"
: "${CXXFLAGS:?CXXFLAGS must be set to the ASan leg flags}"
: "${LDFLAGS:?LDFLAGS must be set to the ASan leg link flags}"
: "${ASAN_GATE_OPTIONS:?ASAN_GATE_OPTIONS must be set (the ASan job sets it)}"
[ -f "$SRC" ] || { echo "::error title=ASan control::control source not found: $SRC"; exit 1; }
export ASAN_OPTIONS="$ASAN_GATE_OPTIONS"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Flag strings are word-split on purpose.
# shellcheck disable=SC2086
"$CXX" $CXXFLAGS "$SRC" -o "$work/ctl" $LDFLAGS

clean_rc=0
uaf_rc=0
leak_rc=0
"$work/ctl" clean >"$work/clean.out" 2>&1 || clean_rc=$?
"$work/ctl" uaf   >"$work/uaf.out"   2>&1 || uaf_rc=$?
"$work/ctl" leak  >"$work/leak.out"  2>&1 || leak_rc=$?
clean_lines=$(grep -acE 'AddressSanitizer|LeakSanitizer' "$work/clean.out" || true)
uaf_reports=$(grep -ac 'ERROR: AddressSanitizer: heap-use-after-free' "$work/uaf.out" || true)
leak_reports=$(grep -ac 'ERROR: LeakSanitizer: detected memory leaks' "$work/leak.out" || true)
echo "ASAN_OPTIONS=$ASAN_OPTIONS"
echo "CLEAN arm: exit=$clean_rc sanitizer lines=$clean_lines | UAF arm: exit=$uaf_rc reports=$uaf_reports | LEAK arm: exit=$leak_rc reports=$leak_reports"

failures=0
if [ "$clean_rc" -ne 0 ] || [ "$clean_lines" -ne 0 ]; then
  echo "::error title=ASan control::the CLEAN arm failed, so the control proves nothing"
  cat "$work/clean.out"
  failures=$((failures + 1))
fi
if [ "$uaf_reports" -eq 0 ] || [ "$uaf_rc" -eq 0 ]; then
  echo "::error title=ASan control::a heap-use-after-free was not reported with a non-zero exit (reports=$uaf_reports exit=$uaf_rc)"
  cat "$work/uaf.out"
  failures=$((failures + 1))
fi
if [ "$leak_reports" -eq 0 ] || [ "$leak_rc" -eq 0 ]; then
  echo "::error title=ASan control::a leak was not reported with a non-zero exit (reports=$leak_reports exit=$leak_rc): LeakSanitizer is off or cannot fail"
  cat "$work/leak.out"
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "ASan positive control FAILED with $failures problem(s)."
  exit 1
fi
echo "ASan positive control passed: a use-after-free and a leak are each reported and fail the process, and clean code passes."
