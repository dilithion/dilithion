#!/bin/bash
# Run all SIX arms of the P2P-14/15 cs_headers<->cs_main lock-inversion harness
# (L5 R3 added `invalidate-if` and `inverted-control`; one PROCESS per arm, because
# TSan's lock graph is process-global and the control must never share a process
# with a clean arm).
#
# Build first:  make TSAN=1 -j8 p2p14_lock_inversion_tsan_tests
# Then:         scripts/run_p2p14_lock_inversion_tsan.sh
#
# EXPECTED ON THE UNFIXED TREE (this is a RED baseline, not a passing test):
#   registered    -> HANGS (timeout, exit 124) and TSan reports lock-order-inversion
#   unregistered  -> exits 0 cleanly with 0 reports
# After the lock order is fixed, the registered arm should also exit 0 with 0 reports.
#
# The two arms differ by ONE line inside the binary (the RegisterTipUpdateCallback
# copied from dilithion-node.cpp:4199 (dilv-node.cpp:4051)). The unregistered arm is the control: it
# proves a clean result is not just the harness failing to wire the cycle up.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
B=./p2p14_lock_inversion_tsan_tests

# R5 fold (LOW c) + R6 fold (mutex identity): the control is accepted only if ONE
# lock-order-inversion report identifies, BY MUTEX, the intended pair: a mutex
# owned by CChainState (cs_main) and a different mutex owned by CHeadersManager
# (cs_headers), both named in that report's "Cycle in lock order graph" line.
# Each report is parsed separately (a report starts at its "lock-order-inversion"
# WARNING line and ends at its SUMMARY line, the next ThreadSanitizer WARNING, or
# a ==== separator).
#
# OWNERSHIP RULE (R6): a mutex Mn belongs to class X iff frame #1 (the frame right
# after pthread_mutex_lock / pthread_mutex_init) of one of ITS OWN stacks is a method
# of X, and no stack of Mn has frame #1 in the other class. Its own stacks are the
# sections "Mutex Mn (..) created at:", "Mutex Mn acquired here while holding ..." and
# "Mutex Mn previously acquired by the same thread here:". Real TSan reports for
# this harness carry NO "created at" section (M0 is heap, M1 is a stack/global
# object), so the acquisition stacks are the reliable carrier; frame #1 is the direct
# locker, so an unrelated mutex whose DEEPER caller frames mention both classes does
# not qualify. Prints the count of qualifying reports.
control_reports_naming_both() {  # $1 = stderr file
  awk '
    function flush(  i, n, m, cm, hm) {
      if (inrep) {
        n = split(ms, a, " ")
        cm = ""; hm = ""
        for (i = 1; i <= n; i++) {
          m = a[i]
          if (cyc !~ (m "[^0-9]")) continue          # must be in the cycle line
          if (own[m, "C"] && !own[m, "H"]) cm = m
          if (own[m, "H"] && !own[m, "C"]) hm = m
        }
        if (cm != "" && hm != "" && cm != hm) q++
      }
      inrep = 0; cur = ""; got = 0; ms = ""; cyc = ""; delete own
    }
    /^=+$/ { flush(); next }
    /WARNING: ThreadSanitizer:/ { flush(); if ($0 ~ /lock-order-inversion/) inrep = 1; next }
    /^SUMMARY:/ { flush(); next }
    !inrep { next }
    /^ *Cycle in lock order graph:/ { cyc = $0 " "; next }
    /^ *Mutex M[0-9]+ .*(created at|acquired here|previously acquired).*:[ 	]*$/ {
      match($0, /M[0-9]+/); cur = substr($0, RSTART, RLENGTH); got = 0
      if (index(" " ms " ", " " cur " ") == 0) ms = ms " " cur
      next
    }
    /^[ 	]*$/ { cur = ""; got = 0; next }
    # Attribute a mutex by the FIRST frame that is not infrastructure (fold R6 item 14, found when this runner was
    # first wired into CI). On clang + libstdc++ 13 the frames above the owning class are pthread / __gthread / std::
    # lock wrappers (#0 pthread_mutex_lock, #1 __gthread_mutex_lock, #2 std::mutex::lock, #3 std::lock_guard, #4 the
    # class), so a fixed "frame #1" attributed every mutex to __gthread_mutex_lock and the control could never be
    # accepted. Same rule as scripts/run_fork_stage_lock_order_tsan.sh.
    /^ *#[0-9]+ / && cur != "" && !got {
      f = $0; sub(/^ *#[0-9]+ +/, "", f)
      if (f ~ /^(__gthread|pthread_|__tsan|__interceptor|std::|__gnu_cxx|_M_)/ || f ~ /\/usr\/include\/c\+\+\//) next
      got = 1
      if (f ~ /^CChainState::/) own[cur, "C"] = 1
      if (f ~ /^CHeadersManager::/) own[cur, "H"] = 1
      next
    }
    END { flush(); print q + 0 }
  ' "$1" 2>/dev/null
}

if [ "${1:-}" = "--self-test" ]; then
  d=$(mktemp -d) || exit 2
  trap 'rm -rf "$d"' EXIT
  hdr='WARNING: ThreadSanitizer: lock-order-inversion (potential deadlock) (pid=1)'
  cyc='  Cycle in lock order graph: M0 (0x1) => M1 (0x2) => M0

'
  lk='    #0 pthread_mutex_lock <null>
'
  # good (real-report shape, no "created at"): M0 locked directly by CHeadersManager, M1 by CChainState
  printf '%s
%b  Mutex M1 acquired here while holding mutex M0 in main thread:
%b    #1 CChainState::HasBlockIndex
    #2 CHeadersManager::ProcessHeaders

  Mutex M0 acquired here while holding mutex M1 in thread T2:
%b    #1 CHeadersManager::InvalidateHeader

SUMMARY: ThreadSanitizer: lock-order-inversion
' "$hdr" "$cyc" "$lk" "$lk" >"$d/good"
  # good-created: ownership carried by "created at" stacks instead
  printf '%s
%b  Mutex M0 (0x1) created at:
    #0 pthread_mutex_init
    #1 CChainState::CChainState

  Mutex M1 (0x2) created at:
    #0 pthread_mutex_init
    #1 CHeadersManager::CHeadersManager

SUMMARY: ThreadSanitizer: lock-order-inversion
' "$hdr" "$cyc" >"$d/good_created"
  # negative 1: split across two reports (one lock each)
  printf '%s
  Cycle in lock order graph: M0 (0x1) => M1 (0x2) => M0

  Mutex M0 acquired here while holding mutex M1 in main thread:
%b    #1 CChainState::HasBlockIndex

SUMMARY: ThreadSanitizer: lock-order-inversion
==================
%s
%b  Mutex M1 acquired here while holding mutex M0 in main thread:
%b    #1 CHeadersManager::ProcessHeaders

SUMMARY: ThreadSanitizer: lock-order-inversion
' "$hdr" "$lk" "$hdr" "$cyc" "$lk" >"$d/split"
  # negative 2: unrelated locks
  printf '%s
%b  Mutex M1 acquired here while holding mutex M0 in main thread:
%b    #1 CTxMemPool::AddTx

  Mutex M0 acquired here while holding mutex M1 in thread T2:
%b    #1 CWallet::Lock

SUMMARY: ThreadSanitizer: lock-order-inversion
' "$hdr" "$cyc" "$lk" "$lk" >"$d/other"
  # negative 3: split with no SUMMARY lines and no separator (WARNING-to-WARNING boundary)
  printf '%s
  Mutex M1 acquired here while holding mutex M0 in main thread:
%b    #1 CChainState::HasBlockIndex
%s
  Mutex M1 acquired here while holding mutex M0 in main thread:
%b    #1 CHeadersManager::ProcessHeaders
' "$hdr" "$lk" "$hdr" "$lk" >"$d/split_nosum"
  # negative 4: both names present but under a non-inversion report (a data race)
  printf 'WARNING: ThreadSanitizer: data race (pid=1)
    #1 CChainState
    #2 CHeadersManager
SUMMARY: ThreadSanitizer: data race
' >"$d/race"
  # negative 5 (R6): inversion between two UNRELATED mutexes whose caller frames (#2+) name BOTH classes
  printf '%s
%b  Mutex M1 acquired here while holding mutex M0 in main thread:
%b    #1 CTxMemPool::AddTx
    #2 CChainState::ConnectTip
    #3 CHeadersManager::ProcessHeaders

  Mutex M0 acquired here while holding mutex M1 in thread T2:
%b    #1 CWallet::Lock
    #2 CHeadersManager::InvalidateHeader
    #3 CChainState::ActivateBestChain

SUMMARY: ThreadSanitizer: lock-order-inversion
' "$hdr" "$cyc" "$lk" "$lk" >"$d/unrelated_callers"
  # negative 6 (R6): ONE mutex locked from both classes, the other unrelated (no distinct chain/headers pair)
  printf '%s
%b  Mutex M1 acquired here while holding mutex M0 in main thread:
%b    #1 CChainState::HasBlockIndex

  Mutex M1 previously acquired by the same thread here:
%b    #1 CHeadersManager::ProcessHeaders

  Mutex M0 acquired here while holding mutex M1 in thread T2:
%b    #1 CWallet::Lock

SUMMARY: ThreadSanitizer: lock-order-inversion
' "$hdr" "$cyc" "$lk" "$lk" "$lk" >"$d/one_mutex_both"
  # good_wrapped (fold R6 item 14): the REAL clang+libstdc++ 13 shape, owner class only after the lock wrappers.
  {
    echo "$hdr"; printf '%b' "$cyc"
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "    #0 pthread_mutex_lock <null>"; echo "    #1 __gthread_mutex_lock(pthread_mutex_t*) /usr/include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:749"
    echo "    #2 std::recursive_mutex::lock() /usr/include/c++/13/mutex:120"; echo "    #3 std::lock_guard<std::recursive_mutex>::lock_guard"
    echo "    #4 CChainState::HasBlockIndex(uint256 const&) const chain.cpp:488"; echo "    #5 CHeadersManager::ProcessHeaders"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in thread T2:"
    echo "    #0 pthread_mutex_lock <null>"; echo "    #1 __gthread_mutex_lock(pthread_mutex_t*) gthr-default.h:749"
    echo "    #2 std::mutex::lock() std_mutex.h:113"; echo "    #3 std::lock_guard<std::mutex>::lock_guard"
    echo "    #4 CHeadersManager::InvalidateHeader(uint256 const&) headers_manager.cpp:2729"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/good_wrapped"
  # wrapper_only: every frame is infrastructure, so no owner can be named -> must NOT be accepted.
  {
    echo "$hdr"; printf '%b' "$cyc"
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "    #0 pthread_mutex_lock <null>"; echo "    #1 __gthread_mutex_lock(pthread_mutex_t*) gthr-default.h:749"; echo "    #2 std::mutex::lock() std_mutex.h:113"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in thread T2:"
    echo "    #0 pthread_mutex_lock <null>"; echo "    #1 __gthread_mutex_lock(pthread_mutex_t*) gthr-default.h:749"; echo "    #2 std::mutex::lock() std_mutex.h:113"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/wrapper_only"
  bad=0
  for n in good good_created good_wrapped; do
    [ "$(control_reports_naming_both "$d/$n")" -eq 1 ] || { echo "SELF-TEST FAIL: positive fixture '$n' not accepted"; bad=1; }
  done
  for n in split other split_nosum race unrelated_callers one_mutex_both wrapper_only; do
    [ "$(control_reports_naming_both "$d/$n")" -eq 0 ] || { echo "SELF-TEST FAIL: negative fixture '$n' accepted"; bad=1; }
  done
  [ "$bad" -eq 0 ] && echo "SELF-TEST PASS: 3 positive and 7 negative control fixtures"
  exit "$bad"
fi

if [ ! -x "$B" ]; then
  echo "FATAL: $B not built. Run: make TSAN=1 -j8 p2p14_lock_inversion_tsan_tests"
  exit 2
fi

# "It ran" is not "it was instrumented". A TSan build that silently lost its
# instrumentation runs clean and looks identical to a pass. NOTE: nm -C reports
# 0 here even when correct -- the symbols are dynamic, so query nm -D.
SYMS=$(nm -D "$B" 2>/dev/null | grep -c tsan)
LINKED=$(ldd "$B" 2>/dev/null | grep -c libtsan)
echo "TSAN_SYMS_DYNAMIC=${SYMS}  LIBTSAN_LINKED=${LINKED}"
if [ "$SYMS" -eq 0 ] && [ "$LINKED" -eq 0 ]; then
  echo "FATAL: no ThreadSanitizer runtime in this binary — any result would be meaningless"
  exit 2
fi

export TSAN_OPTIONS="detect_deadlocks=1:second_deadlock_stack=1:halt_on_error=0"

# Arms, in order. Verdict classes:
#   clean    EXIT=0, 0 lock-order-inversions, 0 data races, reach counters > 0
#   evidence accessor-unsafe: the PRE-FIX pointer-escape pattern; data races are
#            EXPECTED and printed, but are not a pass criterion (see the harness
#            comment: the safe arm is not its control). EXIT must be 0.
#   control  inverted-control: MUST report >=1 lock-order-inversion or hang
#            (124/137/143). Anything else means the instrumentation or the
#            workload is inert and every clean arm above is vacuous.
ARMS="registered unregistered accessor-unsafe accessor-safe invalidate-if inverted-control"
fail=0
declare -A RC INV DR REACH
for arm in $ARMS; do
  echo "================ ARM: ${arm} ================"
  # setarch -R: without it TSan aborts before main with "unexpected memory
  # mapping" on modern kernels, which looks like TSan being broken and is not.
  timeout -k 5 120 setarch "$(uname -m)" -R "$B" "${arm}" \
    >"/tmp/p2p14_${arm}.out" 2>"/tmp/p2p14_${arm}.err"
  rc=$?
  RC[$arm]=$rc
  echo "EXIT=${rc}"
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ] || [ "$rc" -eq 143 ]; then
    echo "VERDICT: HUNG - a real deadlock, not merely an observed inversion"
  fi
  # grep -c PRINTS 0 and RETURNS 1 on no match, so no `|| echo 0` fallback.
  inv=$(grep -c 'lock-order-inversion' "/tmp/p2p14_${arm}.err" 2>/dev/null); INV[$arm]=${inv:-0}
  dr=$(grep -c 'WARNING: ThreadSanitizer: data race' "/tmp/p2p14_${arm}.err" 2>/dev/null); DR[$arm]=${dr:-0}
  echo "INVERSION_REPORTS=${INV[$arm]}  DATA_RACE_REPORTS=${DR[$arm]}"
  grep -E 'EDGE-|REACH|p2p1415-accessor\] reads' "/tmp/p2p14_${arm}.out" 2>/dev/null
  num() { grep -oE "$1=[0-9]+" "/tmp/p2p14_${arm}.out" 2>/dev/null | grep -oE '[0-9]+' | head -1; }
  a=$(num landed); b=$(num 'callback fired'); c=$(num committed); x=$(num 'invalidations')
  rd=$(num reads); wr=$(num writes)
  a=${a:-0}; b=${b:-0}; c=${c:-0}; x=${x:-0}; rd=${rd:-0}; wr=${wr:-0}
  case "$arm" in
    registered)       REACH[$arm]="A=${a} B=${b}"; [ "$a" -gt 0 ] && [ "$b" -gt 0 ] || { echo "FAIL: ${arm} did not reach both edges"; fail=1; } ;;
    unregistered)     REACH[$arm]="A=${a} B=${b}"; [ "$a" -gt 0 ] || { echo "FAIL: ${arm} did not reach the forward edge"; fail=1; } ;;
    accessor-*)       REACH[$arm]="reads=${rd} writes=${wr}"; [ "$rd" -gt 0 ] && [ "$wr" -gt 0 ] || { echo "FAIL: ${arm} a thread did no work"; fail=1; } ;;
    invalidate-if)    REACH[$arm]="A=${a} B=${b} C_committed=${c}"; [ "$a" -gt 0 ] && [ "$b" -gt 0 ] && [ "$c" -eq 200 ] || { echo "FAIL: ${arm} reach guards (A>0, B>0, C_committed==200)"; fail=1; } ;;
    inverted-control) REACH[$arm]="A=${a} B=${b} X=${x}" ;;
  esac
  case "$arm" in
    inverted-control)
      # L5 R4 (LOW c): a bare timeout or ANY inversion report is not enough. The
      # control is accepted only when TSan's report NAMES THE INTENDED LOCKS: the
      # mutex-creation stacks inside one lock-order-inversion report must show both
      # CChainState (cs_main) and CHeadersManager (cs_headers). A hang with no report,
      # or an inversion between some other pair, leaves the clean arms unproven.
      nboth=$(control_reports_naming_both "/tmp/p2p14_${arm}.err"); nboth=${nboth:-0}
      if [ "${INV[$arm]}" -ge 1 ] && [ "$nboth" -ge 1 ]; then
        echo "CONTROL FIRED: a single lock-order-inversion report names cs_main (CChainState) and cs_headers (CHeadersManager)"
      elif [ "${INV[$arm]}" -ge 1 ]; then
        echo "FAIL: control reported an inversion that has no single report naming both CChainState and CHeadersManager - wrong locks; the clean arms prove nothing"
        fail=1
      else
        echo "FAIL: control produced NO inversion report (exit ${rc}; a bare hang/timeout does not count) - instrumentation or workload is inert; the clean arms prove nothing"
        fail=1
      fi ;;
    accessor-unsafe)
      # TSan exits 66 when it reported a race, so 0 and 66 are both a normal end here;
      # anything else (134 abort, 124 hang, 3 harness defect) is a failure.
      { [ "$rc" -eq 0 ] || [ "$rc" -eq 66 ]; } || { echo "FAIL: arm '$arm' exited ${rc}"; fail=1; }
      [ "${INV[$arm]}" -eq 0 ] || { echo "FAIL: arm '$arm' reported ${INV[$arm]} lock-order-inversion(s)"; fail=1; }
      if [ "${DR[$arm]}" -ge 1 ]; then
        echo "EVIDENCE ARM: ${DR[$arm]} data race(s) from the pre-fix pointer-escape pattern (expected)"
      else
        echo "WARN: evidence arm reported 0 data races this run (timing-dependent; informational, not a pass criterion)"
      fi ;;
    *)
      [ "$rc" -eq 0 ] || { echo "FAIL: arm '$arm' exited ${rc} (124 = hung = the deadlock reproduced)"; fail=1; }
      [ "${INV[$arm]}" -eq 0 ] || { echo "FAIL: arm '$arm' reported ${INV[$arm]} lock-order-inversion(s)"; fail=1; }
      [ "${DR[$arm]}" -eq 0 ] || { echo "FAIL: arm '$arm' reported ${DR[$arm]} data race(s)"; fail=1; } ;;
  esac
done

echo "================ SUMMARY ================"
printf '%-17s %5s %11s %11s  %s\n' arm EXIT inversions data-races reach
for arm in $ARMS; do
  printf '%-17s %5s %11s %11s  %s\n' "$arm" "${RC[$arm]}" "${INV[$arm]}" "${DR[$arm]}" "${REACH[$arm]:-}"
done

# This script's exit status is the verdict (a harness built to demonstrate a
# deadlock must be able to FAIL a build; an earlier version ended on an echo and
# exited 0 over a hung arm). On the pre-#183 tree the registered arm hangs and
# this exits 1 - that is correct, do not relax it.
if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL - the cs_headers/cs_main lock-order guard is not satisfied on this tree"
    exit 1
fi
echo "RESULT: PASS - clean arms clean, evidence arm exited 0, control fired"
exit 0
