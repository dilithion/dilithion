#!/bin/bash
# NETH-4 fold R3 (design 5.4): the fork stage lock <-> cs_main lock-order harness.
# SIX arms (two original + R5 C-19/A-1 + R6 deadlock-control), one PROCESS each (TSan's lock graph is process-global; the control must
# never share a process with the clean arm):
#   forward           the real stage -> cs_main edge (PassesWorkGate under the stage
#                     lock) plus CheckTimeout() on a second thread. MUST be clean:
#                     EXIT=0, 0 lock-order-inversions, 0 data races, reach counters full.
#   header-signal     (R5 C-19) SetHeaderForkPending under a cs_headers stand-in vs the
#                     stage -> cs_headers edge and Create/Cancel on a third thread. Clean.
#   header-signal-inverted  control: cs_headers -> stage. MUST report an inversion
#                     naming ForkStageMutex::lock.
#   a1-tip-advance    (R5 A-1) OnTipAdvanced concurrent with Create/Cancel/Reset. Clean.
#   deadlock-control  (fold R6, item 13) two plain mutexes taken in opposite orders: a certain
#                     deadlock. MUST end with EXIT=97 and the line DEADLOCK-WATCHDOG, which proves
#                     the watchdog bites. EVERY clean arm runs under the same watchdog: a hang (for
#                     example mutant M-R5r, SetHeaderForkPending taking the stage lock) is then the
#                     NAMED failure "DEADLOCK (watchdog rc 97)", deterministic, and does not rest on
#                     TSan printing its inversion report (it did in 1 run of 5) or on the timeout kill.
#   inverted-control  the same edge, then cs_main -> stage on another thread. MUST
#                     report >=1 lock-order-inversion AND one single report must name
#                     a CChainState mutex and a ForkManager mutex. Anything else means
#                     the instrument or the workload is inert and the forward arm is
#                     vacuous.
#
# Build first:  make TSAN=1 -j8 fork_stage_lock_order_tsan_tests
# Then:         scripts/run_fork_stage_lock_order_tsan.sh        (Linux/WSL only)
#               scripts/run_fork_stage_lock_order_tsan.sh --self-test   (parser only)

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
B=./fork_stage_lock_order_tsan_tests

# The control is accepted only if ONE lock-order-inversion report identifies, BY
# MUTEX, the intended pair: a mutex owned by CChainState (cs_main) and a different
# mutex owned by ForkManager (the stage mutex), both named in that report's "Cycle
# in lock order graph" line. OWNERSHIP RULE (as in the p2p14 runner): a mutex Mn
# belongs to class X iff frame #1 of one of ITS OWN stacks ("Mutex Mn ... created
# at / acquired here / previously acquired") is a method of X, and no stack of Mn has
# frame #1 in the other class. The stage mutex is locked through
# ForkStageMutex::lock (called by std::lock_guard), so frame #1 under
# pthread_mutex_lock is ForkStageMutex::lock; that class is accepted as the stage
# class too. Prints the count of qualifying reports.
control_reports_naming_both() {  # $1 = stderr file
  awk '
    function flush(  i, n, m, cm, sm) {
      if (inrep) {
        n = split(ms, a, " ")
        cm = ""; sm = ""
        for (i = 1; i <= n; i++) {
          m = a[i]
          if (cyc !~ (m "[^0-9]")) continue
          if (own[m, "C"] && !own[m, "S"]) cm = m
          if (own[m, "S"] && !own[m, "C"]) sm = m
        }
        if (cm != "" && sm != "" && cm != sm) q++
      }
      inrep = 0; cur = ""; got = 0; ms = ""; cyc = ""; delete own
    }
    /^=+$/ { flush(); next }
    /WARNING: ThreadSanitizer:/ { flush(); if ($0 ~ /lock-order-inversion/) inrep = 1; next }
    /^SUMMARY:/ { flush(); next }
    !inrep { next }
    /^ *Cycle in lock order graph:/ { cyc = $0 " "; next }
    /^ *Mutex M[0-9]+ .*(created at|acquired here|previously acquired).*:[ \t]*$/ {
      match($0, /M[0-9]+/); cur = substr($0, RSTART, RLENGTH); got = 0
      if (index(" " ms " ", " " cur " ") == 0) ms = ms " " cur
      next
    }
    /^[ \t]*$/ { cur = ""; got = 0; next }
    # Attribute a mutex by the FIRST frame that is not infrastructure. On
    # clang 18 + libstdc++ 13 the frames above the owning class are pthread /
    # __gthread / std:: lock wrappers (#0 pthread_mutex_lock, #1
    # __gthread_mutex_lock, #2 std::mutex::lock, #3 std::lock_guard, #4 the
    # class), so a fixed "frame #1" attributes every mutex to __gthread_mutex_lock.
    /^ *#[0-9]+ / && cur != "" && !got {
      f = $0; sub(/^ *#[0-9]+ +/, "", f)
      if (f ~ /^(__gthread|pthread_|__tsan|__interceptor|std::|__gnu_cxx|_M_)/ || f ~ /\/usr\/include\/c\+\+\//) next
      got = 1
      if (f ~ /^CChainState::/) own[cur, "C"] = 1
      if (f ~ /^(ForkManager|ForkStageMutex)::/) own[cur, "S"] = 1
      next
    }
    END { flush(); print q + 0 }
  ' "$1" 2>/dev/null
}

if [ "${1:-}" = "--self-test" ]; then
  d=$(mktemp -d) || exit 2
  trap 'rm -rf "$d"' EXIT
  HDR='WARNING: ThreadSanitizer: lock-order-inversion (potential deadlock) (pid=1)'
  CYC='  Cycle in lock order graph: M0 (0x1) => M1 (0x2) => M0'
  LK='    #0 pthread_mutex_lock <null>'
  # good: M1 (cs_main) locked directly by CChainState, M0 (stage) by ForkStageMutex::lock
  {
    echo "$HDR"; echo "$CYC"; echo
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "$LK"; echo "    #1 CChainState::MainLockGuard"; echo "    #2 ForkManager::PassesWorkGate"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in thread T2:"
    echo "$LK"; echo "    #1 ForkStageMutex::lock"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/good"
  # good via a ForkManager frame #1
  {
    echo "$HDR"; echo "$CYC"; echo
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "$LK"; echo "    #1 CChainState::HasBlockIndex"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in thread T2:"
    echo "$LK"; echo "    #1 ForkManager::CheckTimeout"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/good_fm"
  # negative: split across two reports (one lock each)
  {
    echo "$HDR"; echo "$CYC"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in main thread:"
    echo "$LK"; echo "    #1 CChainState::HasBlockIndex"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
    echo "=================="
    echo "$HDR"; echo "$CYC"; echo
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "$LK"; echo "    #1 ForkManager::CheckTimeout"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/split"
  # negative: unrelated locks
  {
    echo "$HDR"; echo "$CYC"; echo
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "$LK"; echo "    #1 CTxMemPool::AddTx"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in thread T2:"
    echo "$LK"; echo "    #1 CWallet::Lock"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/other"
  # negative: both names under a data race, not an inversion
  {
    echo "WARNING: ThreadSanitizer: data race (pid=1)"
    echo "    #1 CChainState"; echo "    #2 ForkManager"
    echo "SUMMARY: ThreadSanitizer: data race"
  } >"$d/race"
  # negative: unrelated mutexes whose CALLER frames (#2+) name both classes
  {
    echo "$HDR"; echo "$CYC"; echo
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "$LK"; echo "    #1 CTxMemPool::AddTx"; echo "    #2 CChainState::ConnectTip"; echo "    #3 ForkManager::CheckTimeout"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in thread T2:"
    echo "$LK"; echo "    #1 CWallet::Lock"; echo "    #2 ForkManager::PassesWorkGate"; echo "    #3 CChainState::ActivateBestChain"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/unrelated_callers"
  # negative: ONE mutex locked from both classes, the other unrelated
  {
    echo "$HDR"; echo "$CYC"; echo
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "$LK"; echo "    #1 CChainState::HasBlockIndex"; echo
    echo "  Mutex M1 previously acquired by the same thread here:"
    echo "$LK"; echo "    #1 ForkManager::CheckTimeout"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in thread T2:"
    echo "$LK"; echo "    #1 CWallet::Lock"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/one_mutex_both"
  # good, clang 18 + libstdc++ 13, VERBATIM from a real run: the TSan report of the
  # `inverted-control` arm built from this tree on WSL Ubuntu-24.04, clang++ 18.1.3 +
  # libstdc++ 13 (pid 2877, 2026-10-10). Trimmed only by dropping frames above #6 of
  # each stack and the "Thread T1 created by" block; every kept line is unedited.
  # Layout: #0 pthread_mutex_lock, #1 __gthread_mutex_lock, #2
  # __gthread_recursive_mutex_lock, #3 std::recursive_mutex::lock, then either
  # #4 ForkStageMutex::lock (stage mutex) or #4 std::lock_guard + #5
  # CChainState::MainLockGuard (cs_main). Replaces an earlier reconstructed fixture.
  cat >"$d/good_clang18" <<'FIXTURE_EOF'
==================
WARNING: ThreadSanitizer: lock-order-inversion (potential deadlock) (pid=2877)
  Cycle in lock order graph: M0 (0x555557658348) => M1 (0x5555576529b8) => M0

  Mutex M1 acquired here while holding mutex M0 in main thread:
    #0 pthread_mutex_lock <null> (fork_stage_lock_order_tsan_tests+0xb7b4e) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #1 __gthread_mutex_lock(pthread_mutex_t*) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:749:12 (fork_stage_lock_order_tsan_tests+0x18e133) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #2 __gthread_recursive_mutex_lock(pthread_mutex_t*) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:811:10 (fork_stage_lock_order_tsan_tests+0x18e0d5) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #3 std::recursive_mutex::lock() /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/mutex:120:17 (fork_stage_lock_order_tsan_tests+0x18f7b5) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #4 std::lock_guard<std::recursive_mutex>::lock_guard(std::recursive_mutex&) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/std_mutex.h:249:19 (fork_stage_lock_order_tsan_tests+0x18f6d9) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #5 CChainState::MainLockGuard::MainLockGuard(CChainState&) /home/will/tsan-neth4/src/consensus/chain.h:1595:15 (fork_stage_lock_order_tsan_tests+0x18e73c) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #6 ForkManager::PassesWorkGate(CBlock const&, uint256 const&, int, std::optional<bool>) /home/will/tsan-neth4/src/node/fork_manager.cpp:625:36 (fork_stage_lock_order_tsan_tests+0x525b91) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)

  Mutex M0 previously acquired by the same thread here:
    #0 pthread_mutex_lock <null> (fork_stage_lock_order_tsan_tests+0xb7b4e) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #1 __gthread_mutex_lock(pthread_mutex_t*) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:749:12 (fork_stage_lock_order_tsan_tests+0x18e133) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #2 __gthread_recursive_mutex_lock(pthread_mutex_t*) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:811:10 (fork_stage_lock_order_tsan_tests+0x18e0d5) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #3 std::recursive_mutex::lock() /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/mutex:120:17 (fork_stage_lock_order_tsan_tests+0x18f7b5) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #4 ForkStageMutex::lock() /home/will/tsan-neth4/src/node/fork_stage_mutex.h:26:12 (fork_stage_lock_order_tsan_tests+0x18ff09) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #5 std::lock_guard<ForkStageMutex>::lock_guard(ForkStageMutex&) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/std_mutex.h:249:19 (fork_stage_lock_order_tsan_tests+0x519999) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #6 (anonymous namespace)::ForwardOnce(ForkManager&, CBlock const&, uint256 const&) /home/will/tsan-neth4/src/test/fork_stage_lock_order_tsan_tests.cpp:97:16 (fork_stage_lock_order_tsan_tests+0x89a8ac) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)

  Mutex M0 acquired here while holding mutex M1 in thread T1:
    #0 pthread_mutex_lock <null> (fork_stage_lock_order_tsan_tests+0xb7b4e) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #1 __gthread_mutex_lock(pthread_mutex_t*) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:749:12 (fork_stage_lock_order_tsan_tests+0x18e133) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #2 __gthread_recursive_mutex_lock(pthread_mutex_t*) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:811:10 (fork_stage_lock_order_tsan_tests+0x18e0d5) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #3 std::recursive_mutex::lock() /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/mutex:120:17 (fork_stage_lock_order_tsan_tests+0x18f7b5) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #4 ForkStageMutex::lock() /home/will/tsan-neth4/src/node/fork_stage_mutex.h:26:12 (fork_stage_lock_order_tsan_tests+0x18ff09) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #5 std::lock_guard<ForkStageMutex>::lock_guard(ForkStageMutex&) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/std_mutex.h:249:19 (fork_stage_lock_order_tsan_tests+0x519999) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #6 main::$_3::operator()() const /home/will/tsan-neth4/src/test/fork_stage_lock_order_tsan_tests.cpp:180:24 (fork_stage_lock_order_tsan_tests+0x89c3c1) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)

  Mutex M1 previously acquired by the same thread here:
    #0 pthread_mutex_lock <null> (fork_stage_lock_order_tsan_tests+0xb7b4e) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #1 __gthread_mutex_lock(pthread_mutex_t*) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:749:12 (fork_stage_lock_order_tsan_tests+0x18e133) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #2 __gthread_recursive_mutex_lock(pthread_mutex_t*) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:811:10 (fork_stage_lock_order_tsan_tests+0x18e0d5) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #3 std::recursive_mutex::lock() /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/mutex:120:17 (fork_stage_lock_order_tsan_tests+0x18f7b5) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #4 std::lock_guard<std::recursive_mutex>::lock_guard(std::recursive_mutex&) /usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/std_mutex.h:249:19 (fork_stage_lock_order_tsan_tests+0x18f6d9) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #5 CChainState::MainLockGuard::MainLockGuard(CChainState&) /home/will/tsan-neth4/src/consensus/chain.h:1595:15 (fork_stage_lock_order_tsan_tests+0x18e73c) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)
    #6 main::$_3::operator()() const /home/will/tsan-neth4/src/test/fork_stage_lock_order_tsan_tests.cpp:179:40 (fork_stage_lock_order_tsan_tests+0x89c39b) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07)

SUMMARY: ThreadSanitizer: lock-order-inversion (potential deadlock) (/home/will/tsan-neth4/fork_stage_lock_order_tsan_tests+0xb7b4e) (BuildId: 2e65354687eb092a94950deedeb55486d5413f07) in pthread_mutex_lock
==================
FIXTURE_EOF
  # negative, the REAL clang 18 layout (rebuilt from good_clang18's frames): each
  # stack runs #0 pthread_mutex_lock, #1 __gthread_mutex_lock, #2
  # __gthread_recursive_mutex_lock, #3 std::recursive_mutex::lock, #4
  # std::lock_guard, #5 the OWNING class - here the unrelated CTxMemPool / CWallet -
  # and only the #6 CALLER frames name ForkManager / CChainState. Must stay rejected.
  W0='    #0 pthread_mutex_lock <null> (t+0x1)'
  W1='    #1 __gthread_mutex_lock(pthread_mutex_t*) /usr/include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:749:12 (t+0x2)'
  W2='    #2 __gthread_recursive_mutex_lock(pthread_mutex_t*) /usr/include/x86_64-linux-gnu/c++/13/bits/gthr-default.h:811:10 (t+0x3)'
  W3='    #3 std::recursive_mutex::lock() /usr/include/c++/13/mutex:120:17 (t+0x4)'
  W4='    #4 std::lock_guard<std::recursive_mutex>::lock_guard(std::recursive_mutex&) /usr/include/c++/13/bits/std_mutex.h:249:19 (t+0x5)'
  {
    echo "$HDR"; echo "$CYC"; echo
    echo "  Mutex M1 acquired here while holding mutex M0 in main thread:"
    echo "$W0"; echo "$W1"; echo "$W2"; echo "$W3"; echo "$W4"
    echo "    #5 CTxMemPool::AddTx() /src/mempool.cpp:1:1 (t+0x6)"
    echo "    #6 ForkManager::PassesWorkGate(CBlock const&, uint256 const&, int) /src/fork_manager.cpp:625:36 (t+0x7)"; echo
    echo "  Mutex M0 acquired here while holding mutex M1 in thread T2:"
    echo "$W0"; echo "$W1"; echo "$W2"; echo "$W3"; echo "$W4"
    echo "    #5 CWallet::Lock() /src/wallet.cpp:1:1 (t+0x8)"
    echo "    #6 CChainState::ActivateBestChain() /src/chain.cpp:1:1 (t+0x9)"; echo
    echo "SUMMARY: ThreadSanitizer: lock-order-inversion"
  } >"$d/wrong_pair_clang18"
  bad=0
  for n in good good_fm good_clang18; do
    [ "$(control_reports_naming_both "$d/$n")" -eq 1 ] || { echo "SELF-TEST FAIL: positive fixture '$n' not accepted"; bad=1; }
  done
  for n in split other race unrelated_callers one_mutex_both wrong_pair_clang18; do
    [ "$(control_reports_naming_both "$d/$n")" -eq 0 ] || { echo "SELF-TEST FAIL: negative fixture '$n' accepted"; bad=1; }
  done
  [ "$bad" -eq 0 ] && echo "SELF-TEST PASS: 3 positive and 6 negative control fixtures"
  exit "$bad"
fi

if [ ! -x "$B" ]; then
  echo "FATAL: $B not built. Run: make TSAN=1 -j8 fork_stage_lock_order_tsan_tests"
  exit 2
fi

# "It ran" is not "it was instrumented": nm -D (the symbols are dynamic).
SYMS=$(nm -D "$B" 2>/dev/null | grep -c tsan)
LINKED=$(ldd "$B" 2>/dev/null | grep -c libtsan)
echo "TSAN_SYMS_DYNAMIC=${SYMS}  LIBTSAN_LINKED=${LINKED}"
if [ "$SYMS" -eq 0 ] && [ "$LINKED" -eq 0 ]; then
  echo "FATAL: no ThreadSanitizer runtime in this binary - any result would be meaningless"
  exit 2
fi

export TSAN_OPTIONS="detect_deadlocks=1:second_deadlock_stack=1:halt_on_error=0"

OUT=$(mktemp -d) || exit 2
trap 'rm -rf "$OUT"' EXIT
ARMS="forward inverted-control header-signal header-signal-inverted a1-tip-advance deadlock-control"
fail=0
declare -A RC INV DR
for arm in $ARMS; do
  echo "================ ARM: ${arm} ================"
  # setarch -R: without it TSan aborts before main ("unexpected memory mapping").
  timeout -k 5 120 setarch "$(uname -m)" -R "$B" "${arm}" >"$OUT/${arm}.out" 2>"$OUT/${arm}.err"
  rc=$?
  RC[$arm]=$rc
  echo "EXIT=${rc}"
  inv=$(grep -c 'lock-order-inversion' "$OUT/${arm}.err" 2>/dev/null); INV[$arm]=${inv:-0}
  dr=$(grep -c 'WARNING: ThreadSanitizer: data race' "$OUT/${arm}.err" 2>/dev/null); DR[$arm]=${dr:-0}
  echo "INVERSION_REPORTS=${INV[$arm]}  DATA_RACE_REPORTS=${DR[$arm]}"
  grep -E 'REACH' "$OUT/${arm}.out" 2>/dev/null
  case "$arm" in
    forward)
      if [ "$rc" -eq 97 ]; then echo "FAIL: arm '$arm' DEADLOCK (watchdog rc 97): $(grep -m1 DEADLOCK-WATCHDOG "$OUT/${arm}.err")"; fail=1
      elif [ "$rc" -ne 0 ]; then echo "FAIL: arm '$arm' exited ${rc} (3 = a reach counter fell short or a harness defect; 124/137 = hung past the runner timeout)"; fail=1; fi
      [ "${INV[$arm]}" -eq 0 ] || { echo "FAIL: arm '$arm' reported ${INV[$arm]} lock-order-inversion(s)"; fail=1; }
      [ "${DR[$arm]}" -eq 0 ] || { echo "FAIL: arm '$arm' reported ${DR[$arm]} data race(s)"; fail=1; } ;;
    header-signal|a1-tip-advance)
      if [ "$rc" -eq 97 ]; then echo "FAIL: arm '$arm' DEADLOCK (watchdog rc 97): $(grep -m1 DEADLOCK-WATCHDOG "$OUT/${arm}.err")"; fail=1
      elif [ "$rc" -ne 0 ]; then echo "FAIL: arm '$arm' exited ${rc} (3 = a reach counter fell short or a harness defect; 124/137 = hung past the runner timeout)"; fail=1; fi
      [ "${INV[$arm]}" -eq 0 ] || { echo "FAIL: arm '$arm' reported ${INV[$arm]} lock-order-inversion(s)"; fail=1; }
      [ "${DR[$arm]}" -eq 0 ] || { echo "FAIL: arm '$arm' reported ${DR[$arm]} data race(s)"; fail=1; } ;;
    header-signal-inverted)
      # control for header-signal: the stand-in cs_headers -> stage edge must be REPORTED
      # and the report must name the stage mutex (ForkStageMutex::lock).
      if [ "${INV[$arm]}" -ge 1 ] && grep -q 'ForkStageMutex::lock' "$OUT/${arm}.err"; then
        echo "CONTROL FIRED: lock-order-inversion naming the stage mutex (cs_headers -> stage)"
      else
        echo "FAIL: header-signal control did not report an inversion naming the stage mutex (exit ${rc}) - the header-signal arm proves nothing"
        fail=1
      fi ;;
    deadlock-control)
      if [ "$rc" -eq 97 ] && grep -q 'DEADLOCK-WATCHDOG' "$OUT/${arm}.err"; then
        echo "CONTROL FIRED: the deadlocked pair was ended by the watchdog with rc 97"
      else
        echo "FAIL: deadlock-control did not end with the watchdog (exit ${rc}) - a hang in a clean arm would not be named"
        fail=1
      fi ;;
    inverted-control)
      nboth=$(control_reports_naming_both "$OUT/${arm}.err"); nboth=${nboth:-0}
      if [ "${INV[$arm]}" -ge 1 ] && [ "$nboth" -ge 1 ]; then
        echo "CONTROL FIRED: a single lock-order-inversion report names cs_main (CChainState) and the stage mutex (ForkManager)"
      elif [ "${INV[$arm]}" -ge 1 ]; then
        echo "FAIL: control reported an inversion with no single report naming both CChainState and ForkManager - wrong locks; the forward arm proves nothing"
        fail=1
      else
        echo "FAIL: control produced NO inversion report (exit ${rc}) - instrumentation or workload is inert; the forward arm proves nothing"
        fail=1
      fi ;;
  esac
done

echo "================ SUMMARY ================"
printf '%-17s %5s %11s %11s\n' arm EXIT inversions data-races
for arm in $ARMS; do
  printf '%-17s %5s %11s %11s\n' "$arm" "${RC[$arm]}" "${INV[$arm]}" "${DR[$arm]}"
done
if [ "$fail" -ne 0 ]; then
  echo "RESULT: FAIL - the fork stage lock / cs_main order guard is not satisfied on this tree"
  exit 1
fi
echo "RESULT: PASS - clean arms clean, all three controls fired"
exit 0
