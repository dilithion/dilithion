// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// v4.6.0 lane E: how many of a component's threads are INSIDE their thread
// function right now.
//
// Each thread function of a component whose threads can hold a raw CNode*
// declares a LiveThreadScope as its FIRST statement, so the count covers every
// way out of the function (a return, a break out of the loop, an exception).
// The component's Stop() snapshots the count BEFORE it signals the stop, and
// logs it in its "[Shutdown] joined: ..." COMPLETION marker next to the number
// of threads it actually joined.
//
// Why: scripts/shutdown_unwind_order_test.sh asserts that every CNode* holder
// was joined before CConnman frees the CNodes. That order holds VACUOUSLY for a
// holder whose threads never started or had already exited, so the arm also
// requires "running when the stop began" >= 1. A thread cannot be running when
// its Stop() begins and not running when the unwind that called that Stop()
// began, because nothing on the unwind path starts one of these threads.
//
// Diagnostic only: the count never gates behaviour.

#ifndef DILITHION_UTIL_LIVE_THREAD_COUNT_H
#define DILITHION_UTIL_LIVE_THREAD_COUNT_H

#include <atomic>

class LiveThreadScope {
public:
    explicit LiveThreadScope(std::atomic<int>& count) noexcept : m_count(count) {
        m_count.fetch_add(1);
    }
    ~LiveThreadScope() { m_count.fetch_sub(1); }
    LiveThreadScope(const LiveThreadScope&) = delete;
    LiveThreadScope& operator=(const LiveThreadScope&) = delete;

private:
    std::atomic<int>& m_count;
};

#endif  // DILITHION_UTIL_LIVE_THREAD_COUNT_H
