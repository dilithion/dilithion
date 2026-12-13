// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_FORK_STAGE_MUTEX_H
#define DILITHION_NODE_FORK_STAGE_MUTEX_H

#include <atomic>
#include <mutex>
#include <thread>

/**
 * @brief NETH-4 fold R3: the ONE fork lock.
 *
 * A recursive mutex that also records which thread owns it, so the discipline
 * can be asserted (src/util/assert.h's AssertLockHeld is try_lock based, which
 * on a recursive mutex SUCCEEDS when the calling thread already holds it, so it
 * cannot express "not held"). BasicLockable: use with std::lock_guard
 * (ForkManager's StageGuard alias).
 *
 * Header-only so fork_candidate.h (which must not include fork_manager.h) and
 * fork_manager.h share one definition.
 */
class ForkStageMutex {
public:
    void lock() {
        m_.lock();
        m_owner.store(std::this_thread::get_id());
        ++m_depth;
    }
    void unlock() {
        if (--m_depth == 0) m_owner.store(std::thread::id{});
        m_.unlock();
    }
    bool HeldByThisThread() const { return m_owner.load() == std::this_thread::get_id(); }

private:
    std::recursive_mutex m_;
    std::atomic<std::thread::id> m_owner{};
    unsigned m_depth{0};  // touched only while m_ is held
};

using StageGuard = std::lock_guard<ForkStageMutex>;

#endif // DILITHION_NODE_FORK_STAGE_MUTEX_H
