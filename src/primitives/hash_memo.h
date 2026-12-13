// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_PRIMITIVES_HASH_MEMO_H
#define DILITHION_PRIMITIVES_HASH_MEMO_H

#include <atomic>
#include <cstdint>

/**
 * Compute-once, race-free memo for a hash that is a pure function of the
 * owning object's fields. ONE primitive for both consensus identities that
 * are memoised on a shared object: the txid (CTransaction, BKL-01 / #167) and
 * the block-header hash (CBlockHeader, CON-19). Before this, each class kept
 * its own `mutable uint256` + plain `mutable bool` pair, and N threads
 * sharing one object raced on the flag and on the 32 hash bytes (a reader
 * could observe the flag set while the bytes were half-written: a torn
 * identity feeding merkle construction, relay INV, mempool keying, the block
 * index).
 *
 * Contract
 *
 *  - Concurrent const use is safe. Any number of threads may call
 *    GetOrCompute() / IsValid() on one shared object. Fast path: an
 *    acquire-load that observes STATE_VALID pairs with the release-store
 *    below, so every byte of the cached value is visible whenever the flag
 *    is. Slow path: compute into a LOCAL; exactly one caller wins the
 *    STATE_EMPTY -> STATE_COMPUTING transition and is the sole writer of the
 *    cached value, then release-stores STATE_VALID. Losers return their own
 *    (identical) local and never touch the cache. Nobody blocks or spins.
 *
 *  - Mutation is exclusive. Invalidate(), Prime(), copy-assignment and the
 *    owning object's field writes require the same exclusive access as any
 *    other write to the object. Calling them while another thread may be
 *    inside GetOrCompute() is a data race in the CALLER, exactly as a
 *    concurrent field write would be.
 *
 *  - The memo does not observe field writes. The owner MUST call
 *    Invalidate() after any field write that can follow a GetOrCompute() on
 *    the same object (CBlockHeader::InvalidateCache, the mutating members of
 *    CTransaction). A field write on an object whose memo was never filled
 *    is harmless.
 *
 *  - Copy semantics. The copy constructor / copy-assignment carry the value
 *    across only if the source is STATE_VALID at the moment of the copy
 *    (acquire-load, then the bytes it published); otherwise the copy starts
 *    empty. CBlockHeader relies on this: the legacy block hash is a RandomX
 *    computation, and headers are copied into CBlockIndex, CBlock,
 *    HeaderWithChainWork and the miner's per-thread working block, so a copy
 *    that dropped the memo would recompute RandomX at each of those seams.
 *    An owner that wants a copy to ALWAYS start empty (CTransaction: the
 *    MakeTransactionRef publication boundary) value-initialises the member
 *    in its copy constructor instead of copying it.
 *
 *  - Write shape. The cache is filled by `m_value = local` (never by a
 *    callee writing into the member through a pointer, and never by
 *    `m_value = f()` — gcc's ThreadSanitizer does not instrument the latter,
 *    audit CI-11), so an inverted publish order is visible to both gcc's and
 *    clang's TSan.
 */
template <typename Hash>
class CHashMemo {
public:
    CHashMemo() noexcept : m_state(STATE_EMPTY) {}

    /** Carries the published value across iff the source is VALID now. */
    CHashMemo(const CHashMemo& other) noexcept : m_state(STATE_EMPTY) { CarryFrom(other); }

    /** Exclusive access to *this required (it is a mutation). */
    CHashMemo& operator=(const CHashMemo& other) noexcept {
        if (this != &other) {
            m_state.store(STATE_EMPTY, std::memory_order_release);
            CarryFrom(other);
        }
        return *this;
    }

    /** Return the memoised value, computing and publishing it exactly once.
     *  `compute` must be a pure function of the owner's fields. Safe for any
     *  number of concurrent callers on one shared object. */
    template <typename Compute>
    Hash GetOrCompute(Compute&& compute) const {
        if (m_state.load(std::memory_order_acquire) == STATE_VALID) {
            return m_value;
        }
        const Hash h = compute();
        uint8_t expected = STATE_EMPTY;
        if (m_state.compare_exchange_strong(expected, STATE_COMPUTING,
                                            std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
            m_value = h;
            m_state.store(STATE_VALID, std::memory_order_release);
        }
        return h;
    }

    /** True iff a value has been published. */
    bool IsValid() const noexcept {
        return m_state.load(std::memory_order_acquire) == STATE_VALID;
    }

    /** Drop the memo. Exclusive access required (see the class contract). */
    void Invalidate() noexcept {
        m_state.store(STATE_EMPTY, std::memory_order_release);
    }

    /** Install `h` as the published value without computing it. Exclusive
     *  access required. Exists for test fixtures that must bypass an
     *  uninitialised RandomX VM; production code has no reason to call it. */
    void Prime(const Hash& h) noexcept {
        m_state.store(STATE_EMPTY, std::memory_order_release);
        m_value = h;
        m_state.store(STATE_VALID, std::memory_order_release);
    }

private:
    /** Transitions: EMPTY -> COMPUTING (by the single CAS winner) -> VALID
     *  (release-store by that same winner); Invalidate()/Prime() reset to
     *  EMPTY under exclusive access. */
    enum : uint8_t { STATE_EMPTY = 0, STATE_COMPUTING = 1, STATE_VALID = 2 };

    void CarryFrom(const CHashMemo& other) noexcept {
        if (other.m_state.load(std::memory_order_acquire) == STATE_VALID) {
            m_value = other.m_value;
            m_state.store(STATE_VALID, std::memory_order_release);
        }
    }

    /** Written only by the thread that won the EMPTY->COMPUTING CAS (or by an
     *  exclusive-access Prime()/copy); read only after an acquire-load
     *  observed STATE_VALID. */
    mutable Hash m_value;
    mutable std::atomic<uint8_t> m_state;
};

#endif // DILITHION_PRIMITIVES_HASH_MEMO_H
