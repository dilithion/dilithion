// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_BLOCK_TRACKER_H
#define DILITHION_BLOCK_TRACKER_H

#include <uint256.h>
#include <net/peer_download_clock.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <map>
#include <ratio>
#include <set>
#include <vector>
#include <mutex>
#include <chrono>
#include <iostream>
#include <functional>
#include <memory>
#include <sstream>

/**
 * @file block_tracker.h
 * @brief SINGLE SOURCE OF TRUTH for per-block download tracking
 *
 * CBlockTracker tracks all in-flight block requests. No window - tracks exactly
 * what's requested. When a block arrives (by hash), lookup the height and clean up.
 *
 * Design:
 * - AddBlock(height, hash, peer) - called when requesting a block
 * - OnBlockReceived(hash) - called when block arrives, O(1) cleanup via hash lookup
 * - GetPeerInFlightCount(peer) - for capacity limits
 * - OnPeerDisconnected(peer) - cleanup when peer goes away
 */

using NodeId = int;

/**
 * @brief Block state (simplified - just tracking in-flight)
 */
enum class BlockState {
    IN_FLIGHT,    ///< Requested from peer, awaiting response
    RECEIVED      ///< Block received (will be removed from tracking shortly)
};

/**
 * @class CBlockTracker
 * @brief Single source of truth for block download state
 *
 * Thread-safe: All public methods acquire the internal mutex.
 */
class CBlockTracker {
public:
    // Configuration
    static constexpr int MAX_PER_PEER = 128;           ///< Maximum in-flight blocks per peer
    static constexpr int MAX_TOTAL = 256;              ///< Maximum total in-flight blocks
    static constexpr int TIMEOUT_SECONDS = 120;        ///< Seconds before block times out
    static constexpr int COMPLETED_HEIGHT_TTL_SECONDS = 120; ///< M-2: age out stuck completed heights after this (F-013 §M-2)
    /// Age at which an in-flight request is stale for the synced-state sweep
    /// (CBlockFetcher::SweepStaleRequestsIfDue). Separate from TIMEOUT_SECONDS,
    /// which is CheckTimeouts' default argument.
    ///
    /// The sweep is pre-existing fetcher behaviour and is kept. Under route C a swept request becomes an owed
    /// ROW judged from its original anchor, so the sweep no longer shields anyone from the D5 cut; it only
    /// frees the request's entry so the height can be asked again. The sweep runs at most every
    /// STALE_SWEEP_PERIOD_SECONDS.
    static constexpr int STALE_REQUEST_SECONDS = 90;
    static constexpr int STALE_SWEEP_PERIOD_SECONDS = 10;  ///< cadence of the synced-state sweep
    static_assert(STALE_REQUEST_SECONDS + STALE_SWEEP_PERIOD_SECONDS < TIMEOUT_SECONDS,
                  "the stale-request sweep period and age must stay inside the in-flight timeout floor "
                  "(T >= TIMEOUT_SECONDS)");

    using Clock = std::chrono::steady_clock;
    static_assert(std::ratio_less_equal<Clock::period, std::nano>::value,
                  "the test clock advances in nanoseconds; a coarser steady_clock would round it");

    /// A hash-matched by-height release that found a DIFFERENT block tracked at
    /// the height (see OnBlockReceivedByHeight). Filled only on that outcome.
    struct ByHeightConflict {
        bool conflict = false;
        uint256 tracked_hash;
        NodeId holder = -1;
        uint64_t generation = 0;
    };

    /// One in-flight entry as seen by a timeout snapshot, with the generation
    /// that identifies this particular request instance.
    struct StallEntry {
        int height;
        NodeId peer;
        uint64_t generation;
    };

    /// One in-flight entry reported by GetStaleEntries (diagnostic dump).
    struct StaleEntryInfo {
        int height;
        uint256 hash;
        NodeId peer;
        uint64_t generation;
        long long age_seconds;
    };

    using Admission = CPeerDownloadClock::Admission;
    using Delta = CPeerDownloadClock::Delta;
    using CmpctApply = std::function<void(const std::vector<Delta>&)>;

    CBlockTracker() = default;

    // =========================================================================
    // Clock
    // =========================================================================
    // Every age and time read of the tracker, and of the fetcher's rate limits,
    // goes through Now(). In production it is steady_clock::now(). A test may
    // freeze it at the current instant and advance it by exact amounts, so an
    // age of "exactly N seconds" is exact. Lock-free: callable under m_mutex.

    // The time source is the per-peer download clock's (D5 fold R1: ONE time
    // source for the tracker, the compact-block marks and the coordinator).
    // Fold R4: the m_clock read is lock-free by design. m_clock is attached at init only
    // (AttachDownloadClock refuses unless the tracker is empty, before any thread), so the
    // pointer never changes under a concurrent reader. This Now() is the tracker's OWN
    // sample (added_at, ages, the stale sweep); it is NEVER passed into the clock, which
    // samples its own time under its own mutex.
    Clock::time_point Now() const { return m_clock->Now(); }

    /// Test only: pin Now() to the current instant (idempotent once frozen).
    void FreezeClockForTest() { m_clock->FreezeForTest(); }

    /// Test only: move the frozen instant forward by exactly d. Refused (false)
    /// unless the clock is frozen and d >= 0.
    bool AdvanceClockForTest(std::chrono::nanoseconds d) { return m_clock->AdvanceForTest(d); }

    /// The per-peer download clock this tracker reports to. A tracker owns a private
    /// one until NodeContext attaches the shared one (setup time, before any thread).
    std::shared_ptr<CPeerDownloadClock> DownloadClock() const { return m_clock; }
    /// ONCE-ONLY, INIT-ONLY (fold R5; R2 enforced emptiness only). Entries hold seqs of the clock
    /// they were inserted into, and Now() reads m_clock lock-free, so the swap happens at most
    /// ONCE per tracker (a set-once flag), before any thread, and never with live entries.
    /// A second call, a null clock, or a call on a non-empty tracker returns false and changes
    /// nothing. (Emptiness alone does not make a later swap safe: a concurrent lock-free
    /// Now() reader could be mid-read of m_clock.)
    bool AttachDownloadClock(std::shared_ptr<CPeerDownloadClock> clock) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!clock || m_clock_attached || !m_heights.empty()) return false;
        m_clock = std::move(clock);
        m_clock_attached = true;
        return true;
    }

    /// ONCE-ONLY, INIT-ONLY: the compact-block set's leaf mutex and its Delta apply. Every two-projection cell
    /// (end-and-relief, E17, E18) locks m_mutex, then this mutex, then the clock, and applies the compact-block
    /// half of the Delta list in the same Txn. Without an attached side the cells run with a private mutex and no apply.
    bool AttachCmpctSide(std::mutex& cmpct_mutex, CmpctApply apply) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_cmpct_attached || !apply) return false;
        m_cmpct_mutex = &cmpct_mutex;
        m_cmpct_apply = std::move(apply);
        m_cmpct_attached = true;
        return true;
    }

    // =========================================================================
    // Core Operations
    // =========================================================================

    /**
     * @brief Add a block to tracking when requesting from peer
     * @param height Block height
     * @param hash Block hash
     * @param peer Peer we're requesting from
     * @param out_generation If non-null, receives the new entry's generation
     *        (tracker-wide, monotonic, never reused) when the entry is added
     * @return true if added, false if already tracked or at capacity
     */
    bool AddBlock(int height, const uint256& hash, NodeId peer, uint64_t* out_generation = nullptr) {
        return AdmitBlock(height, hash, peer, out_generation) == Admission::ADMITTED;
    }


    /**
     * @brief E1: admit a fetch slot for (peer, hash) at `height`, typed. ONE clock acquisition under m_mutex:
     *        the slot, the per-peer / per-total / per-height bounds and the by-hash memo all decide inside the
     *        clock; the tracker writes its by-height entry from the returned Delta while the Txn is alive.
     *        `walk_token` is the best_known token the caller's walk started from (BeginWalk); null means "now".
     *        RETRY means the token moved: the caller repeats its walk. `ancestry_announced` is the E1 ancestry bit
     *        (ancestor_at(best_known, height) == hash) the caller computed, with the clock released, from the same
     *        BeginWalk that gave `walk_token`; the clock adds ring membership inside the transaction. Default false:
     *        a caller with no tree fact (tests, the P1 walk) admits S1 unless the ring already names the hash.
     */
    Admission AdmitBlock(int height, const uint256& hash, NodeId peer, uint64_t* out_generation = nullptr,
                         const uint64_t* walk_token = nullptr, bool ancestry_announced = false) {
        const auto added_at = Now();   // before the Txn: Now() takes the clock mutex
        std::lock_guard<std::mutex> lock(m_mutex);
        const uint64_t token = walk_token ? *walk_token : m_clock->BeginWalk(peer).best_known_token;
        std::vector<Delta> d;
        Admission a;
        {
            CPeerDownloadClock::Txn txn(*m_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey{});
            a = txn.AdmitFetch(peer, hash, height, ancestry_announced, token, d);
            if (a == Admission::ADMITTED) ApplyDeltasLocked(d, added_at, out_generation);
        }
        return a;
    }

    /// Test only (projection checker): does the by-height map equal the clock's live fetch slots? The caller holds
    /// m_mutex (the Txn that is closing declared Held::TRACKER). Returns "" when they agree.
    std::string ProjectionDisagreementLocked(const CPeerDownloadClock::CheckerView& v) const {
        if (m_heights.size() != v.height_owner.size()) return "tracker by-height map and clock fetch slots differ in size";
        for (const auto& e : m_heights) {
            auto it = v.height_owner.find(e.first);
            if (it == v.height_owner.end() || it->second.first != e.second.peer || it->second.second != e.second.hash)
                return "tracker by-height entry disagrees with the clock's fetch slot";
        }
        return std::string();
    }

    /// The best_known token a fetch walk starts from (read before the walk, compared at the commit).
    uint64_t WalkToken(NodeId peer) const { return m_clock->BeginWalk(peer).best_known_token; }

    /// The first clock section of an E4 walk (and the token of an E1 walk): token, best_known hash, the peer's
    /// unannounced slots, the epoch watermark. One clock acquisition; no tracker lock (a leaf read).
    CPeerDownloadClock::Watch BeginWalk(NodeId peer) const { return m_clock->BeginWalk(peer); }

    /// E2 step 1-2 / E3: record the announcement of `hash` by `peer` and promote every unannounced slot of the peer
    /// the ring now announces. Lock order: this tracker's m_mutex, then ONE clock Txn{TRACKER}; the ENTRY_RESEQ deltas
    /// the promotion returns are applied by ApplyDeltasLocked in the Txn's scope. The caller holds no clock section
    /// and no cs_headers (`known` was computed under the headers manager's lock and released before this call).
    void RecordAnnouncement(NodeId peer, const uint256& hash, bool known) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<Delta> d;
        CPeerDownloadClock::Txn txn(*m_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey{});
        txn.RecordAnnouncement(peer, hash, known, d);
        ApplyDeltasLocked(d, Clock::time_point{}, nullptr);
    }

    /// E4 (clock half): one headers message, or one watermark repeat (CPeerDownloadClock::Txn::CommitHeaders).
    /// Same lock order and delta application as RecordAnnouncement. The caller computed connects / more_work / the
    /// ancestry bits under cs_headers and RELEASED cs_headers before this call (section 7 Q1). Returns true iff
    /// best_known advanced; `repeat_needed` is the P1-4 watermark verdict.
    bool CommitHeaders(NodeId peer, const CPeerDownloadClock::Watch& w, const uint256& last, bool connects, bool more_work,
                       const std::vector<std::pair<uint256, bool>>& recorded, const std::vector<uint256>& known_refresh,
                       const std::vector<std::pair<uint256, bool>>& ancestry, bool& repeat_needed) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<Delta> d;
        CPeerDownloadClock::Txn txn(*m_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey{});
        const bool advanced = txn.CommitHeaders(peer, w, last, connects, more_work, recorded, known_refresh, ancestry, d, repeat_needed);
        ApplyDeltasLocked(d, Clock::time_point{}, nullptr);
        return advanced;
    }

    /// What an end-and-relief cell reports back to a caller (heights are the tracker entries that went away).
    struct EndInfo {
        CPeerDownloadClock::EndResult result;
        std::vector<std::pair<int, NodeId>> released;   ///< every (height, peer) entry the cell removed
        int lowest_height = -1;                         ///< lowest released height, -1 if none
    };
    /**
     * @brief THE end-and-relief cell (E8/E9/E11/E12b/E12c + E13 relief). The ONLY end route for a slot.
     *        Lock order: this tracker's m_mutex, then `cmpct_mutex` (cs_cmpct_in_flight), then the clock (a leaf).
     *        ONE clock acquisition: the clock decides, the tracker erases its entries and `apply_cmpct` applies the
     *        compact-block half of the Delta list, all while the Txn is alive. `from_peer` is the delivering
     *        connection: only its slot ends, every other peer's fetch holder of the hash becomes a row (E13).
     */
    EndInfo EndAndRelieve(NodeId from_peer, const uint256& hash, const CPeerDownloadClock::Stamp* stamp,
                          CPeerDownloadClock::Outcome outcome, const CPeerDownloadClock::AdmissionToken* tok = nullptr) {
        EndInfo info;
        std::lock_guard<std::mutex> lock(m_mutex);
        std::lock_guard<std::mutex> cl(*m_cmpct_mutex);
        std::vector<Delta> d;
        {
            CPeerDownloadClock::Txn txn(*m_clock,
                static_cast<CPeerDownloadClock::Held>(uint8_t(CPeerDownloadClock::Held::TRACKER) | uint8_t(CPeerDownloadClock::Held::CMPCT)), CPeerDownloadClock::WriterKey{});
            info.result = txn.EndAndRelieve(from_peer, hash, stamp, outcome, d, tok);
            for (const auto& x : d)
                if ((x.op == Delta::ENTRY_ERASE || x.op == Delta::ENTRY_TO_ROW)) {
                    auto it = m_heights.find(x.height);
                    if (it != m_heights.end() && it->second.hash == x.hash && it->second.peer == x.peer) {
                        info.released.emplace_back(x.height, x.peer);
                        if (info.lowest_height < 0 || x.height < info.lowest_height) info.lowest_height = x.height;
                    }
                }
            ApplyDeltasLocked(d, Clock::time_point{}, nullptr);
            if (m_cmpct_apply) m_cmpct_apply(d);
        }
        return info;
    }

    /// Delivery of `hash` by `from_peer` that ended nothing here (a hash-only release): one end cell, no cmpct apply.
    /// Kept as the tracker-only spelling for callers that hold no compact-block set (tests, the fetcher).
    int OnBlockReceived(const uint256& hash, NodeId from_peer, std::vector<std::pair<int, NodeId>>* released = nullptr) {
        EndInfo e = EndAndRelieve(from_peer, hash, nullptr, CPeerDownloadClock::Outcome::ACCEPTED);
        if (released) *released = e.released;
        return e.lowest_height;
    }

    /// Hash-matched release by height: the request tracked at `height` is released (one end cell, ACCEPTED) only if it
    /// is a request for `hash`; a different hash at the height fills `conflict` and the entry is kept (Core #27608).
    /// `from_peer` is the delivering connection; -1 means the entry's holder.
    bool OnBlockReceivedByHeight(int height, const uint256& hash, ByHeightConflict* conflict = nullptr, NodeId from_peer = -1) {
        NodeId holder;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_heights.find(height);
            if (it == m_heights.end()) return false;
            if (it->second.hash != hash) {
                if (conflict) {
                    conflict->conflict = true;
                    conflict->tracked_hash = it->second.hash;
                    conflict->holder = it->second.peer;
                    conflict->generation = it->second.generation;
                }
                return false;
            }
            holder = it->second.peer;
        }
        EndInfo e = EndAndRelieve(from_peer >= 0 ? from_peer : holder, hash, nullptr, CPeerDownloadClock::Outcome::ACCEPTED);
        return !e.released.empty() || e.result.ended;
    }

    /// E17 (reorg): erase every slot above `fork_point`, every projection, re-record the announced hashes.
    /// One Txn, both projections (a reorg crosses the cmpct set too).
    int ClearAboveHeight(int fork_point) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::lock_guard<std::mutex> cl(*m_cmpct_mutex);
        int n = 0;
        std::vector<Delta> d;
        {
            CPeerDownloadClock::Txn txn(*m_clock,
                static_cast<CPeerDownloadClock::Held>(uint8_t(CPeerDownloadClock::Held::TRACKER) | uint8_t(CPeerDownloadClock::Held::CMPCT)), CPeerDownloadClock::WriterKey{});
            txn.ClearAbove(fork_point, d);
            for (const auto& x : d) if (x.op == Delta::ENTRY_ERASE) ++n;
            ApplyDeltasLocked(d, Clock::time_point{}, nullptr);
            if (m_cmpct_apply) m_cmpct_apply(d);
        }
        return n;
    }

    /// Fetch-base clear (F6): over the heights base+1 .. base+best.size(), drop what blocks a request for the
    /// block the request loop asks for at that height. best[i] is that hash for height base+1+i (the active fork
    /// candidate's expected hash where it has one, else the best-header hash: CIbdCoordinator::FetchHashAtHeight).
    ///  - a completed (by-hash) memo whose stored height is in the range: erased, always, including at a height
    ///    whose best[i] is null;
    ///  - a live entry at a height in the range whose hash differs from a non-null best[i]: withdrawn to a row
    ///    through the E14 transition (WithdrawEntryLocked), keeping its original anchor; an entry whose hash equals
    ///    best[i] (that block is already in flight) is kept, so it is not requested twice;
    ///  - a null best[i] (no hash at that height) leaves the live entry alone.
    /// Nothing above base+best.size() is touched. Returns the number of memos erased plus entries withdrawn.
    int DropStaleInRange(int base, const std::vector<uint256>& best) {
        std::lock_guard<std::mutex> lock(m_mutex);
        ++m_drop_stale_calls;
        m_drop_stale_last_base = base;
        m_drop_stale_last_size = static_cast<int>(best.size());
        int n = 0;
        for (size_t i = 0; i < best.size(); ++i) {
            const int h = base + 1 + static_cast<int>(i);
            auto it = m_heights.find(h);
            // A null keep hash (no hash at this height) leaves the live entry alone; the memo erase below is range-wide.
            if (it == m_heights.end() || best[i].IsNull() || it->second.hash == best[i]) continue;
            WithdrawEntryLocked(it);
            ++n;
        }
        if (!best.empty()) {
            CPeerDownloadClock::Txn txn(*m_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey{});
            n += static_cast<int>(txn.EraseCompletedInRange(base + 1, base + static_cast<int>(best.size())));
        }
        return n;
    }

    /// Test builds read these: how many times DropStaleInRange ran, and the base and the vector length of the last run.
    int DropStaleCallsForTest() const { std::lock_guard<std::mutex> lock(m_mutex); return m_drop_stale_calls; }
    int DropStaleLastBaseForTest() const { std::lock_guard<std::mutex> lock(m_mutex); return m_drop_stale_last_base; }
    int DropStaleLastSizeForTest() const { std::lock_guard<std::mutex> lock(m_mutex); return m_drop_stale_last_size; }

    /**
     * @brief E18: a peer's connection is gone. THE single disconnect entry point for BOTH projections:
     *        m_mutex, then cs_cmpct_in_flight, then ONE clock Txn{TRACKER|CMPCT}; the tracker half and the
     *        compact-block half of the Delta list are applied before the Txn is destroyed.
     * @return heights of the live tracker entries that were removed
     */
    std::vector<int> OnPeerDisconnected(NodeId peer) {
        std::vector<int> heights_returned;
        std::lock_guard<std::mutex> lock(m_mutex);
        std::lock_guard<std::mutex> cl(*m_cmpct_mutex);
        std::vector<Delta> d;
        {
            CPeerDownloadClock::Txn txn(*m_clock,
                static_cast<CPeerDownloadClock::Held>(uint8_t(CPeerDownloadClock::Held::TRACKER) | uint8_t(CPeerDownloadClock::Held::CMPCT)), CPeerDownloadClock::WriterKey{});
            txn.OnPeerDisconnected(peer, d);
            for (const auto& x : d) if (x.op == Delta::ENTRY_ERASE) heights_returned.push_back(x.height);
            ApplyDeltasLocked(d, Clock::time_point{}, nullptr);
            if (m_cmpct_apply) m_cmpct_apply(d);
        }
        return heights_returned;
    }

    /// E14-E16 / E21 for a LIVE peer: every live fetch entry becomes a row (never dropped). Tracker projection only.
    /// This is NOT the disconnect cell.
    std::vector<int> WithdrawAll(NodeId peer) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<Delta> d;
        std::vector<int> heights;
        {
            CPeerDownloadClock::Txn txn(*m_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey{});
            txn.WithdrawAll(peer, d);
            for (const auto& x : d) if (x.op == Delta::ENTRY_TO_ROW) heights.push_back(x.height);
            ApplyDeltasLocked(d, Clock::time_point{}, nullptr);
        }
        return heights;
    }

    /// E14/E15/E21 for one entry, only if it is still the request instance `generation` names.
    bool WithdrawIfGeneration(int height, uint64_t generation) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_heights.find(height);
        if (it == m_heights.end() || it->second.generation != generation) return false;
        return WithdrawEntryLocked(it);
    }

    /// E15 (stale sweep): every entry at least `min_age_seconds` old becomes a row. Returns (height, peer).
    std::vector<std::pair<int, NodeId>> WithdrawStale(int min_age_seconds) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<std::pair<int, NodeId>> removed;
        const auto now = Now();
        const auto min_age = std::chrono::seconds(min_age_seconds);
        std::vector<int> hs;
        for (const auto& [height, info] : m_heights) if (now - info.request_time >= min_age) hs.push_back(height);
        for (int h : hs) {
            auto it = m_heights.find(h);
            if (it == m_heights.end()) continue;
            removed.emplace_back(h, it->second.peer);
            WithdrawEntryLocked(it);
        }
        return removed;
    }

    /// E14 (requeue / timeout of one height): the entry becomes a row. Returns the holder, -1 if none.
    NodeId WithdrawHeight(int height) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_heights.find(height);
        if (it == m_heights.end()) return -1;
        const NodeId peer = it->second.peer;
        WithdrawEntryLocked(it);
        return peer;
    }

    /// NETH-4 (c) fork cancel, hash-keyed. Every LIVE entry whose hash is one of `hashes`, at whatever height and
    /// held by whichever peer, becomes a row through the E14-E16 / E21 Withdraw transition (WithdrawEntryLocked):
    /// no memo, no relief of another holder, no new clock event. Entries for any other hash are untouched.
    /// m_heights is scanned, not m_hash_to_height: one hash in flight at two heights has an incomplete index
    /// (see the index-soundness note above). Heights are collected first; each withdraw erases its entry.
    /// COMBINE-r1 per COORD T1/T2 ruling 2026-10-27. Returns the number of entries withdrawn.
    int WithdrawByHashes(const std::vector<uint256>& hashes) {
        std::lock_guard<std::mutex> lock(m_mutex);
        const std::set<uint256> want(hashes.begin(), hashes.end());
        std::vector<int> hs;
        for (const auto& [height, info] : m_heights) if (want.count(info.hash)) hs.push_back(height);
        int n = 0;
        for (int h : hs) {
            auto it = m_heights.find(h);
            if (it == m_heights.end()) continue;
            WithdrawEntryLocked(it);
            ++n;
        }
        return n;
    }

    int GetPeerInFlightCount(NodeId peer) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return GetPeerInFlightCountLocked(peer);
    }

    /**
     * @brief Check if peer has capacity for more blocks
     */
    bool HasPeerCapacity(NodeId peer) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return GetPeerInFlightCountLocked(peer) < MAX_PER_PEER;
    }

    /**
     * @brief Get total number of in-flight blocks
     */
    int GetTotalInFlight() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_heights.size();
    }

    /// A height is tracked while a LIVE fetch entry holds it. Completed blocks are known by HASH (AlreadyHave).
    bool IsTracked(int height) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_heights.count(height) > 0;
    }

    /**
     * @brief Get height for a hash (for external callers)
     */
    int GetHeightForHash(const uint256& hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_hash_to_height.find(hash);
        return (it != m_hash_to_height.end()) ? it->second : -1;
    }

    /**
     * @brief Get all tracked heights with their assigned peers
     * BUG #246b FIX: Used to identify stale in-flight blocks from disconnected peers
     * @return Map of height -> peer_id for all in-flight blocks
     */
    std::map<int, NodeId> GetTrackedHeights() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::map<int, NodeId> result;
        for (const auto& [height, info] : m_heights) {
            result[height] = info.peer;
        }
        return result;
    }

    /**
     * @brief Get heights that have timed out
     * @param timeout_seconds Custom timeout (default: TIMEOUT_SECONDS)
     */
    std::vector<std::pair<int, NodeId>> CheckTimeouts(int timeout_seconds = TIMEOUT_SECONDS) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<std::pair<int, NodeId>> timed_out;
        auto now = Now();
        auto timeout = std::chrono::seconds(timeout_seconds);

        for (const auto& [height, info] : m_heights) {
            if (now - info.request_time > timeout) {
                timed_out.push_back({height, info.peer});
            }
        }

        return timed_out;
    }

    /**
     * @brief CheckTimeouts plus each entry's generation, taken in the SAME
     *        critical section as the stall predicate, so a later removal can be
     *        made conditional on the entry still being this request instance.
     * @param timeout_seconds Entries older than this (strictly) are returned
     */
    std::vector<StallEntry> CheckTimeoutsWithGeneration(int timeout_seconds) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<StallEntry> timed_out;
        auto now = Now();
        auto timeout = std::chrono::seconds(timeout_seconds);

        for (const auto& [height, info] : m_heights) {
            if (now - info.request_time > timeout) {
                timed_out.push_back(StallEntry{height, info.peer, info.generation});
            }
        }

        return timed_out;
    }



    /**
     * @brief Diagnostic: every in-flight entry aged at least `min_age_seconds`.
     */
    std::vector<StaleEntryInfo> GetStaleEntries(int min_age_seconds) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<StaleEntryInfo> stale;
        auto now = Now();
        auto min_age = std::chrono::seconds(min_age_seconds);

        for (const auto& [height, info] : m_heights) {
            auto age = now - info.request_time;
            if (age >= min_age) {
                stale.push_back(StaleEntryInfo{height, info.hash, info.peer, info.generation,
                    static_cast<long long>(std::chrono::duration_cast<std::chrono::seconds>(age).count())});
            }
        }

        return stale;
    }


    /**
     * @brief Get status string for logging
     */
    std::string GetStatus() const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::ostringstream ss;
        ss << "InFlight=" << m_heights.size()
           << " peers=" << m_peer_heights.size();
        return ss.str();
    }

    /**
     * @brief Get the age (seconds) of a tracked height, or -1 if not tracked
     */
    int GetTrackingAge(int height) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_heights.find(height);
        if (it == m_heights.end()) return -1;
        auto age = Now() - it->second.request_time;
        return std::chrono::duration_cast<std::chrono::seconds>(age).count();
    }

    /**
     * @brief Check if tracker has any blocks
     */
    bool IsInitialized() const {
        // For compatibility - always return true so callers use us
        return true;
    }

    /// By-hash memo (R8): the block is in the DB. Held 120 s; reorg does not erase it (E17 leaves the memo).
    void MarkCompleted(const uint256& hash, int height) {
        std::lock_guard<std::mutex> lock(m_mutex);
        CPeerDownloadClock::Txn txn(*m_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey{});
        txn.MarkCompleted(hash, height);
    }
    bool AlreadyHave(const uint256& hash) const { return m_clock->AlreadyHave(hash); }

    int RetryStaleCompleted() {
        std::lock_guard<std::mutex> lock(m_mutex);
        CPeerDownloadClock::Txn txn(*m_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey{});
        return static_cast<int>(txn.ExpireCompleted());
    }

    /// Test/shutdown only: forget every entry and slot (clock projection erased with them).
    void Clear() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_heights.clear();
        m_hash_to_height.clear();
        m_peer_heights.clear();
        m_clock = std::make_shared<CPeerDownloadClock>();
        m_clock_attached = false;
    }


private:
    // Lock-ordering safety invariant (PR10.2-RT-INFO-1, 2026-05-01):
    //   m_mutex is acquired ONLY internally by CBlockTracker public methods.
    //   No method on CBlockTracker calls into CPeerManager (cs_peers),
    //   CConnman (cs_vNodes), CHeadersManager (cs_headers), or any other
    //   external subsystem from inside the locked region. This invariant
    //   preserves the one-way Dilithion lock-acquisition order
    //     {cs_vNodes, cs_peers, cs_headers} → block_tracker.m_mutex
    //   that PR10.2's CPeerManager::GetBlockDownloadSnapshot relies on
    //   for its `cs_peers → m_mutex` nested acquisition to be safe
    //   (no inversion possible).
    //
    //   FUTURE MAINTAINERS: adding any callback / peer-event / chain-
    //   state touch INTO this class from inside m_mutex's locked scope
    //   would silently break PR10.2's safety claim and could introduce
    //   deadlock with CPeerManager::GetBlockDownloadSnapshot or
    //   peers.cpp:1085 / :1242 nested-lock sites (PR10.6-RT-LOW-1
    //   corrected line numbers from initial PR10.2 commit). Don't.
    mutable std::mutex m_mutex;

    // Heights that are already in DB (no need to request).
    // M-2 LIVENESS FIX (F-013 §M-2): each completed height carries its insert time so
    // RetryStaleCompleted() can age out an entry that got stuck on the divergent-hash
    // no-reorg path (a completed height whose stored hash != IBD-expected hash, with no
    // reorg/ClearAboveHeight ever firing). Without this, AddBlock's completed-height
    // reject (line 86) permanently refuses the force-request at ibd_coordinator.cpp:2135,
    // pushing no GETDATA -> silent IBD stall with no timeout that ever clears the entry.

    // Per-height state
    struct BlockInfo {
        uint256 hash;
        NodeId peer;
        std::chrono::steady_clock::time_point request_time;  ///< insert time; never refreshed
        uint64_t generation;                                   ///< identifies this request instance
        uint64_t clock_seq;                                    ///< this entry's seq in the per-peer download clock
        uint64_t epoch = 0;                                    ///< this entry's slot epoch
    };
    std::map<int, BlockInfo> m_heights;              ///< height -> info

    // Indexes for O(1) lookups
    // Index soundness: an entry hash -> H implies m_heights[H].hash == hash.
    // The index holds the height of the MOST RECENT insert of a hash, so it can
    // be incomplete when one hash is in flight at two heights; removers erase
    // it only when it points at the height they remove (EraseEntryLocked).
    std::map<uint256, int> m_hash_to_height;         ///< hash -> height
    std::map<NodeId, std::set<int>> m_peer_heights;  ///< peer -> set of heights
    // Core CNodeState::m_downloading_since lives in the shared per-peer download
    // clock (peer_download_clock.h), not here: one clock over both in-flight sets.
    std::shared_ptr<CPeerDownloadClock> m_clock = std::make_shared<CPeerDownloadClock>();
    std::mutex m_null_cmpct;
    std::mutex* m_cmpct_mutex = &m_null_cmpct;
    std::function<void(const std::vector<Delta>&)> m_cmpct_apply;
    bool m_cmpct_attached = false;
    bool m_clock_attached = false;   ///< guarded by m_mutex; fold R5 set-once flag for AttachDownloadClock

    uint64_t m_next_generation = 0;                  ///< last generation handed out (under m_mutex)
    int m_drop_stale_calls = 0;                      ///< DropStaleInRange run count (under m_mutex); read by tests
    int m_drop_stale_last_base = -1;                 ///< base argument of the last DropStaleInRange run
    int m_drop_stale_last_size = -1;                 ///< vector length of the last DropStaleInRange run

    // =========================================================================
    // Internal helpers (must be called with lock held)
    // =========================================================================

    /// Remove one in-flight entry: its peer-set membership, its hash index
    /// (only if the index points at THIS height), and the entry itself.
    std::map<int, BlockInfo>::iterator EraseEntryLocked(std::map<int, BlockInfo>::iterator it) {
        const int height = it->first;
        auto peer_it = m_peer_heights.find(it->second.peer);
        if (peer_it != m_peer_heights.end()) {
            peer_it->second.erase(height);
            if (peer_it->second.empty()) {
                m_peer_heights.erase(peer_it);
            }
        }
        auto hash_it = m_hash_to_height.find(it->second.hash);
        if (hash_it != m_hash_to_height.end() && hash_it->second == height) {
            m_hash_to_height.erase(hash_it);
        }
        return m_heights.erase(it);
    }

    /// Owner-side Delta apply, run while the Txn is alive and m_mutex is held. Only the tracker's ops are applied here;
    /// the compact-block ops belong to the other projection.
    void ApplyDeltasLocked(const std::vector<Delta>& d, Clock::time_point added_at, uint64_t* out_generation) {
        for (const auto& x : d) {
            switch (x.op) {
            case Delta::ENTRY_ADD: {
                const uint64_t generation = ++m_next_generation;
                m_heights[x.height] = BlockInfo{x.hash, x.peer, added_at, generation, x.seq, x.epoch};
                m_hash_to_height[x.hash] = x.height;
                m_peer_heights[x.peer].insert(x.height);
                if (out_generation) *out_generation = generation;
                break;
            }
            case Delta::ENTRY_ERASE:
            case Delta::ENTRY_TO_ROW: {
                auto it = m_heights.find(x.height);
                if (it != m_heights.end() && it->second.hash == x.hash && it->second.peer == x.peer) EraseEntryLocked(it);
                break;
            }
            case Delta::ENTRY_RESEQ: {
                auto it = m_heights.find(x.height);
                if (it != m_heights.end() && it->second.hash == x.hash && it->second.peer == x.peer) {
                    it->second.clock_seq = x.seq;
                    it->second.epoch = x.epoch;
                }
                break;
            }
            default: break;
            }
        }
    }

    /// One live entry -> a row (E14/E15/E21), in its own Txn. Caller holds m_mutex.
    bool WithdrawEntryLocked(std::map<int, BlockInfo>::iterator it) {
        std::vector<Delta> d;
        const NodeId peer = it->second.peer;
        const uint256 hash = it->second.hash;
        CPeerDownloadClock::Txn txn(*m_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey{});
        const bool ok = txn.Withdraw(peer, hash, d);
        ApplyDeltasLocked(d, Clock::time_point{}, nullptr);
        if (!ok) EraseEntryLocked(it);   // projection without a slot: never keep it
        return true;
    }

    int GetPeerInFlightCountLocked(NodeId peer) const {
        auto it = m_peer_heights.find(peer);
        return (it != m_peer_heights.end()) ? it->second.size() : 0;
    }

    int GetTotalInFlightLocked() const {
        return m_heights.size();
    }
};

#endif // DILITHION_BLOCK_TRACKER_H
