// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NET_BLOCK_FETCHER_H
#define DILITHION_NET_BLOCK_FETCHER_H

#include <primitives/block.h>
#include <net/peer_download_clock.h>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <vector>

// Forward declarations
class CPeerManager;
typedef int NodeId;

// IBD Constants (used by ibd_coordinator)
static constexpr int MAX_BLOCKS_IN_TRANSIT_PER_PEER = 32;  ///< Max individual blocks per peer (increased from 16 for better throughput)
static constexpr int BLOCK_STALL_TIMEOUT_SECONDS = 3;      ///< Stall timeout per block

/**
 * @file block_fetcher.h
 * @brief Block download manager for IBD
 *
 * CBlockFetcher is a thin wrapper around CBlockTracker (the SSOT for block tracking).
 * All actual tracking logic is delegated to CBlockTracker.
 *
 * This class provides:
 * - Integration with CPeerManager for peer statistics
 * - Simple API for the IBD coordinator
 */
class CBlockFetcher {
public:
    explicit CBlockFetcher(CPeerManager* peer_manager);
    ~CBlockFetcher() = default;

    // Disable copying
    CBlockFetcher(const CBlockFetcher&) = delete;
    CBlockFetcher& operator=(const CBlockFetcher&) = delete;

    /**
     * @brief Mark a block as received (by hash)
     * Releases every in-flight request for this hash (CBlockTracker::OnBlockReceived).
     * The sender is credited in CPeerManager only if one of the released
     * requests was the sender's own.
     */
    bool MarkBlockReceived(NodeId peer, const uint256& hash);

    /**
     * @brief Get number of blocks waiting to be requested
     * Returns 0 - callers should check header_height vs chain_height
     */
    size_t GetPendingCount() const;

    /**
     * @brief Get number of blocks currently in-flight
     * Delegates to CBlockTracker::GetTotalInFlight()
     */
    size_t GetInFlightCount() const;

    /**
     * @brief Called when a peer connects (no-op, kept for API compatibility)
     */
    void OnPeerConnected(NodeId peer);

    // ============ Per-Block Download API (Bitcoin Core Style) ============

    /**
     * @brief Get next blocks that need to be requested
     * Returns heights from base_height+1 to header_height that aren't in-flight.
     * base_height is the fetch base: the last common ancestor of the active tip
     * and the best header chain (the caller computes it; it equals the chain
     * height when the tip is on the best header chain). An active fork candidate
     * lowers the start further when its fork point is below the base.
     */
    std::vector<int> GetNextBlocksToRequest(int max_blocks, int base_height, int header_height,
                                            const std::function<uint256(int)>& hash_at = nullptr);

    /**
     * @brief Request a block from a specific peer
     * Delegates to CBlockTracker::AddBlock()
     */
    bool RequestBlockFromPeer(NodeId peer_id, int height, const uint256& hash);

    /**
     * @brief E1 admission with the typed result. The walk token is read (BeginWalk) before each attempt:
     *        RETRY (best_known moved between the token and the commit) repeats the walk, at most
     *        kMaxAdmissionWalks times; SLOT_EXISTS (this peer already holds a slot for the hash) goes to the
     *        next peer in `peers`; every other refusal is final. `admitted_peer` receives the peer whose slot
     *        was written (ADMITTED only), so the caller sends its getdata there.
     */
    static constexpr int kMaxAdmissionWalks = 8;
    CPeerDownloadClock::Admission RequestBlock(const std::vector<NodeId>& peers, int height, const uint256& hash,
                                               NodeId* admitted_peer = nullptr);

    /// Test only (gated by the clock test-mode): runs after the walk token is read and before the commit.
    void SetWalkHookForTest(std::function<void()> h);
    /// Test only (gated): runs at the end of GetStalledBlocks, after the snapshot and its tokens, before it returns.
    void SetStallHookForTest(std::function<void()> h);

    /**
     * @brief Called when a block is received (by height + hash)
     * Hash-matched: releases the request tracked at `height` only if it is a
     * request for `hash` (a delivery never clears another block's request).
     * On a matched release also updates the sender's best known tip.
     */
    bool OnBlockReceived(NodeId peer_id, int height, const uint256& hash);

    /**
     * @brief Get blocks that have stalled (no response within timeout)
     * Snapshot of CBlockTracker::CheckTimeoutsWithGeneration(). Each call
     * REPLACES the fetcher's requeue tokens with this snapshot's
     * {height -> generation}; RequeueBlock honours only the latest snapshot.
     */
    std::vector<std::pair<int, NodeId>> GetStalledBlocks(std::chrono::seconds timeout);

    /**
     * @brief Remove a timed-out block from tracking
     * Consumes the latest snapshot's token for `height` and removes the entry
     * only if it is still the request instance that snapshot saw. No token:
     * no removal (the next snapshot will list it again if it is still stale).
     */
    void RequeueBlock(int height);

    /**
     * @brief Synced-state backstop: remove in-flight requests aged at least
     *        `min_age` and age out stuck completed heights, at most once per
     *        `period` (the first call sweeps). Node-driven; issues no request.
     * @return number of in-flight entries removed (completed-height clears are
     *         logged, not counted)
     */
    int SweepStaleRequestsIfDue(std::chrono::seconds min_age, std::chrono::seconds period);

    /**
     * @brief Number of sweeps SweepStaleRequestsIfDue has run (read-only)
     */
    uint64_t GetSyncedSweepCount() const;

    /**
     * @brief Get number of blocks in-flight for a peer
     * Delegates to CBlockTracker::GetPeerInFlightCount()
     */
    int GetPeerBlocksInFlight(NodeId peer_id) const;

    /**
     * @brief Check if a height is currently in-flight
     * Delegates to CBlockTracker::IsTracked()
     */
    bool IsHeightInFlight(int height) const;

    /**
     * @brief Clear all blocks above fork_point from tracking (for fork recovery)
     * Delegates to CBlockTracker::ClearAboveHeight()
     * @return Number of blocks removed
     */
    int ClearAboveHeight(int fork_point);

    /**
     * Hash-keyed clear (NETH-4): withdraws every live in-flight request for one of
     * `hashes` (CBlockTracker::WithdrawByHashes: no memo, no relief), whichever peer
     * or height, including one hash in flight at two heights. A request for any other
     * block is untouched.
     * @return number of requests withdrawn
     */
    int ClearByHashes(const std::vector<uint256>& hashes);

private:
    CPeerManager* m_peer_manager;
    std::function<void()> m_walk_hook;   // guarded by cs_fetcher; set only through SetWalkHookForTest
    std::function<void()> m_stall_hook;  // guarded by cs_fetcher; set only through SetStallHookForTest

    // Statistics
    std::chrono::time_point<std::chrono::steady_clock> lastBlockReceived;
    int nBlocksReceivedTotal;

    // Phase 10 PR10.3 — fork-bias activation transition tracking.
    // Closes Phase 8 PR8.6-RT-MEDIUM-3 carryover (mechanism-vs-outcome
    // coverage gap for block_fetcher.cpp:109-124 fork-bias path).
    //
    // GetNextBlocksToRequest() is called on every download cycle (every
    // few seconds during IBD / fork resolution). Logging "fork-bias
    // activated" on every call would spam the log during fork
    // resolution. Instead, we log ONLY on transitions: log once when
    // fork_point first activates, log once again if fork_point changes
    // (different fork takes over), log once when fork-bias deactivates
    // (no active fork after one was active).
    //
    // Sentinel: -1 means "no fork-bias currently logged active";
    // any non-negative value is the last fork_point we logged.
    // Updated under cs_fetcher to avoid concurrent log-storm if multiple
    // threads call GetNextBlocksToRequest simultaneously.
    int m_last_fork_bias_logged_fork_point = -1;

    // Requeue tokens from the LATEST GetStalledBlocks snapshot: height ->
    // generation of the entry that snapshot saw. Replaced (never merged) on
    // every snapshot; at most CBlockTracker::MAX_TOTAL entries.
    std::map<int, uint64_t> m_stall_tokens;

    // Synced-state sweep limiter and count (SweepStaleRequestsIfDue).
    std::optional<std::chrono::steady_clock::time_point> m_last_synced_sweep;
    uint64_t m_synced_sweep_count = 0;

    // Rate bound for the verbose skipped-release line.
    std::optional<std::chrono::steady_clock::time_point> m_skip_log_window_start;
    int m_skip_log_lines_in_window = 0;
    int m_skip_log_suppressed_in_window = 0;

    // Verbose release counters and their log cadence.
    uint64_t m_stat_requests_added = 0;
    uint64_t m_stat_hash_releases = 0;
    uint64_t m_stat_by_height_matched = 0;
    uint64_t m_stat_by_height_skipped = 0;
    std::optional<std::chrono::steady_clock::time_point> m_last_release_stats;

    // Helpers; caller holds cs_fetcher.
    void LogSkippedReleaseLocked(std::chrono::steady_clock::time_point now, int height,
                                 const uint256& tracked_hash, NodeId holder, uint64_t generation,
                                 const uint256& delivered_hash, NodeId sender);
    void MaybeLogReleaseStatsLocked(std::chrono::steady_clock::time_point now);

    // Thread safety
    mutable std::mutex cs_fetcher;
};

#endif // DILITHION_NET_BLOCK_FETCHER_H
