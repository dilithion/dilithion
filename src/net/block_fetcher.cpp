// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <net/block_fetcher.h>
#include <net/peers.h>
#include <net/block_tracker.h>
#include <net/headers_manager.h>
#include <core/node_context.h>
#include <node/fork_manager.h>  // BUG #246c FIX: For fork-aware block requesting
#include <util/logging.h>       // g_verbose

#include <iostream>
#include <string>

// Forward declaration
extern NodeContext g_node_context;

namespace {
// Verbose skipped-release line: at most this many lines per window, then one
// suppression marker until the window rolls.
constexpr int SKIPPED_RELEASE_LOG_LIMIT = 20;
constexpr std::chrono::seconds SKIPPED_RELEASE_LOG_WINDOW{60};
// Verbose release-stats / stale-entry dump cadence.
constexpr std::chrono::seconds RELEASE_STATS_INTERVAL{60};
// Every rate limit above reads the tracker's clock, CBlockTracker::Now().
} // namespace

/**
 * @file block_fetcher.cpp
 * @brief Thin wrapper around CBlockTracker for IBD block downloads
 *
 * CBlockTracker is the SSOT for all block download tracking.
 * This class provides integration with CPeerManager and a simple API.
 */

CBlockFetcher::CBlockFetcher(CPeerManager* peer_manager)
    : m_peer_manager(peer_manager), nBlocksReceivedTotal(0)
{
    lastBlockReceived = std::chrono::steady_clock::now();
}

bool CBlockFetcher::MarkBlockReceived(NodeId peer, const uint256& hash)
{
    std::lock_guard<std::mutex> lock(cs_fetcher);

    // SSOT: CBlockTracker handles all tracking. The block is held, so every
    // request for this hash is released, whichever peer it went to.
    int height = -1;
    bool released_senders_own_request = false;
    if (g_node_context.block_tracker) {
        std::vector<std::pair<int, NodeId>> released;
        height = g_node_context.block_tracker->OnBlockReceived(hash, peer, &released);
        m_stat_hash_releases += released.size();
        for (const auto& entry : released) {
            if (entry.second == peer) released_senders_own_request = true;
        }
        MaybeLogReleaseStatsLocked(g_node_context.block_tracker->Now());
    }

    // Update stats
    nBlocksReceivedTotal++;
    lastBlockReceived = std::chrono::steady_clock::now();

    // Success credit follows the release AND the sender: a peer is credited
    // only when this delivery released a request that was made to that peer.
    // An unsolicited delivery, or one that answers another peer's request,
    // earns no credit.
    if (m_peer_manager && released_senders_own_request) {
        m_peer_manager->MarkBlockAsReceived(peer, hash);
    }

    return (height > 0);
}

size_t CBlockFetcher::GetPendingCount() const
{
    // SSOT: CBlockTracker doesn't track pending separately
    // Return 0 - callers should check header_height vs chain_height
    return 0;
}

size_t CBlockFetcher::GetInFlightCount() const
{
    // SSOT: Delegate to CBlockTracker
    if (g_node_context.block_tracker) {
        return g_node_context.block_tracker->GetTotalInFlight();
    }
    return 0;
}

void CBlockFetcher::OnPeerConnected(NodeId peer)
{
    // Phase 1: CPeerManager handles peer state initialization - we don't track locally
    // This method is kept for API compatibility but now a no-op
    (void)peer;
}

// ============ Per-Block Download API ============

std::vector<int> CBlockFetcher::GetNextBlocksToRequest(int max_blocks, int base_height, int header_height,
                                                       const std::function<uint256(int)>& hash_at)
{
    std::vector<int> result;

    // Issue #18 FIX: Validate height range - nothing to request if already synced
    if (base_height >= header_height || max_blocks <= 0) {
        return result;
    }

    result.reserve(max_blocks);

    // SSOT: Use CBlockTracker for all tracking
    if (!g_node_context.block_tracker) {
        return result;
    }

    int total_in_flight = g_node_context.block_tracker->GetTotalInFlight();
    if (total_in_flight >= CBlockTracker::MAX_TOTAL) {
        return result;  // Already at capacity
    }

    int available_slots = CBlockTracker::MAX_TOTAL - total_in_flight;
    int blocks_to_get = std::min(max_blocks, available_slots);

    // The walk starts just above the fetch base: the last common ancestor of the
    // active tip and the best header chain (Bitcoin Core: FindNextBlocksToDownload
    // starts at LastCommonAncestor(pindexLastCommonBlock, pindexBestKnownBlock)).
    // When the tip is on the best header chain the base is the chain height and
    // this is chain_height+1, as before. When the tip is a losing sibling the base
    // is below the tip and the walk includes the tip's height, so the winning
    // branch's block at that height is requested.
    //
    // BUG #246c FIX: During a fork, we need to request blocks starting from
    // fork_point+1. When the fork point is below the base the start is lowered
    // to it; when it is not, the base wins.
    int start_height = base_height + 1;

    // Check if there's an active fork that starts earlier.
    //
    // Phase 10 PR10.3 — fork-bias activation transition logging.
    // Closes Phase 8 PR8.6-RT-MEDIUM-3: previously the harness covered
    // this path only at outcome-level (convergence + reorg ≤ 1 + Undo
    // Block grep), with no mechanism-isolation. We now emit a unique
    // marker line "[BlockFetcher] FORK-BIAS-ACTIVATED" on transitions
    // (first activation; fork_point change; deactivation) — the
    // four_node_local.sh stress scenario greps this marker to assert
    // the fork-bias path was specifically exercised, not just the
    // overall convergence outcome.
    //
    // State transitions logged once each (no per-cycle spam):
    //   inactive    -> fork_point=N    : "ACTIVATED fork_point=N"
    //   fork_point=A -> fork_point=B (A != B) : "CHANGED A -> B"
    //   fork_point=N -> inactive       : "DEACTIVATED last_fork_point=N"
    int observed_fork_point = -1;  // -1 = no fork-bias active this cycle
    ForkManager& forkMgr = ForkManager::GetInstance();
    if (forkMgr.HasActiveFork()) {
        auto fork = forkMgr.GetActiveFork();
        if (fork) {
            int fork_point = fork->GetForkPointHeight();
            // The transition is keyed on the candidate being active; the start
            // is lowered only when its fork point is below the base.
            observed_fork_point = fork_point;
            if (fork_point < base_height) {
                start_height = fork_point + 1;
            }
        }
    }

    // Transition-log under cs_fetcher to avoid log-storm if multiple
    // threads enter GetNextBlocksToRequest concurrently.
    {
        std::lock_guard<std::mutex> lock(cs_fetcher);
        if (observed_fork_point != m_last_fork_bias_logged_fork_point) {
            if (observed_fork_point >= 0 && m_last_fork_bias_logged_fork_point < 0) {
                std::cout << "[BlockFetcher] FORK-BIAS-ACTIVATED fork_point="
                          << observed_fork_point << " base_height="
                          << base_height << " start_height=" << start_height
                          << std::endl;
            } else if (observed_fork_point >= 0 && m_last_fork_bias_logged_fork_point >= 0) {
                std::cout << "[BlockFetcher] FORK-BIAS-CHANGED prev_fork_point="
                          << m_last_fork_bias_logged_fork_point
                          << " new_fork_point=" << observed_fork_point
                          << std::endl;
            } else {
                // observed_fork_point == -1 && m_last_... >= 0
                std::cout << "[BlockFetcher] FORK-BIAS-DEACTIVATED last_fork_point="
                          << m_last_fork_bias_logged_fork_point
                          << std::endl;
            }
            m_last_fork_bias_logged_fork_point = observed_fork_point;
        }
    }

    // Pure per-block: iterate from start_height, skip tracked heights
    for (int h = start_height; h <= header_height && static_cast<int>(result.size()) < blocks_to_get; h++) {
        if (g_node_context.block_tracker->IsTracked(h)) continue;
        // The next-height walk is over the by-hash memo: a height whose block (by the caller's chosen hash for
        // that height) is already a fact is not requested again. A different block at the same height
        // (fork recovery) is not in the memo and is walked.
        if (hash_at) {
            const uint256 hh = hash_at(h);
            if (!hh.IsNull() && g_node_context.block_tracker->AlreadyHave(hh)) continue;
        }
        result.push_back(h);
    }

    return result;
}

bool CBlockFetcher::RequestBlockFromPeer(NodeId peer_id, int height, const uint256& hash)
{
    return RequestBlock(std::vector<NodeId>{peer_id}, height, hash) == CPeerDownloadClock::Admission::ADMITTED;
}

void CBlockFetcher::SetStallHookForTest(std::function<void()> h)
{
    if (!CPeerDownloadClock::TestSeamAllow("CBlockFetcher::SetStallHookForTest")) return;
    std::lock_guard<std::mutex> lock(cs_fetcher);
    m_stall_hook = std::move(h);
}

void CBlockFetcher::SetWalkHookForTest(std::function<void()> h)
{
    if (!CPeerDownloadClock::TestSeamAllow("CBlockFetcher::SetWalkHookForTest")) return;
    std::lock_guard<std::mutex> lock(cs_fetcher);
    m_walk_hook = std::move(h);
}

CPeerDownloadClock::Admission CBlockFetcher::RequestBlock(const std::vector<NodeId>& peers, int height,
                                                          const uint256& hash, NodeId* admitted_peer)
{
    using Adm = CPeerDownloadClock::Admission;
    std::lock_guard<std::mutex> lock(cs_fetcher);

    // SSOT: CBlockTracker handles all tracking - just delegate to it
    if (!g_node_context.block_tracker) {
        return Adm::TOTAL;
    }

    Adm last = Adm::PER_PEER;
    for (const NodeId peer_id : peers) {
        // v4.0.21 - Patch D: enforce scheduler-level per-peer cap (32) ahead of the tracker's own 128 ceiling,
        // so the scheduler's capacity gate and the in-flight count it reads back stay consistent.
        if (g_node_context.block_tracker->GetPeerInFlightCount(peer_id) >= MAX_BLOCKS_IN_TRANSIT_PER_PEER) {
            last = Adm::PER_PEER;
            continue;
        }

        uint64_t generation = 0;
        Adm a = Adm::RETRY;
        // E1 with the P6 loop. Each pass: (1) ONE clock section reads the best_known token AND the hash it names
        // (BeginWalk); the clock is released. (2) The ancestry bit, ancestor_at(best_known, height) == hash, is
        // computed under the headers manager's lock (cs_headers, taken and released inside IsAncestorAt; it is never
        // held across the Txn). (3) AdmitBlock opens ONE transaction, compares the token with the peer's current one
        // and writes the slot only if it is unchanged; best_known moved in between => RETRY and the walk repeats from
        // a fresh token, so the bit is never applied against a best_known it was not computed from.
        // The bound: a pass repeats only after a strictly-more-work advance of THIS peer's best_known by a headers
        // message that completed during the pass (TRANSITIONS P6). Headers messages of one connection are handled one
        // at a time and each advance needs more work than the last, so the loop ends at the first pass with no such
        // advance. No count is claimed by the model; kMaxAdmissionWalks is a backstop. Exhausting it admits nothing
        // (the result is RETRY) and the request is simply made again on the next tick: a missed request, never a
        // slot written against a stale fact.
        for (int walk = 0; walk < kMaxAdmissionWalks && a == Adm::RETRY; ++walk) {
            const CPeerDownloadClock::Watch w = g_node_context.block_tracker->BeginWalk(peer_id);
            bool announced = false;
            if (w.has_best_known && g_node_context.headers_manager) {
                announced = g_node_context.headers_manager->IsAncestorAt(w.best_known, height, hash);
            }
            if (m_walk_hook) m_walk_hook();
            a = g_node_context.block_tracker->AdmitBlock(height, hash, peer_id, &generation, &w.best_known_token, announced);
        }
        last = a;
        if (a == Adm::ADMITTED) {
            ++m_stat_requests_added;
            if (admitted_peer) *admitted_peer = peer_id;
            if (g_verbose.load(std::memory_order_relaxed)) {
                std::cout << std::string("[BlockFetcher] request-added height=") + std::to_string(height)
                                 + " hash=" + hash.GetHex()
                                 + " peer=" + std::to_string(peer_id)
                                 + " gen=" + std::to_string(generation)
                          << std::endl;
            }
            break;
        }
        if (a == Adm::SLOT_EXISTS) continue;   // this peer already holds the hash: try the next peer
        break;                                  // every other refusal is final (and RETRY exhausted = try next tick)
    }
    MaybeLogReleaseStatsLocked(g_node_context.block_tracker->Now());
    return last;
}

bool CBlockFetcher::OnBlockReceived(NodeId peer_id, int height, const uint256& hash)
{
    std::lock_guard<std::mutex> lock(cs_fetcher);

    // SSOT: CBlockTracker handles all tracking - just delegate to it
    if (!g_node_context.block_tracker) {
        return false;
    }

    // Hash-matched: a delivery releases the request at this height only if
    // that request is for THIS block (Core #27608: one peer's traffic must not
    // clear another peer's download state).
    CBlockTracker::ByHeightConflict conflict;
    bool found = g_node_context.block_tracker->OnBlockReceivedByHeight(height, hash, &conflict);
    const auto now = g_node_context.block_tracker->Now();

    if (found) {
        ++m_stat_by_height_matched;

        // Update stats
        nBlocksReceivedTotal++;
        lastBlockReceived = std::chrono::steady_clock::now();

        // BUG #254 FIX: Update peer's best known tip (Bitcoin-style tracking)
        // When a peer sends us a block at height N, they have blocks up to N.
        // This ensures ibd_coordinator's peer_height check stays current
        // and fork divergence detection has hash data to compare.
        // D5: this is a SELECTION read-model write on a DELIVERY (the block is in our hands), and it is not
        // evidence: the announcement rule reads only the download clock (ring, best_known, marks), which a request
        // or a delivery never writes. RequestBlock above writes no best_known of any kind (guarded).
        if (m_peer_manager && peer_id >= 0) {
            m_peer_manager->UpdatePeerBestKnownTip(peer_id, height, hash);
        }
    } else if (conflict.conflict) {
        ++m_stat_by_height_skipped;
        if (g_verbose.load(std::memory_order_relaxed)) {
            LogSkippedReleaseLocked(now, height, conflict.tracked_hash, conflict.holder,
                                    conflict.generation, hash, peer_id);
        }
    }

    MaybeLogReleaseStatsLocked(now);
    return found;
}

std::vector<std::pair<int, NodeId>> CBlockFetcher::GetStalledBlocks(std::chrono::seconds timeout)
{
    std::lock_guard<std::mutex> lock(cs_fetcher);

    // This snapshot's tokens replace the previous snapshot's: only the latest
    // snapshot, whoever took it, authorises a requeue.
    m_stall_tokens.clear();

    std::vector<std::pair<int, NodeId>> stalled;
    if (g_node_context.block_tracker) {
        for (const auto& entry : g_node_context.block_tracker->CheckTimeoutsWithGeneration(
                 static_cast<int>(timeout.count()))) {
            m_stall_tokens[entry.height] = entry.generation;
            stalled.emplace_back(entry.height, entry.peer);
        }
    }
    if (m_stall_hook && CPeerDownloadClock::TestSeamEnabled()) m_stall_hook();
    return stalled;
}

void CBlockFetcher::RequeueBlock(int height)
{
    std::lock_guard<std::mutex> lock(cs_fetcher);

    // The token is consumed whatever the outcome. No token (a later snapshot
    // replaced it, or none listed this height): no removal. The entry is
    // removed only if it is still the request instance the LATEST snapshot saw.
    //
    // Tokens are shared, not bound to the caller's snapshot, so this relies on
    // ONE requeuing consumer: the coordinator's timeout pass (15/60 s), which
    // snapshots and then requeues in the same pass. The only other snapshot
    // taker is the read-only getblockdownloadstats RPC (60 s). If its snapshot
    // lands inside a coordinator pass's snapshot->requeue window, a coordinator
    // requeue can only (a) be refused, so the height waits one pass, or
    // (b) remove the instance the RPC's own 60 s snapshot saw as stale, which is
    // past the coordinator's threshold. A second RequeueBlock caller would void
    // this bound (a caller-count check guards it).
    auto token = m_stall_tokens.find(height);
    if (token == m_stall_tokens.end()) {
        return;
    }
    const uint64_t generation = token->second;
    m_stall_tokens.erase(token);

    if (g_node_context.block_tracker) {
        g_node_context.block_tracker->WithdrawIfGeneration(height, generation);
    }
    // Block will be re-requested on next iteration of download loop
}

int CBlockFetcher::SweepStaleRequestsIfDue(std::chrono::seconds min_age, std::chrono::seconds period)
{
    std::lock_guard<std::mutex> lock(cs_fetcher);

    if (!g_node_context.block_tracker) {
        return 0;
    }
    CBlockTracker& tracker = *g_node_context.block_tracker;
    const auto now = tracker.Now();
    MaybeLogReleaseStatsLocked(now);

    if (m_last_synced_sweep && now - *m_last_synced_sweep < period) {
        return 0;
    }

    // Tracker-only work: removes stale entries and stale completed flags.
    // Issues no request and touches no peer state.
    const auto removed = tracker.WithdrawStale(static_cast<int>(min_age.count()));
    const int completed_cleared = tracker.RetryStaleCompleted();
    m_last_synced_sweep = now;
    ++m_synced_sweep_count;

    if ((!removed.empty() || completed_cleared > 0) && g_verbose.load(std::memory_order_relaxed)) {
        std::cout << std::string("[BlockFetcher] synced-sweep removed=") + std::to_string(removed.size())
                         + " completed_cleared=" + std::to_string(completed_cleared)
                  << std::endl;
    }
    return static_cast<int>(removed.size());
}

uint64_t CBlockFetcher::GetSyncedSweepCount() const
{
    std::lock_guard<std::mutex> lock(cs_fetcher);
    return m_synced_sweep_count;
}

void CBlockFetcher::LogSkippedReleaseLocked(std::chrono::steady_clock::time_point now, int height,
                                            const uint256& tracked_hash, NodeId holder, uint64_t generation,
                                            const uint256& delivered_hash, NodeId sender)
{
    if (!m_skip_log_window_start || now - *m_skip_log_window_start >= SKIPPED_RELEASE_LOG_WINDOW) {
        m_skip_log_window_start = now;
        m_skip_log_lines_in_window = 0;
        m_skip_log_suppressed_in_window = 0;
    }
    if (m_skip_log_lines_in_window < SKIPPED_RELEASE_LOG_LIMIT) {
        ++m_skip_log_lines_in_window;
        std::cout << std::string("[BlockFetcher] by-height release skipped: height=") + std::to_string(height)
                         + " tracked=" + tracked_hash.GetHex()
                         + " holder=" + std::to_string(holder)
                         + " gen=" + std::to_string(generation)
                         + " delivered=" + delivered_hash.GetHex()
                         + " sender=" + std::to_string(sender)
                  << std::endl;
        return;
    }
    ++m_skip_log_suppressed_in_window;
    if (m_skip_log_suppressed_in_window == 1) {
        std::cout << std::string("[BlockFetcher] by-height release skipped: suppressed=")
                         + std::to_string(m_skip_log_suppressed_in_window)
                         + " limit=" + std::to_string(SKIPPED_RELEASE_LOG_LIMIT)
                         + " window=60s"
                  << std::endl;
    }
}

void CBlockFetcher::MaybeLogReleaseStatsLocked(std::chrono::steady_clock::time_point now)
{
    if (!g_verbose.load(std::memory_order_relaxed) || !g_node_context.block_tracker) {
        return;
    }
    if (m_last_release_stats && now - *m_last_release_stats < RELEASE_STATS_INTERVAL) {
        return;
    }
    m_last_release_stats = now;

    std::cout << std::string("[BlockFetcher] release-stats requests_added=") + std::to_string(m_stat_requests_added)
                     + " hash_releases=" + std::to_string(m_stat_hash_releases)
                     + " by_height_matched=" + std::to_string(m_stat_by_height_matched)
                     + " by_height_skipped=" + std::to_string(m_stat_by_height_skipped)
              << std::endl;
    for (const auto& entry : g_node_context.block_tracker->GetStaleEntries(CBlockTracker::STALE_REQUEST_SECONDS)) {
        std::cout << std::string("[BlockFetcher] stale-entry height=") + std::to_string(entry.height)
                         + " hash=" + entry.hash.GetHex()
                         + " peer=" + std::to_string(entry.peer)
                         + " gen=" + std::to_string(entry.generation)
                         + " age=" + std::to_string(entry.age_seconds)
                  << std::endl;
    }
}

int CBlockFetcher::GetPeerBlocksInFlight(NodeId peer_id) const
{
    // SSOT: Delegate to CBlockTracker
    if (g_node_context.block_tracker) {
        return g_node_context.block_tracker->GetPeerInFlightCount(peer_id);
    }
    return 0;
}

bool CBlockFetcher::IsHeightInFlight(int height) const
{
    // SSOT: Delegate to CBlockTracker
    if (g_node_context.block_tracker) {
        return g_node_context.block_tracker->IsTracked(height);
    }
    return false;
}

int CBlockFetcher::ClearByHashes(const std::vector<uint256>& hashes)
{
    std::lock_guard<std::mutex> lock(cs_fetcher);

    // Withdraw, not receive: a cancelled fork's never-received hashes must not become
    // AlreadyHave (a receipt records a 120 s memo and relieves other holders).
    if (g_node_context.block_tracker) {
        return g_node_context.block_tracker->WithdrawByHashes(hashes);
    }
    return 0;
}

int CBlockFetcher::ClearAboveHeight(int fork_point)
{
    std::lock_guard<std::mutex> lock(cs_fetcher);

    // SSOT: Delegate to CBlockTracker
    if (g_node_context.block_tracker) {
        return g_node_context.block_tracker->ClearAboveHeight(fork_point);
    }
    return 0;
}
