// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <node/ibd_coordinator.h>
#include <node/parent_walk_log.h>

#include <algorithm>
#include <fstream>
#include <iostream>
#include <set>
#include <vector>

#include <consensus/chain.h>
#include <consensus/pow.h>  // BUG #245: ChainWorkGreaterThan for fork work comparison
#include <consensus/vdf_validation.h>  // 2026-09-02 R2-1: the belt verifies backing-block proofs itself
#include <vdf/cooldown_tracker.h>  // Cooldown undo during re-validation
#include <core/chainparams.h>  // Initial header request needs genesis hash
#include <node/genesis.h>      // Genesis::GetGenesisHash()
#include <node/blockchain_storage.h>  // BUG #159: Orphan block deletion
#include <core/node_context.h>
#include <net/block_fetcher.h>
#include <net/block_tracker.h>  // BUG FIX: Clear in-flight blocks on peer rotation
#include <net/headers_manager.h>
#include <net/net.h>  // CNetMessageProcessor
#include <net/connman.h>  // Phase 5: CConnman
#include <net/peers.h>
#include <net/protocol.h>
#include <node/block_validation_queue.h>  // Phase 2: Async block validation
#include <util/chain_reset.h>  // v4.0.19: WriteAutoRebuildMarker
#include <node/fork_manager.h>  // Validate-before-disconnect fork handling
#include <net/orphan_manager.h>  // IBD STUCK FIX #3: Periodic orphan scan
#include <node/block_processing.h>  // BUG #260: ProcessNewBlock for orphan re-processing
#include <node/mempool.h>  // Deep fork recovery: Clear mempool before disconnect
#include <util/logging.h>
#include <node/sync_stall_snapshot.h>  // HOSTLOOP C4: the governor publishes the RPC snapshot
#include <util/bench.h>  // Performance: Benchmarking
#include <api/metrics.h>  // Fork detection metrics
#include <sstream>

// IBD STUCK FIX #3: Access to global NodeContext for orphan manager
extern NodeContext g_node_context;

// Forward-declare NodeState for clean shutdown during deep fork resync
struct NodeState {
    std::atomic<bool> running{false};
    std::atomic<bool> new_block_found{false};
    std::atomic<bool> mining_enabled{false};
    std::atomic<uint64_t> template_version{0};
    std::string mining_address_override;
    bool rotate_mining_address{false};
    class CRPCServer* rpc_server;
    class CMiningController* miner;
    class CWallet* wallet;
    class CSocket* p2p_socket;
    class CHttpServer* http_server;
};
extern NodeState g_node_state;

CIbdCoordinator::CIbdCoordinator(CChainState& chainstate, NodeContext& node_context)
    : m_chainstate(chainstate),
      m_node_context(node_context),
      m_last_ibd_attempt(std::chrono::steady_clock::time_point()),
      m_last_block_connected_ticks(std::chrono::steady_clock::now().time_since_epoch().count()),
      m_creation_time(std::chrono::steady_clock::now()) {}

std::chrono::seconds CIbdCoordinator::InFlightTimeoutBase() {
    // D5a (divergence from Core, which uses nPowTargetSpacing alone): floored at
    // CBlockTracker::TIMEOUT_SECONDS so a 3 s / 45 s spacing chain does not cut an
    // honest slow peer before the 15/60 s requeue and reselection policies act.
    long long base = CBlockTracker::TIMEOUT_SECONDS;
    if (Dilithion::g_chainParams) {
        base = std::max<long long>(base, static_cast<long long>(Dilithion::g_chainParams->blockTime));
    }
    return std::chrono::seconds(base);
}

std::chrono::milliseconds CIbdCoordinator::InFlightTimeout(size_t n_other) {
    // Core :6258-6259: spacing * (1 + 0.5 * nOther), here exact in integers.
    const long long base_ms = std::chrono::duration_cast<std::chrono::milliseconds>(InFlightTimeoutBase()).count();
    return std::chrono::milliseconds(base_ms * static_cast<long long>(2 + n_other) / 2);
}

std::vector<int> CIbdCoordinator::CheckInFlightTimeouts() {
    return RunInFlightTimeoutPass(/*disconnect=*/true);   // the gate decides whether a due peer is cut
}

std::vector<int> CIbdCoordinator::OverdueInFlightPeers() {
    return RunInFlightTimeoutPass(/*disconnect=*/false);
}

std::vector<int> CIbdCoordinator::RunInFlightTimeoutPass(bool disconnect) {
    std::vector<int> cut;
    const auto& clock = m_node_context.download_clock;
    if (!clock) return cut;

    // The pass runs on the slot table's Snapshot (one clock acquisition, read-only): per live peer the judged front
    // slot's seq and anchor, the hash-free last-message credit (lm) and the live count. There is no pre-check sweep:
    // the synced stale sweep only withdraws entries to rows, and a row is still owed, so it never moves the front.
    const bool enforce = disconnect && EnforceCut();
    auto live_snapshot = [&]() {
        auto snap = clock->Snapshot();
        for (auto it = snap.begin(); it != snap.end();) {
            const bool gone = m_node_context.connman && !m_node_context.connman->IsNodeLive(it->first);
            if (gone) it = snap.erase(it);
            else ++it;
        }
        if (m_pass_snapshot_hook && CPeerDownloadClock::TestSeamEnabled()) m_pass_snapshot_hook();
        return snap;
    };
    // due: strictly past T from the front anchor AND from the last credit, if any (Core :6259, strict)
    auto is_due = [](CPeerDownloadClock::time_point now, const CPeerDownloadClock::PeerSnap& c, std::chrono::milliseconds timeout) {
        if (!(now > c.front_anchor + timeout)) return false;
        return !c.has_lm || now > c.lm + timeout;
    };
    // nOther for `peer` = the OTHER peers that hold a LIVE entry or mark (A-03, rule 6b-N). An owed row is not live:
    // a peer that only owes is judged (its row can be the front) but does not lengthen anybody's T.
    auto n_other = [](const std::map<int, CPeerDownloadClock::PeerSnap>& snap, int peer) {
        size_t n = 0;
        for (const auto& kv : snap) if (kv.first != peer && kv.second.live >= 1) ++n;
        return n;
    };
    auto first = live_snapshot();
    if (first.empty() || (enforce && !m_node_context.connman)) return cut;

    auto now = clock->Now();
    for (const auto& [peer, c] : first) {
        if (!c.has_front) continue;   // not judged: an unannounced or live-less peer is counted in N but never cut
        const auto timeout = InFlightTimeout(n_other(first, peer));
        if (!is_due(now, c, timeout)) continue;
        // Re-confirm on a FRESH snapshot (front seq and lm unchanged, deadline still holds with the fresh N).
        now = clock->Now();
        const auto fresh = live_snapshot();
        auto fit = fresh.find(peer);
        if (fit == fresh.end() || !fit->second.has_front || fit->second.front_seq != c.front_seq || fit->second.has_lm != c.has_lm ||
            (c.has_lm && fit->second.lm != c.lm)) continue;
        const size_t fresh_n_other = n_other(fresh, peer);
        const auto fresh_timeout = InFlightTimeout(fresh_n_other);
        if (!is_due(now, fit->second, fresh_timeout)) continue;
        if (disconnect && !enforce) {
            // Gate off: log (once per peer per timeout period) and cut nobody.
            auto lit = m_due_logged.find(peer);
            if (lit == m_due_logged.end() || now - lit->second >= fresh_timeout) {
                m_due_logged[peer] = now;
                LogPrintIBD(WARN, "D5: peer %d due (%s, T=%lld ms, nOther=%zu); enforcement off", peer,
                            fit->second.front_hash.GetHex().c_str(), static_cast<long long>(fresh_timeout.count()), fresh_n_other);
            }
            continue;
        }
        // Core :6261 fDisconnect = true: no Misbehaving, no ban, no scoring.
        if (enforce) m_node_context.connman->DisconnectNode(peer, "timeout downloading block");
        LogPrintIBD(WARN, "Timeout downloading block %s (height %d) from peer %d: chain=%s T=%lld ms nOther=%zu; %s",
                    fit->second.front_hash.GetHex().c_str(), fit->second.front_height, peer,
                    Dilithion::g_chainParams ? Dilithion::g_chainParams->GetNetworkName() : "unknown",
                    static_cast<long long>(fresh_timeout.count()), fresh_n_other, enforce ? "disconnecting" : "overdue");
        cut.push_back(peer);
    }
    return cut;
}

void CIbdCoordinator::Tick() {
    // HOSTLOOP C4: the stall governor runs when Tick() is left, by any of its several return paths, so it always runs
    // after P5 (which is called on the paths that reach it) and on the main loop.
    struct GovernorAtExit {
        CIbdCoordinator& c;
        // A destructor is noexcept: a throw here during Tick's unwinding would end the process.
        ~GovernorAtExit() { try { c.EvaluateStallGovernor(); } catch (...) {} }
    } governor_at_exit{*this};

    // IBD DEBUG: Confirm Tick() is being called
    static int tick_count = 0;
    if (g_verbose.load(std::memory_order_relaxed) && (++tick_count <= 5 || tick_count % 60 == 0)) {
        std::cerr << "[IBD-DEBUG] Tick() called #" << tick_count << std::endl;
    }

    // In-flight block timeout (Core 6252-6262): FIRST, so it runs in every sync
    // state (a mark made while synced must still time out after the node falls
    // behind). No coordinator lock is held here.
    CheckInFlightTimeouts();

    // Expire REJECTED cmpctblock tombstones (120 s, erase only). Live marks are
    // not aged out: receipt, disconnect or the timeout above frees them.
    // One leaf lock, no coordinator lock held.
    m_node_context.ExpireCmpctInFlight();

    // Phase 5.1: Update state machine
    UpdateState();

    // P5: note a change of the tip (by hash, so an equal-height reorg counts). Skipped while the tip is null.
    StampTipForStaleCheck();

    // BUG #248: Check if block validation signaled that we're syncing to a wrong chain.
    // When blocks fail MIK validation, it means we got headers from a peer on a different
    // chain. We need to switch to a different headers sync peer.
    if (g_node_context.headers_chain_invalid.exchange(false)) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Headers chain invalid flag set - switching headers sync peer" << std::endl;

        // Mark current sync peer as bad - they sent us headers leading to invalid blocks
        if (m_headers_sync_peer != -1) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Marking peer " << m_headers_sync_peer << " as bad (sent invalid chain headers)" << std::endl;
            m_headers_bad_peers.insert(m_headers_sync_peer);
        }

        // Clear headers above current chain height - they led to invalid blocks
        int chain_height = m_chainstate.GetHeight();
        if (m_node_context.headers_manager) {
            // Get the hash at chain_height to use as preferred (matches our valid chain)
            uint256 chainTipHash;
            CBlockIndex* pTip = m_chainstate.GetTip();
            if (pTip) {
                chainTipHash = pTip->GetBlockHash();
            }
            if (SiteLogDue(SITE_CLEAR_ABOVE_TIP, SyncStallReason::NONE)) {
                // HOSTLOOP-LOG
                std::cout << "[IBD] Clearing headers above the chain tip: height=" << chain_height
                          << " peer=" << m_headers_sync_peer << " cause=invalid chain headers" << std::endl;
            }
            m_node_context.headers_manager->ClearAboveHeight(chain_height, chainTipHash);
        }

        // Reset sync state and switch to a different peer
        m_headers_sync_peer = -1;
        m_headers_sync_peer_consecutive_stalls = 0;
        m_initial_request_done = false;
        m_headers_in_flight = false;

        // SwitchHeadersSyncPeer will select a new peer (excluding bad peers) and request headers
        SwitchHeadersSyncPeer(true, "invalid chain headers");
    }

    // Check if IBD components are available
    if (!m_node_context.headers_manager || !m_node_context.block_fetcher) {
        // IBD DEBUG: Log why we're returning early
        static int no_components_count = 0;
        if (g_verbose.load(std::memory_order_relaxed) && ++no_components_count <= 5) {
            std::cerr << "[IBD-DEBUG] Tick() returning: no headers_manager or block_fetcher" << std::endl;
        }
        return;
    }

    // =========================================================================
    // v4.3.2 M1: Auto-recovery from chain corruption — moved to free helper
    // =========================================================================
    // The poll-and-write block previously lived here (lines 126-167 in v4.3.1).
    // The v4.3.1 LDN canary 2026-05-04 failed because under the then-existing
    // --usenewpeerman=1 path, this Tick() was bypassed (port::CPeerManager
    // replaced CIbdCoordinatorAdapter as sync_coordinator), so the in-Tick()
    // recovery path never reached its WriteAutoRebuildMarker call — [CRITICAL]
    // logs printed but no marker was written and the chain regressed 254 blocks.
    //
    // Logic moved to Dilithion::MaybeTriggerChainRebuild and called from BOTH
    // dilv-node.cpp and dilithion-node.cpp main loops, AFTER
    // sync_coordinator->Tick(). Post v4.3.4 Option C cut, sync_coordinator
    // always wraps CIbdCoordinator via CIbdCoordinatorAdapter (Block 7
    // retired the alternate port::CPeerManager backing; Block 8 retired
    // the --usenewpeerman flag) — but the main-loop helper survives because
    // it remains the cleanest single dispatch point for the marker write.
    //
    // The early-return-on-recovery semantics from the legacy block are also
    // preserved at the call site: when the helper fires, running=false is set
    // and the next main-loop iteration exits before any further work runs. We
    // do NOT need to early-return from THIS Tick() any more — the legacy
    // sequence (write marker → set running=false → return) was an in-Tick()
    // optimization to avoid touching headers/blocks after deciding to die; the
    // helper preserves the kill-flag semantics and the main loop's
    // running.load() check handles the rest.
    //
    // BEHAVIOURAL DELTA vs v4.3.1 (Cursor pre-impl review S3, 2026-05-04;
    // tightened per Cursor v4.3.3 review S3, 2026-05-04):
    // when Needs* is already true at Tick() entry, legacy behaviour skipped
    // the rest of THIS Tick(). The new ordering runs ONE additional full
    // Tick() body before MaybeTriggerChainRebuild shuts the process down on
    // the next main-loop iteration. That body is NOT "peer-side only" — it
    // reaches the full IBD orchestration:
    //   * SwitchHeadersSyncPeer / SyncHeadersFromPeer — outbound GETHEADERS
    //   * DownloadBlocks — block-fetch orchestration; queues GETDATA P2P
    //     messages for blocks pending validation, may invoke fork-detection
    //     side effects via block_fetcher
    //   * AttemptForkRecovery — mutates fork-detection state, may queue
    //     additional inv/getdata requests
    // None of this performs ConnectTip / chainstate writes — those are
    // gated separately. So the extra Tick() pass is bounded: on-disk
    // chainstate is unchanged; outbound P2P messaging may briefly continue
    // (queued, flushed by the net thread) before the main loop's
    // running.load() check exits.
    //
    // There is NO production guard elsewhere that skips ConnectTip /
    // validation purely because NeedsChainRebuild() is true (those reads
    // only appear in this recovery path + tests). Strict byte-for-byte
    // parity with legacy "no further coordinator work" would require an
    // early-return here that duplicates the flag poll — explicit
    // maintainability tradeoff that we accepted in favour of the
    // single-chokepoint helper design.
    // =========================================================================

    // NETH-4 fold R7d: the timeout is the liveness backstop of the mining pause; it runs every tick,
    // ahead of every early return, never gated by download state.
    CheckActiveForkTimeout();

    // NETH-4 fold R7e: the tip republish and the F7 expiry run every tick, ahead of every early return
    // (the tip moves at sites that do not publish; the synced state returns before DownloadBlocks).
    // Order: timeout first, then publish. The timeout reads no tip, so either order is safe; publishing
    // last evaluates the pause bit against the post-cancel staged state, so a candidate cancelled this
    // tick is not published as still paused. Tick holds no lock here; PublishTipFromChainstate takes
    // cs_main then the publish mutex, the same order as every other caller (no lock-order change).
    ForkManager::GetInstance().PublishTipFromChainstate();
    if (m_node_context.headers_manager) {
        m_node_context.headers_manager->ExpirePendingParentRequests();
        // POLLGAP P1: belt and braces over the write rule; entries expire for reuse at 120 s, erased here at 240 s.
        m_node_context.headers_manager->SweepGetHeadersOutstanding(2 * CHeadersManager::HEADERS_RESPONSE_TIME_SECS);
    }

    int header_height = m_node_context.headers_manager->GetBestHeight();
    int chain_height = m_chainstate.GetHeight();

    // =========================================================================
    // IBD PROGRESS DISPLAY (user-facing)
    // =========================================================================
    // Show sync progress every 30 seconds so new users know what's happening
    {
        static auto last_progress_time = std::chrono::steady_clock::now();
        static int last_progress_height = 0;
        auto now = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - last_progress_time).count();

        if (elapsed >= 30 && header_height > 0 && chain_height < header_height) {
            int blocks_per_sec = (elapsed > 0) ? (chain_height - last_progress_height) / elapsed : 0;
            int remaining = header_height - chain_height;
            int eta_seconds = (blocks_per_sec > 0) ? remaining / blocks_per_sec : 0;

            std::cout << "[Sync] Progress: " << chain_height << "/" << header_height
                      << " blocks (" << (header_height > 0 ? (chain_height * 100 / header_height) : 0) << "%)";
            if (blocks_per_sec > 0) {
                std::cout << " - " << blocks_per_sec << " blocks/sec";
                if (eta_seconds > 0) {
                    int mins = eta_seconds / 60;
                    int secs = eta_seconds % 60;
                    if (mins > 0) {
                        std::cout << " - ~" << mins << "m " << secs << "s remaining";
                    } else {
                        std::cout << " - ~" << secs << "s remaining";
                    }
                }
            }
            std::cout << std::endl;

            last_progress_time = now;
            last_progress_height = chain_height;
        }
    }

    // =========================================================================
    // BITCOIN CORE STYLE SINGLE-SYNC-PEER HEADERS MANAGEMENT
    // =========================================================================

    // 1. Select a headers sync peer if we don't have one
    SelectHeadersSyncPeer();

    // 2. Check if current sync peer is making progress (or stalled)
    if (!CheckHeadersSyncProgress()) {
        // Sync peer stalled, switch to a different one
        SwitchHeadersSyncPeer(true, "headers stall");
    }

    // 3. Request initial headers if we have none
    // PIPELINE: After initial request, headers_manager handles prefetch on RECEIPT
    if (m_headers_sync_peer != -1) {
        // BUG FIX: Use best_known_height for dynamic peer height
        auto sync_peer = m_node_context.peer_manager ? m_node_context.peer_manager->GetPeer(m_headers_sync_peer) : nullptr;
        int peer_height = sync_peer ? (sync_peer->best_known_height > 0 ? sync_peer->best_known_height : sync_peer->start_height)
                                    : m_node_context.headers_manager->GetPeerStartHeight(m_headers_sync_peer);

        if (!m_initial_request_done && header_height <= 0 && peer_height > 0) {
            // Initial request - kick off the pipeline via SSOT entry point
            m_initial_request_done = true;
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Initial header request from sync peer " << m_headers_sync_peer
                          << " (peer_height=" << peer_height << ")" << std::endl;
            if (m_node_context.headers_manager->SyncHeadersFromPeer(m_headers_sync_peer, peer_height)) {
                m_headers_in_flight = true;
            }
            // IMPORTANT: Return here to prevent catch-up logic from firing in same tick
            // before first batch arrives and sets m_last_request_hash
            return;
        }
        // Note: Subsequent header requests are triggered by headers_manager's
        // SyncHeadersFromPeer() when headers are RECEIVED (not validated).
        // This creates a pipeline where we request batch N+1 while validating batch N.
    }

    // =========================================================================

    // If headers are not ahead, check if any peer has more blocks we need
    if (header_height <= chain_height) {
        // Check if any peer has higher height than our headers
        // This catches the case where we're "synced" but a miner just found new blocks
        static auto last_catchup_request = std::chrono::steady_clock::time_point();
        auto now_catchup = std::chrono::steady_clock::now();

        // Rate limit: only check for catchup every 2 seconds to prevent spam
        if (now_catchup - last_catchup_request > std::chrono::seconds(2)) {
            last_catchup_request = now_catchup;  // Update FIRST to guarantee rate limit
            if (m_node_context.peer_manager && m_node_context.headers_manager) {
                auto peers = m_node_context.peer_manager->GetConnectedPeers();
                int best_peer = -1;
                int best_height = header_height;

                for (const auto& peer : peers) {
                    if (!peer) continue;
                    // BUG FIX: Use best_known_height (updated dynamically) instead of
                    // GetPeerStartHeight (static from connection time). After reorg,
                    // peers may have advanced but start_height wouldn't reflect that.
                    int peer_height = peer->best_known_height;
                    if (peer_height == 0) peer_height = peer->start_height;
                    if (peer_height > best_height) {
                        best_height = peer_height;
                        best_peer = peer->id;
                    }
                }

                // SSOT: Just ask HeadersManager to sync - it handles all dedup internally
                // BUT: Only request if we don't have an outstanding prefetch
                // (prefetch is in progress when requested_height > validated_height)
                int requested_height = m_node_context.headers_manager->GetRequestedHeight();
                int validated_height = m_node_context.headers_manager->GetBestHeight();
                if (best_peer != -1 && requested_height <= validated_height) {
                    // A different peer starts with a clean strike count (as at the selection site); the same peer keeps its strikes.
                    if (best_peer != m_headers_sync_peer) m_headers_sync_peer_consecutive_stalls = 0;
                    m_headers_sync_peer = best_peer;
                    m_node_context.headers_manager->SyncHeadersFromPeer(best_peer, best_height);
                }
            }
        }

        static int synced_count = 0;
        if (g_verbose.load(std::memory_order_relaxed) && (++synced_count <= 5 || synced_count % 60 == 0)) {
            std::cerr << "[IBD-DEBUG] Tick() returning: synced (header=" << header_height
                      << " <= chain=" << chain_height << ")" << std::endl;
        }
        if (m_state != IBDState::IDLE && m_state != IBDState::COMPLETE) {
            m_state = IBDState::COMPLETE;

            // Show resync completion summary if we just finished a resync
            if (m_resync_in_progress) {
                m_resync_in_progress = false;
                int blocks_recovered = m_resync_fork_point;  // Blocks that were on both chains
                int blocks_lost = m_resync_original_height - m_resync_fork_point;  // Forked blocks

                std::cout << "\n" << std::endl;
                std::cout << "════════════════════════════════════════════════════════════" << std::endl;
                std::cout << "                    RESYNC COMPLETE" << std::endl;
                std::cout << "════════════════════════════════════════════════════════════" << std::endl;
                std::cout << std::endl;
                std::cout << "  Chain Status:" << std::endl;
                std::cout << "    Current height:    " << chain_height << " blocks" << std::endl;
                std::cout << "    Synced with:       " << header_height << " network headers" << std::endl;
                std::cout << std::endl;
                std::cout << "  Fork Recovery Summary:" << std::endl;
                std::cout << "    Fork point:        Block " << m_resync_fork_point << std::endl;
                std::cout << "    Blocks preserved:  " << blocks_recovered << " (heights 0-" << m_resync_fork_point << ")" << std::endl;
                std::cout << "    Blocks discarded:  " << blocks_lost << " (were on fork)" << std::endl;
                std::cout << std::endl;
                std::cout << "  Wallet Status:" << std::endl;
                std::cout << "    Private keys:      SAFE (unchanged)" << std::endl;
                std::cout << "    Balance:           Recalculated from correct chain" << std::endl;
                std::cout << "    Mining rewards from forked blocks are no longer valid." << std::endl;
                std::cout << "    Your balance now reflects only confirmed transactions" << std::endl;
                std::cout << "    on the main network chain." << std::endl;
                std::cout << std::endl;
                std::cout << "════════════════════════════════════════════════════════════" << std::endl;
                std::cout << std::endl;
            }
        }
        m_node_context.block_fetcher->SweepStaleRequestsIfDue(std::chrono::seconds(CBlockTracker::STALE_REQUEST_SECONDS), std::chrono::seconds(CBlockTracker::STALE_SWEEP_PERIOD_SECONDS));
        // P5, synced branch: after the sweep, so a dead in-flight entry does not hold the backstop off one more pass.
        MaybeRequestStaleTipHeaders(m_node_context.block_fetcher->GetInFlightCount() == 0);
        return;
    }

    ResetBackoffOnNewHeaders(header_height);

    auto now = std::chrono::steady_clock::now();
    if (!ShouldAttemptDownload()) {
        // IBD DEBUG: Log why we're returning early
        static int backoff_count = 0;
        if (g_verbose.load(std::memory_order_relaxed) && (++backoff_count <= 5 || backoff_count % 60 == 0)) {
            std::cerr << "[IBD-DEBUG] Tick() returning: ShouldAttemptDownload=false (backoff)" << std::endl;
        }
        MaybeRequestStaleTipHeaders(NothingUsefullyInFlight(header_height - chain_height));
        return;
    }

    size_t peer_count = m_node_context.peer_manager ? m_node_context.peer_manager->GetConnectionCount() : 0;

    if (peer_count == 0) {
        HandleNoPeers(now);
        return;
    }

    if (m_ibd_no_peer_cycles > 0) {
        m_ibd_no_peer_cycles = 0;
    }

    BENCHMARK_START("ibd_tick");
    DownloadBlocks(header_height, chain_height, now);
    BENCHMARK_END("ibd_tick");

    // P5, IBD branch: after the strike evaluation inside DownloadBlocks, in the same tick.
    MaybeRequestStaleTipHeaders(NothingUsefullyInFlight(header_height - chain_height));
}

void CIbdCoordinator::StampTipForStaleCheck() {
    const auto& dclock = m_node_context.download_clock;
    if (!dclock) return;
    const CBlockIndex* tip = m_chainstate.GetTip();
    if (!tip) return;                                   // before the chainstate loads
    const uint256 tip_hash = tip->GetBlockHash();       // copied out by value, on this (the Tick) thread
    if (!m_has_tip_stamp || tip_hash != m_last_tip_hash) {
        m_last_tip_hash = tip_hash;
        m_last_tip_change = dclock->Now();
        m_has_tip_stamp = true;
        m_stale_rotation_cursor = -1;                    // each stale episode starts with the outbound peers
        m_stale_cursor_inbound = false;
    }
}

// True while `peer_id` is the struck peer and its cooldown has not run out. The one cooldown test: block-peer
// selection (the first loop, the better-peer scan, the fallback rotation) and the P5 idle test read it here.
bool CIbdCoordinator::InTimeoutCooldown(int peer_id) const {
    if (peer_id == -1 || peer_id != m_timed_out_peer) return false;
    const auto elapsed = std::chrono::steady_clock::now() - m_timed_out_peer_time;
    return std::chrono::duration_cast<std::chrono::seconds>(elapsed).count() < m_timed_out_peer_cooldown_sec;
}

// "Nothing usefully in flight" on the IBD branch: no blocks-sync peer, or it is in its timeout cooldown, or its
// oldest owed row is older than the strike block's timeout. A validation-bound IBD (rows delivered, not connected)
// owes nothing and so reads as busy.
bool CIbdCoordinator::NothingUsefullyInFlight(int blocks_behind) const {
    if (m_blocks_sync_peer == -1) return true;
    if (InTimeoutCooldown(m_blocks_sync_peer)) return true;
    const auto& dclock = m_node_context.download_clock;
    if (!dclock) return false;
    const int timeout_seconds = (blocks_behind <= 20) ? 15 : 60;   // the strike block's reading
    const auto anchor = dclock->OldestOwedAnchor(m_blocks_sync_peer);
    return anchor != CPeerDownloadClock::time_point{} &&
           dclock->Now() - anchor > std::chrono::seconds(timeout_seconds);
}

// POLLGAP P5. Upstream's TipMayBeStale (no block connected for 3 x target spacing and nothing in flight) opens one
// extra outbound slot, which this node does not have; here the same condition asks one existing peer for headers,
// rotating (outbound peers first), through the per-peer limiter (MaybeSendGetHeaders), from the best header's parent. It does not look at
// whether headers are ahead. The gate is a completed handshake, not IsSynced(): a node holding only genesis never
// becomes synced while every peer reports height 0.
void CIbdCoordinator::MaybeRequestStaleTipHeaders(bool idle) {
    const auto& dclock = m_node_context.download_clock;
    if (!dclock || !m_has_tip_stamp || !idle) return;
    if (!m_node_context.peer_manager || !m_node_context.headers_manager || !Dilithion::g_chainParams) return;
    if (!m_node_context.peer_manager->HasCompletedHandshakes()) return;

    const auto now = dclock->Now();
    const long long window = 3LL * Dilithion::g_chainParams->blockTime;
    if (now - m_last_tip_change < std::chrono::seconds(window)) return;
    if (m_has_stale_request && now - m_last_stale_request < std::chrono::seconds(STALE_TIP_REQUEST_INTERVAL_SECS)) return;

    // The key is (inbound, NodeId): outbound peers are asked first (upstream's stale-tip actions are outbound-only), then
    // the inbound ones, so a node with no outbound peer that answers can still ask someone. A node that is gone from the
    // peer manager counts as inbound.
    std::vector<std::pair<bool, int>> keys;
    for (const auto& p : m_node_context.peer_manager->GetConnectedPeers()) {
        if (!p || !p->IsHandshakeComplete()) continue;
        auto pnode = m_node_context.peer_manager->GetNode(p->id);
        keys.emplace_back(pnode ? pnode->fInbound : true, p->id);
    }
    if (keys.empty()) return;
    std::sort(keys.begin(), keys.end());

    // Start at the first key strictly greater than the cursor, wrapping to the smallest; one pass at most. A cursor
    // peer that has left is handled by the same comparison, in either group.
    const std::pair<bool, int> cursor{m_stale_cursor_inbound, m_stale_rotation_cursor};
    size_t start = 0;
    while (start < keys.size() && keys[start] <= cursor) ++start;
    if (start == keys.size()) start = 0;
    for (size_t k = 0; k < keys.size(); ++k) {
        const std::pair<bool, int>& key = keys[(start + k) % keys.size()];
        const int id = key.second;
        m_stale_cursor_inbound = key.first;
        m_stale_rotation_cursor = id;                    // the last peer TRIED, sent or refused
        if (GapRecoveryOwnsSlot(id)) continue;           // HOSTLOOP C3: the header-gap recovery owns this peer's request slot
        if (m_node_context.headers_manager->MaybeSendGetHeadersFromBestParent(id)) {
            m_last_stale_request = now;                  // stamped only when a push was made
            m_has_stale_request = true;
            const long long idle_secs = std::chrono::duration_cast<std::chrono::seconds>(now - m_last_tip_change).count();
            std::cout << "[IBD] Stale tip: no block connected for " << idle_secs << "s (3 x " << Dilithion::g_chainParams->blockTime
                      << "s); requesting headers from peer " << id << std::endl;
            return;
        }
    }
}

void CIbdCoordinator::UpdateState() {
    if (!m_node_context.headers_manager) {
        m_state = IBDState::IDLE;
        m_synced.store(false, std::memory_order_release);
        return;
    }

    int header_height = m_node_context.headers_manager->GetBestHeight();
    int chain_height = m_chainstate.GetHeight();
    size_t peer_count = m_node_context.peer_manager ? m_node_context.peer_manager->GetConnectionCount() : 0;

    // =========================================================================
    // SYNC STATE DETECTION WITH HYSTERESIS
    // =========================================================================
    // Uses different thresholds for entering vs leaving synced state to prevent
    // flapping when chain height oscillates near header height.
    //
    // - Become synced: chain within SYNC_TOLERANCE_BLOCKS (2) of headers
    // - Become un-synced: chain more than UNSYNC_THRESHOLD_BLOCKS (10) behind
    //
    // This is thread-safe: m_synced is atomic, only written here (main thread).
    // =========================================================================

    bool currently_synced = m_synced.load(std::memory_order_acquire);
    int blocks_behind = header_height - chain_height;

    // Guard: Don't declare synced until we've heard from at least one peer.
    // At startup, header_height == chain_height (headers populated from local chain),
    // so blocks_behind == 0 which would incorrectly trigger SYNCED before any peer
    // has told us the real network tip.
    bool has_peer_info = m_node_context.peer_manager &&
                         m_node_context.peer_manager->HasCompletedHandshakes();

    if (currently_synced) {
        // Already synced - only become un-synced if significantly behind
        if (blocks_behind > UNSYNC_THRESHOLD_BLOCKS) {
            m_synced.store(false, std::memory_order_release);
            std::cout << "[IBD] Sync state: SYNCED -> NOT SYNCED (chain " << blocks_behind
                      << " blocks behind headers)" << std::endl;
        }
    } else {
        // Not synced - become synced if within tolerance AND we've heard from peers
        if (blocks_behind <= SYNC_TOLERANCE_BLOCKS && header_height > 0 && has_peer_info) {
            m_synced.store(true, std::memory_order_release);
            std::cout << "[IBD] Sync state: NOT SYNCED -> SYNCED (chain within "
                      << SYNC_TOLERANCE_BLOCKS << " blocks of headers)" << std::endl;
            // One request per connected handshaken peer at the NOT SYNCED -> SYNCED transition. The peers that
            // finished their handshake before this point saw IsSynced() false at verack and were not asked
            // (RequestHeadersOnHandshake). This runs on the main loop (UpdateState's only caller is Tick), and
            // every request goes through the per-peer limiter, so a peer with a request outstanding is skipped.
            if (m_node_context.peer_manager) {
                for (const auto& p : m_node_context.peer_manager->GetConnectedPeers()) {
                    if (p && p->IsHandshakeComplete())
                        m_node_context.headers_manager->MaybeSendGetHeadersFromBestParent(p->id);
                }
            }
        }
    }

    // Determine IBD state based on current conditions
    if (header_height <= chain_height) {
        if (m_state != IBDState::IDLE && m_state != IBDState::COMPLETE) {
            m_state = IBDState::COMPLETE;
        }
    } else if (peer_count == 0) {
        m_state = IBDState::WAITING_FOR_PEERS;
    } else if (header_height > chain_height + 10) {
        // If headers are significantly ahead, we're in headers sync phase
        // (though headers sync happens in headers_manager, not here)
        m_state = IBDState::BLOCKS_DOWNLOAD;
    } else {
        m_state = IBDState::BLOCKS_DOWNLOAD;
    }
}

std::string CIbdCoordinator::GetStateName() const {
    switch (m_state) {
        case IBDState::IDLE: return "IDLE";
        case IBDState::WAITING_FOR_PEERS: return "WAITING_FOR_PEERS";
        case IBDState::HEADERS_SYNC: return "HEADERS_SYNC";
        case IBDState::BLOCKS_DOWNLOAD: return "BLOCKS_DOWNLOAD";
        case IBDState::COMPLETE: return "COMPLETE";
        default: return "UNKNOWN";
    }
}

bool CIbdCoordinator::IsSynced() const {
    return m_synced.load(std::memory_order_acquire);
}

bool CIbdCoordinator::IsInitialBlockDownload() const {
    return !IsSynced();
}

void CIbdCoordinator::ResetBackoffOnNewHeaders(int header_height) {
    if (header_height > m_last_header_height) {
        m_ibd_no_peer_cycles = 0;
        m_last_ibd_attempt = std::chrono::steady_clock::time_point();
    }
    m_last_header_height = header_height;
}

bool CIbdCoordinator::ShouldAttemptDownload() const {
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_last_ibd_attempt);

    // IBD HANG FIX #1: Gradual backpressure instead of binary stop
    // Previously: queue > 80 = complete stop (binary)
    // Now: gradual rate reduction based on queue depth
    // - Queue 0-70: Full speed (1.0x)
    // - Queue 70-80: Reduced speed (0.5x)
    // - Queue 80-90: Further reduced (0.25x)
    // - Queue 90-95: Minimal speed (0.1x)
    // - Queue 95+: Complete stop
    if (m_node_context.validation_queue && m_node_context.validation_queue->IsRunning()) {
        size_t queue_depth = m_node_context.validation_queue->GetQueueDepth();
        if (queue_depth >= 95) {
            // Queue nearly full - complete stop
            m_last_hang_cause = HangCause::VALIDATION_QUEUE_FULL;
            LogPrintIBD(DEBUG, "Validation queue depth %zu - stopping downloads (queue nearly full)", queue_depth);
            return false;
        }
        // For queue 70-95, we'll use rate multiplier in DownloadBlocks()
        // Still return true here, but rate will be reduced
    }

    // BUG #147 FIX: During active IBD (blocks download), be aggressive - minimal backoff
    // Only use exponential backoff when truly stuck (no work available, no peers)
    int backoff_seconds;
    if (m_state == IBDState::BLOCKS_DOWNLOAD) {
        // During IBD: 1 second between attempts, even if peer selection failed once
        backoff_seconds = 1;
    } else {
        // Not in IBD: use exponential backoff (1, 2, 4, 8, 16, 30 seconds)
        backoff_seconds = std::min(30, (1 << std::min(m_ibd_no_peer_cycles, 5)));
    }

    bool should_attempt = elapsed.count() >= backoff_seconds;
    if (!should_attempt) {
        m_last_hang_cause = HangCause::NONE;  // Just waiting for backoff
    }
    return should_attempt;
}

double CIbdCoordinator::GetDownloadRateMultiplier() const {
    // IBD HANG FIX #1: Gradual backpressure - returns multiplier (0.0-1.0)
    // Used to reduce request rate gradually instead of binary stop
    
    if (!m_node_context.validation_queue || !m_node_context.validation_queue->IsRunning()) {
        return 1.0;  // No validation queue - full speed
    }
    
    size_t queue_depth = m_node_context.validation_queue->GetQueueDepth();
    
    // Gradual backpressure zones
    if (queue_depth < 70) {
        return 1.0;  // Full speed
    } else if (queue_depth < 80) {
        return 0.5;  // Half speed
    } else if (queue_depth < 90) {
        return 0.25;  // Quarter speed
    } else if (queue_depth < 95) {
        return 0.1;  // Minimal speed
    } else {
        return 0.0;  // Should have been caught by ShouldAttemptDownload(), but return 0 for safety
    }
}

void CIbdCoordinator::HandleNoPeers(std::chrono::steady_clock::time_point now) {
    if (m_ibd_no_peer_cycles == 0) {
        LogPrintIBD(WARN, "No peers available for block download - entering backoff mode");
    }
    m_ibd_no_peer_cycles++;
    m_last_ibd_attempt = now;

    if (m_ibd_no_peer_cycles % 10 == 0) {
        int backoff_seconds = std::min(30, (1 << std::min(m_ibd_no_peer_cycles, 5)));
        LogPrintIBD(INFO, "Still waiting for peers (backoff: %ds, attempts: %d)", backoff_seconds, m_ibd_no_peer_cycles);
    }
}

// NETH-4 fold R7d: the timeout is the liveness backstop of the mining pause; it runs every tick,
// never gated by download state. Uses only members (m_node_context, m_blocks_sync_peer, m_chainstate,
// m_fork_stall_cycles); no DownloadBlocks local or parameter.
void CIbdCoordinator::CheckActiveForkTimeout() {
    // FORK TIMEOUT CHECK: Check active fork timeout independently of detection layers.
    // Once a fork is active, Layer 3's !m_fork_detected guard prevents AttemptForkRecovery
    // from being called, so CheckTimeout() never fires. Check it here every tick.
    ForkManager& forkMgr = ForkManager::GetInstance();
    // NETH-4 fold R4: check + cancel are ONE hold; every bit of bookkeeping
    // below runs only for the fork THIS call cancelled and takes its numbers
    // from that fork (never from chain_height / m_fork_point).
    const ForkTransition timedOut = forkMgr.CancelIfTimedOut(m_node_context);
    if (timedOut.Cancelled()) {
        // NETH-4 fold R5: the transition committed the in-flight clear, the flags and
        // the cooldown policy; this side keeps only thread-local state.
        int receivedCount = timedOut.receivedCount;
        int cancelPoint = timedOut.forkPoint;
        int timeoutSecs = timedOut.timeoutSecs;
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Active fork timed out (" << timeoutSecs << "s) with " << receivedCount
                      << " received blocks - cancelled" << std::endl;
        m_fork_stall_cycles.store(0);

        // BUG #279 FIX (Option B): After fork cancellation, check if there are
        // orphan blocks whose parents we can now request. This handles the case
        // where blocks arrived during the fork window but their parents (VDF
        // replacement blocks at the same height) were never fetched.
        if (m_node_context.orphan_manager && m_node_context.connman && m_node_context.message_processor && m_blocks_sync_peer != -1) {
            auto orphans = m_node_context.orphan_manager->GetAllOrphans();
            int requested = 0;
            for (const auto& orphanHash : orphans) {
                CBlock orphanBlock;
                if (m_node_context.orphan_manager->GetOrphanBlock(orphanHash, orphanBlock)) {
                    CBlockIndex* pParent = m_chainstate.GetBlockIndex(orphanBlock.hashPrevBlock);
                    if (!pParent) {
                        // Parent missing — request it
                        int ph = cancelPoint;  // Best guess for height
                        if (m_node_context.headers_manager) {
                            int hh = m_node_context.headers_manager->GetHeightForHash(orphanBlock.hashPrevBlock);
                            if (hh > 0) ph = hh;
                        }
                        if (m_node_context.block_fetcher->RequestBlockFromPeer(m_blocks_sync_peer, ph, orphanBlock.hashPrevBlock)) {
                            CNetMessage msg = m_node_context.message_processor->CreateGetDataMessage(
                                {{NetProtocol::MSG_BLOCK_INV, orphanBlock.hashPrevBlock}});
                            (ObserveSend(), m_node_context.connman->PushMessage(m_blocks_sync_peer, msg));
                            requested++;
                            if (requested >= 3) break;  // Rate limit: max 3 parent requests per cancellation
                        }
                    }
                }
            }
            if (requested > 0) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Post-cancel: Requested " << requested
                              << " missing parent blocks for stranded orphans" << std::endl;
            }
        }
    }
}

void CIbdCoordinator::DownloadBlocks(int header_height, int chain_height,
                                     std::chrono::steady_clock::time_point now) {
    // IBD DEBUG: Track entry into DownloadBlocks
    if (g_verbose.load(std::memory_order_relaxed))
        std::cerr << "[IBD-DEBUG] DownloadBlocks entered: header=" << header_height << " chain=" << chain_height << std::endl;

    // Bug #150: Log fork status periodically (every 100 calls)
    static size_t download_call_count = 0;
    if (++download_call_count % 100 == 0 && m_node_context.headers_manager) {
        if (m_node_context.headers_manager->HasCompetingForks()) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Fork status: " << m_node_context.headers_manager->GetForkCount()
                          << " competing chain tips detected" << std::endl;
        }
    }

    BENCHMARK_START("ibd_download_blocks");
    m_last_ibd_attempt = now;

    // Only log download status periodically to reduce log spam. OPS-5: the
    // previous "log on chain-height change" guard fired ~once/second for the
    // whole sync (2,926 lines measured) since height changes every tick
    // during active download — the only changing values are two counters
    // already carried by the throttled `[Sync] Progress` line, which
    // supersedes this. Throttled to 30s.
    static std::chrono::steady_clock::time_point s_last_logged_time{};
    if (now - s_last_logged_time >= std::chrono::seconds(30)) {
        LogPrintIBD(INFO, "Headers ahead of chain - downloading blocks (header=%d chain=%d)", header_height, chain_height);
        s_last_logged_time = now;
    }

    // ============================================================================
    // LAYER 1: PROACTIVE CHAIN MISMATCH DETECTION (O(1) - runs every tick)
    // ============================================================================
    // This catches the case where we're on a stale fork IMMEDIATELY, without
    // waiting for stall detection. Critical for nodes that synced to a fork.
    //
    // BUG #250 FIX: Only run Layer 1 when near tip (same guard as Layer 3).
    // During bulk IBD, fresh nodes are thousands of blocks behind and will
    // always have mismatched hashes. This causes false-positive fork detection.
    // Checkpoints + PoW validation are sufficient protection during IBD.
    //
    // BUG #261 FIX: Skip Layer 1 during startup grace period.
    // During the first 10 seconds after coordinator creation, headers from the
    // local blockchain may not be fully indexed. This causes false fork detection
    // when GetRandomXHashAtHeight() returns the wrong hash.

    // BUG #261: Check if we're still in the startup grace period
    auto elapsed_secs = std::chrono::duration_cast<std::chrono::seconds>(now - m_creation_time).count();
    bool past_startup_grace = (elapsed_secs >= STARTUP_GRACE_PERIOD_SECS);

    // BUG #282 FIX: Suppress fork detection during bulk IBD.
    // During fresh IBD (chain far behind headers), hash comparisons always mismatch
    // because blocks haven't been validated yet. This caused false-positive fork
    // detection, constant peer disconnections, and extremely slow sync (109 blocks
    // in 30 minutes for a 5800-block chain). Checkpoints + PoW validation are
    // sufficient protection during IBD. Fork detection only needed near tip.
    bool bulk_ibd = (header_height - chain_height > 100);

    bool has_headers = (header_height >= chain_height && chain_height > 0);

    if (past_startup_grace && has_headers && !bulk_ibd && m_node_context.headers_manager && !ForkManager::GetInstance().HasActiveFork()) {
        CBlockIndex* tip = m_chainstate.GetTip();
        if (tip) {  // Only check if we have a valid tip
            uint256 our_tip_hash = tip->GetBlockHash();
            // Deliberately the header chain's own answer, not FetchHashAtHeight: this asks whether OUR TIP is on the best
            // header chain (an active fork candidate's expectation is a different question; this branch runs only with
            // no active fork).
            uint256 header_hash_at_our_height = m_node_context.headers_manager->GetRandomXHashAtHeight(chain_height);

            if (!header_hash_at_our_height.IsNull() && !our_tip_hash.IsNull() && our_tip_hash != header_hash_at_our_height) {
            // CHAIN MISMATCH: Our tip doesn't match the header chain at the same height
            // This means we're on a fork - trigger immediate detection
            if (g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "\n[FORK-DETECT] ════════════════════════════════════════════════════" << std::endl;
                std::cout << "[FORK-DETECT] CHAIN MISMATCH DETECTED (Layer 1 - Proactive)" << std::endl;
                std::cout << "[FORK-DETECT] Our chain tip at height " << chain_height << ":" << std::endl;
                std::cout << "[FORK-DETECT]   Local:  " << our_tip_hash.GetHex().substr(0, 16) << "..." << std::endl;
                std::cout << "[FORK-DETECT]   Header: " << header_hash_at_our_height.GetHex().substr(0, 16) << "..." << std::endl;
            }
            // B1: Route all recovery through unified AttemptForkRecovery pipeline
            // BUG FIX: Never return early here. Previously, when AttemptForkRecovery
            // returned true, DownloadBlocks exited immediately, skipping FetchBlocks()
            // at line 675. This meant blocks from the correct chain were never requested.
            // Now we always fall through to FetchBlocks regardless of recovery result.
            if (AttemptForkRecovery(chain_height, header_height, ForkRecoveryReason::LAYER1_TIP_MISMATCH)) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[FORK-DETECT] Fork recovery initiated/active - continuing to fetch blocks" << std::endl;
            } else {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[FORK-DETECT] Recovery not initiated - continuing block download" << std::endl;
            }
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[FORK-DETECT] ════════════════════════════════════════════════════\n" << std::endl;
            }
        }
    }

    // ============================================================================
    // LAYER 2: ORPHAN BLOCK DETECTION (checked via m_consecutive_orphan_blocks)
    // ============================================================================
    // If we've received many consecutive orphan blocks, this is conclusive evidence
    // of being on a stale fork. Trigger fork recovery immediately - don't wait for
    // Layer 3's 60-cycle stall threshold (which can deadlock due to counter resets).
    //
    // BUG #261 FIX: Skip Layer 2 during startup grace period
    // BUG #282 FIX: Skip Layer 2 during bulk IBD (orphans are normal during IBD)
    int orphan_count = m_consecutive_orphan_blocks.load();
    bool force_fork_check = orphan_count >= ORPHAN_FORK_THRESHOLD;
    if (past_startup_grace && !bulk_ibd && force_fork_check && !ForkManager::GetInstance().HasActiveFork()) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[FORK-DETECT] Layer 2 triggered: " << m_consecutive_orphan_blocks.load()
                      << " consecutive orphan blocks received - attempting immediate fork recovery" << std::endl;
        m_consecutive_orphan_blocks.store(0);  // Reset counter

        if (AttemptForkRecovery(chain_height, header_height, ForkRecoveryReason::LAYER2_ORPHAN_STREAK)) {
            // Fork recovery initiated or already active - skip Layer 3
        }
    } else if (force_fork_check) {
        m_consecutive_orphan_blocks.store(0);  // Reset even if fork already detected
    }

    // ============================================================================
    // LAYER 3: STALL-BASED DETECTION (safety net for cases Layer 2 doesn't catch)
    // ============================================================================
    // B3: Flow-aware gating - suppress stall detection only when blocks are actively connecting
    // Old guard (near_tip < 100) permanently disabled Layer 3 during bulk IBD, even when stalled on a fork.
    // New guard: suppress only when blocks are actively flowing (last OnBlockConnected < 30s ago).
    auto now_ticks = now.time_since_epoch().count();
    auto last_ticks = m_last_block_connected_ticks.load();
    auto since_last_block = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::duration(now_ticks - last_ticks)).count();
    bool blocks_flowing = (since_last_block < 30);

    if (blocks_flowing && !force_fork_check) {
        // Blocks actively connecting - IBD is progressing, skip stall detection
        m_fork_stall_cycles.store(0);
    } else if (m_last_checked_chain_height == chain_height && !ForkManager::GetInstance().HasActiveFork()) {
        // Chain height hasn't advanced since last tick
        m_fork_stall_cycles.fetch_add(1);
        int stall_cycles = m_fork_stall_cycles.load();

        // Check if there's IBD activity (blocks pending or in-flight)
        bool has_ibd_activity = false;
        if (m_node_context.block_fetcher) {
            has_ibd_activity = m_node_context.block_fetcher->GetPendingCount() > 0 ||
                              m_node_context.block_fetcher->GetInFlightCount() > 0;
        }

        // BUG #261 FIX: Skip Layer 3 during startup grace period
        // BUG #282 FIX: Skip Layer 3 during bulk IBD
        if (past_startup_grace && !bulk_ibd && has_ibd_activity && stall_cycles >= FORK_DETECTION_THRESHOLD) {
            // Issue #6 FIX: Throttle fork detection to avoid CPU overhead
            auto now_check = std::chrono::steady_clock::now();
            auto elapsed_check = std::chrono::duration_cast<std::chrono::seconds>(now_check - m_last_fork_check).count();
            if (elapsed_check >= FORK_CHECK_MIN_INTERVAL_SECS) {
                m_last_fork_check = now_check;

                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[FORK-DETECT] Layer 3: Chain stalled at height " << chain_height
                              << " for " << stall_cycles << " cycles - attempting fork recovery..." << std::endl;

                AttemptForkRecovery(chain_height, header_height, ForkRecoveryReason::LAYER3_STALL_TIMEOUT);
            }
        }
    } else {
        // Chain is advancing - reset stall detection
        m_fork_stall_cycles.store(0);
        // NETH-4 fold R5: one locked ledger read; no coordinator-side fork flag.
        auto activeSnap = ForkManager::GetInstance().ActiveForkSnapshot();
        const int current_fork_point = activeSnap ? activeSnap->forkPoint : -1;
        if (activeSnap && chain_height > current_fork_point) {
            // BUG FIX: Verify we're on the correct chain before clearing fork state.
            // Previously, this only checked chain_height > fork_point, which is always
            // true when ON a fork (you're above the fork point, on the wrong chain).
            // Now we verify our tip hash matches the header chain's hash at the same height.
            bool on_correct_chain = false;
            if (m_node_context.headers_manager) {
                CBlockIndex* tip = m_chainstate.GetTip();
                if (tip) {
                    uint256 our_hash = tip->GetBlockHash();
                    // Deliberately the header chain's own answer, not FetchHashAtHeight: the question is whether our tip is on
                    // the best header chain (the recovery's completion test), not which hash would be requested.
                    uint256 header_hash = m_node_context.headers_manager->GetRandomXHashAtHeight(chain_height);
                    on_correct_chain = (!header_hash.IsNull() && our_hash == header_hash);
                }
            }

            // Guard against premature completion during deep resync:
            // After DisconnectToHeight, chain_height may be just above fork_point
            // on the correct chain, but we're not done syncing yet.
            if (on_correct_chain && m_resync_in_progress) {
                int header_tip = m_node_context.headers_manager ?
                    m_node_context.headers_manager->GetBestHeight() : 0;
                if (chain_height < header_tip - SYNC_TOLERANCE_BLOCKS) {
                    on_correct_chain = false;  // Still syncing, not done yet
                }
            }

            if (on_correct_chain) {
                // Actually recovered - clear fork state
                if (m_resync_in_progress) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[FORK-RECOVERY] Deep resync complete: "
                                  << m_resync_fork_point << " -> " << chain_height << std::endl;
                    m_resync_in_progress = false;
                }
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[FORK-RECOVERY] Chain advanced past fork point " << current_fork_point
                              << " to " << chain_height << " - fork recovery complete (hash verified)" << std::endl;
                // The candidate is moot: the chain is on the header chain past its point.
                // CancelFork is identity-checked against the snapshot; the transition
                // clears the in-flight state and the published flag.
                ForkManager::GetInstance().CancelFork(m_node_context, activeSnap->fork, CancelReason::Resolved,
                    "chain advanced onto the header chain past the fork point");
            }
        }
    }

    // BUG #261 / #278: clear the cooldown and failed-fork-point records once the chain
    // has advanced past them. This MUST run unconditionally (outside the if/else above):
    // it is needed exactly when the chain is stalled on a fork.
    ForkManager::GetInstance().OnChainAdvanced(m_node_context, chain_height);
    // (tip republish and F7 expiry moved to Tick(), fold R7e)

    m_last_checked_chain_height = chain_height;

    // IBD HANG FIX #1: Apply gradual backpressure rate multiplier
    // Reduces request rate gradually as validation queue fills, preventing binary stop/resume cycle
    double rate_multiplier = GetDownloadRateMultiplier();

    // PURE PER-BLOCK: No more window or queue population needed
    // GetNextBlocksToRequest() iterates from the fetch base+1 to header_height; the base is the tip, or the last
    // common ancestor of the tip and the best header chain when the tip is a losing sibling (FetchBlocks)
    // (download status already logged above when chain height changes)

    BENCHMARK_START("ibd_fetch_blocks");
    bool any_requested = FetchBlocks();
    BENCHMARK_END("ibd_fetch_blocks");
    if (!any_requested) {
        m_ibd_no_peer_cycles++;
        if (!m_has_stall_since) {
            m_has_stall_since = true;
            m_stall_since = std::chrono::steady_clock::now();
        }
        // HOSTLOOP C1: bring the report up to date with this tick: the cause FetchBlocks set, the stall age and the cycles.
        {
            SyncStallReason stall_reason = SyncStallReason::NONE;
            switch (m_last_hang_cause) {
                case HangCause::VALIDATION_QUEUE_FULL: stall_reason = SyncStallReason::VALIDATION_QUEUE_FULL; break;
                case HangCause::NO_PEERS_AVAILABLE: stall_reason = SyncStallReason::NO_PEER; break;
                case HangCause::PEERS_AT_CAPACITY: stall_reason = SyncStallReason::PEER_AT_CAPACITY; break;
                case HangCause::WAITING_ON_PARENT_VALIDATION: stall_reason = SyncStallReason::PARENT_AWAITING_VALIDATION; break;
                case HangCause::HEADER_GAP: stall_reason = SyncStallReason::HEADER_GAP; break;
                case HangCause::BLOCK_REJECTED: stall_reason = SyncStallReason::BLOCK_REJECTED; break;
                case HangCause::BLOCK_REJECTED_ON_FORK: stall_reason = SyncStallReason::BLOCK_REJECTED_ON_FORK; break;
                case HangCause::NONE: break;
            }
            RecordStall(stall_reason, chain_height, m_node_context.headers_manager ? m_node_context.headers_manager->GetBestHeight() : -1,
                        m_last_stall_report.block_hash);
        }
        // IBD HANG FIX #6: Log specific hang cause (only on state change to reduce spam)
        std::string cause_str = "unknown";
        switch (m_last_hang_cause) {
            case HangCause::VALIDATION_QUEUE_FULL: cause_str = "validation queue full"; break;
            case HangCause::NO_PEERS_AVAILABLE: cause_str = "no peers available"; break;
            case HangCause::PEERS_AT_CAPACITY: cause_str = "sync peer at capacity"; break;
            case HangCause::WAITING_ON_PARENT_VALIDATION: cause_str = "parent block awaiting validation"; break;
            case HangCause::HEADER_GAP:
            case HangCause::BLOCK_REJECTED:
            case HangCause::BLOCK_REJECTED_ON_FORK: cause_str = DescribeSyncStall(m_last_stall_report); break;
            case HangCause::NONE: cause_str = "no suitable peers"; break;
        }
        // Throttle: only log every 30s to avoid spam during normal IBD backpressure
        static auto s_last_capacity_log = std::chrono::steady_clock::time_point{};
        auto log_now = std::chrono::steady_clock::now();
        if (s_last_capacity_log == std::chrono::steady_clock::time_point{} ||
            std::chrono::duration_cast<std::chrono::seconds>(log_now - s_last_capacity_log).count() >= 30) {
            // HOSTLOOP-LOG
            LogPrintIBD(WARN, "Could not send any block requests - %s [stalled %lld s, %d cycles]", cause_str.c_str(),
                        static_cast<long long>(m_last_stall_report.seconds_stalled), m_ibd_no_peer_cycles);
            s_last_capacity_log = log_now;
        }

        // CAPACITY STALL FIX: If peer stays "at capacity" for too many consecutive ticks
        // without delivering any blocks, the peer is likely dead/unresponsive.
        // Clear in-flight blocks, disconnect the peer, and force reselection.
        // Disconnecting (vs just rotating) ensures the TCP connection is reset and the
        // peer reconnects fresh through the normal connection cycle.
        if (m_last_hang_cause == HangCause::PEERS_AT_CAPACITY) {
            m_consecutive_capacity_stalls++;
            // Manual peers (--connect/--addnode) get 3x tolerance before disconnect
            // They may be slow when serving multiple concurrent IBD miners
            bool sync_manual = false;
            if (m_node_context.connman && m_blocks_sync_peer != -1) {
                auto sync_node = m_node_context.connman->GetNode(m_blocks_sync_peer);
                sync_manual = sync_node && sync_node->fManual;
            }
            int max_stalls = sync_manual ? 45 : MAX_CAPACITY_STALLS_BEFORE_CLEAR;
            if (m_consecutive_capacity_stalls >= max_stalls &&
                m_blocks_sync_peer != -1) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Peer " << m_blocks_sync_peer
                              << " at capacity for " << m_consecutive_capacity_stalls
                              << "s without delivering blocks - disconnecting unresponsive peer"
                              << std::endl;
                if (g_node_context.block_tracker) {
                    auto cleared = g_node_context.block_tracker->WithdrawAll(m_blocks_sync_peer);
                    if (!cleared.empty()) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[IBD] Cleared " << cleared.size()
                                      << " stale in-flight blocks from peer "
                                      << m_blocks_sync_peer << std::endl;
                    }
                }
                // Disconnect the unresponsive peer - forces TCP reconnection
                if (m_node_context.connman) {
                    m_node_context.connman->DisconnectNode(m_blocks_sync_peer, "block delivery stall");
                }
                // Put peer on short cooldown (60s) - may just be temporarily slow
                m_timed_out_peer = m_blocks_sync_peer;
                m_timed_out_peer_time = std::chrono::steady_clock::now();
                m_timed_out_peer_cooldown_sec = CAPACITY_STALL_COOLDOWN_SEC;
                m_blocks_sync_peer = -1; m_blocks_sync_peer_assumed_height = 0;
                m_consecutive_capacity_stalls = 0;
            }
        } else {
            m_consecutive_capacity_stalls = 0;
        }
    } else {
        m_last_hang_cause = HangCause::NONE;  // Clear hang cause on success
        m_has_stall_since = false;
        m_parent_validation_wait_active = false;  // Reset validation wait on progress
        m_waiting_parent_height = -1;
        m_waiting_parent_hash = uint256{};
        // BUG FIX: Only reset capacity stall counter when chain actually advances.
        // Sending new GETDATA (triggered by incoming headers) doesn't prove the peer
        // is delivering blocks. Without this, incoming headers repeatedly reset the
        // 15s stall recovery counter, causing permanent stalls near the tip.
        if (chain_height > m_last_stall_check_height) {
            m_consecutive_capacity_stalls = 0;
            m_last_stall_check_height = chain_height;
        }
    }

    // FORK FIX: Check if fork is ready for chain switch after feeding blocks from DB
    // This handles the case where all fork blocks were already in DB (arrived as orphans
    // before fork detection). FetchBlocks above feeds them to ForkManager; now ask the
    // manager to switch.
    // NETH-4 fold R6 (F3): NO caller-side gate. The all-received-prevalidated check, the
    // index-ready tip selection and the chainwork go/no-go are decided INSIDE TriggerChainSwitch
    // (one hold, re-checked before ActivateBestChain). NotReady / Stale / Refused leave all
    // state alone. No StageGuard is held here.
    {
        ForkManager& forkMgr = ForkManager::GetInstance();
        if (auto fork = forkMgr.GetActiveFork()) {
            const ForkTransition switchResult = m_node_context.blockchain_db
                ? forkMgr.TriggerChainSwitch(m_node_context, *m_node_context.blockchain_db, fork)
                : ForkTransition{};   // default outcome Refused
            if (switchResult.outcome == ForkOutcome::Switched) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Fork chain switch SUCCESSFUL!" << std::endl;
            } else if (switchResult.outcome == ForkOutcome::Failed) {
                // BUG #278: the transition recorded the fork point it TRIED.
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Fork chain switch FAILED at fork point " << switchResult.forkPoint
                              << " - marked permanently invalid in the ledger" << std::endl;
            }
        }
    }

    // ORPHAN RESOLUTION: Periodically check for resolvable orphans.
    // When blocks arrive via INV before their parents during IBD, they become
    // orphans and their heights are marked "completed" in block_tracker (to prevent
    // re-request loops). But this also prevents GetNextBlocksToRequest from returning
    // those heights, causing a permanent deadlock: "no suitable peers" when all
    // orphan heights are completed but parents are already in the chain.
    //
    // Fix: Every 10s, if orphans exist and chain is STALLED (no progress for 30s),
    // try to resolve orphans whose parent is the chain tip, then clear completed
    // heights to unblock FetchBlocks.
    static auto last_orphan_scan = std::chrono::steady_clock::now();
    static int last_orphan_scan_height = -1;
    static auto chain_stall_start = std::chrono::steady_clock::now();
    auto now_orphan_scan = std::chrono::steady_clock::now();
    if (std::chrono::duration_cast<std::chrono::seconds>(now_orphan_scan - last_orphan_scan).count() >= 10) {
        last_orphan_scan = now_orphan_scan;

        int chain_height_snap = m_chainstate.GetHeight();
        int header_height_snap = m_node_context.headers_manager ? m_node_context.headers_manager->GetBestHeight() : 0;
        size_t orphan_count = g_node_context.orphan_manager ? g_node_context.orphan_manager->GetOrphanCount() : 0;

        // Track chain stall: reset timer when chain advances
        if (chain_height_snap != last_orphan_scan_height) {
            last_orphan_scan_height = chain_height_snap;
            chain_stall_start = now_orphan_scan;
        }
        auto stall_seconds = std::chrono::duration_cast<std::chrono::seconds>(
            now_orphan_scan - chain_stall_start).count();

        if (orphan_count > 0) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Orphan pool: " << orphan_count << " blocks waiting for parents"
                          << " (stall=" << stall_seconds << "s)" << std::endl;
        }

        // Only attempt aggressive orphan resolution when chain is actually stalled.
        // During normal IBD, orphans are transient (parents arrive shortly after).
        // Clearing completed heights while the chain is progressing would drop
        // legitimate in-flight requests and cause re-request churn.
        static constexpr int ORPHAN_STALL_THRESHOLD_SECS = 30;

        if (orphan_count > 0 && header_height_snap > chain_height_snap &&
            stall_seconds >= ORPHAN_STALL_THRESHOLD_SECS && m_node_context.blockchain_db) {

            // Try to resolve orphans whose parent is the chain tip.
            // This handles the case where blocks arrived via INV out of order:
            // chain tip is at H, orphan at H+1 has parent=H, but was stored as
            // orphan before H was connected. Now H is the tip, so H+1 can connect.
            CBlockIndex* pTip = m_chainstate.GetTip();
            if (pTip) {
                uint256 tipHash = pTip->GetBlockHash();
                std::vector<uint256> children = g_node_context.orphan_manager->GetOrphanChildren(tipHash);
                if (!children.empty()) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[IBD] ORPHAN-RESOLVE: Found " << children.size()
                                  << " orphan children of chain tip (height " << chain_height_snap
                                  << ") - resolving after " << stall_seconds << "s stall" << std::endl;
                    for (const uint256& orphanHash : children) {
                        CBlock orphanBlock;
                        if (g_node_context.orphan_manager->GetOrphanBlock(orphanHash, orphanBlock)) {
                            g_node_context.orphan_manager->EraseOrphanBlock(orphanHash);
                            uint256 oHash = orphanBlock.GetHash();
                            auto result = ProcessNewBlock(m_node_context, *m_node_context.blockchain_db,
                                                          -1, orphanBlock, &oHash);
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] ORPHAN-RESOLVE: Block "
                                          << oHash.GetHex().substr(0, 16) << "... result="
                                          << BlockProcessResultToString(result) << std::endl;
                        }
                    }
                }
            }

            // Clear completed heights above chain tip to unblock FetchBlocks.
            // Without this, GetNextBlocksToRequest sees all orphan heights as
            // "completed" and returns empty, preventing BUG #260 orphan resolution
            // and the ORPHAN-PARENT PRIORITY code from firing.
            // Guarded by stall check: only fires after 30s without chain progress,
            // so normal IBD with transient orphans is not disrupted.
            if (g_node_context.block_tracker) {
                g_node_context.block_tracker->ClearAboveHeight(chain_height_snap);
            }

            // Reset capacity stall counter after clearing orphan deadlock.
            // Without this, the counter accumulated during the orphan stall
            // carries over and immediately disconnects the next peer before
            // it has a chance to deliver the re-requested blocks.
            m_consecutive_capacity_stalls = 0;
        }
    }

    RetryTimeoutsAndStalls();
    BENCHMARK_END("ibd_download_blocks");

    // IBD DEBUG: DownloadBlocks complete
    if (g_verbose.load(std::memory_order_relaxed))
        std::cerr << "[IBD-DEBUG] DownloadBlocks complete" << std::endl;
}

// QueueMissingBlocks REMOVED - pure per-block model uses GetNextBlocksToRequest() directly

// CON-20 fix: shared by FetchBlocks()'s DB-resident-fork-block re-feed path
// (a fork block already in our DB, re-staged during the orphan re-scan).
// Runs the production PreValidateBlock and, on failure, cancels the fork and
// clears its in-flight state -- mirroring the other two PreValidateBlock
// callers (block_processing.cpp:502-509, chain_selector_impl.cpp:144-153).
// No header invalidation / peer ban here, same as chain_selector_impl.cpp --
// this block came from our own DB, not a live peer send. Extracted to a
// named method (rather than left inline) both to dedupe the cancel sequence
// this file already repeats at 5 other call sites, and so this exact logic
// is independently test-drivable via a friend accessor (the same seam
// IbdReorgBeltTestAccess uses for AttemptForkRecovery).
bool CIbdCoordinator::PrevalidateStagedForkBlock(const std::shared_ptr<ForkCandidate>& fork,
                                                 int32_t height, CBlockchainDB& db,
                                                 std::optional<std::pair<uint256, bool>> ownWorkForHash) {
    ForkManager& forkMgr = ForkManager::GetInstance();
    // NETH-4 fold R3: one hold across pre-validate -> cancel (recursive; a
    // no-op cost inside the CON-20 region that already holds it).
    StageGuard stageLock(forkMgr.StageMutex());
    uint256 stagedHash;
    std::string reason;
    const StagedVerdict sv = forkMgr.PreValidateStagedBlock(fork, height, db, stagedHash, reason, ownWorkForHash);
    const RejectionClass cls = ForkManager::ClassifyStagedVerdict(sv);
    if (cls == RejectionClass::NoOp) {
        return true;   // Passed / Skipped
    }

    std::cerr << "[IBD] Fork block FAILED pre-validation: "
              << reason << std::endl;
    // Fold R7 (U1): the ONE classifier and transition (ApplyStagedRejection), as at the other two
    // callers. A definitive rejection cancels the fork only if the staged hash is the EXPECTED one
    // at that height; a hash-less candidate's junk, or a transient rejection, drops the slot and
    // keeps the fork. The transition commits the in-flight clear and the flags.
    const ForkTransition rejection = forkMgr.ApplyStagedRejection(
        m_node_context, fork, height, stagedHash, cls, "Block failed pre-validation: " + reason);
    return !rejection.Cancelled();
}

// Fold R7: the DB-resident fork-block re-feed of FetchBlocks' orphan re-scan, extracted so its
// gate and its transitions are drivable. `hash` is a block we hold the data of, at height `h`.
void CIbdCoordinator::RefeedDbResidentForkBlock(const uint256& hash, int h) {
    // FORK FIX: If this is a fork block already in DB, feed it to ForkManager
    ForkManager& forkMgr2 = ForkManager::GetInstance();
    // NETH-4 fold R5 (F5 path 2): the pure own-work verdict is computed BEFORE the
    // stage lock. A pre-lock snapshot decides only WHETHER to read+verify (the
    // verdict is a pure function of (block, hash, height)); the verdict is bound
    // to this hash at commit time.
    std::optional<std::pair<uint256, bool>> refeedVerdict;
    CBlock refeedBlock;
    bool refeedHaveBlock = false;
    if (auto preFork = forkMgr2.GetActiveFork()) {
        if (preFork->IsExpectedBlock(hash, h)) {
            const auto preStatus = preFork->GetBlockStatus(h);
            if (!preStatus || *preStatus == ForkBlockStatus::PENDING) {
                if (m_node_context.blockchain_db &&
                    m_node_context.blockchain_db->ReadBlock(hash, refeedBlock)) {
                    // Fold R7 (A1 residual): the bytes read here must COMMIT to their header
                    // before anything is staged or judged (the ProcessNewBlock gate, applied
                    // at this second staging entry). Not a verdict on the header: no cancel,
                    // no cooldown, no InvalidateHeader. The bytes are evicted exactly as a
                    // failing local re-feed evicts them, and the fetcher re-requests the hash.
                    std::string bindErr;
                    if (!BlockBodyCommitsToItsHeader(refeedBlock, bindErr)) {
                        std::cerr << "[IBD] DB-resident fork block " << hash.GetHex().substr(0, 16)
                                  << "... does not commit to its header (" << bindErr
                                  << ") - evicting, nothing staged" << std::endl;
                        EvictFailingReFeed(*m_node_context.blockchain_db, hash, refeedBlock);
                    } else {
                        refeedHaveBlock = true;
                        refeedVerdict = std::make_pair(hash, ForkManager::OwnWorkVerdict(refeedBlock, hash, h));
                    }
                }
            }
        }
    }
    if (refeedHaveBlock) {
        // NETH-4 fold R3: same discipline as ProcessNewBlock PHASE 1.5 --
        // LOCK FIRST, THEN read the active fork, so this re-feed cannot
        // race a cancel/replace or a RemoveBlockIfHash on the same slot.
        StageGuard stageLock(forkMgr2.StageMutex());
        auto fork2 = forkMgr2.GetActiveFork();
        if (fork2 && fork2->IsExpectedBlock(hash, h)) {
            const auto existingStatus = fork2->GetBlockStatus(h);
            if (!existingStatus || *existingStatus == ForkBlockStatus::PENDING) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Fork block at height " << h
                              << " already in DB - feeding to ForkManager for pre-validation" << std::endl;
                // NETH-4 fold R5: AddBlock is CHECKED; a refusal stages nothing.
                if (fork2->AddBlock(refeedBlock, hash, h)) {
                    const auto stagedStatus = fork2->GetBlockStatus(h);
                    if (stagedStatus && *stagedStatus == ForkBlockStatus::PENDING) {
                        // CON-20 fix: PrevalidateStagedForkBlock cancels the
                        // fork on a rejection (mirrors the other callers).
                        PrevalidateStagedForkBlock(fork2, h, *m_node_context.blockchain_db, refeedVerdict);
                    }
                }
            }
        }
    }
}

uint256 CIbdCoordinator::FetchHashAtHeight(int height, bool* from_fork)
{
    if (from_fork) *from_fork = false;
    ForkManager& forkMgr = ForkManager::GetInstance();
    if (forkMgr.HasActiveFork()) {
        auto fork = forkMgr.GetActiveFork();
        if (fork) {
            const uint256 expected = fork->GetExpectedHashAtHeight(height);
            if (!expected.IsNull()) {
                if (from_fork) *from_fork = true;
                return expected;
            }
        }
    }
    return m_node_context.headers_manager->GetRandomXHashAtHeight(height);
}

int CIbdCoordinator::FetchBaseHeight(int chain_height, int header_height) {
    (void)header_height;
    if (chain_height <= 0 || !m_node_context.headers_manager) {
        return chain_height;
    }

    // Both chains are read by value: the chainstate through the snapshot copy (taken under cs_main and
    // released before the headers manager is asked), the best header chain through its own lock.
    const int lowest = std::max(0, chain_height - Consensus::MAX_REORG_DEPTH);
    const auto snapshot = m_chainstate.GetChainSnapshot(Consensus::MAX_REORG_DEPTH + 1, chain_height - Consensus::MAX_REORG_DEPTH);
    if (snapshot.empty() || snapshot.front().first != chain_height) {
        return chain_height;   // the tip moved since the caller read it: no base below it this tick
    }

    // Common case: the tip is on the best header chain. One lookup, the compare Layer 1 already makes. A null
    // answer means the best header chain holds nothing at the tip's height (headers behind the tip, or an
    // incoherent chain): there is no sibling to reach, so the base stays at the tip with that one lookup.
    const uint256 at_tip = m_node_context.headers_manager->GetRandomXHashAtHeight(chain_height);
    if (at_tip.IsNull() || at_tip == snapshot.front().second) {
        return chain_height;
    }

    // The tip is not on the best header chain: walk down to the highest height where the two agree.
    // A divergence deeper than MAX_REORG_DEPTH can never be connected (the reorg is refused past that
    // bound), so the walk stops there and the base stays at the tip.
    for (size_t i = 1; i < snapshot.size(); ++i) {
        const int h = snapshot[i].first;
        if (h < lowest) break;
        const uint256 best = m_node_context.headers_manager->GetRandomXHashAtHeight(h);
        if (!best.IsNull() && best == snapshot[i].second) {
            return h;
        }
    }
    return chain_height;
}

bool CIbdCoordinator::FetchBlocks() {
    if (!m_node_context.block_fetcher || !m_node_context.message_processor ||
        !m_node_context.connman || !m_node_context.peer_manager || !m_node_context.headers_manager) {
        return false;
    }

    // ============ SINGLE-PEER BLOCK DOWNLOAD ============
    // Use ONE peer for all block downloads (different from headers peer)
    // Max 32 blocks in-flight to this single peer
    // Switch peer only on disconnect or stall

    int chain_height = m_chainstate.GetHeight();
    int header_height = m_node_context.headers_manager->GetBestHeight();

    // Check for headers sync lag - need headers ahead of chain to download blocks
    if (header_height <= chain_height) {
        m_last_fetch_base = -1;
        m_last_fetch_chain_height = -1;
        m_last_fetch_keep.clear();
        return false;
    }

    // ============ SELECT BLOCK SYNC PEER ============
    // Check if current block sync peer is still valid AND has blocks we need
    if (m_blocks_sync_peer != -1) {
        auto node = m_node_context.peer_manager->GetNode(m_blocks_sync_peer);
        if (!node || !node->IsConnected()) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Blocks sync peer " << m_blocks_sync_peer << " disconnected" << std::endl;
            if (g_node_context.block_tracker) {
                auto cleared = g_node_context.block_tracker->WithdrawAll(m_blocks_sync_peer);
                if (!cleared.empty()) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[IBD] Cleared " << cleared.size()
                                  << " stale in-flight blocks from disconnected peer " << m_blocks_sync_peer << std::endl;
                }
            }
            m_blocks_sync_peer = -1; m_blocks_sync_peer_assumed_height = 0;
        } else {
            // BUG FIX: Re-select peer if their height is too low for blocks we need
            auto peer = m_node_context.peer_manager->GetPeer(m_blocks_sync_peer);
            int peer_height = peer ? peer->best_known_height : 0;
            if (peer_height == 0 && peer) peer_height = peer->start_height;
            // POLLGAP P6(b): the height assumed for a fallback pick lives here, not in the peer's record.
            peer_height = std::max(peer_height, m_blocks_sync_peer_assumed_height);

            // BUG FIX #2: Also reselect if current peer is far below header height
            // This helps when better peers connect while we're stuck on a lower-height peer
            bool should_reselect = false;
            if (peer_height <= chain_height) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Blocks sync peer " << m_blocks_sync_peer
                              << " height (" << peer_height << ") too low (need > " << chain_height
                              << "), reselecting" << std::endl;
                should_reselect = true;
            } else if (peer_height < header_height && (header_height - peer_height) > 10) {
                // Current peer can't serve all headers - check if better peer exists
                auto all_peers = m_node_context.peer_manager->GetConnectedPeers();
                int better_peer_id = -1;
                int better_peer_height = peer_height;
                for (const auto& p : all_peers) {
                    if (!p || p->id == m_blocks_sync_peer) continue;
                    // BUG #256: Skip timed-out peer during cooldown
                    if (InTimeoutCooldown(p->id)) continue;
                    int ph = p->best_known_height;
                    if (ph == 0) ph = p->start_height;
                    if (ph > better_peer_height + 5) {  // Better peer with >5 blocks advantage
                        better_peer_id = p->id;
                        better_peer_height = ph;
                    }
                }
                if (better_peer_id != -1) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[IBD] Found better peer " << better_peer_id << " (height=" << better_peer_height
                                  << ") vs current sync peer " << m_blocks_sync_peer
                                  << " (height=" << peer_height << "), switching directly" << std::endl;

                    // BUG FIX: Clear in-flight blocks from old peer before switching
                    if (g_node_context.block_tracker && m_blocks_sync_peer != -1) {
                        auto cleared = g_node_context.block_tracker->WithdrawAll(m_blocks_sync_peer);
                        if (!cleared.empty()) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] Cleared " << cleared.size()
                                          << " stale in-flight blocks from old peer " << m_blocks_sync_peer << std::endl;
                        }
                    }

                    m_blocks_sync_peer = better_peer_id;
                    m_blocks_sync_peer_assumed_height = 0;   // chosen by record
                    m_fallback_cursor = -1;                  // POLLGAP P6(a): every pick by record restarts the rotation
                    m_blocks_sync_peer_consecutive_timeouts = 0;
                    m_consecutive_capacity_stalls = 0;  // New peer gets full stall window
                    m_sync_peer_futile_batches = 0;  // BUG #272: Reset wrong-fork counter
                    m_sync_peer_chain_height_at_start = chain_height;
                    should_reselect = false;  // Already switched
                }
            }

            if (should_reselect) {
                // BUG FIX: Clear in-flight blocks from old peer before reselecting
                if (g_node_context.block_tracker && m_blocks_sync_peer != -1) {
                    auto cleared = g_node_context.block_tracker->WithdrawAll(m_blocks_sync_peer);
                    if (!cleared.empty()) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[IBD] Cleared " << cleared.size()
                                      << " stale in-flight blocks from reselected peer " << m_blocks_sync_peer << std::endl;
                    }
                }
                m_blocks_sync_peer = -1; m_blocks_sync_peer_assumed_height = 0;
            }
        }
    }

    // Select a new block sync peer if needed
    if (m_blocks_sync_peer == -1) {
        auto peers = m_node_context.peer_manager->GetConnectedPeers();
        int best_peer = -1;
        int best_height = chain_height;

        // BUG #249: Check if we have an active fork - if so, we need peers on the fork chain
        ForkManager& forkMgr = ForkManager::GetInstance();
        bool has_active_fork = forkMgr.HasActiveFork();

        // BUG #249 DEBUG: Log available peers during fork
        if (has_active_fork && g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[IBD-FORK] Selecting fork block peer (chain=" << chain_height << " peers=" << peers.size() << ")" << std::endl;
        }

        for (const auto& peer : peers) {
            if (!peer) continue;

            // BUG #256: Skip timed-out peer during cooldown period
            if (peer->id == m_timed_out_peer && m_timed_out_peer != -1) {
                if (InTimeoutCooldown(peer->id)) {
                    continue;  // Still in cooldown, skip this peer
                } else {
                    // Cooldown expired, clear the timed-out peer tracking
                    if (g_verbose.load(std::memory_order_relaxed)) {
                        const auto elapsed_sec = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::steady_clock::now() - m_timed_out_peer_time).count();
                        std::cout << "[IBD] Peer " << m_timed_out_peer << " cooldown expired after "
                                  << elapsed_sec << " seconds, eligible for selection again" << std::endl;
                    }
                    m_timed_out_peer = -1;
                }
            }

            int peer_height = peer->best_known_height;
            if (peer_height == 0) peer_height = peer->start_height;

            // BUG #249 DEBUG: Log peer heights during fork
            if (has_active_fork && peer_height > chain_height && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[IBD-FORK]   peer=" << peer->id << " height=" << peer_height
                          << " (best_known=" << peer->best_known_height << " start=" << peer->start_height << ")" << std::endl;
            }

            // Skip headers sync peer in first pass - prefer other peers for block download
            // EXCEPT during active fork: the headers_sync_peer sent us the fork headers,
            // so they HAVE the fork blocks. Other peers on our chain don't have them.
            if (peer->id == m_headers_sync_peer && !has_active_fork) {
                continue;
            }

            if (peer_height > best_height) {
                best_height = peer_height;
                best_peer = peer->id;
            }
        }

        // POLLGAP P6(a): when no peer's record is above the chain but headers are ahead, one rotating fallback tries
        // the connected peers (the headers-sync peer first: it sent the headers, so it has those blocks), skipping a
        // peer in its timeout cooldown unless it is the only candidate. Every connected peer is therefore tried once
        // per cycle. The cursor is the last fallback pick; the scan starts after it.
        // P6(b): the header height we assume the pick has is held in m_blocks_sync_peer_assumed_height, never
        // written into the peer's record (a peer's record only ever holds heights that peer announced).
        int assumed_height = 0;
        bool fallback_pick = false;
        if (best_peer == -1 && header_height > chain_height) {
            std::vector<int> candidates;
            for (const auto& peer : peers) {
                if (!peer) continue;
                auto pnode = m_node_context.peer_manager->GetNode(peer->id);
                if (!pnode || !pnode->IsConnected()) continue;
                if (!peer->IsHandshakeComplete(&*pnode)) continue;   // POLLGAP P6(a): a completed handshake, read from CNode::state
                candidates.push_back(peer->id);
            }
            std::sort(candidates.begin(), candidates.end());
            if (m_headers_sync_peer != -1) {
                auto hit = std::find(candidates.begin(), candidates.end(), m_headers_sync_peer);
                if (hit != candidates.end()) std::rotate(candidates.begin(), hit, hit + 1);
            }
            size_t start = 0;
            auto cur = std::find(candidates.begin(), candidates.end(), m_fallback_cursor);
            if (m_fallback_cursor != -1 && cur != candidates.end() && cur + 1 != candidates.end()) {
                start = static_cast<size_t>(cur - candidates.begin()) + 1;
            }
            for (size_t i = 0; i < candidates.size(); ++i) {
                const int id = candidates[(start + i) % candidates.size()];
                if (candidates.size() > 1 && InTimeoutCooldown(id)) continue;   // a lone peer is still tried
                best_peer = id;
                break;
            }
            if (best_peer != -1) {
                fallback_pick = true;
                m_fallback_cursor = best_peer;
                best_height = header_height;
                assumed_height = header_height;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] No peer with known height > chain, trying peer "
                              << best_peer << " (stale height fallback)" << std::endl;
            }
        }

        if (best_peer != -1) {
            m_blocks_sync_peer = best_peer;
            m_blocks_sync_peer_assumed_height = assumed_height;   // 0 for a pick by record
            if (!fallback_pick) m_fallback_cursor = -1;           // the rotation is for fallback cycles only
            m_blocks_sync_peer_consecutive_timeouts = 0;  // Reset timeout counter for new peer
            m_consecutive_capacity_stalls = 0;  // Reset capacity stall counter - new peer gets full window
            m_sync_peer_futile_batches = 0;  // BUG #272: Reset wrong-fork counter
            m_sync_peer_chain_height_at_start = chain_height;
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Selected blocks sync peer " << m_blocks_sync_peer
                          << " (height=" << best_height << ")" << std::endl;
        } else {
            // BUG #246b FIX: Before giving up, check for stale in-flight blocks from
            // disconnected peers. This can happen when a peer disconnects after being
            // selected but before blocks are delivered, and m_blocks_sync_peer was reset.
            if (g_node_context.block_tracker) {
                int total_in_flight = g_node_context.block_tracker->GetTotalInFlight();
                if (total_in_flight > 0) {
                    // There are in-flight blocks but no peers - they must be from disconnected peers
                    // Get the peers that have blocks assigned
                    auto tracked = g_node_context.block_tracker->GetTrackedHeights();
                    std::set<NodeId> peers_with_blocks;
                    for (const auto& [height, peer_id] : tracked) {
                        peers_with_blocks.insert(peer_id);
                    }

                    // Check each peer and clear if disconnected (use CNode state, not CPeer)
                    for (NodeId peer_id : peers_with_blocks) {
                        auto pnode = m_node_context.peer_manager->GetNode(peer_id);
                        if (!pnode || !pnode->IsConnected()) {
                            auto cleared = g_node_context.block_tracker->WithdrawAll(peer_id);
                            if (!cleared.empty()) {
                                if (g_verbose.load(std::memory_order_relaxed))
                                    std::cout << "[IBD] Cleared " << cleared.size()
                                              << " stale in-flight blocks from orphaned peer " << peer_id << std::endl;
                            }
                        }
                    }
                }
            }

            m_ibd_no_peer_cycles++;
            m_last_hang_cause = HangCause::NO_PEERS_AVAILABLE;
            return false;
        }
    }

    // ============ REQUEST BLOCKS FROM SINGLE PEER ============
    bool sync_live = false;
    {
        auto sync_node = m_node_context.peer_manager->GetNode(m_blocks_sync_peer);
        sync_live = sync_node && sync_node->IsConnected();
    }
    if (!sync_live) {
        // BUG FIX: Clear in-flight blocks from disconnected peer
        if (g_node_context.block_tracker && m_blocks_sync_peer != -1) {
            auto cleared = g_node_context.block_tracker->WithdrawAll(m_blocks_sync_peer);
            if (!cleared.empty()) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Cleared " << cleared.size()
                              << " stale in-flight blocks from gone peer " << m_blocks_sync_peer << std::endl;
            }
        }
        m_blocks_sync_peer = -1; m_blocks_sync_peer_assumed_height = 0;
        return false;
    }

    // Get next blocks to request
    int in_flight_before = g_node_context.block_tracker ? g_node_context.block_tracker->GetTotalInFlight() : 0;

    // The walk starts at the last common ancestor of the tip and the best header chain, not at the tip: a node
    // whose tip is a losing sibling at height h must request the winning branch's block at h as well.
    const int fetch_base = FetchBaseHeight(chain_height, header_height);

    // The in-flight check is by height. Drop what would block a request for the block the loop below asks for at a
    // height in (fetch_base, chain_height]: completed marks, and live entries for a different hash. That hash is the
    // active fork candidate's expected hash where it has one, else the best header chain's (FetchHashAtHeight). An
    // entry for that block is kept. Nothing above the tip is touched.
    //
    // The clear runs when its KEY changes: (fetch_base, chain_height, the keep-hash vector). The base alone is not
    // enough: the best header at a height inside the range can change while the base stays (a longer branch from the
    // same ancestor), and the tip can grow on the losing branch at the same base; in both the entries that now block
    // the request are for a hash the loop no longer wants. The keep vector is at most MAX_REORG_DEPTH hashes (the base
    // is never more than that below the tip), compared by value. Cost: the keep vector is REBUILT on every ranged
    // tick (fetch_base < chain_height): at most MAX_REORG_DEPTH EXTRA FetchHashAtHeight lookups per ranged tick (the
    // request loop below returns early when the peer has no capacity, so they are not always lookups it would make
    // anyway), and the clear itself (the memo erase) runs only on a key change, so an unchanged tick does not run it.
    // A tick with no range builds nothing.
    if (fetch_base < chain_height && g_node_context.block_tracker) {
        std::vector<uint256> best;
        best.reserve(static_cast<size_t>(chain_height - fetch_base));
        for (int hh = fetch_base + 1; hh <= chain_height; ++hh) {
            best.push_back(FetchHashAtHeight(hh));
        }
        if (fetch_base != m_last_fetch_base || chain_height != m_last_fetch_chain_height || best != m_last_fetch_keep) {
            const int dropped = g_node_context.block_tracker->DropStaleInRange(fetch_base, best);
            if (dropped > 0 && g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[IBD] FetchBlocks: base=" << fetch_base << " below chain=" << chain_height
                          << "; dropped " << dropped << " stale tracker entries in (" << fetch_base << ", "
                          << chain_height << "]" << std::endl;
            }
        }
        m_last_fetch_chain_height = chain_height;
        m_last_fetch_keep = std::move(best);
    } else {
        // No range to clear: the key is reset, so the next tick that has one runs the clear.
        m_last_fetch_chain_height = -1;
        m_last_fetch_keep.clear();
    }
    m_last_fetch_base = fetch_base;

    // Check peer capacity. Read after the clear above: a window full of stale entries over
    // (fetch_base, chain_height] is freed by that clear in this call, not one delivery or timeout later.
    int peer_blocks_in_flight = m_node_context.block_fetcher->GetPeerBlocksInFlight(m_blocks_sync_peer);
    int peer_capacity = MAX_BLOCKS_IN_TRANSIT_PER_PEER - peer_blocks_in_flight;
    if (peer_capacity <= 0) {
        m_last_hang_cause = HangCause::PEERS_AT_CAPACITY;
        return false;  // Peer at capacity - wait for blocks to arrive
    }

    // Get peer height
    // BUG FIX: If this peer is our headers sync peer, they have blocks up to header_height
    // (they sent us the headers). Use header_height instead of stale best_known_height.
    auto peer = m_node_context.peer_manager->GetPeer(m_blocks_sync_peer);
    int peer_height = peer ? peer->best_known_height : 0;
    if (peer_height == 0 && peer) peer_height = peer->start_height;
    if (m_blocks_sync_peer == m_headers_sync_peer) {
        // Headers sync peer definitely has blocks up to header_height
        peer_height = std::max(peer_height, header_height);
    }
    // POLLGAP P6(b): the request loop below skips heights above peer_height; a fallback pick carries its assumed
    // height here instead of in the peer's record.
    peer_height = std::max(peer_height, m_blocks_sync_peer_assumed_height);

    // The walk is over the by-hash memo: the hash a height would be requested with is resolved the same way the
    // request loop below resolves it (fork candidate's expected hash, else the headers manager's best chain).
    const auto hash_at = [this](int hh) -> uint256 { return FetchHashAtHeight(hh); };
    std::vector<int> blocks_to_request = m_node_context.block_fetcher->GetNextBlocksToRequest(
        peer_capacity, fetch_base, header_height, hash_at);

    // Diagnostic: show what we're about to request
    if (!blocks_to_request.empty() && (header_height - chain_height) > 5 && g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[IBD] FetchBlocks: chain=" << chain_height << " headers=" << header_height
                  << " peer=" << m_blocks_sync_peer << " inflight=" << in_flight_before
                  << " toRequest=" << blocks_to_request.size()
                  << " range=[" << blocks_to_request.front() << ".." << blocks_to_request.back() << "]"
                  << std::endl;
    }

    if (blocks_to_request.empty()) {
        // All needed blocks are already in-flight - waiting for delivery
        if (g_node_context.block_tracker) {
            int total_in_flight = g_node_context.block_tracker->GetTotalInFlight();
            if (total_in_flight > 0 && header_height > chain_height) {
                // Set accurate hang cause - blocks ARE requested, just waiting
                m_last_hang_cause = HangCause::PEERS_AT_CAPACITY;

                // Check for stale peer assignments from disconnected peers
                auto tracked = g_node_context.block_tracker->GetTrackedHeights();
                std::set<NodeId> peers_with_blocks;
                for (const auto& [height, peer_id] : tracked) {
                    peers_with_blocks.insert(peer_id);
                }

                for (NodeId peer_id : peers_with_blocks) {
                    auto pnode = m_node_context.peer_manager->GetNode(peer_id);
                    if (!pnode || !pnode->IsConnected()) {
                        auto cleared = g_node_context.block_tracker->WithdrawAll(peer_id);
                        if (!cleared.empty()) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] Cleared " << cleared.size()
                                          << " stale in-flight blocks from dead peer " << peer_id << std::endl;
                        }
                    }
                }
            }
        }
        return false;  // All blocks either connected or in-flight
    }

    // Build GETDATA
    std::vector<NetProtocol::CInv> getdata;
    getdata.reserve(blocks_to_request.size());

    // BUG #247 FIX: During fork recovery, use fork_point as the lower bound
    // instead of chain_height. This ensures block 1068 is requested when
    // fork_point=1067 and chain_height=1068.
    // The lower bound is the fetch base (the tip, or the last common ancestor of the tip and the best header chain
    // when the tip is a losing sibling); an active fork lowers it further to its fork point.
    int effective_lower_bound = fetch_base;
    {
        ForkManager& forkMgr = ForkManager::GetInstance();
        if (forkMgr.HasActiveFork()) {
            auto fork = forkMgr.GetActiveFork();
            if (fork) {
                effective_lower_bound = std::min(fetch_base, fork->GetForkPointHeight());
            }
        }
    }

    int null_hash_count = 0;
    int first_null_hash_height = -1;
    int already_have_count = 0;
    int failed_skip_count = 0;
    // BUG #260: Collect orphan blocks whose parents are now connected for re-processing
    std::vector<std::pair<uint256, CBlock>> orphans_to_reprocess;
    // Requests for a height at or below the tip (the sibling the walk now reaches), in request order.
    std::vector<std::pair<uint256, int>> below_tip_requests;
    for (int h : blocks_to_request) {
        // Re-check capacity before each request
        int current_in_flight = m_node_context.block_fetcher->GetPeerBlocksInFlight(m_blocks_sync_peer);
        if (current_in_flight >= MAX_BLOCKS_IN_TRANSIT_PER_PEER) {
            break;
        }

        // Validate height range
        // BUG #247 FIX: Use effective_lower_bound (fork_point during fork, chain_height otherwise)
        if (h > header_height || h <= effective_lower_bound || h > peer_height) {
            continue;
        }

        // BUG #247 FIX: During fork recovery, use the ForkCandidate's expected hashes
        // to ensure we request the FORK chain's blocks, not our (wrong) chain's blocks.
        // Falls back to the headers manager's best chain if not in fork mode or no expected hash.
        bool from_fork = false;
        const uint256 hash = FetchHashAtHeight(h, &from_fork);
        if (from_fork && g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Fork recovery: requesting block " << h
                      << " hash=" << hash.GetHex().substr(0, 16) << "..." << std::endl;

        if (hash.IsNull()) {
            // v4.0.22 -- header chain incomplete at this height.
            //
            // After the BUG #282 follow-up fix in headers_manager
            // (GetBestChainHashAtHeight), null means "no coherent ancestor
            // header for this height on the best-header chain." We MUST NOT
            // skip this height and request higher heights -- that would
            // assemble a mixed-fork GETDATA batch (incident 2026-04-25).
            //
            // Stop building the batch here. If we haven't accumulated any
            // requests yet (getdata empty), actively trigger header recovery
            // to avoid relying on passive header-sync ticks. If we already
            // have a partial batch, send what we have and let the next tick
            // re-evaluate -- the partial batch may include real progress.
            //
            // Per Cursor review (2026-04-25): conditional trigger on empty
            // batch + state machine reset + try-current-peer-first before
            // switching. State resets ensure the next Tick re-engages header
            // sync logic instead of staying in BLOCKS_SYNC.
            null_hash_count++;
            if (first_null_hash_height == -1) first_null_hash_height = h;
            // HOSTLOOP C1: name the cause and keep the break the header walk recorded, so no later line prints a stale label.
            m_last_hang_cause = HangCause::HEADER_GAP;
            RecordStall(SyncStallReason::HEADER_GAP, chain_height, header_height, uint256());

            if (getdata.empty() && m_node_context.headers_manager) {
                // v4.0.22 throttle: only fire active recovery once per
                // ACTIVE_RECOVERY_THROTTLE_SECONDS to avoid tight loop when
                // chain header gap persists across many ticks. Without
                // throttle, FetchBlocks would call SwitchHeadersSyncPeer on
                // every tick (~1s), exhausting the peer pool via bad-peer
                // tracking before headers actually arrive to fill the gap.
                auto now = std::chrono::steady_clock::now();
                auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                    now - m_last_active_recovery_time).count();
                if (elapsed < ACTIVE_RECOVERY_THROTTLE_SECONDS) {
                    if (g_verbose.load(std::memory_order_relaxed)) {
                        std::cout << "[IBD] Header chain incomplete at height " << h
                                  << " -- recovery throttled (last fired " << elapsed
                                  << "s ago, threshold "
                                  << ACTIVE_RECOVERY_THROTTLE_SECONDS << "s)." << std::endl;
                    }
                    break;
                }
                m_last_active_recovery_time = now;

                if (SiteLogDue(SITE_RECOVERY, SyncStallReason::HEADER_GAP)) {
                    // HOSTLOOP-LOG
                    std::cout << "[IBD] Header chain incomplete at height " << h
                              << " -- triggering active header recovery: reason="
                              << SyncStallReasonName(m_last_stall_report.reason) << " "
                              << DescribeSyncStall(m_last_stall_report)
                              << " peer=" << m_headers_sync_peer << std::endl;
                }


                // Try current peer first (might just be slow / out-of-order delivery).
                // Only switch if current peer's reported height isn't usable.
                // v4.0.22 Patch F: pass penalize=false to SwitchHeadersSyncPeer
                // here -- coherence-recovery rotation is NOT a real timeout
                // stall, so the peer shouldn't be marked bad on every call.
                //
                // v4.0.22 Patch G: pass force=true to SyncHeadersFromPeer.
                // Without force, the dedup check (peer_height <= m_headers_requested_height)
                // silently swallows the request. Cursor confirmed this on
                // 2026-04-25 incident: LDN had ~700 coherence-incomplete
                // events with ZERO corresponding [SYNCED] Requesting headers
                // events because dedup blocked every recovery attempt.
                // Coherence recovery genuinely needs to re-request -- the
                // missing ancestry won't fill itself. Also reset requested
                // height before SwitchHeadersSyncPeer so the new peer's
                // first request isn't deduped either.
                // HOSTLOOP C3: the request is built from the connected prefix (the chain tip), not from the best header
                // above the hole, and goes through the per-peer limiter; a refusal leaves the pending state untouched.
                bool sent = false;
                bool deferred = false;
                if (m_headers_sync_peer != -1 && m_node_context.peer_manager) {
                    auto p = m_node_context.peer_manager->GetPeer(m_headers_sync_peer);
                    int peer_height = p ? (p->best_known_height > 0 ? p->best_known_height
                                                                    : p->start_height) : 0;
                    if (peer_height > 0) {
                        const GapSend r = SendGapRecovery(m_headers_sync_peer, chain_height, header_height);
                        sent = (r == GapSend::SENT);
                        deferred = (r == GapSend::DEFERRED);
                    }
                }
                // Reset state machine flags so next Tick re-engages header sync, doesn't skip via "initial request
                // done", and treats us as if we need fresh header progress. HOSTLOOP C3: a refused firing leaves them
                // as they are (the recovery's own request is outstanding).
                if (!deferred) {
                    m_state = IBDState::HEADERS_SYNC;
                    m_last_header_height = 0;
                    m_headers_in_flight = sent;
                    m_initial_request_done = false;
                }
                // If current peer didn't deliver (no height info or push refused),
                // reset dedup state and rotate to a different peer. A limiter refusal is not a failure of the peer:
                // the request that is outstanding is the recovery's own, so nothing is rotated.
                if (!sent && !deferred) {
                    m_node_context.headers_manager->SetRequestedHeight(0);
                    SwitchHeadersSyncPeer(false, "chain coherence recovery");  // coherence recovery, not a stall
                }
            } else if (g_verbose.load(std::memory_order_relaxed)) {
                std::cout << "[IBD] Header chain incomplete at height " << h
                          << " -- partial batch built, sending and re-evaluating next tick."
                          << std::endl;
            }
            break;  // CHANGED v4.0.22 from `continue` -- preserves chain coherence
        }
        // HOSTLOOP C3: the first height to request has a header again: the gap is healed, the episode is over.
        if (getdata.empty() && m_gap_active) EndGapRecovery();

        // Check if already connected or marked as failed
        CBlockIndex* pindex = m_chainstate.GetBlockIndex(hash);
        if (pindex) {
            // Skip already connected blocks
            if (pindex->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) {
                continue;
            }
            // BUG #255: Skip blocks marked as permanently failed
            // These failed authoritative validation in ConnectTip - no point retrying
            if (pindex->IsInvalid()) {
                // HOSTLOOP C1: the first missing height is a stamped block: say so, and whether it sits on the tip.
                if (getdata.empty() && failed_skip_count == 0) {
                    const bool on_tip = (pindex->pprev != nullptr && pindex->pprev == m_chainstate.GetTip());
                    m_last_hang_cause = on_tip ? HangCause::BLOCK_REJECTED : HangCause::BLOCK_REJECTED_ON_FORK;
                    RecordStall(on_tip ? SyncStallReason::BLOCK_REJECTED : SyncStallReason::BLOCK_REJECTED_ON_FORK,
                                chain_height, header_height, hash);
                }
                if (getdata.empty() && DropRefusedHeaders(hash)) return false;
                failed_skip_count++;
                continue;
            }
            // BUG #255: Skip blocks whose parent is marked failed (BLOCK_FAILED_CHILD logic)
            // If parent failed, this block can never connect - don't waste bandwidth
            if (pindex->pprev && pindex->pprev->IsInvalid()) {
                // Mark this block as failed child
                pindex->nStatus |= CBlockIndex::BLOCK_FAILED_CHILD;
                // Perf fix 2026-07-12: nudge GetChainTips()'s cache — this
                // mutates an already-indexed entry outside AddBlockIndex.
                m_chainstate.InvalidateChainTipsCache();
                if (getdata.empty() && DropRefusedHeaders(hash)) return false;
                failed_skip_count++;
                continue;
            }
            // Block has data but isn't connected to active chain.
            // This is an orphan awaiting its parent.
            if (pindex->nStatus & CBlockIndex::BLOCK_HAVE_DATA) {
                // Fold R7: the re-feed body is RefeedDbResidentForkBlock (drivable by tests).
                RefeedDbResidentForkBlock(hash, h);

                // BUG #260 FIX: Check if parent is now connected (orphan can be resolved).
                // Orphan blocks expire from orphan_manager after 20 minutes, but their
                // CBlockIndex with BLOCK_HAVE_DATA persists. If the parent arrived and
                // connected AFTER the orphan expired, orphan resolution never runs.
                // Fix: read the block from DB and use its actual hashPrevBlock to check
                // if parent is now on active chain, then queue for re-processing.
                if (m_node_context.blockchain_db) {
                    CBlock blockData;
                    if (m_node_context.blockchain_db->ReadBlock(hash, blockData)) {
                        CBlockIndex* pParent = m_chainstate.GetBlockIndex(blockData.hashPrevBlock);
                        if (pParent && (pParent->nStatus & CBlockIndex::BLOCK_VALID_CHAIN)) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] Orphan at height " << h
                                          << " has connected parent (prevhash="
                                          << blockData.hashPrevBlock.GetHex().substr(0, 16)
                                          << "...) - queuing for re-processing" << std::endl;
                            orphans_to_reprocess.emplace_back(std::make_pair(hash, std::move(blockData)));
                        }
                    }
                }

                // BUG #279 FIX: If parent is NOT in chainstate at all, this is a VDF
                // divergence — the block's hashPrevBlock references a replacement tip
                // block we don't have. Request the missing parent by hash.
                // This is the core fix: without it, the block is skipped forever as
                // "already have" and the parent is never fetched.
                if (m_node_context.blockchain_db && m_blocks_sync_peer != -1) {
                    // Use header data (cheaper than DB read) if available
                    const uint256& parentHash = pindex->header.hashPrevBlock;
                    if (!parentHash.IsNull()) {
                        CBlockIndex* pParent = m_chainstate.GetBlockIndex(parentHash);
                        bool parentOnActiveChain = pParent && (pParent->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
                        if (!parentOnActiveChain) {
                            // Rate limit: only request each parent hash once per 30s
                            static std::map<uint256, std::chrono::steady_clock::time_point> s_parent_requests;
                            static std::mutex s_parent_req_mutex;
                            std::lock_guard<std::mutex> prl(s_parent_req_mutex);
                            auto now = std::chrono::steady_clock::now();
                            auto pit = s_parent_requests.find(parentHash);
                            if (pit == s_parent_requests.end() ||
                                std::chrono::duration_cast<std::chrono::seconds>(now - pit->second).count() > 30) {
                                s_parent_requests[parentHash] = now;

                                int parent_h = h - 1;
                                // HOSTLOOP C6: name this place when the parent is far above the chain.
                                ParentWalkLogger().Note(ParentWalkSite::FETCH_PARENT_BY_HASH, parent_h, parentHash, chain_height);
                                if (g_verbose.load(std::memory_order_relaxed))
                                    std::cout << "[IBD] BUG#279: Block " << h << " in DB but parent "
                                              << parentHash.GetHex().substr(0, 16) << "... (height " << parent_h << ") "
                                              << (pParent ? "NOT on active chain" : "MISSING from chainstate")
                                              << " — requesting parent by hash from peer " << m_blocks_sync_peer << std::endl;

                                if (m_node_context.block_fetcher->RequestBlockFromPeer(m_blocks_sync_peer, parent_h, parentHash)) {
                                    getdata.emplace_back(NetProtocol::MSG_BLOCK_INV, parentHash);
                                }
                            }
                        }
                    }
                }

                // NEVER MarkCompleted here. Only ProcessNewBlock results (ACCEPTED)
                // should mark a height completed. If reprocess fails or parent isn't
                // connected, the height stays untracked so it reappears in future ticks.
                already_have_count++;
                continue;
            }
        }

        // Request block from our single sync peer
        if (m_node_context.block_fetcher->RequestBlockFromPeer(m_blocks_sync_peer, h, hash)) {
            getdata.emplace_back(NetProtocol::MSG_BLOCK_INV, hash);
            if (h <= chain_height) {
                below_tip_requests.emplace_back(hash, h);
            }
        }
    }

    // Diagnostic: log when heights have null hashes (indicates header chain gap)
    if (null_hash_count > 0) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] WARNING: " << null_hash_count << " heights had null hashes (first=" << first_null_hash_height
                      << " chain=" << chain_height << " headers=" << header_height << ")" << std::endl;
    }
    if (already_have_count > 0) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Skipped " << already_have_count << " blocks already in DB (orphans awaiting parents)" << std::endl;
    }

    // =========================================================================
    // BUG #273: Fork recovery stuck when all fork blocks already in DB
    // =========================================================================
    // When a node has old fork blocks on its active chain, fork recovery requests
    // the correct fork blocks from peers. Those blocks arrive and get stored in DB,
    // but GetNextBlocksToRequest returns the same range again because:
    //   - The blocks are in DB (BLOCK_HAVE_DATA) but not on active chain
    //   - Individual fork blocks can't trigger a reorg (less chain work than tip)
    //   - Only the full fork chain from fork_point onward can beat the tip
    // Fix: After N consecutive cycles of all-in-DB with nothing new to request
    // during an active fork, escalate to DisconnectToHeight(fork_point) so the
    // chain rolls back and fork blocks can connect naturally via normal IBD.
    if (getdata.empty() && already_have_count > 0) {
        ForkManager& forkMgr = ForkManager::GetInstance();
        if (auto bugSnap = forkMgr.ActiveForkSnapshot()) {
            // NETH-4 fold R5 (F1/W-P): the counter is keyed to THIS fork.
            if (m_fork_all_in_db_fork_id != bugSnap->forkId) {
                m_fork_all_in_db_fork_id = bugSnap->forkId;
                m_fork_all_in_db_cycles = 0;
            }
            m_fork_all_in_db_cycles++;
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] BUG#273: All " << already_have_count << " fork blocks in DB but chain stuck"
                          << " (cycle " << m_fork_all_in_db_cycles << "/" << MAX_FORK_ALL_IN_DB_CYCLES << ")" << std::endl;

            if (m_fork_all_in_db_cycles >= MAX_FORK_ALL_IN_DB_CYCLES) {
                auto activeFork = bugSnap->fork;
                int fork_point = bugSnap->forkPoint;
                int chain_height = m_chainstate.GetHeight();

                if (fork_point > 0 && fork_point <= chain_height && m_node_context.blockchain_db) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[IBD] BUG#273: Escalating to DisconnectToHeight(" << fork_point
                                  << ") - fork blocks in DB can't reorg individually" << std::endl;

                    // Chain work check: verify header chain has more work before disconnecting
                    bool should_disconnect = true;
                    uint256 localChainWork;
                    CBlockIndex* pTip = m_chainstate.GetTip();
                    if (pTip) localChainWork = pTip->nChainWork;

                    uint256 headerChainWork;
                    if (m_node_context.headers_manager)
                        headerChainWork = m_node_context.headers_manager->GetBestHeaderChainWork();

                    if (!localChainWork.IsNull() && !headerChainWork.IsNull()) {
                        if (!ChainWorkGreaterThan(headerChainWork, localChainWork)) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] BUG#273: Header chain has LESS work - NOT disconnecting" << std::endl;
                            should_disconnect = false;
                        }
                    }

                    // BELT (REORG_DEPTH_FINALITY_DESIGN §6.2, symmetric with the
                    // deep-fork handler): refuse a stuck-fork escalation deeper than
                    // the consensus reorg cap; route it to the operator-gated
                    // full-rebuild flow instead of rolling validated history back
                    // below finality. The DisconnectToHeight chokepoint
                    // (allowDeep=false) is the suspenders if this belt is bypassed.
                    if (should_disconnect &&
                        (chain_height - fork_point) > Consensus::MAX_REORG_DEPTH) {
                        LogPrintf(IBD, WARN,
                            "[IBD] BUG#273: escalation depth %d exceeds MAX_REORG_DEPTH=%d — "
                            "refusing automatic deep disconnect, flagging full rebuild\n",
                            chain_height - fork_point, Consensus::MAX_REORG_DEPTH);
                        // F-2 fold: flag the CONSUMED rebuild path. The old
                        // coordinator-local m_requires_reindex had ZERO readers,
                        // so the "route to rebuild" was a phantom. FlagChainRebuild
                        // sets CChainState::m_chain_needs_rebuild, polled by the
                        // node main loop via Dilithion::MaybeTriggerChainRebuild.
                        // DepthRejection = a legitimate deeper-than-cap fork (not a
                        // corruption). m_chainstate IS g_chainstate in production.
                        // NETH-4 fold R5 (F1): cancel FIRST; the rebuild is flagged only
                        // for a fork THIS call cancelled (a stale snapshot flags nothing).
                        const ForkTransition depthCancel = forkMgr.CancelFork(
                            m_node_context, activeFork, CancelReason::DepthCap,
                            "BUG#273: depth exceeds reorg cap - flagging rebuild");
                        if (depthCancel.Cancelled()) {
                            m_chainstate.FlagChainRebuild(
                                CChainState::ChainRebuildReason::DepthRejection);
                        }
                        should_disconnect = false;
                    }

                    if (should_disconnect) {
                        // Cancel active fork candidate first. NETH-4 fold R4: the
                        // escalation (DisconnectToHeight + resync) runs only if THIS
                        // call cancelled the fork; a stale snapshot escalates nothing.
                        const ForkTransition escalation = forkMgr.CancelFork(
                            m_node_context, activeFork, CancelReason::Escalation,
                            "BUG#273: escalating to DisconnectToHeight");
                        should_disconnect = escalation.Cancelled();
                    }

                    if (should_disconnect) {

                        // Disconnect to fork point (same as deep fork handler)
                        const int heightBeforeDisconnect = m_chainstate.GetHeight();
                        int disconnected = m_chainstate.DisconnectToHeight(fork_point, *m_node_context.blockchain_db);
                        if (disconnected < 0) {
                            // -1 does not always mean "requires --reindex": say which it was.
                            std::cerr << "[IBD] BUG#273: DisconnectToHeight failed - "
                                      << m_chainstate.DescribeDisconnectToHeightFailure(heightBeforeDisconnect)
                                      << std::endl;
                            // F-2 fold: was a write-only phantom flag. Route the
                            // genuine mid-disconnect failure to the consumed rebuild
                            // path (DisconnectTipFailure cause class).
                            // CON-11: LOCAL fault -> fail-stop, never a wipe.
                            m_chainstate.HaltActivation("DisconnectToHeight failed during IBD catch-up", -1);
                        } else {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] BUG#273: Disconnected " << disconnected
                                          << " blocks (chain now at " << m_chainstate.GetHeight() << ")" << std::endl;

                            // Clear stale state above fork point. NETH-4 fold R6 (F1): the
                            // headers / fetcher / tracker clears and the cooldown reset are the
                            // ledger's (OnDeepRollback); the cooldown policy of the escalation
                            // itself is committed by CancelFork(Escalation) above.
                            uint256 forkPointHash;
                            CBlockIndex* pNewTip = m_chainstate.GetTip();
                            if (pNewTip) forkPointHash = pNewTip->GetBlockHash();
                            forkMgr.OnDeepRollback(m_node_context, fork_point, forkPointHash);
                            m_fork_stall_cycles.store(0);
                            m_consecutive_orphan_blocks.store(0);

                            // Resume IBD to re-download correct chain
                            m_resync_in_progress = true;
                            m_resync_fork_point = fork_point;
                            m_resync_original_height = chain_height;
                            m_resync_target_height = m_node_context.headers_manager ?
                                m_node_context.headers_manager->GetBestHeight() : chain_height;
                            m_state = IBDState::BLOCKS_DOWNLOAD;
                            m_last_header_height = 0;

                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] BUG#273: Resync started from height " << fork_point << std::endl;
                        }
                    }
                }

                m_fork_all_in_db_cycles = 0;
                return true;  // Don't send getdata this cycle
            }
        } else {
            m_fork_all_in_db_cycles = 0;  // No active fork, reset counter
        }
    } else {
        m_fork_all_in_db_cycles = 0;  // Progress made or no blocks in DB, reset
    }

    // =========================================================================
    // BUG #270: Recovery from stuck failed-block ranges
    // =========================================================================
    // If ALL blocks in the requested range are marked as failed (e.g. from a
    // bootstrap or old software version), IBD loops forever on the same range.
    // Fix: During IBD (significantly behind peers), clear the BLOCK_FAILED_*
    // flags so blocks can be re-validated with current consensus rules.
    // Blocks with BLOCK_HAVE_DATA whose parent is connected get queued for
    // immediate re-processing via the existing orphan reprocessing path.
    //
    // BUG #278: Skip blocks in m_permanently_failed_blocks. These are blocks
    // that were already re-cleared and re-validated in THIS session but failed
    // again (genuine consensus violations, not stale flags from old binary).
    if (getdata.empty() && failed_skip_count > 0 && (header_height - chain_height) > 10) {
        int cleared_count = 0;
        int perm_failed_count = 0;
        for (int h : blocks_to_request) {
            // The same hash the request loop asked for at this height (the active fork candidate's expected hash where
            // it has one, else the best header chain's), so the entry cleared here is the one that was requested.
            uint256 hash = FetchHashAtHeight(h);
            if (hash.IsNull()) continue;

            // BUG #278: Don't re-clear blocks that already failed re-validation
            if (m_permanently_failed_blocks.count(hash)) {
                perm_failed_count++;
                continue;
            }

            CBlockIndex* pindex = m_chainstate.GetBlockIndex(hash);
            if (pindex && pindex->IsInvalid()) {
                // Clear the failed flags
                pindex->nStatus &= ~CBlockIndex::BLOCK_FAILED_MASK;
                // Perf fix 2026-07-12: this flips an
                // already-indexed block's validity status outside
                // AddBlockIndex, same as the BLOCK_FAILED_CHILD flip above.
                m_chainstate.InvalidateChainTipsCache();
                cleared_count++;

                // Undo cooldown tracker state for this block so re-validation
                // doesn't hit false cooldown violations from the prior pass
                if (m_node_context.cooldown_tracker) {
                    m_node_context.cooldown_tracker->OnBlockDisconnected(pindex->nHeight);
                }

                // Track this block — if it fails again, it's permanently invalid
                m_permanently_failed_blocks.insert(hash);

                // If block data is in DB and parent is connected, queue for re-processing
                if ((pindex->nStatus & CBlockIndex::BLOCK_HAVE_DATA) && m_node_context.blockchain_db) {
                    CBlock blockData;
                    if (m_node_context.blockchain_db->ReadBlock(hash, blockData)) {
                        CBlockIndex* pParent = m_chainstate.GetBlockIndex(blockData.hashPrevBlock);
                        if (pParent && (pParent->nStatus & CBlockIndex::BLOCK_VALID_CHAIN)) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] Re-queuing cleared block at height " << h
                                          << " for re-validation" << std::endl;
                            orphans_to_reprocess.emplace_back(std::make_pair(hash, std::move(blockData)));
                        }
                    }
                }
            }
        }
        if (cleared_count > 0) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Cleared failed flags on " << cleared_count << " blocks for re-validation"
                          << " (chain=" << chain_height << " headers=" << header_height << ")" << std::endl;
        }
        if (perm_failed_count > 0) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Skipped " << perm_failed_count
                          << " permanently invalid blocks (already re-validated and failed)" << std::endl;
        }

        // BUG #278: If ALL blocks in the range are permanently invalid and nothing
        // was cleared, our headers chain points to the wrong (fork) chain. Clear
        // headers above chain tip so they get re-fetched from correct-chain peers.
        if (cleared_count == 0 && perm_failed_count > 0) {
            m_perm_failed_stuck_cycles++;
            if (m_perm_failed_stuck_cycles >= 3) {
                if (SiteLogDue(SITE_CLEAR_ABOVE_STUCK, SyncStallReason::NONE)) {
                    // HOSTLOOP-LOG
                    std::cout << "[IBD] BUG #278: All blocks in range permanently invalid for "
                              << m_perm_failed_stuck_cycles << " cycles - clearing stale headers above "
                              << chain_height << " to re-fetch from correct chain" << std::endl;
                }

                if (m_node_context.headers_manager) {
                    CBlockIndex* tip = m_chainstate.GetTip();
                    uint256 tipHash = tip ? tip->GetBlockHash() : uint256();
                    m_node_context.headers_manager->ClearAboveHeight(chain_height, tipHash);
                }
                if (g_node_context.block_tracker)
                    g_node_context.block_tracker->ClearAboveHeight(chain_height);

                // Clear permanently failed set so fresh headers get a clean start
                m_permanently_failed_blocks.clear();
                m_perm_failed_stuck_cycles = 0;
                ForkManager::GetInstance().ClearFailedForkPoint();

                // Reset to header sync to re-fetch from peers
                m_state = IBDState::HEADERS_SYNC;
                m_last_header_height = 0;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] BUG #278: Switched to HEADERS_SYNC to get correct chain headers" << std::endl;
            }
        } else {
            m_perm_failed_stuck_cycles = 0;
        }
    }

    // Send GETDATA to our single sync peer
    if (!getdata.empty()) {
        CNetMessage msg = m_node_context.message_processor->CreateGetDataMessage(getdata);
        bool sent = (ObserveSend(), m_node_context.connman->PushMessage(m_blocks_sync_peer, msg));
        if (!sent) {
            // BUG FIX: Clear ALL in-flight blocks from this peer, not just the ones we tried to send
            // The peer might have other blocks tracked from a previous batch
            if (g_node_context.block_tracker && m_blocks_sync_peer != -1) {
                auto cleared = g_node_context.block_tracker->WithdrawAll(m_blocks_sync_peer);
                if (!cleared.empty()) {
                    if (g_verbose.load(std::memory_order_relaxed))
                        std::cout << "[IBD] Cleared " << cleared.size()
                                  << " stale in-flight blocks from failed send peer " << m_blocks_sync_peer << std::endl;
                }
            }
            m_blocks_sync_peer = -1; m_blocks_sync_peer_assumed_height = 0;  // Force peer reselection on next call
            return false;
        }

        // The fetch reached a height at or below the tip: say which blocks were asked for. Printed only after the
        // send succeeded, from the request vector, whichever branch resolved each hash; not verbose-gated.
        if (fetch_base < chain_height && !below_tip_requests.empty()) {
            std::cout << "[IBD] FetchBlocks: base=" << fetch_base << " below chain=" << chain_height
                      << "; requesting";
            const size_t kMaxListed = 8;
            for (size_t i = 0; i < below_tip_requests.size() && i < kMaxListed; ++i) {
                std::cout << " " << below_tip_requests[i].first.GetHex().substr(0, 16) << "@" << below_tip_requests[i].second;
            }
            if (below_tip_requests.size() > kMaxListed) {
                std::cout << " +" << (below_tip_requests.size() - kMaxListed) << " more";
            }
            std::cout << std::endl;
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Requested " << getdata.size() << " blocks from peer " << m_blocks_sync_peer
                      << " (in-flight=" << m_node_context.block_fetcher->GetPeerBlocksInFlight(m_blocks_sync_peer)
                      << "/" << MAX_BLOCKS_IN_TRANSIT_PER_PEER << ")" << std::endl;

        // BUG #272: Wrong-fork sync peer detection
        // If we keep sending full batches but the chain never advances, the sync peer
        // is delivering blocks from a different fork (they arrive as orphans).
        // After MAX_FUTILE_BATCHES, switch to a different peer.
        if (m_sync_peer_chain_height_at_start >= 0 && chain_height == m_sync_peer_chain_height_at_start) {
            m_sync_peer_futile_batches++;
            if (m_sync_peer_futile_batches >= MAX_FUTILE_BATCHES) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] BUG #272: Sync peer " << m_blocks_sync_peer
                              << " delivered " << m_sync_peer_futile_batches
                              << " batches without chain advancing (stuck at " << chain_height
                              << ") - peer likely on different fork, switching" << std::endl;
                // Mark as timed out with short cooldown so we try a different peer
                m_timed_out_peer = m_blocks_sync_peer;
                m_timed_out_peer_time = std::chrono::steady_clock::now();
                m_timed_out_peer_cooldown_sec = 300;  // 5 min cooldown for wrong-fork peers
                // Clear in-flight from this peer
                if (g_node_context.block_tracker) {
                    g_node_context.block_tracker->WithdrawAll(m_blocks_sync_peer);
                }
                m_blocks_sync_peer = -1; m_blocks_sync_peer_assumed_height = 0;
                m_sync_peer_futile_batches = 0;
                m_sync_peer_chain_height_at_start = -1;
            }
        } else if (chain_height > m_sync_peer_chain_height_at_start) {
            // Chain advanced - this peer is working, reset counter
            m_sync_peer_futile_batches = 0;
            m_sync_peer_chain_height_at_start = chain_height;
        }
    }

    // BUG #260: Re-process orphan blocks whose parents are now connected.
    // This handles the case where orphan_manager expired the entries (20 min TTL)
    // but the blocks still have BLOCK_HAVE_DATA in chainstate. Without this,
    // orphan resolution never triggers and the node permanently stalls.
    bool chain_advanced = false;
    if (!orphans_to_reprocess.empty()) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Re-processing " << orphans_to_reprocess.size()
                      << " orphan blocks with connected parents" << std::endl;
        int chain_before = m_chainstate.GetHeight();
        for (auto& [orphan_hash, orphan_block] : orphans_to_reprocess) {
            auto result = ProcessNewBlock(m_node_context, *m_node_context.blockchain_db,
                                          -1, orphan_block, &orphan_hash);
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Orphan re-process result: " << BlockProcessResultToString(result)
                          << " hash=" << orphan_hash.GetHex().substr(0, 16) << "..." << std::endl;
            if (result == BlockProcessResult::ACCEPTED) {
                // Successfully connected - mark height completed
                if (g_node_context.block_tracker) {
                    int reprocessed_height = m_chainstate.GetHeight();
                    if (CBlockIndex* tip = m_chainstate.GetTip()) g_node_context.block_tracker->MarkCompleted(tip->GetBlockHash(), reprocessed_height);
                }
            }
        }
        chain_advanced = (m_chainstate.GetHeight() > chain_before);
    }

    // Set hang cause when no GETDATA was sent and no orphans were resolved
    if (getdata.empty() && !chain_advanced) {
        int total_in_flight = g_node_context.block_tracker ? g_node_context.block_tracker->GetTotalInFlight() : 0;

        // ORPHAN-PARENT PRIORITY FIX: When candidate blocks are orphans in DB,
        // the pipeline is jammed. Check the critical parent (chain_height+1) to
        // determine the correct recovery action. This fires regardless of in-flight
        // count - the logs show stalls at inflight=22+ when children arrive via INV
        // but the parent is stuck or missing.
        //
        // Also trigger when orphans exist in the pool but already_have_count is 0.
        // This happens when orphan heights are in m_completed_heights: GetNextBlocksToRequest
        // filters them out, so blocks_to_request is empty and already_have_count stays 0.
        // Without this, the node deadlocks: "no suitable peers" forever.
        size_t fetch_orphan_count = g_node_context.orphan_manager ?
            g_node_context.orphan_manager->GetOrphanCount() : 0;
        if ((already_have_count > 0 || fetch_orphan_count > 0) && header_height > chain_height) {
            int next_needed = chain_height + 1;
            // The hash the request loop would ask for at this height (the active fork candidate's expected hash where it
            // has one, else the best header chain's): the force-request below must name the block the loop names, or a
            // candidate's block and the header chain's block would be requested alternately.
            uint256 next_hash = FetchHashAtHeight(next_needed);
            if (!next_hash.IsNull()) {
                CBlockIndex* pindex = m_chainstate.GetBlockIndex(next_hash);
                if (pindex && (pindex->nStatus & CBlockIndex::BLOCK_HAVE_DATA)) {
                    // Parent is in DB but not connected - validation queue should handle it.
                    // Use WAITING_ON_PARENT_VALIDATION to avoid wrongly disconnecting peer.
                    // BUT: add a timeout so we don't wait forever if validation is stuck.
                    // Track parent identity so timer resets when a different parent becomes
                    // the bottleneck (e.g., chain advanced past the previous stuck parent).
                    if (!m_parent_validation_wait_active ||
                        m_waiting_parent_height != next_needed ||
                        m_waiting_parent_hash != next_hash) {
                        m_parent_validation_wait_start = std::chrono::steady_clock::now();
                        m_parent_validation_wait_active = true;
                        m_waiting_parent_height = next_needed;
                        m_waiting_parent_hash = next_hash;
                    }
                    auto wait_elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now() - m_parent_validation_wait_start).count();

                    if (wait_elapsed < PARENT_VALIDATION_TIMEOUT_SECS) {
                        // Still within timeout - give validation queue time to process
                        m_last_hang_cause = HangCause::WAITING_ON_PARENT_VALIDATION;
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[IBD] Block " << next_needed
                                      << " is in DB awaiting validation (" << wait_elapsed << "s/"
                                      << PARENT_VALIDATION_TIMEOUT_SECS << "s)" << std::endl;
                    } else {
                        // Timeout expired - validation is stuck.
                        // BUG #279 FIX: Check if the block's parent is on the active chain.
                        // After a VDF distribution tiebreak, the block's hashPrevBlock may
                        // reference a different block at the same height (replacement tip).
                        // If the parent is missing or not on active chain, request it by hash.
                        m_parent_validation_wait_active = false;
                        m_waiting_parent_height = -1;
                        m_waiting_parent_hash = uint256{};

                        bool parent_fetched = false;
                        if (m_node_context.blockchain_db && m_node_context.blockchain_db->BlockExists(next_hash)) {
                            CBlock stuck_block;
                            if (m_node_context.blockchain_db->ReadBlock(next_hash, stuck_block)) {
                                const uint256& parentHash = stuck_block.hashPrevBlock;
                                CBlockIndex* pParent = m_chainstate.GetBlockIndex(parentHash);
                                bool parentOnActiveChain = pParent && (pParent->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);

                                if (!parentOnActiveChain) {
                                    // Parent is missing or not on active chain — this is the VDF divergence case.
                                    // Request the PARENT block by hash from peers.
                                    if (g_verbose.load(std::memory_order_relaxed))
                                        std::cout << "[IBD] VALIDATION TIMEOUT: Block " << next_needed
                                                  << " stuck — parent " << parentHash.GetHex().substr(0, 16) << "..."
                                                  << " is " << (pParent ? "NOT on active chain" : "MISSING from chainstate")
                                                  << ". Requesting parent from peers." << std::endl;

                                    if (m_blocks_sync_peer != -1 && m_node_context.block_fetcher && m_node_context.connman) {
                                        int parent_height = next_needed - 1;  // Parent is at height below
                                        if (m_node_context.block_fetcher->RequestBlockFromPeer(m_blocks_sync_peer, parent_height, parentHash)) {
                                            CNetMessage parent_msg = m_node_context.message_processor->CreateGetDataMessage(
                                                {{NetProtocol::MSG_BLOCK_INV, parentHash}});
                                            (ObserveSend(), m_node_context.connman->PushMessage(m_blocks_sync_peer, parent_msg));
                                            parent_fetched = true;
                                            if (g_verbose.load(std::memory_order_relaxed))
                                                std::cout << "[IBD] Requested missing parent block " << parentHash.GetHex().substr(0, 16)
                                                          << "... (height " << parent_height << ") from peer " << m_blocks_sync_peer << std::endl;
                                        }
                                    }
                                }
                            }
                        }

                        if (!parent_fetched) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] VALIDATION TIMEOUT: Block " << next_needed
                                          << " stuck in DB for " << wait_elapsed << "s - escalating to peer recovery"
                                          << std::endl;
                        }
                        m_last_hang_cause = HangCause::PEERS_AT_CAPACITY;
                    }
                } else {
                    // Block NOT in chainstate. Reset validation wait timer.
                    m_parent_validation_wait_active = false;
                    m_waiting_parent_height = -1;
                    m_waiting_parent_hash = uint256{};

                    // ORPHAN DB FIX: Block may already be in the block DB (received as
                    // orphan, saved to DB, but never got a CBlockIndex because parent
                    // wasn't connected at the time). Try to re-process from DB first
                    // to avoid an unnecessary network round-trip.
                    bool resolved_from_db = false;
                    if (m_node_context.blockchain_db && m_node_context.blockchain_db->BlockExists(next_hash)) {
                        CBlock db_block;
                        if (m_node_context.blockchain_db->ReadBlock(next_hash, db_block)) {
                            if (g_verbose.load(std::memory_order_relaxed))
                                std::cout << "[IBD] ORPHAN-PARENT PRIORITY: Block " << next_needed
                                          << " found in DB - re-processing directly" << std::endl;
                            auto result = ProcessNewBlock(m_node_context, *m_node_context.blockchain_db,
                                                          -1, db_block, &next_hash);
                            if (result == BlockProcessResult::ACCEPTED) {
                                resolved_from_db = true;
                                chain_advanced = true;
                                if (g_verbose.load(std::memory_order_relaxed))
                                    std::cout << "[IBD] ORPHAN-PARENT PRIORITY: Block " << next_needed
                                              << " accepted from DB" << std::endl;
                            }
                        }
                    }

                    if (!resolved_from_db) {
                        // Check if it's tracked (in-flight).
                        int tracking_age = g_node_context.block_tracker ?
                            g_node_context.block_tracker->GetTrackingAge(next_needed) : -1;
                        if (tracking_age >= 0 && tracking_age < 30) {
                            // Parent is in-flight and hasn't been waiting too long - let it arrive.
                            m_last_hang_cause = HangCause::PEERS_AT_CAPACITY;
                        } else {
                            // Parent is either not tracked at all (gap!) or has been in-flight
                            // for >30s (stale request). Force re-request it.
                            if (tracking_age >= 30) {
                                // Clear the stale tracking entry first
                                g_node_context.block_tracker->WithdrawHeight(next_needed);
                                if (g_verbose.load(std::memory_order_relaxed))
                                    std::cout << "[IBD] ORPHAN-PARENT PRIORITY: Block " << next_needed
                                              << " stale in tracker (" << tracking_age << "s) - clearing and re-requesting"
                                              << std::endl;
                            } else {
                                if (g_verbose.load(std::memory_order_relaxed))
                                    std::cout << "[IBD] ORPHAN-PARENT PRIORITY: Block " << next_needed
                                              << " missing from DB and tracker - force requesting from peer "
                                              << m_blocks_sync_peer << std::endl;
                            }
                            // Only force-request if peer has capacity under the IBD scheduler limit
                            if (m_blocks_sync_peer != -1) {
                                int peer_inflight = m_node_context.block_fetcher->GetPeerBlocksInFlight(m_blocks_sync_peer);
                                if (peer_inflight < MAX_BLOCKS_IN_TRANSIT_PER_PEER) {
                                    if (m_node_context.block_fetcher->RequestBlockFromPeer(m_blocks_sync_peer, next_needed, next_hash)) {
                                        CNetMessage parent_msg = m_node_context.message_processor->CreateGetDataMessage(
                                            {{NetProtocol::MSG_BLOCK_INV, next_hash}});
                                        (ObserveSend(), m_node_context.connman->PushMessage(m_blocks_sync_peer, parent_msg));
                                    }
                                }
                            }
                            m_last_hang_cause = HangCause::PEERS_AT_CAPACITY;
                        }
                    }
                }
            } else {
                m_parent_validation_wait_active = false;
                m_waiting_parent_height = -1;
                m_waiting_parent_hash = uint256{};
                m_last_hang_cause = HangCause::PEERS_AT_CAPACITY;
            }
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] " << already_have_count
                          << " orphan blocks awaiting parents (chain="
                          << chain_height << " headers=" << header_height
                          << " inflight=" << total_in_flight << ")" << std::endl;
        } else if (total_in_flight > 0) {
            m_last_hang_cause = HangCause::PEERS_AT_CAPACITY;
        }
    }

    return !getdata.empty() || chain_advanced;
}

void CIbdCoordinator::RetryTimeoutsAndStalls() {
    if (!m_node_context.block_fetcher || !m_node_context.connman || !m_node_context.headers_manager) {
        return;
    }

    // ============ M-2 LIVENESS BACKSTOP (F-013 §M-2) ============
    // Age out completed-height entries that got stuck on the divergent-hash no-reorg
    // path. The dedup fix's AddBlock rejects any height in m_completed_heights; that set
    // is otherwise cleared ONLY by Clear()/ClearAboveHeight(). On a completed height
    // whose stored hash diverges from the IBD-expected hash with no reorg, neither fires,
    // so the stall-recovery force-request (below, via RequestBlockFromPeer->AddBlock) is
    // permanently refused -> no GETDATA -> silent IBD stall. Aging out the stale entry
    // here lets the next force-request's AddBlock succeed. Reorg-safe (only DROPS flags).
    if (g_node_context.block_tracker) {
        int aged = g_node_context.block_tracker->RetryStaleCompleted();
        if (aged > 0 && g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[IBD] M-2 liveness: aged out " << aged
                      << " stale completed-height entr" << (aged == 1 ? "y" : "ies")
                      << " (re-requestable now)" << std::endl;
        }
    }

    // ============ HARD TIMEOUT: Remove blocks stuck too long ============
    // Use shorter timeout when close to tip (only a few blocks behind) since blocks
    // should arrive quickly. Use longer timeout during bulk IBD where validation
    // of RandomX PoW can take 1-2s per block on slower hardware.
    int chain_height_now = m_chainstate.GetHeight();
    int header_height_now = m_node_context.headers_manager ? m_node_context.headers_manager->GetBestHeight() : 0;
    int blocks_behind = header_height_now - chain_height_now;
    int timeout_seconds = (blocks_behind <= 20) ? 15 : 60;
    auto very_stalled = m_node_context.block_fetcher->GetStalledBlocks(
        std::chrono::seconds(timeout_seconds));

    bool current_peer_timed_out = false;
    if (!very_stalled.empty()) {
        int removed = 0;
        for (const auto& [height, peer] : very_stalled) {
            m_node_context.block_fetcher->RequeueBlock(height);
            removed++;
            // Track if current blocks sync peer had timeouts
            if (peer == m_blocks_sync_peer) {
                current_peer_timed_out = true;
            }
        }
        if (removed > 0) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[PerBlock] Removed " << removed << " blocks stuck >" << timeout_seconds
                          << "s from tracker (will re-request)" << std::endl;
        }

    }
    {
        // D5 R6 strike (IMPL_R6_PLAN 1.7): ONE strike per timeout period (m_last_strike, coordinator-global, never reset on a
        // sync-peer change). Two terms: a stalled entry of the sync peer (a generation-mismatch requeue still strikes: the
        // stall is the evidence), and the row-age term: the sync peer's oldest OWED row, judged from its ORIGINAL anchor,
        // is older than the period (a requeue or sweep turns the entry into that row, so the peer is still struck).
        const auto& dclock = m_node_context.download_clock;
        const auto strike_now = dclock ? dclock->Now() : CPeerDownloadClock::time_point{};
        bool owed_aged = false;
        if (dclock && m_blocks_sync_peer != -1) {
            const auto anchor = dclock->OldestOwedAnchor(m_blocks_sync_peer);
            owed_aged = anchor != CPeerDownloadClock::time_point{} &&
                        strike_now - anchor > std::chrono::seconds(timeout_seconds);
        }
        const bool period_open = !m_has_last_strike ||
                                 strike_now - m_last_strike >= std::chrono::seconds(timeout_seconds);
        // When close to tip, rotate after just 1 timeout (15s) instead of waiting for 3x60s
        int max_timeouts = (blocks_behind <= 20) ? 1 : MAX_PEER_CONSECUTIVE_TIMEOUTS;
        if ((current_peer_timed_out || owed_aged) && m_blocks_sync_peer != -1 && period_open) {
            m_last_strike = strike_now;
            m_has_last_strike = true;
            m_blocks_sync_peer_consecutive_timeouts++;
            if (m_blocks_sync_peer_consecutive_timeouts >= max_timeouts) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Blocks sync peer " << m_blocks_sync_peer
                              << " not delivering blocks (" << m_blocks_sync_peer_consecutive_timeouts
                              << " consecutive timeout cycles), forcing reselection" << std::endl;

                // BUG #256: Track this peer to avoid re-selecting it for 1 hour
                m_timed_out_peer = m_blocks_sync_peer;
                m_timed_out_peer_time = std::chrono::steady_clock::now();
                m_timed_out_peer_cooldown_sec = HARD_TIMEOUT_COOLDOWN_SEC;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[IBD] Peer " << m_timed_out_peer << " excluded from selection for "
                              << m_timed_out_peer_cooldown_sec << " seconds" << std::endl;

                // BUG FIX: Clear in-flight blocks from this peer before reselecting
                // Without this, blocks would stay tracked until 60s timeout, causing
                // "all peers at capacity" errors when we accumulate stale entries
                if (g_node_context.block_tracker) {
                    auto cleared = g_node_context.block_tracker->WithdrawAll(m_blocks_sync_peer);
                    if (!cleared.empty()) {
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[IBD] Cleared " << cleared.size()
                                      << " stale in-flight blocks from bad peer " << m_blocks_sync_peer << std::endl;
                    }
                }

                m_blocks_sync_peer = -1; m_blocks_sync_peer_assumed_height = 0;
                m_blocks_sync_peer_consecutive_timeouts = 0;
            }
        }
    }
}

/**
 * BUG #158 FIX: Find the fork point between local chain and header chain
 * BUG #194 FIX: Walk FORWARD from genesis to find true divergence point
 *
 * RACE CONDITION FIX: Uses thread-safe GetChainSnapshot() to avoid reading
 * pprev pointers without holding cs_main. Previously, this function could
 * cause use-after-free if validation workers modified the chain concurrently.
 *
 * CHAIN BREAK FIX: Uses GetHeadersAtHeight() instead of GetRandomXHashAtHeight()
 * to avoid chain walk issues when headers don't fully connect.
 *
 * Returns the height of the last common block (fork_point), or 0 if no match found.
 */
// 2026-09-02 (review R2-1): "stored" is not "verified". A block whose parent is
// off the active chain gets NO proof check at arrival — nBits-vs-expected, hash-
// under-target, the DFMP check and the VDF preflight all require the parent to be
// on the active chain — and is then persisted and indexed with BLOCK_HAVE_DATA. So
// a rebuild guard that accepts "data-backed" evidence accepts receipts. Before a
// deep fork may flag a chain-state rebuild, every backing block's proof must be
// verified HERE, from its stored bytes, with the exact height and parent that the
// index gives us. A stored block whose proof does not verify is honest-impossible
// and is stamped BLOCK_FAILED_VALID so it can never count again.
//
// Failure direction: db missing, bytes unreadable, parent unindexed, or any check
// failing => NOT verified => the guard refuses the rebuild. The chain is kept.
bool CIbdCoordinator::DefaultVerifyBackingBlock(CBlockIndex* pidx) {
    // The params are read ONCE: every rule below judges against this pointer,
    // and with none loaded nothing is judged or stamped (state unavailable is
    // not a verdict; fold round 3, P2).
    const Dilithion::ChainParams* params = Dilithion::g_chainParams;
    if (!pidx || !pidx->pprev || !m_node_context.blockchain_db || params == nullptr) {
        return false;
    }
    CBlock stored;
    if (!m_node_context.blockchain_db->ReadBlock(pidx->GetBlockHash(), stored)) {
        return false;
    }
    bool ok = false;
    std::string err;
    if (stored.IsVDFBlock()) {
        ok = CheckVDFProof(stored, pidx->nHeight, pidx->pprev->GetBlockHash(),
                           params->vdfIterations, err);
    } else {
        // PoW: the proof must satisfy the block's OWN nBits, and that nBits must be
        // the one the retarget rule demands at this point of the competing branch —
        // otherwise a junk nBits buys a trivially-satisfied proof.
        //
        // v4.6.0 activation discipline: this arm STAMPS BLOCK_FAILED_VALID, so it
        // judges with the connect path's rules at this block's height. The
        // equality is in force exactly when ConnectTip's is: ONE predicate,
        // ChainParams::NBitsConnectEqualityInForce (DilV and regtest from 1,
        // DIL from the v4.6.0 activation height (tier G7), testnet never), so
        // a block the connect path would accept is never stamped here. The
        // target check (CheckProofOfWork: non-zero, no easier than powLimit,
        // hash < target) is not gated, exactly as at connect.
        bool equalityOk = true;
        if (params->NBitsConnectEqualityInForce(pidx->nHeight)) {
            bool anchorMissing = false;
            const uint32_t expected = GetNextWorkRequired(pidx->pprev, static_cast<int64_t>(stored.nTime), &anchorMissing);
            if (anchorMissing) {
                // State unavailable is not a verdict (review r5 N-2): refuse the
                // block as EVIDENCE for this tick without branding it.
                LogPrintf(IBD, WARN,
                    "[FORK-RECOVERY] backing block at height %d: retarget anchor unavailable — "
                    "not counted as evidence this tick, not stamped\n", pidx->nHeight);
                return false;
            }
            equalityOk = (stored.nBits == expected);
        }
        ok = equalityOk && CheckProofOfWork(pidx->GetBlockHash(), stored.nBits);
        if (!ok) err = "PoW/nBits check failed";
    }
    if (!ok) {
        LogPrintf(IBD, WARN,
            "[FORK-RECOVERY] backing block at height %d on the competing branch FAILED its "
            "proof check (%s) — stamping BLOCK_FAILED_VALID; it will not count as evidence again\n",
            pidx->nHeight, err.c_str());
        pidx->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
        m_chainstate.InvalidateChainTipsCache();
        m_node_context.blockchain_db->WriteBlockIndex(pidx->GetBlockHash(), *pidx);
    }
    return ok;
}

bool CIbdCoordinator::VerifyBackingBlock(CBlockIndex* pidx) {
    // Test seam: the belt's LOGIC ("every height verified, off-chain, non-invalid")
    // is pinned by tests that inject a stub here. The DEFAULT below is the real
    // proof check; its PoW arm is pinned by the two `default_verifier_*` cases
    // in reorg_belt_rebuild_flag_tests (a from-genesis sync never enters the
    // >MAX_REORG_DEPTH branch, so it exercises nothing here). The VDF arm has
    // no unit fixture (a real VDF proof is not a unit test) — its execution
    // check is the twin-block / deep-fork probe on a regtest node.
    if (m_backing_block_verifier) return m_backing_block_verifier(pidx);

    // Verified-once memo (review C-1): the belt re-enters this every ~1 s tick
    // while a deep fork is pending, and a proof that verified once verifies
    // forever. Without the memo, k real chained proofs on a competing branch
    // cost every victim k proof checks per tick indefinitely. Failures need no
    // memo — they are stamped BLOCK_FAILED_VALID and never consulted again.
    const uint256 hash = pidx->GetBlockHash();
    if (m_verifiedBackingBlocks.count(hash)) return true;
    const bool ok = DefaultVerifyBackingBlock(pidx);
    if (ok) {
        if (m_verifiedBackingBlocks.size() >= 4096) m_verifiedBackingBlocks.clear();  // bound; re-verify is merely slow
        m_verifiedBackingBlocks.insert(hash);
    }
    return ok;
}

int CIbdCoordinator::FindForkPoint(int chain_height) {
    if (!m_node_context.headers_manager) {
        return 0;
    }

    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[FORK-DETECT] Searching for fork point from height " << chain_height << std::endl;

    // RACE CONDITION FIX: Get a thread-safe snapshot of the chain
    // This holds cs_main while copying the data, then releases it
    const int MAX_CHECKS = chain_height + 1;  // +1 to include genesis if needed
    auto chainSnapshot = m_chainstate.GetChainSnapshot(MAX_CHECKS, 0);

    if (chainSnapshot.empty()) {
        std::cerr << "[FORK-DETECT] ERROR: Empty chain snapshot" << std::endl;
        return 0;
    }

    // BUG #194 FIX: Build height->hash map for forward iteration
    // chainSnapshot is tip-downward, we need to walk genesis-upward
    std::map<int, uint256> chainstateByHeight;
    for (const auto& [height, hash] : chainSnapshot) {
        chainstateByHeight[height] = hash;
    }

    // Step 1: Verify genesis matches
    auto genesisIt = chainstateByHeight.find(0);
    if (genesisIt != chainstateByHeight.end()) {
        std::vector<uint256> headersAtGenesis = m_node_context.headers_manager->GetHeadersAtHeight(0);
        bool genesisFound = false;
        for (const auto& h : headersAtGenesis) {
            if (h == genesisIt->second) {
                genesisFound = true;
                break;
            }
        }
        if (!genesisFound && !headersAtGenesis.empty()) {
            std::cerr << "[FORK-DETECT] CRITICAL: Genesis mismatch! Different chains." << std::endl;
            return 0;
        }
    }

    // Step 2: Walk FORWARD from genesis to find first divergence
    // The fork point is the LAST height where chains UNAMBIGUOUSLY match
    int last_common_height = 0;
    int first_divergence = -1;
    int logged_divergences = 0;

    for (int h = 0; h <= chain_height; h++) {
        auto it = chainstateByHeight.find(h);
        if (it == chainstateByHeight.end()) {
            continue;  // No chainstate block at this height (shouldn't happen)
        }

        uint256 local_hash = it->second;

        // BUG #194 FIX: Use GetHeadersAtHeight instead of GetRandomXHashAtHeight
        // This queries mapHeightIndex directly, avoiding chain walk issues
        std::vector<uint256> headers_at_height = m_node_context.headers_manager->GetHeadersAtHeight(h);

        if (headers_at_height.empty()) {
            // No headers at this height - network chain doesn't have this block yet
            // This is OK during IBD, continue checking
            continue;
        }

        // BUG #194 FIX: If there are MULTIPLE headers at this height, it means
        // competing forks exist. Even if our hash is among them, we can't be sure
        // we're on the same chain as the network. Treat as potential divergence.
        if (headers_at_height.size() > 1) {
            // Multiple competing headers = fork point
            if (first_divergence < 0) {
                first_divergence = h;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[FORK-DETECT] Competing forks at height " << h
                              << " (" << headers_at_height.size() << " headers)"
                              << " - treating as divergence point" << std::endl;
            }
            continue;  // Don't update last_common_height
        }

        // Exactly one header at this height - check if it matches chainstate
        if (headers_at_height[0] == local_hash) {
            last_common_height = h;
        } else {
            // Single header but doesn't match chainstate = divergence
            if (first_divergence < 0) {
                first_divergence = h;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[FORK-DETECT] Chain diverges at height " << h
                              << " local=" << local_hash.GetHex().substr(0, 16) << "..."
                              << " header=" << headers_at_height[0].GetHex().substr(0, 16) << "..." << std::endl;
            }
            if (logged_divergences < 5) {
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[FORK-DETECT] Height " << h << " diverges: local="
                              << local_hash.GetHex().substr(0, 16) << "..." << std::endl;
                logged_divergences++;
            }
        }
    }

    if (first_divergence >= 0) {
        // Chains diverge - fork point is the last UNAMBIGUOUS common height
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[FORK-DETECT] Found fork point at height " << last_common_height
                      << " (first divergence/fork at " << first_divergence << ")" << std::endl;
        return last_common_height;
    }

    // No divergence found - chains match completely
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[FORK-DETECT] No fork detected - chains match up to height " << chain_height << std::endl;
    return chain_height;
}

// HandleForkScenario was removed - it was dead code (never called).
// Its block disconnection functionality is handled by TriggerChainSwitch()
// in fork_manager.cpp, and block tracker clearing is now done in
// AttemptForkRecovery() when creating a fork candidate.

// ============================================================================
// FORK RECOVERY: Unified pipeline for all layers (A2/B1)
// ============================================================================

bool CIbdCoordinator::AttemptForkRecovery(int chain_height, int header_height, ForkRecoveryReason reason) {
    int fork_point = FindForkPoint(chain_height);

    // BUG #278: Don't retry fork recovery at a fork point that already failed chain switch.
    // The fork contains blocks with consensus violations (e.g., cooldown) that won't pass
    // on retry. Without this check, fork detection → recovery → switch fail → re-detection
    // creates an infinite loop that stalls the node.
    // Set m_fork_detected=true to suppress further detection attempts from all 3 layers.
    // Normal IBD continues for the valid chain; if the chain advances past this fork point,
    // m_last_failed_fork_point is cleared and fresh detection can occur.
    {
        // NETH-4 fold R5: the ledger answers (failed point BUG #278, cooldown BUG #261);
        // no coordinator flag is written. CreateForkCandidate refuses the same cases, so
        // this early read only skips the deep-fork branch cheaply.
        std::string suppressWhy;
        // Fold R7 (A3): the failed-switch record is keyed by the candidate's tip; look the tip up
        // the way the creation path does (the competing header tip at the best header height).
        uint256 earlyCandidateTip;
        if (m_node_context.headers_manager) {
            const int earlyTipHeight = m_node_context.headers_manager->GetBestHeight();
            for (const auto& t : m_node_context.headers_manager->GetCompetingHeaderTips()) {
                if (t.height == earlyTipHeight) { earlyCandidateTip = t.hash; break; }
            }
        }
        if (ForkManager::GetInstance().ForkPointSuppressed(fork_point, &suppressWhy, earlyCandidateTip)) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[FORK-RECOVERY] Skipping fork at point " << fork_point << ": " << suppressWhy << std::endl;
            return false;
        }
    }

    // BUG #189 FIX: Allow fork_point up to chain_height + 1 to handle race conditions
    if (fork_point <= 0 || fork_point > chain_height + 1) {
        if (fork_point == 0) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[FORK-RECOVERY] reason=" << ForkRecoveryReasonToString(reason)
                          << " result=no_common_ancestor chain_height=" << chain_height << std::endl;
        } else {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[FORK-RECOVERY] reason=" << ForkRecoveryReasonToString(reason)
                          << " result=invalid_fork_point fork_point=" << fork_point << std::endl;
        }
        m_fork_stall_cycles.store(0);
        return false;
    }

    int fork_depth = std::max(0, chain_height - fork_point);
    if (g_verbose.load(std::memory_order_relaxed))
        std::cout << "[FORK-RECOVERY] reason=" << ForkRecoveryReasonToString(reason)
                  << " fork_point=" << fork_point << " depth=" << fork_depth
                  << " chain_height=" << chain_height << " header_height=" << header_height << std::endl;

    // Deep fork handling: fork exceeds MAX_AUTO_REORG_DEPTH
    // Disconnect blocks back to fork point, then re-download correct chain via normal IBD
    if (fork_depth > MAX_AUTO_REORG_DEPTH) {
        // BELT (REORG_DEPTH_FINALITY_DESIGN §6.2): a fork deeper than the consensus
        // reorg cap must NOT be auto-disconnected. Header work on VDF is not a
        // sufficient authority for a deep disconnect, so the header-work gate below
        // is not trusted for that. Route the >cap case to the operator-gated full-rebuild flow
        // (FlagChainRebuild → DepthRejection, consumed by the node main loop's
        // MaybeTriggerChainRebuild): re-IBD from genesis re-applies checkpoints and
        // genesis-up activation is cap-exempt, so the correct chain is derived
        // WITHOUT a destructive deep reorg. Refuse BEFORE the header-work gate and
        // BEFORE clearing the mempool. The DisconnectToHeight chokepoint
        // (allowDeep=false) is the suspenders that also refuses if this belt is ever
        // bypassed or MAX_AUTO_REORG_DEPTH is ever raised above the consensus cap.
        if (fork_depth > Consensus::MAX_REORG_DEPTH) {
            // 2026-09-02 audit (P2P-1 / CON-3): fork_point comes from FindForkPoint,
            // which reads the HEADERS chain — peer-supplied evidence. The belt above
            // treats header work on VDF as insufficient authority and routes the deep
            // case to a full rebuild. The rebuild it routes to is itself a chain-state
            // wipe on the next start, taken with no consent flag, so header-only
            // evidence must not be enough to trigger it.
            //
            // Require BLOCK evidence for the WHOLE claimed depth before a deep fork
            // may flag a rebuild. For every height from fork_point+1 through
            // fork_point+MAX_REORG_DEPTH+1 (the depth that triggered this branch),
            // the competing branch must hold a block-index entry that:
            //   * is NOT on our own active chain (the height index also carries the
            //     local chain — BulkLoadHeaders / OnBlockActivated — so a guard that
            //     merely asks "any data-backed block at this height?" is satisfied by
            //     OUR OWN block on iteration one and proves nothing; the first cut of
            //     this guard did exactly that — review F-1),
            //   * is not already known-invalid, and
            //   * carries data (BLOCK_HAVE_DATA): we actually received and stored it.
            // A branch that exists only as headers, or as headers plus one stale
            // side-block, has proven nothing and may not trigger a wipe. A genuine
            // deep fork — one we have downloaded 61+ real blocks of — still takes the
            // rebuild path, and at that point a rebuild is the correct response.
            //
            // Failure direction: any missing height REFUSES the rebuild. The node
            // keeps its chain and keeps fetching; it never discards state on a claim
            // it could not corroborate block-by-block.
            bool block_backed = (m_node_context.headers_manager != nullptr);
            int first_unbacked = -1;
            if (block_backed) {
                const int depth_top = fork_point + Consensus::MAX_REORG_DEPTH + 1;
                for (int h = fork_point + 1; h <= depth_top; ++h) {
                    bool this_height_backed = false;
                    // "On our active chain" must include the TIP: IsOnMainChain() is
                    // `pnext != nullptr`, which is false for the tip itself, and at
                    // fork_depth == MAX_REORG_DEPTH+1 the last scanned height IS the
                    // tip. Without the explicit tip check, our own tip would count as
                    // an off-chain data-backed block at that height.
                    const CBlockIndex* localTip = m_chainstate.GetTip();
                    for (const uint256& hh : m_node_context.headers_manager->GetHeadersAtHeight(h)) {
                        CBlockIndex* pidx = m_chainstate.GetBlockIndex(hh);
                        const bool onOurChain = pidx && (pidx->IsOnMainChain() || pidx == localTip);
                        // R2-1: data-backed is necessary, not sufficient — the proof on the
                        // STORED bytes must verify (VerifyBackingBlock stamps failures).
                        if (pidx && !onOurChain && !pidx->IsInvalid() &&
                            (pidx->nStatus & CBlockIndex::BLOCK_HAVE_DATA) &&
                            VerifyBackingBlock(pidx)) {
                            this_height_backed = true;
                            break;
                        }
                    }
                    if (!this_height_backed) { block_backed = false; first_unbacked = h; break; }
                }
            }
            if (!block_backed) {
                LogPrintf(IBD, WARN,
                    "[FORK-RECOVERY] Fork depth %d exceeds MAX_REORG_DEPTH=%d but the competing "
                    "branch is NOT verified block-by-block for the full depth (first height with no "
                    "stored, off-chain, non-invalid, PROOF-VERIFIED block: %d above fork point %d) — "
                    "NOT flagging a rebuild. Chain state is kept. Nothing fetches a competing branch "
                    "below the tip automatically, so if this is a genuine partition the node stays "
                    "here until an operator runs --reset-chain; that is the fail-closed direction.\n",
                    fork_depth, Consensus::MAX_REORG_DEPTH, first_unbacked, fork_point);
                m_fork_stall_cycles.store(0);
                return false;
            }

            LogPrintf(IBD, WARN,
                "[FORK-RECOVERY] Fork depth %d exceeds MAX_REORG_DEPTH=%d (block-backed) — "
                "refusing automatic deep disconnect, flagging full rebuild\n",
                fork_depth, Consensus::MAX_REORG_DEPTH);
            // F-2 fold: flag the CONSUMED rebuild path. The old coordinator-local
            // m_requires_reindex had ZERO readers — the belt's "flag full rebuild"
            // was a phantom. FlagChainRebuild sets CChainState::m_chain_needs_rebuild,
            // polled by the node main loop via Dilithion::MaybeTriggerChainRebuild.
            // DepthRejection = a legitimate deeper-than-cap fork (not a corruption);
            // matches the in-band ActivateBestChain depth-cap site (chain.cpp).
            m_chainstate.FlagChainRebuild(
                CChainState::ChainRebuildReason::DepthRejection);
            m_fork_stall_cycles.store(0);
            return false;  // do NOT clear mempool, do NOT DisconnectToHeight
        }

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[FORK-RECOVERY] Deep fork detected (" << fork_depth
                      << " blocks, fork_point=" << fork_point << ")" << std::endl;

        // Chain work check: verify header chain has more work BEFORE disconnecting
        uint256 localChainWork;
        CBlockIndex* pTipCheck = m_chainstate.GetTip();
        if (pTipCheck) localChainWork = pTipCheck->nChainWork;

        uint256 headerChainWork;
        if (m_node_context.headers_manager)
            headerChainWork = m_node_context.headers_manager->GetBestHeaderChainWork();

        if (!localChainWork.IsNull() && !headerChainWork.IsNull()) {
            if (!ChainWorkGreaterThan(headerChainWork, localChainWork)) {
                // v4.1 audit fix HIGH-3: was verbose-gated. Promoted to always-on
                // WARN. This is the exact failure mode from the 2026-04-25 SGP
                // fork-recovery incident — operator needs to see this without
                // --verbose otherwise IBD silently stalls on a stale fork.
                LogPrintf(IBD, WARN,
                    "[FORK-RECOVERY] Header chain has LESS work than local - NOT disconnecting "
                    "(local_work=%s header_work=%s)\n",
                    localChainWork.GetHex().substr(0, 16).c_str(),
                    headerChainWork.GetHex().substr(0, 16).c_str());
                m_fork_stall_cycles.store(0);
                return false;
            }
        }
        // If either is null, proceed on orphan-block evidence (same rationale as shallow fork path)

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[FORK-RECOVERY] Deep fork (" << fork_depth
                      << " blocks) - automatic disconnect-and-resync" << std::endl;

        // Clear mempool before deep disconnect: disconnecting hundreds of blocks would
        // flood mempool with old transactions from the wrong fork (stale anyway)
        auto* mempool = g_mempool.load();
        if (mempool) {
            mempool->Clear();
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[FORK-RECOVERY] Mempool cleared before deep disconnect" << std::endl;
        }

        // Disconnect to fork point using proper per-block UTXO/identity/mempool undo
        if (!m_node_context.blockchain_db) {
            std::cerr << "[FORK-RECOVERY] No blockchain DB - cannot disconnect" << std::endl;
            // F-2 fold: was a write-only phantom flag. Cannot perform the
            // disconnect → route to the consumed rebuild path.
            // CON-11: LOCAL fault -> fail-stop, never a wipe.
            m_chainstate.HaltActivation("no blockchain database handle available for fork recovery", -1);
            return false;
        }
        const int heightBeforeDisconnect = m_chainstate.GetHeight();
        int disconnected = m_chainstate.DisconnectToHeight(fork_point, *m_node_context.blockchain_db);
        if (disconnected < 0) {
            // -1 does not always mean "requires --reindex": say which it was.
            std::cerr << "[FORK-RECOVERY] Failed to disconnect - "
                      << m_chainstate.DescribeDisconnectToHeightFailure(heightBeforeDisconnect)
                      << std::endl;
            // F-2 fold: was a write-only phantom flag. Route the genuine
            // mid-disconnect failure to the consumed rebuild path.
            // CON-11: LOCAL fault -> fail-stop, never a wipe.
            m_chainstate.HaltActivation("DisconnectToHeight failed during fork recovery", -1);
            return false;
        }
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[FORK-RECOVERY] Disconnected " << disconnected
                      << " blocks (chain now at " << m_chainstate.GetHeight() << ")" << std::endl;

        // Clear stale state above fork point (NETH-4 fold R6 F1: the ledger's OnDeepRollback;
        // this deep path has no candidate, so there is no CancelFork to carry the policy).
        uint256 forkPointHash;
        CBlockIndex* pNewTip = m_chainstate.GetTip();
        if (pNewTip) forkPointHash = pNewTip->GetBlockHash();
        ForkManager::GetInstance().OnDeepRollback(m_node_context, fork_point, forkPointHash);
        m_fork_stall_cycles.store(0);
        m_consecutive_orphan_blocks.store(0);

        // Track resync progress
        m_resync_in_progress = true;
        m_resync_fork_point = fork_point;
        m_resync_original_height = chain_height;
        m_resync_target_height = header_height;

        // Resume IBD in BLOCKS_DOWNLOAD state (peers and headers already established)
        m_state = IBDState::BLOCKS_DOWNLOAD;
        m_last_header_height = 0;

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[FORK-RECOVERY] Deep resync started: downloading correct chain from height "
                      << fork_point << std::endl;
        return true;
    }

    // BUG #245 FIX: Only fork recover if incoming chain has MORE work than ours
    uint256 localChainWork;
    CBlockIndex* pTip = m_chainstate.GetTip();
    if (pTip) {
        localChainWork = pTip->nChainWork;
    }

    uint256 headerChainWork;
    if (m_node_context.headers_manager) {
        headerChainWork = m_node_context.headers_manager->GetBestHeaderChainWork();
    }

    // If chainwork data is available for both sides, use it for the comparison.
    // If either is null (chain tips tracker may not track chainwork for competing
    // tips after a partial fork switch), skip the check - we already know we're
    // on a stale fork because we're receiving consecutive orphan blocks.
    if (!localChainWork.IsNull() && !headerChainWork.IsNull()) {
        if (!ChainWorkGreaterThan(headerChainWork, localChainWork)) {
            std::string localHex = localChainWork.GetHex();
            std::string headerHex = headerChainWork.GetHex();
            // v4.1 audit fix HIGH-4: was verbose-gated. Promoted to always-on
            // WARN. Same operational class as HIGH-3 — fork-recovery refusal.
            // Operators previously had no log entry indicating "I declined to
            // switch chains because incoming has less work" → IBD silently
            // stuck. Always log so the cause is visible.
            LogPrintf(IBD, WARN,
                "[FORK-DETECT] Incoming fork has LESS work than our chain - NOT switching "
                "(local=...%s header=...%s)\n",
                localHex.substr(localHex.length() > 16 ? localHex.length() - 16 : 0).c_str(),
                headerHex.substr(headerHex.length() > 16 ? headerHex.length() - 16 : 0).c_str());
            m_fork_stall_cycles.store(0);
            return false;
        }
    } else {
        // Chainwork unavailable - proceed with fork recovery anyway.
        // Layer 2's 10+ consecutive orphan blocks is strong evidence of a stale fork.
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[FORK-DETECT] ChainWork unavailable (local="
                      << (localChainWork.IsNull() ? "null" : "set")
                      << " header=" << (headerChainWork.IsNull() ? "null" : "set")
                      << ") - proceeding based on orphan block evidence" << std::endl;
    }

    // VALIDATE-BEFORE-DISCONNECT: Use ForkManager staging approach
    ForkManager& forkMgr = ForkManager::GetInstance();

    // NETH-4 fold R5: the former "already have an active fork" / excessive-mismatch /
    // timeout / cooldown blocks are DELETED. The layer guards require !HasActiveFork(), T3
    // is the only creator, the tick's CancelIfTimedOut is the one timeout site, the P2P
    // excessive-mismatch cancel is the one mismatch site, and CreateForkCandidate itself
    // refuses an active fork, the failed point and a live cooldown.

    // Get the expected fork tip height from headers manager
    int headerTipHeight = header_height;
    if (m_node_context.headers_manager) {
        headerTipHeight = m_node_context.headers_manager->GetBestHeight();
    }

    // Get fork tip from competing tips (storage hash domain)
    uint256 forkTipHash;
    std::map<int32_t, uint256> expectedHashes;

    if (m_node_context.headers_manager) {
        // PR5.2.B: GetChainTipsTracker retired; use GetCompetingHeaderTips
        // which derives from setChainTips via headers_manager.
        auto competingTips = m_node_context.headers_manager->GetCompetingHeaderTips();

        for (const auto& tip : competingTips) {
            if (tip.height == headerTipHeight) {
                forkTipHash = tip.hash;
                if (g_verbose.load(std::memory_order_relaxed))
                    std::cout << "[FORK-DETECT] Found fork tip from competing tips: "
                              << forkTipHash.GetHex().substr(0, 16)
                              << "... at height " << tip.height << std::endl;
                break;
            }
        }

        if (!forkTipHash.IsNull()) {
            if (!m_node_context.headers_manager->BuildForkAncestryHashes(
                    forkTipHash, fork_point, expectedHashes)) {
                std::cerr << "[FORK-DETECT] Failed to build fork ancestry" << std::endl;
                // NETH-4 fold R3: all-or-nothing -- create the fork hash-less
                // (the existing fallback) rather than with a partial map.
                expectedHashes.clear();
            }
        } else {
            forkTipHash = m_node_context.headers_manager->GetRandomXHashAtHeight(headerTipHeight);
            std::cerr << "[FORK-DETECT] Warning: Using RandomX hash fallback" << std::endl;
        }
    }

    if (g_verbose.load(std::memory_order_relaxed)) {
        std::cout << "[FORK-DETECT] Creating fork staging candidate..." << std::endl;
        std::cout << "[FORK-DETECT] Fork point=" << fork_point
                  << " chain=" << chain_height
                  << " expected_tip=" << headerTipHeight
                  << " expected_hashes=" << expectedHashes.size() << std::endl;
    }

    // COORD A-1: the candidate's claimed tip chainwork is the header chainwork at
    // expectedTipHeight (the competing tip's work, else the best header work).
    uint256 claimedWork;
    if (m_node_context.headers_manager) {
        for (const auto& tip : m_node_context.headers_manager->GetCompetingHeaderTips()) {
            if (tip.hash == forkTipHash) { claimedWork = tip.chainWork; break; }
        }
        if (claimedWork.IsNull()) claimedWork = m_node_context.headers_manager->GetBestHeaderChainWork();
    }

    const ForkTransition created = forkMgr.CreateForkCandidate(
        m_node_context,
        forkTipHash,
        chain_height,
        fork_point,
        headerTipHeight,
        expectedHashes,
        claimedWork
    );
    const bool forkCreated = (created.outcome == ForkOutcome::Created);

    if (forkCreated) {
        // NETH-4 fold R5: the transition committed the ledger and the published flags.
        // NETH-4 fold R6 (F1): the duplicate caller-side ClearAboveHeight that stood here is
        // DELETED. CreateForkCandidate already performs the height-keyed in-flight clear (and the
        // completed-height release the re-fetch needs) inside its own stage hold.

        if (g_verbose.load(std::memory_order_relaxed)) {
            std::cout << "[FORK-DETECT] Fork candidate created, blocks will be staged for pre-validation" << std::endl;
            std::cout << "[FORK-DETECT] Original chain remains ACTIVE until fork is fully validated" << std::endl;
        }
    } else {
        std::cerr << "[FORK-DETECT] Failed to create fork candidate: " << created.detail << std::endl;
    }

    m_fork_stall_cycles.store(0);
    m_last_checked_chain_height = -1;  // Reset to allow fresh tracking
    return forkCreated;
}

// ============================================================================
// HEADERS SYNC PEER MANAGEMENT (Bitcoin Core style single-sync-peer)
// ============================================================================

void CIbdCoordinator::SelectHeadersSyncPeer() {
    // If we already have a sync peer, check if they're still connected
    if (m_headers_sync_peer != -1) {
        if (m_node_context.peer_manager) {
            // Use CNode::IsConnected() (authoritative) instead of CPeer::IsConnected() (deprecated)
            auto node = m_node_context.peer_manager->GetNode(m_headers_sync_peer);
            if (node && node->IsConnected()) {
                return;  // Current sync peer still valid
            }
        }
        // Sync peer disconnected, need to select a new one
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Headers sync peer " << m_headers_sync_peer << " disconnected" << std::endl;
        m_headers_sync_peer = -1;
    }

    // Select a new sync peer - prefer peers with more blocks
    if (!m_node_context.peer_manager || !m_node_context.headers_manager) {
        return;
    }

    auto peers = m_node_context.peer_manager->GetConnectedPeers();
    int best_peer = -1;
    int best_height = 0;

    for (const auto& peer : peers) {
        if (!peer) continue;
        // Skip peers that have been marked as bad (repeatedly failed to deliver headers)
        if (m_headers_bad_peers.count(peer->id) > 0) {
            continue;
        }
        // BUG FIX: Use best_known_height (dynamic) instead of GetPeerStartHeight (static)
        int peer_height = peer->best_known_height;
        if (peer_height == 0) peer_height = peer->start_height;
        if (peer_height > best_height) {
            best_height = peer_height;
            best_peer = peer->id;
        }
    }

    // v4.0.22 Patch F: pool-exhausted safety valve. If no eligible peer
    // remains because m_headers_bad_peers excludes all of them, clear the
    // bad-peer set once and retry selection. Without this, a bug or aggressive
    // marking can permanently exclude every peer, leaving no sync peer and
    // halting header progress (observed on SGP during 2026-04-25 incident).
    if (best_peer == -1 && !peers.empty() && !m_headers_bad_peers.empty()) {
        std::cout << "[IBD] Headers sync peer pool exhausted ("
                  << m_headers_bad_peers.size() << " peers marked bad, "
                  << peers.size() << " connected) -- clearing bad-peer set to allow recovery."
                  << std::endl;
        m_headers_bad_peers.clear();
        m_headers_sync_peer_consecutive_stalls = 0;

        // Retry selection now that all peers are eligible again
        for (const auto& peer : peers) {
            if (!peer) continue;
            int peer_height = peer->best_known_height;
            if (peer_height == 0) peer_height = peer->start_height;
            if (peer_height > best_height) {
                best_height = peer_height;
                best_peer = peer->id;
            }
        }
    }

    if (best_peer != -1) {
        m_headers_sync_peer = best_peer;
        m_headers_sync_peer_consecutive_stalls = 0;  // Reset stall counter for new peer
        m_headers_sync_last_height = m_node_context.headers_manager->GetBestHeight();
        m_headers_sync_last_processed = m_node_context.headers_manager->GetProcessedCount();

        // Calculate timeout: base + 1ms per missing header (Bitcoin Core style)
        // Manual peers (--connect/--addnode) get extended base timeout
        bool hdr_sync_manual = false;
        if (m_node_context.connman) {
            auto hdr_sync_node = m_node_context.connman->GetNode(best_peer);
            hdr_sync_manual = hdr_sync_node && hdr_sync_node->fManual;
        }
        int hdr_base_secs = hdr_sync_manual ? 120 : HEADERS_SYNC_TIMEOUT_BASE_SECS;
        int headers_missing = best_height - m_headers_sync_last_height;
        int timeout_ms = hdr_base_secs * 1000 +
                         headers_missing * HEADERS_SYNC_TIMEOUT_PER_HEADER_MS;
        m_headers_sync_timeout = std::chrono::steady_clock::now() +
                                 std::chrono::milliseconds(timeout_ms);

        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Selected headers sync peer " << best_peer
                      << " (height=" << best_height << ", timeout=" << (timeout_ms/1000) << "s)" << std::endl;
    }
}

bool CIbdCoordinator::CheckHeadersSyncProgress() {
    if (m_headers_sync_peer == -1) {
        return true;  // No sync peer, nothing to check
    }

    // Manual peers (--connect/--addnode) get extended base timeout (120s vs 45s)
    bool hdr_sync_manual = false;
    if (m_node_context.connman) {
        auto hdr_sync_node = m_node_context.connman->GetNode(m_headers_sync_peer);
        hdr_sync_manual = hdr_sync_node && hdr_sync_node->fManual;
    }
    int hdr_base_secs = hdr_sync_manual ? 120 : HEADERS_SYNC_TIMEOUT_BASE_SECS;

    // Skip stall check if already synced (header_height >= peer_height)
    if (m_node_context.headers_manager && m_node_context.peer_manager) {
        int header_height = m_node_context.headers_manager->GetBestHeight();
        // BUG FIX: Use best_known_height for dynamic peer height
        auto sync_peer = m_node_context.peer_manager->GetPeer(m_headers_sync_peer);
        int peer_height = sync_peer ? (sync_peer->best_known_height > 0 ? sync_peer->best_known_height : sync_peer->start_height)
                                    : m_node_context.headers_manager->GetPeerStartHeight(m_headers_sync_peer);
        if (header_height >= peer_height && peer_height > 0) {
            return true;  // Already synced with this peer
        }
    }

    auto now = std::chrono::steady_clock::now();
    int current_height = m_node_context.headers_manager ?
                         m_node_context.headers_manager->GetBestHeight() : 0;

    // Check if we've made progress (height increased = best chain advanced)
    if (current_height > m_headers_sync_last_height) {
        // Progress made, update tracking and extend timeout
        m_headers_sync_last_height = current_height;
        m_headers_sync_peer_consecutive_stalls = 0;  // progress: only consecutive stalls count

        // FIX 2: Headers received - clear in-flight flag so this peer can receive block requests
        m_headers_in_flight = false;

        // Recalculate timeout based on remaining headers
        // BUG FIX: Use best_known_height for dynamic peer height
        auto progress_peer = m_node_context.peer_manager ? m_node_context.peer_manager->GetPeer(m_headers_sync_peer) : nullptr;
        int peer_height = progress_peer ? (progress_peer->best_known_height > 0 ? progress_peer->best_known_height : progress_peer->start_height)
                                        : m_node_context.headers_manager->GetPeerStartHeight(m_headers_sync_peer);
        int headers_missing = peer_height - current_height;
        if (headers_missing > 0) {
            int timeout_ms = hdr_base_secs * 1000 +
                             headers_missing * HEADERS_SYNC_TIMEOUT_PER_HEADER_MS;
            m_headers_sync_timeout = now + std::chrono::milliseconds(timeout_ms);
        }
        return true;  // Making progress
    }

    // Fork catch-up detection: headers may be received on a competing chain
    // without nBestHeight changing (canonical chain hasn't surpassed fork yet).
    // Track processed count to detect this and extend the timeout.
    if (m_node_context.headers_manager) {
        uint64_t current_processed = m_node_context.headers_manager->GetProcessedCount();
        if (current_processed > m_headers_sync_last_processed) {
            m_headers_sync_last_processed = current_processed;
            m_headers_sync_peer_consecutive_stalls = 0;  // progress: only consecutive stalls count
            // Headers are being received and stored - extend timeout
            auto progress_peer = m_node_context.peer_manager ? m_node_context.peer_manager->GetPeer(m_headers_sync_peer) : nullptr;
            int peer_height = progress_peer ? (progress_peer->best_known_height > 0 ? progress_peer->best_known_height : progress_peer->start_height)
                                            : m_node_context.headers_manager->GetPeerStartHeight(m_headers_sync_peer);
            int headers_missing = peer_height - current_height;
            if (headers_missing > 0) {
                int timeout_ms = hdr_base_secs * 1000 +
                                 headers_missing * HEADERS_SYNC_TIMEOUT_PER_HEADER_MS;
                m_headers_sync_timeout = now + std::chrono::milliseconds(timeout_ms);
            }
            return true;  // Fork catch-up in progress
        }
    }

    // Check for timeout
    if (now > m_headers_sync_timeout) {
        if (g_verbose.load(std::memory_order_relaxed))
            std::cout << "[IBD] Headers sync peer " << m_headers_sync_peer
                      << " STALLED (no progress, timeout reached)" << std::endl;
        return false;  // Stalled
    }

    return true;  // Not stalled yet
}

// HOSTLOOP C1: the stall reasons, their words, and the per-site limit of the reset lines.
const char* SyncStallReasonName(const SyncStallReason reason) {
    switch (reason) {
        case SyncStallReason::NONE: return "none";
        case SyncStallReason::HEADER_GAP: return "header_gap";
        case SyncStallReason::BLOCK_REJECTED: return "block_rejected";
        case SyncStallReason::BLOCK_REJECTED_ON_FORK: return "block_rejected_on_fork";
        case SyncStallReason::NO_PEER: return "no_peer";
        case SyncStallReason::PEER_AT_CAPACITY: return "peer_at_capacity";
        case SyncStallReason::VALIDATION_QUEUE_FULL: return "validation_queue_full";
        case SyncStallReason::PARENT_AWAITING_VALIDATION: return "parent_awaiting_validation";
    }
    return "unknown";
}

std::string DescribeSyncStall(const SyncStallReport& r) {
    std::ostringstream o;
    switch (r.reason) {
        case SyncStallReason::HEADER_GAP:
            o << "the header chain has a hole: the header at height " << r.break_height
              << " is missing (hash " << r.missing_parent.GetHex().substr(0, 16) << ")";
            break;
        case SyncStallReason::BLOCK_REJECTED:
            o << "the block above the tip (hash " << r.block_hash.GetHex().substr(0, 16)
              << ") carries a stored failure stamp";
            break;
        case SyncStallReason::BLOCK_REJECTED_ON_FORK:
            o << "a block with a stored failure stamp (hash " << r.block_hash.GetHex().substr(0, 16)
              << ") was met on a branch that does not start at the tip";
            break;
        case SyncStallReason::NO_PEER:
            o << "no peer is available to fetch blocks from";
            break;
        case SyncStallReason::PEER_AT_CAPACITY:
            o << "the block-sync peer already holds the most requests it can";
            break;
        case SyncStallReason::VALIDATION_QUEUE_FULL:
            o << "the validation queue is full";
            break;
        case SyncStallReason::PARENT_AWAITING_VALIDATION:
            o << "a parent block is stored and waiting to be validated";
            break;
        case SyncStallReason::NONE:
            o << "no cause recorded";
            break;
    }
    o << " (chain height " << r.chain_height << ", header height " << r.header_height
      << ", stalled " << r.seconds_stalled << " s, " << r.cycles << " cycles)";
    return o.str();
}

bool CIbdCoordinator::SiteLogDue(LogSite site, SyncStallReason reason) {
    const auto now = std::chrono::steady_clock::now();
    if (m_site_logged[site] && m_site_log_reason[site] == reason &&
        std::chrono::duration_cast<std::chrono::seconds>(now - m_site_log_time[site]).count() < RESET_LOG_INTERVAL_SECONDS) {
        return false;
    }
    m_site_logged[site] = true;
    m_site_log_reason[site] = reason;
    m_site_log_time[site] = now;
    return true;
}

void CIbdCoordinator::RecordStall(SyncStallReason reason, int chain_height, int header_height, const uint256& block_hash) {
    SyncStallReport rep;
    rep.reason = reason;
    rep.chain_height = chain_height;
    rep.header_height = header_height;
    rep.block_hash = block_hash;
    rep.cycles = m_ibd_no_peer_cycles;
    if (m_has_stall_since) {
        rep.seconds_stalled = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - m_stall_since).count();
    }
    if (reason == SyncStallReason::HEADER_GAP && m_node_context.headers_manager) {
        m_node_context.headers_manager->GetChainBreak(rep.break_height, rep.missing_parent);
    }
    m_last_stall_report = rep;
}

bool CIbdCoordinator::GapRecoveryOwnsSlot(int peer_id) const {
    if (!m_gap_active || peer_id != m_gap_peer || m_gap_deferred >= GAP_DEFERRED_RELEASE) return false;
    const auto since = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - m_gap_last_fire).count();
    if (since >= GAP_OWNERSHIP_SECONDS) return false;
    // The contract's rule: the recovery owns the slot while the classification says there is a header gap. Asked last,
    // and only for the recovery peer, so the header walk runs at most once per stale-tip pass.
    return ClassifyStall().reason == SyncStallReason::HEADER_GAP;
}

bool CIbdCoordinator::DropRefusedHeaders(const uint256& hash) {
    if (!m_node_context.blockchain_db || hash == m_last_failed_looked_into) return false;
    m_last_failed_looked_into = hash;
    if (!RememberStoredShapeRefusal(m_node_context, *m_node_context.blockchain_db, hash)) return false;
    std::cout << "[IBD] The best headers stood on a block this node refuses (" << hash.GetHex().substr(0, 16)
              << "... or one under it); they are dropped and the next best chain is followed" << std::endl;
    m_last_hang_cause = HangCause::NONE;
    return true;
}

void CIbdCoordinator::EndGapRecovery() {
    m_gap_active = false;
    m_gap_peer = -1;
    m_gap_deferred = 0;
    m_gap_fallback_done = false;
    m_gap_missing_parent = uint256();
    if (m_node_context.headers_manager) m_node_context.headers_manager->ResetGapRecoveryReplies();
}

CIbdCoordinator::GapSend CIbdCoordinator::SendGapRecovery(int peer, int chain_height, int header_height) {
    CHeadersManager& hm = *m_node_context.headers_manager;
    const CBlockIndex* tip = m_chainstate.GetTip();
    if (!tip) return GapSend::FAILED;
    const uint256 tip_hash = tip->GetBlockHash();

    // HOSTLOOP C4: the classification is the one answer to "is there a header gap, and which hole": the fallback below
    // needs HEADER_GAP still classified AND the break record unchanged (the same missing parent).
    const SyncStallReport cls = ClassifyStall();
    const bool gap_classified = (cls.reason == SyncStallReason::HEADER_GAP);
    const int break_height = cls.break_height;
    const uint256 missing = cls.missing_parent;
    if (!m_gap_active || !gap_classified || missing != m_gap_missing_parent) {
        // A new episode, or the hole moved: the count starts over, so the fallback below never fires on a moved break.
        EndGapRecovery();
        m_gap_active = true;
        m_gap_missing_parent = missing;
    } else if (!m_gap_fallback_done && hm.GapRecoveryConnectedReplies() >= GAP_FALLBACK_REPLIES) {
        // Three recovery sends were answered by connecting replies and the same hole is still there: the reply path
        // stores nothing for headers it judges shared history. Drop what is stored above the chain tip so the refill
        // rebuilds it from the peer's chain (bounded by the per-peer header rate limit).
        // HOSTLOOP-LOG
        std::cout << "[IBD] header gap not filled after " << GAP_FALLBACK_REPLIES << " answered requests: clearing stored headers above height "
                  << chain_height << " (removing heights " << (chain_height + 1) << "-" << header_height << "), missing parent "
                  << missing.GetHex().substr(0, 16) << std::endl;
        hm.ClearAboveHeight(chain_height, tip_hash);
        m_gap_fallback_done = true;
        hm.ResetGapRecoveryReplies();
    }

    m_gap_last_fire = std::chrono::steady_clock::now();
    m_gap_peer = peer;
    switch (hm.RecoverHeaderGap(peer, tip_hash)) {
    case CHeadersManager::GapRecoveryResult::SENT:
        m_gap_deferred = 0;
        return GapSend::SENT;
    case CHeadersManager::GapRecoveryResult::DEFERRED:
        ++m_gap_deferred;
        // HOSTLOOP C1: at most once per 60 s (the firings themselves are 30 s apart).
        if (SiteLogDue(SITE_RECOVERY_DEFERRED, SyncStallReason::HEADER_GAP)) {
            // HOSTLOOP-LOG
            std::cout << "[IBD] header gap recovery deferred: request outstanding, peer=" << peer
                      << " refused firings=" << m_gap_deferred << " break height=" << break_height << std::endl;
        }
        return GapSend::DEFERRED;
    default:
        return GapSend::FAILED;
    }
}

void CIbdCoordinator::SwitchHeadersSyncPeer(bool penalize, const char* cause) {
    int old_peer = m_headers_sync_peer;

    // BAD PEER TRACKING: Track consecutive stalls for this peer.
    // v4.0.22 Patch F: only penalize on TIMEOUT-confirmed stalls, NOT on
    // coherence-recovery rotations. The active recovery in FetchBlocks may
    // call SwitchHeadersSyncPeer when chain coherence breaks (peer might
    // be on a different fork, not stalled). Penalizing those rotations
    // exhausts the peer pool quickly, leaving no peers to sync from --
    // observed on SGP during 2026-04-25 incident: chain coherence break
    // at 44469 (checkpoint) caused recovery to switch peers every 30s,
    // marking ~all peers bad within minutes -> sync stopped entirely.
    // Real timeout-stall calls (CheckHeadersSyncProgress -> false) still
    // pass penalize=true and increment the stall counter.
    if (penalize && old_peer != -1) {
        m_headers_sync_peer_consecutive_stalls++;
        if (m_headers_sync_peer_consecutive_stalls >= MAX_HEADERS_CONSECUTIVE_STALLS) {
            if (g_verbose.load(std::memory_order_relaxed))
                std::cout << "[IBD] Headers sync peer " << old_peer
                          << " repeatedly failed to deliver headers (" << m_headers_sync_peer_consecutive_stalls
                          << " stalls), marking as bad peer" << std::endl;
            m_headers_bad_peers.insert(old_peer);
            m_headers_sync_peer_consecutive_stalls = 0;
        }
    }

    // Keep the strike count when the same peer is picked again. SelectHeadersSyncPeer
    // zeroes the count for a new peer, which would wipe the strike just added above
    // and leave the bad-peer threshold unreachable. A different peer starts at 0.
    const int stalls_before_reselect = m_headers_sync_peer_consecutive_stalls;

    m_headers_sync_peer = -1;  // Force reselection

    SelectHeadersSyncPeer();

    if (old_peer != -1 && m_headers_sync_peer == old_peer) {
        m_headers_sync_peer_consecutive_stalls = stalls_before_reselect;
    }

    if (m_headers_sync_peer != -1) {
        // the cause the caller names (a headers stall, invalid headers, a coherence rotation) is printed as is; the
        // stall report belongs to the block-fetch pass and is only used when no cause was given.
        const std::string stalledText = cause != nullptr ? std::string() : " stalled=" + std::to_string(m_last_stall_report.seconds_stalled) + "s";
        const std::string reasonText = cause != nullptr ? std::string(cause) : std::string(SyncStallReasonName(m_last_stall_report.reason));
        // HOSTLOOP C1: both lines print on a default run, at most once per 60 s while the reason is unchanged.
        if (SiteLogDue(SITE_PEER_SWITCH, m_last_stall_report.reason)) {
            if (m_headers_sync_peer != old_peer) {
                // HOSTLOOP-LOG
                std::cout << "[IBD] Switched headers sync peer: " << old_peer
                          << " -> " << m_headers_sync_peer << " reason=" << reasonText
                          << " chain=" << m_chainstate.GetHeight() << stalledText
                          << std::endl;
            } else {
                // HOSTLOOP-LOG
                std::cout << "[IBD] Retrying headers sync with same peer " << m_headers_sync_peer
                          << " reason=" << reasonText
                          << " chain=" << m_chainstate.GetHeight() << stalledText
                          << std::endl;
            }
        }

        // BUG #195 FIX: Clear pending sync state when switching peers after a stall.
        // This ensures the new request uses our validated tip (hashBestHeader) instead of
        // a stale m_last_request_hash that the new peer may not recognize.
        m_node_context.headers_manager->ClearPendingSync("peer switch");

        // v4.0.22 Patch G: also reset the dedup tracker (m_headers_requested_height).
        // ClearPendingSync only resets the locator hashes, not the dedup tracker.
        // Without this, the new peer's first SyncHeadersFromPeer call can be
        // silently swallowed if peer_height <= the previously-requested height.
        m_node_context.headers_manager->SetRequestedHeight(0);

        // SSOT: Request headers via single entry point
        // BUG FIX: Use best_known_height for dynamic peer height
        // v4.0.22 Patch G: pass force=true so the post-switch request is
        // guaranteed to send GETHEADERS (paranoid given the dedup history).
        auto new_peer = m_node_context.peer_manager ? m_node_context.peer_manager->GetPeer(m_headers_sync_peer) : nullptr;
        int peer_height = new_peer ? (new_peer->best_known_height > 0 ? new_peer->best_known_height : new_peer->start_height)
                                   : m_node_context.headers_manager->GetPeerStartHeight(m_headers_sync_peer);
        if (m_node_context.headers_manager->SyncHeadersFromPeer(m_headers_sync_peer, peer_height, /*force=*/true)) {
            m_headers_in_flight = true;
        }
    }
}



// HOSTLOOP C4: the report's token, the classification and the stall governor (contract sec 2.4).
// (The ERROR lines call the logger with LogLevel::LVL_ERROR: the Windows headers define ERROR as 0, which breaks LogPrintIBD(ERROR, ...).)
const char* SyncStallReasonToken(const SyncStallReason reason) {
    switch (reason) {
        case SyncStallReason::NONE: return "NONE";
        case SyncStallReason::HEADER_GAP: return "HEADER_GAP";
        case SyncStallReason::BLOCK_REJECTED: return "BLOCK_REJECTED";
        case SyncStallReason::BLOCK_REJECTED_ON_FORK: return "BLOCK_REJECTED_ON_FORK";
        case SyncStallReason::NO_PEER: return "NO_PEER";
        case SyncStallReason::PEER_AT_CAPACITY: return "PEER_AT_CAPACITY";
        case SyncStallReason::VALIDATION_QUEUE_FULL: return "VALIDATION_QUEUE_FULL";
        case SyncStallReason::PARENT_AWAITING_VALIDATION: return "PARENT_AWAITING_VALIDATION";
    }
    return "UNKNOWN";
}

// max(600 s, 3 x the block time): the DilV and DIL block times (45 s, 240 s) both give the 600 s floor today.
long long CIbdCoordinator::GovernorIntervalSecs() const {
    const long long block_time = Dilithion::g_chainParams ? static_cast<long long>(Dilithion::g_chainParams->blockTime) : 0;
    return std::max(GOVERNOR_MIN_SECS, GOVERNOR_BLOCKTIME_MULT * block_time);
}

// Why the block above the tip is not arriving, from the live state (no time in it, nothing written but the header
// manager's own break record). The first missing height is chain height + 1. A hole in the best-header chain is
// HEADER_GAP with its break record; a stamped block there is BLOCK_REJECTED (its parent is the tip) or
// BLOCK_REJECTED_ON_FORK; otherwise no peer connected is NO_PEER and the last hang cause names the rest. With no header
// above the tip there is nothing to fetch and the answer is NONE.
SyncStallReport CIbdCoordinator::ClassifyStall() const {
    SyncStallReport rep;
    if (!m_node_context.headers_manager) return rep;
    CHeadersManager& hm = *m_node_context.headers_manager;
    rep.chain_height = m_chainstate.GetHeight();
    rep.header_height = hm.GetBestHeight();
    rep.cycles = m_ibd_no_peer_cycles;
    if (rep.header_height <= rep.chain_height) return rep;

    const uint256 hash = hm.GetRandomXHashAtHeight(rep.chain_height + 1);
    if (hash.IsNull()) {
        rep.reason = SyncStallReason::HEADER_GAP;
        hm.GetChainBreak(rep.break_height, rep.missing_parent);
        return rep;
    }
    CBlockIndex* pindex = m_chainstate.GetBlockIndex(hash);
    if (pindex && pindex->IsInvalid()) {
        const bool on_tip = (pindex->pprev != nullptr && pindex->pprev == m_chainstate.GetTip());
        rep.reason = on_tip ? SyncStallReason::BLOCK_REJECTED : SyncStallReason::BLOCK_REJECTED_ON_FORK;
        rep.block_hash = hash;
        return rep;
    }
    if (!m_node_context.peer_manager || m_node_context.peer_manager->GetConnectionCount() == 0) {
        rep.reason = SyncStallReason::NO_PEER;
        return rep;
    }
    switch (m_last_hang_cause) {
        case HangCause::VALIDATION_QUEUE_FULL: rep.reason = SyncStallReason::VALIDATION_QUEUE_FULL; break;
        case HangCause::NO_PEERS_AVAILABLE: rep.reason = SyncStallReason::NO_PEER; break;
        case HangCause::PEERS_AT_CAPACITY: rep.reason = SyncStallReason::PEER_AT_CAPACITY; break;
        case HangCause::WAITING_ON_PARENT_VALIDATION: rep.reason = SyncStallReason::PARENT_AWAITING_VALIDATION; break;
        case HangCause::HEADER_GAP:
        case HangCause::BLOCK_REJECTED:
        case HangCause::BLOCK_REJECTED_ON_FORK:
        case HangCause::NONE: break;   // a header or stamp cause the live walk above no longer finds is stale
    }
    return rep;
}

// The stall governor, once per Tick after P5, on the download clock (frozen in tests; the only clock read here).
//   Fires when the tip hash has not changed for the interval (m_last_tip_change, P5's stamp) AND the best header is above
//   the tip on two evaluations at least GOVERNOR_EVAL_GAP_SECS apart (the first evaluation of an unbroken run of
//   headers-ahead evaluations starts the run). elapsed >= interval, never before.
//   Action: one ERROR line with the classification, at most once per interval while the tip is unchanged; one INFO
//   line when the tip moves; the report published for getblockchaininfo. Nothing here disconnects, rotates, bans or
//   scores a peer: both faults it names are local state.
//   Also: the header-gap recovery's fallback fired and HEADER_GAP still holds two intervals later: one CRITICAL line.
void CIbdCoordinator::EvaluateStallGovernor() {
    const auto& dclock = m_node_context.download_clock;
    if (!dclock || !m_has_tip_stamp || !m_node_context.headers_manager) return;
    const auto now = dclock->Now();
    const long long interval = GovernorIntervalSecs();
    const int chain_height = m_chainstate.GetHeight();
    const int header_height = m_node_context.headers_manager->GetBestHeight();

    // The tip moved (or this is the first evaluation): the state belongs to the new tip; the report clears.
    if (!m_gov_tip_known || m_gov_tip != m_last_tip_hash) {
        const bool was_reported = m_gov_logged;
        m_gov_tip_known = true;
        m_gov_tip = m_last_tip_hash;
        m_gov_run_active = false;
        m_gov_logged = false;
        m_gov_has_fallback_stamp = false;
        m_gov_critical_logged = false;
        GlobalSyncStallStore().Publish(SyncStallSnapshot{});
        if (was_reported) {
            // HOSTLOOP-LOG
            LogPrintIBD(INFO, "sync resumed: the tip moved, chain height %d, header height %d", chain_height, header_height);
        }
    }

    // The gap recovery's fallback has fired: if HEADER_GAP still holds two intervals after the governor first saw it, say so
    // once. A gap that is no longer classified resets the count (and allows a later episode to be reported).
    if (m_gap_fallback_done) {
        const SyncStallReport gap = ClassifyStall();
        if (gap.reason == SyncStallReason::HEADER_GAP) {
            if (!m_gov_has_fallback_stamp) {
                m_gov_has_fallback_stamp = true;
                m_gov_fallback_stamp = now;
            } else if (!m_gov_critical_logged && now - m_gov_fallback_stamp >= std::chrono::seconds(2 * interval)) {
                m_gov_critical_logged = true;
                const long long since = std::chrono::duration_cast<std::chrono::seconds>(now - m_gov_fallback_stamp).count();
                // HOSTLOOP-LOG
                CLogger::GetInstance().LogPrintFormat(LogCategory::IBD, LogLevel::LVL_ERROR, "CRITICAL: header gap not healing: the fallback fired %lld s ago and the header at height %d is still missing (hash %s)",
                            since, gap.break_height, gap.missing_parent.GetHex().substr(0, 16).c_str());
            }
        } else {
            m_gov_has_fallback_stamp = false;
            m_gov_critical_logged = false;
        }
    } else {
        m_gov_has_fallback_stamp = false;
        m_gov_critical_logged = false;
    }

    if (header_height <= chain_height) {
        m_gov_run_active = false;
        GlobalSyncStallStore().Publish(SyncStallSnapshot{});
        return;
    }
    if (!m_gov_run_active) {
        m_gov_run_active = true;
        m_gov_run_start = now;
    }
    const long long elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_last_tip_change).count();
    const bool due = elapsed >= interval && now - m_gov_run_start >= std::chrono::seconds(GOVERNOR_EVAL_GAP_SECS);
    if (!due) {
        GlobalSyncStallStore().Publish(SyncStallSnapshot{});
        return;
    }

    SyncStallReport rep = ClassifyStall();
    rep.seconds_stalled = elapsed;
    const char* hint = (rep.reason == SyncStallReason::BLOCK_REJECTED)
        ? "; a restart re-judges this block once under the current rules" : "";
    SyncStallSnapshot snap;
    snap.stalled = true;
    snap.since_height = chain_height;
    snap.seconds = elapsed;
    snap.reason = SyncStallReasonToken(rep.reason);
    snap.detail = DescribeSyncStall(rep) + hint;
    GlobalSyncStallStore().Publish(snap);

    if (!m_gov_logged || now - m_gov_last_log >= std::chrono::seconds(interval)) {
        m_gov_logged = true;
        m_gov_last_log = now;
        // HOSTLOOP-LOG
        CLogger::GetInstance().LogPrintFormat(LogCategory::IBD, LogLevel::LVL_ERROR, "sync stalled: no block connected for %lld s (interval %lld s) at chain height %d, header height %d, reason %s: %s",
                    elapsed, interval, chain_height, header_height, SyncStallReasonName(rep.reason), snap.detail.c_str());
    }
}
