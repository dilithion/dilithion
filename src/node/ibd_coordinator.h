// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_IBD_COORDINATOR_H
#define DILITHION_NODE_IBD_COORDINATOR_H

#include <optional>
#include <utility>
#include <uint256.h>
#include <consensus/params.h>  // Consensus::MAX_REORG_DEPTH (auto-reorg bound tracks the consensus cap)
#include <atomic>
#include <chrono>
#include <functional>  // 2026-09-02 R2-1: injectable backing-block verifier
#include <map>
#include <net/peer_download_clock.h>
#include <optional>
#include <memory>
#include <set>
#include <vector>
#include <string>

// Forward declarations
class CChainState;
class NodeContext;
class CBlockIndex;
class CBlockchainDB;
class ForkCandidate;
struct ForkBlock;

/**
 * @brief IBD State Machine
 *
 * Phase 5.1: State machine for tracking IBD phases
 */
enum class IBDState {
    IDLE,              // No IBD needed (chain is synced)
    WAITING_FOR_PEERS, // Waiting for peers to connect
    HEADERS_SYNC,      // Syncing headers from peers
    BLOCKS_DOWNLOAD,   // Downloading blocks
    COMPLETE           // IBD complete
};

/**
 * @brief Fork recovery reason codes (A2: structured observability)
 *
 * Used for structured logging and metrics when fork recovery is triggered.
 */
enum class ForkRecoveryReason {
    LAYER1_TIP_MISMATCH,    // Layer 1: Our tip hash doesn't match header chain
    LAYER2_ORPHAN_STREAK,   // Layer 2: Consecutive orphan blocks exceeded threshold
    LAYER3_STALL_TIMEOUT,   // Layer 3: Chain stalled with IBD activity
};

inline const char* ForkRecoveryReasonToString(ForkRecoveryReason reason) {
    switch (reason) {
        case ForkRecoveryReason::LAYER1_TIP_MISMATCH: return "LAYER1_TIP_MISMATCH";
        case ForkRecoveryReason::LAYER2_ORPHAN_STREAK: return "LAYER2_ORPHAN_STREAK";
        case ForkRecoveryReason::LAYER3_STALL_TIMEOUT: return "LAYER3_STALL_TIMEOUT";
        default: return "UNKNOWN";
    }
}

/**
 * @brief Encapsulates the Initial Block Download coordination logic.
 *
 * Phase 5.1: Encapsulates IBD logic from main loop
 * 
 * Dilithion originally embedded all block download orchestration inside
 * the main node loop.  This class collects the state (backoff counters,
 * header deltas) and exposes a single Tick() entry point, mirroring the
 * structure used by Bitcoin Core's net_processing loop.
 */
// Why block download is not progressing, as one name per cause. Carried by SyncStallReport and printed by
// DescribeSyncStall() in plain words with the numbers.
enum class SyncStallReason {
    NONE,
    HEADER_GAP,                  // the best-header chain has a hole below the heights to fetch
    BLOCK_REJECTED,              // the block just above the tip carries a stored failure stamp
    BLOCK_REJECTED_ON_FORK,      // a stamped block was met, but its parent is not the active tip
    NO_PEER,
    PEER_AT_CAPACITY,
    VALIDATION_QUEUE_FULL,
    PARENT_AWAITING_VALIDATION
};

// The facts behind one stall classification. Heights are -1 and hashes null when not applicable.
struct SyncStallReport {
    SyncStallReason reason{SyncStallReason::NONE};
    int chain_height{-1};
    int header_height{-1};
    int break_height{-1};        // HEADER_GAP: the height whose header is missing
    uint256 missing_parent;      // HEADER_GAP: the hash that is not in the header map
    uint256 block_hash;          // BLOCK_REJECTED*: the stamped block
    int64_t seconds_stalled{0};
    int cycles{0};
};

const char* SyncStallReasonName(const SyncStallReason reason);
const char* SyncStallReasonToken(const SyncStallReason reason);   // the upper-case name the RPC reports
std::string DescribeSyncStall(const SyncStallReport& report);

class CIbdCoordinator {
    friend struct HostLoopTestAccess;            // TEST-ONLY (hostloop tests): stall report, log time points
    // TEST-ONLY (F-2 fold): lets reorg_belt_rebuild_flag_tests drive the private
    // AttemptForkRecovery deep-fork belt end-to-end and assert the CONSUMED
    // rebuild flag is set. No production code names this struct.
    friend struct IbdReorgBeltTestAccess;
    friend struct PollGapTestAccess;             // TEST-ONLY (pollgap tests): block-peer selection state

    // TEST-ONLY (CON-20): lets fork_staging_legacy_path_tests drive the
    // private PrevalidateStagedForkBlock cancel-on-failure path end-to-end.
    // No production code names this struct.
    friend struct IbdForkPrevalidateTestAccess;
    friend struct IbdStrikeTestAccess;           // D5: drives the strike block of RetryTimeoutsAndStalls
    friend struct IbdInFlightTimeoutTestAccess;  // D5: reads m_timed_out_peer (A-06: untouched)

    // TEST-ONLY (fold R7): drives the private RefeedDbResidentForkBlock. No production code names it.
    friend struct IbdRefeedTestAccess;

    // TEST-ONLY (fold R7d): drives the private CheckActiveForkTimeout. No production code names it.
    friend struct IbdForkTimeoutTestAccess;

    // TEST-ONLY (fetch base): drives the private FetchBlocks and reads m_last_fetch_base. No production code names it.
    friend struct IbdFetchBaseTestAccess;

public:
    /**
     * @brief Constructor using NodeContext (Phase 5.1)
     * 
     * Uses NodeContext to access all required components, following
     * the pattern established in Phase 1.2.
     */
    CIbdCoordinator(CChainState& chainstate, NodeContext& node_context);

    /**
     * @brief Executes one maintenance pass of block download coordination.
     *
     * Call this from the main event loop once per second.  It handles:
     *  - State machine transitions
     *  - Exponential backoff when no peers are available.
     *  - Queueing headers-ahead blocks for download.
     *  - Dispatching GETDATA requests up to the in-flight limit.
     *  - Retrying timed-out blocks and disconnecting stalling peers.
     */
    void Tick();

    /**
     * @brief In-flight block timeout (port of Bitcoin Core v28 net_processing.cpp
     *        SendMessages 6252-6262): disconnect a peer whose OLDEST in-flight
     *        download (CBlockTracker height entry or live compact-block mark) has
     *        been outstanding longer than T = base * (1 + 0.5 * nOther), where
     *        nOther = (peers with >= 1 in-flight entry) - 1. Strict '>' (Core :6259).
     *
     * The per-peer clock is Core's m_downloading_since: ONE clock per peer over both
     * in-flight structures (NodeContext::download_clock, CPeerDownloadClock). A cut is
     * re-confirmed against a fresh snapshot immediately before DisconnectNode (TOCTOU),
     * and ids with no live connection are not counted (C-3).
     * There is NO pre-check sweep (route C). A stale-request or requeue withdrawal turns the entry into
     * an owed ROW that keeps its sequence and its ORIGINAL anchor and is still judged, so the sweep can no
     * longer protect a peer and a late Tick cannot cut one the sweep would have relieved: the pass reads
     * a single clock Snapshot (front seq, anchor, last credit, live count) and re-confirms on a fresh one.
     * The clock never re-anchors a survivor: a peer is judged from its oldest owed request's own time.
     * Disconnect only: no Misbehaving, no ban, no scoring (Core :6261).
     * Runs FIRST in Tick(), in every sync state. Takes no lock across the
     * DisconnectNode call. Takes NO time (fold R5): it samples the clock's own Now(); tests move the frozen clock.
     *
     * @return the peers disconnected on this pass
     */
    /// The enforcement gate (IMPL_R6_PLAN 3.0). P1-P2 ship it OFF: a due peer is logged and nobody is cut.
    /// The flip is the one-line change of this constant, in the last commit of the evidence phase.
    static constexpr bool kD5EnforceCut = false;
    static constexpr bool ResolveEnforceCut(bool constant, std::optional<bool> override_value) {
        return override_value ? *override_value : constant;
    }
    bool EnforceCut() const {
        if (PeerDownloadClockTestMode::IsEnabled()) return ResolveEnforceCut(kD5EnforceCut, m_enforce_cut_override);
        return kD5EnforceCut;
    }
    void SetEnforceCutForTest(std::optional<bool> v) {
        if (!PeerDownloadClockTestMode::Allow("CIbdCoordinator::SetEnforceCutForTest")) return;
        m_enforce_cut_override = v;
    }
    /// Test builds only: has the gate-off "due" line been written for `peer` (the rate-limit table is populated).
    bool DueLoggedForTest(int peer) const {
        if (!PeerDownloadClockTestMode::IsEnabled()) return false;
        return m_due_logged.count(peer) != 0;
    }
    /// Test builds only: the instant of the last gate-off "due" line for `peer` (epoch if none).
    std::chrono::steady_clock::time_point DueLoggedAtForTest(int peer) const {
        if (!PeerDownloadClockTestMode::IsEnabled()) return {};
        auto it = m_due_logged.find(peer);
        return it == m_due_logged.end() ? std::chrono::steady_clock::time_point{} : it->second;
    }
    /// Test builds only: the strike count of the current blocks sync peer (-1 outside test mode).
    int ConsecutiveTimeoutsForTest() const { return PeerDownloadClockTestMode::IsEnabled() ? m_blocks_sync_peer_consecutive_timeouts : -1; }
    /// Test builds only: runs inside the timeout pass right after each Snapshot is taken (1 = the decision
    /// snapshot, 2.. = the re-confirm snapshots). No lock is held at the call.
    void SetPassSnapshotHookForTest(std::function<void()> h) {
        if (!PeerDownloadClockTestMode::Allow("CIbdCoordinator::SetPassSnapshotHookForTest")) return;
        m_pass_snapshot_hook = std::move(h);
    }
    /// Test builds only: runs immediately before every getdata message is pushed to the sync peer.
    void SetSendObserverForTest(std::function<void()> h) {
        if (!PeerDownloadClockTestMode::Allow("CIbdCoordinator::SetSendObserverForTest")) return;
        m_send_observer = std::move(h);
    }
    std::vector<int> CheckInFlightTimeouts();

    /// NOTE (fold R3): this MUTATES. It runs the synced pre-check sweep (RemoveStale), which
    /// withdraws tracker entries and re-anchors clocks, exactly as CheckInFlightTimeouts does.
    /// The same decision (including the TOCTOU re-confirm) WITHOUT the disconnect: the
    /// peers CheckInFlightTimeouts would cut at the clock's Now(). For rigs with no connection manager.
    std::vector<int> OverdueInFlightPeers();

    /// D5a: base = max(chain blockTime, CBlockTracker::TIMEOUT_SECONDS) seconds.
    /// Core uses nPowTargetSpacing (600 s) alone; with Dilithion's 3-240 s spacings
    /// that would cut honest peers on DilV/regtest, so the base is floored.
    static std::chrono::seconds InFlightTimeoutBase();

    /// T for a given nOther: base * (1 + 0.5 * nOther), exact in milliseconds.
    static std::chrono::milliseconds InFlightTimeout(size_t n_other);

    /**
     * @brief Get current IBD state
     */
    IBDState GetState() const { return m_state; }

    /**
     * @brief Get human-readable state name
     */
    std::string GetStateName() const;

    /**
     * @brief Check if IBD is active (not IDLE or COMPLETE)
     */
    bool IsActive() const {
        return m_state != IBDState::IDLE && m_state != IBDState::COMPLETE;
    }

    /**
     * @brief Check if node is synced with the network (not in IBD)
     *
     * Thread-safe. Returns true when the node's chain is within
     * SYNC_TOLERANCE_BLOCKS of the best known header height.
     *
     * Uses hysteresis to prevent state flapping:
     * - Becomes synced when within SYNC_TOLERANCE_BLOCKS of headers
     * - Becomes un-synced when more than UNSYNC_THRESHOLD_BLOCKS behind
     *
     * This method is designed to be called from any thread, including
     * header validation workers. The atomic m_synced flag ensures
     * thread-safe reads without locking.
     */
    bool IsSynced() const;

    /**
     * @brief Check if node is in Initial Block Download
     *
     * Inverse of IsSynced(). Returns true when the node is still
     * catching up to the network and should not mine or relay transactions.
     */
    bool IsInitialBlockDownload() const;

    /** @brief Get current headers sync peer ID (-1 if none) */
    int GetHeadersSyncPeer() const { return m_headers_sync_peer; }

    /**
     * @brief Called when an orphan block is received (Layer 2 fork detection)
     *
     * Consecutive orphan blocks during IBD suggest we may be on a fork.
     * After ORPHAN_FORK_THRESHOLD consecutive orphans, triggers fork detection.
     */
    void OnOrphanBlockReceived() {
        m_consecutive_orphan_blocks.fetch_add(1);
    }

    /**
     * @brief Called when a block successfully connects to the chain
     *
     * Resets the orphan counter since the chain is progressing normally.
     * Also updates block-flow timestamp for Layer 3 flow-aware gating (B3).
     */
    void OnBlockConnected() {
        m_consecutive_orphan_blocks.store(0);
        m_last_block_connected_ticks.store(
            std::chrono::steady_clock::now().time_since_epoch().count());
    }

private:
    /// CheckInFlightTimeouts / OverdueInFlightPeers: one body, so they cannot drift.
    std::vector<int> RunInFlightTimeoutPass(bool disconnect);
    void UpdateState();

    // POLLGAP P5 (a stale-tip backstop; upstream TipMayBeStale). Main loop only, so no lock and no atomic.
    //   StampTipForStaleCheck:        called once per Tick; restamps m_last_tip_change when the tip hash changes.
    //   MaybeRequestStaleTipHeaders:  when no block has connected for 3 x blockTime and `idle`, asks ONE connected
    //                                 handshaken peer for headers through the per-peer limiter, rotating.
    //   NothingUsefullyInFlight:      the IBD-branch reading of `idle` (see the definition).
    void StampTipForStaleCheck();
    void MaybeRequestStaleTipHeaders(bool idle);
    bool NothingUsefullyInFlight(int blocks_behind) const;
    bool InTimeoutCooldown(int peer_id) const;
    void ResetBackoffOnNewHeaders(int header_height);
    bool ShouldAttemptDownload() const;
    double GetDownloadRateMultiplier() const;  // IBD HANG FIX #1: Gradual backpressure (0.0-1.0)
    void HandleNoPeers(std::chrono::steady_clock::time_point now);
    void CheckActiveForkTimeout();  // NETH-4 fold R7d: runs once per Tick, ahead of every early return
    void DownloadBlocks(int header_height, int chain_height, std::chrono::steady_clock::time_point now);
    bool FetchBlocks();
    /// The block fetch's base: the last common ancestor of the active tip and the best header chain, found by
    /// height over the two chains' hashes (Bitcoin Core: LastCommonAncestor in FindNextBlocksToDownload). Equals
    /// chain_height when the tip is on the best header chain (the common case, one lookup). When the tip is a
    /// losing sibling it is the highest height at or below the tip, within MAX_REORG_DEPTH, where the two agree.
    /// Returns chain_height when no common height lies inside that bound.
    int FetchBaseHeight(int chain_height, int header_height);
    /// The hash FetchBlocks requests at `height`: the active fork candidate's expected hash when there is a
    /// candidate with a non-null hash there, else the best header chain's hash (null when there is no header at
    /// that height). *from_fork is set to true when the candidate supplied it. The request loop, the by-hash walk
    /// and the stale-entry clear all use it, so the clear keeps exactly the in-flight entries the loop would ask for.
    ///
    /// Holds when: a candidate is created only on the Tick thread (AttemptForkRecovery, reached from DownloadBlocks
    /// ahead of FetchBlocks in the same tick), so none appears between the clear and the loop in one call. A cancel
    /// from another thread (block processing) clears the candidate's own in-flight entries in the same stage hold
    /// (CancelFork's hash-keyed clear); the next call classifies against whatever is then active.
    /// Locks: the fork stage mutex (inside GetActiveFork / GetExpectedHashAtHeight, recursive, outermost in the
    /// fork lock order), then the headers manager's, one after the other and never nested. No caller holds the
    /// block tracker's mutex.
    uint256 FetchHashAtHeight(int height, bool* from_fork = nullptr);
    void RetryTimeoutsAndStalls();

    // CON-20 fix: FetchBlocks()'s DB-resident-fork-block re-feed path (a fork
    // block already in our DB, re-staged during orphan re-scan) previously
    // called PreValidateBlock and ignored the return value — the staged
    // block stayed INVALID (the chain-switch gate stays closed either way)
    // but the fork candidate + its in-flight fetch state were never
    // released, leaving a zombie staged fork. Extracted to a named method,
    // mirroring the other two PreValidateBlock callers
    // (block_processing.cpp:502-509, chain_selector_impl.cpp:144-153): on
    // failure, cancel the fork and clear in-flight state. No header
    // invalidation / peer ban here, same as chain_selector_impl.cpp — this
    // block came from our own DB, not a live peer send. Also independently
    // test-drivable via a friend accessor, the same seam
    // IbdReorgBeltTestAccess uses for AttemptForkRecovery.
    // Returns false on a pre-validation failure (whether or not THIS call
    // cancelled the fork: a stale cancel runs no bookkeeping), true on success.
    // NETH-4 fold R3: takes the stage lock itself and works on the staged block
    // at `height` of `fork` (no pointer/reference to a ForkBlock crosses the API).
    bool PrevalidateStagedForkBlock(const std::shared_ptr<ForkCandidate>& fork, int32_t height,
                                    CBlockchainDB& db,
                                    std::optional<std::pair<uint256, bool>> ownWorkForHash = std::nullopt);

    // Fold R7: the DB-resident fork-block re-feed (gate -> stage -> pre-validate). Test-drivable via the
    // IbdRefeedTestAccess friend.
    void RefeedDbResidentForkBlock(const uint256& hash, int h);

    // Fork detection and recovery
    int FindForkPoint(int chain_height);

    /**
     * @brief Attempt fork recovery: find fork point, validate chainwork, create ForkCandidate
     *
     * Unified recovery pipeline for all layers (A2/B1).
     * Returns true if a fork candidate was created or is already active.
     */
    bool AttemptForkRecovery(int chain_height, int header_height,
                             ForkRecoveryReason reason = ForkRecoveryReason::LAYER3_STALL_TIMEOUT);

    // Headers sync peer management (Bitcoin Core style)
    void SelectHeadersSyncPeer();           // Pick a sync peer if none selected
    bool CheckHeadersSyncProgress();        // Check if sync peer is making progress
    // v4.0.22 Patch F: penalize=true (default, used by stall-timeout path)
    // increments consecutive-stalls counter; penalize=false (used by
    // coherence-recovery path) skips the counter so peer rotation due to
    // chain coherence breaks doesn't exhaust the bad-peer pool.
    void SwitchHeadersSyncPeer(bool penalize = true, const char* cause = nullptr);

    // IBD HANG FIX #6: Hang cause tracking
    enum class HangCause {
        NONE,
        VALIDATION_QUEUE_FULL,
        NO_PEERS_AVAILABLE,
        PEERS_AT_CAPACITY,
        WAITING_ON_PARENT_VALIDATION,  // Parent block in DB but not yet connected
        HEADER_GAP,                    // best-header chain has a hole (see m_last_stall_report)
        BLOCK_REJECTED,                // the block above the tip is stamped failed
        BLOCK_REJECTED_ON_FORK         // a stamped block whose parent is not the active tip
    };
    HangCause GetLastHangCause() const { return m_last_hang_cause; }
    const SyncStallReport& GetLastStallReport() const { return m_last_stall_report; }

    CChainState& m_chainstate;
    NodeContext& m_node_context;

    // State machine
    IBDState m_state{IBDState::IDLE};

    // Sync state tracking (thread-safe)
    // Uses hysteresis to prevent flapping between synced/not-synced states
    std::atomic<bool> m_synced{false};
    static constexpr int SYNC_TOLERANCE_BLOCKS = 2;   // Become synced when within N blocks
    static constexpr int UNSYNC_THRESHOLD_BLOCKS = 10; // Become un-synced when N+ blocks behind

    // Headers sync peer tracking (Bitcoin Core style single-sync-peer)
    int m_headers_sync_peer{-1};                                    // NodeId of current sync peer (-1 = none)
    std::chrono::steady_clock::time_point m_headers_sync_timeout;   // When to consider sync peer stalled
    int m_headers_sync_last_height{0};                              // Header height at last progress check
    uint64_t m_headers_sync_last_processed{0};                      // Processed count at last progress check (fork catch-up)
    bool m_headers_in_flight{false};                                // True while awaiting headers from sync peer
    static constexpr int HEADERS_SYNC_TIMEOUT_BASE_SECS = 120;      // 120 sec base — accounts for RandomX LIGHT mode
                                                                     // processing time (~37ms/hash * 2000 = 74s on seed servers,
                                                                     // potentially 100s+ on slower CPUs)
    static constexpr int HEADERS_SYNC_TIMEOUT_PER_HEADER_MS = 1;    // +1ms per missing header
    std::set<int> m_headers_bad_peers;                              // Peers that have repeatedly failed to deliver headers
    int m_headers_sync_peer_consecutive_stalls{0};                  // Consecutive stalls for current peer
    static constexpr int MAX_HEADERS_CONSECUTIVE_STALLS = 3;        // Ban peer after N consecutive stalls

    // v4.0.22: Throttle for active header recovery on chain-coherence breaks.
    // Without throttle, FetchBlocks fires recovery on every tick (~1s) when
    // chain has a header gap, exhausting peer pool via bad-peer tracking.
    // 30s throttle gives header sync time to fill the gap before retrying.
    std::chrono::steady_clock::time_point m_last_active_recovery_time{};
    static constexpr int ACTIVE_RECOVERY_THROTTLE_SECONDS = 30;

    // HOSTLOOP C3: the header-gap recovery's state (main loop only). One episode runs while FetchBlocks keeps meeting the
    // same hole. While it runs the recovery owns the request slot of ONE peer, the peer it last sent to or was refused
    // by: the stale-tip request (P5) skips that peer and stays live on every other. Contract rule: the recovery owns the
    // slot while ClassifyStall() reports HEADER_GAP, so the ownership ends the moment the classification does (HOSTLOOP
    // C4 wires it to the classification). Two bounds are kept in addition, and both only SHORTEN the ownership: after
    // GAP_DEFERRED_RELEASE consecutive refused firings (the contract names this one: a peer that never answers cannot
    // leave both paths dead), and when no firing has happened for GAP_OWNERSHIP_SECONDS (a recovery that has stopped
    // firing must not hold a peer for ever while the classification still says HEADER_GAP).
    static constexpr int GAP_DEFERRED_RELEASE = 3;
    static constexpr int GAP_FALLBACK_REPLIES = 3;
    static constexpr int GAP_OWNERSHIP_SECONDS = 3 * ACTIVE_RECOVERY_THROTTLE_SECONDS;
    bool m_gap_active{false};
    int m_gap_peer{-1};
    int m_gap_deferred{0};
    uint256 m_gap_missing_parent;       // the break record the episode counts against
    bool m_gap_fallback_done{false};
    std::chrono::steady_clock::time_point m_gap_last_fire{};
    enum class GapSend { SENT, DEFERRED, FAILED };
    // One firing of the recovery: the fallback test, then the request to `peer` through the limiter.
    GapSend SendGapRecovery(int peer, int chain_height, int header_height);
    void EndGapRecovery();
    bool GapRecoveryOwnsSlot(int peer_id) const;   // the interim bounds below, AND ClassifyStall() reporting HEADER_GAP

    // Blocks sync peer tracking (single peer for block download, different from headers peer)
    int m_blocks_sync_peer{-1};                                     // NodeId of block sync peer (-1 = none)
    // POLLGAP P6(b): the header height assumed for a fallback pick (0 = none). Read, with the peer's own record, as
    // max(record, assumed) for the current block-sync peer only; zero for a pick by record and at every reset.
    int m_blocks_sync_peer_assumed_height{0};
    // POLLGAP P6(a): the last fallback pick (-1 = none); the next fallback scan starts after it.
    int m_fallback_cursor{-1};
    // The key of the stale-entry clear: the fetch base, the chain height and the keep-hash vector (the hash the
    // request loop asks for at each height in (base, chain_height]) of the last FetchBlocks call that reached the
    // base computation (-1 / empty = none, or the call was gated). The clear runs when any of the three changes,
    // not on every tick: the base alone missed a changed best header and a grown tip at an unchanged base.
    int m_last_fetch_base{-1};
    int m_last_fetch_chain_height{-1};
    std::vector<uint256> m_last_fetch_keep;
    // D5 R6 strike cadence: ONE strike per timeout period, coordinator-global, never reset on a sync-peer change.
    // Read from the download clock's Now() (frozen in tests), outside every Txn.
    CPeerDownloadClock::time_point m_last_strike{};
    // P5 state (main loop only). Times come from the download clock (frozen in tests), like the strike above.
    static constexpr int STALE_TIP_REQUEST_INTERVAL_SECS = 45;      // upstream EXTRA_PEER_CHECK_INTERVAL
    uint256 m_last_tip_hash;
    CPeerDownloadClock::time_point m_last_tip_change{};
    bool m_has_tip_stamp{false};
    CPeerDownloadClock::time_point m_last_stale_request{};
    bool m_has_stale_request{false};
    // The rotation key is the pair (inbound, NodeId): outbound peers first, each group by NodeId. The cursor is the key of
    // the last peer tried, (m_stale_cursor_inbound, m_stale_rotation_cursor); its start value is (false, -1).
    int m_stale_rotation_cursor{-1};
    bool m_stale_cursor_inbound{false};
    bool m_has_last_strike{false};
    int m_blocks_sync_peer_consecutive_timeouts{0};                 // Consecutive 60s timeout cycles without delivery
    static constexpr int MAX_PEER_CONSECUTIVE_TIMEOUTS = 3;         // Force reselection after N consecutive timeouts
    // BUG #256: Track timed-out peers to avoid re-selecting them immediately
    // Cooldown duration varies by severity:
    //   - Hard timeout (3×60s no delivery): 1 hour - peer is likely broken/malicious
    //   - Capacity stall (15s no delivery): 60s - peer may just be temporarily slow
    std::optional<bool> m_enforce_cut_override;                      // test builds only (tri-state); nullopt = kD5EnforceCut
    std::function<void()> m_pass_snapshot_hook;   // test seam, see SetPassSnapshotHookForTest
    std::function<void()> m_send_observer;        // test seam, see SetSendObserverForTest
    void ObserveSend() const { if (m_send_observer && PeerDownloadClockTestMode::IsEnabled()) m_send_observer(); }
    std::map<int, std::chrono::steady_clock::time_point> m_due_logged;   // per-peer rate limit of the gate-off "due" line
    int m_timed_out_peer{-1};                                       // Peer that timed out (excluded from selection)
    std::chrono::steady_clock::time_point m_timed_out_peer_time;    // When the peer timed out
    int m_timed_out_peer_cooldown_sec{0};                           // Cooldown duration for this specific timeout
    static constexpr int HARD_TIMEOUT_COOLDOWN_SEC = 3600;          // 1 hour for hard timeouts (Bitcoin-style penalty)
    static constexpr int CAPACITY_STALL_COOLDOWN_SEC = 60;          // 60s for capacity stalls (peer may recover)

    // Capacity stall detection: if peer is "at capacity" for too long without blocks arriving,
    // clear in-flight blocks and force peer reselection (much faster than 60s hard timeout)
    int m_consecutive_capacity_stalls{0};
    static constexpr int MAX_CAPACITY_STALLS_BEFORE_CLEAR = 15;  // 15 seconds of stalling
    int m_last_stall_check_height{0};  // Chain height when stall counter was last reset

    // 2026-09-02 (audit P2P-1 / CON-3, review R2-1): before a deeper-than-cap fork
    // may flag a chain-state rebuild, every backing block on the competing branch
    // must have its proof VERIFIED from stored bytes — "stored" is a receipt, not
    // evidence, because a block whose parent is off the active chain is persisted
    // with no proof check at arrival. DefaultVerifyBackingBlock is the real check
    // (CheckVDFProof / CheckProofOfWork + retarget rule) and stamps failures
    // BLOCK_FAILED_VALID; m_backing_block_verifier is a TEST SEAM so the belt's
    // logic can be pinned without 61 real VDF proofs. Empty => default.
    std::function<bool(CBlockIndex*)> m_backing_block_verifier;
    std::set<uint256> m_verifiedBackingBlocks;   ///< proofs that verified once (review C-1); bounded
    bool VerifyBackingBlock(CBlockIndex* pidx);
    bool DefaultVerifyBackingBlock(CBlockIndex* pidx);

    // BUG #272: Wrong-fork sync peer detection
    // When the sync peer delivers blocks that all become orphans (different fork),
    // the chain never advances despite blocks being delivered. Track batches sent
    // without chain progress to detect and switch away from wrong-fork peers.
    int m_sync_peer_futile_batches{0};           // Batches sent to sync peer without chain advancing
    int m_sync_peer_chain_height_at_start{-1};   // Chain height when current sync peer was selected
    static constexpr int MAX_FUTILE_BATCHES = 3; // Switch peer after 3 full batches (96 blocks) with no progress

    // Backoff state
    int m_last_header_height{0};
    int m_ibd_no_peer_cycles{0};
    std::chrono::steady_clock::time_point m_last_ibd_attempt;
    
    // IBD HANG FIX #6: Hang cause tracking
    mutable HangCause m_last_hang_cause{HangCause::NONE};
    /// The failed block FetchBlocks last looked into (RememberStoredShapeRefusal reads it from disk: once, not every tick).
    uint256 m_last_failed_looked_into;
    /// True when `hash` stands on a block refused for its reward shape: its headers are dropped, so this pass is over.
    bool DropRefusedHeaders(const uint256& hash);
    // HOSTLOOP C1: the facts behind the last classification (main loop only), and the stall age.
    SyncStallReport m_last_stall_report;
    bool m_has_stall_since{false};
    std::chrono::steady_clock::time_point m_stall_since{};
    // HOSTLOOP C1: one unconditional line per site at most once per 60 s while the reason is unchanged.
    static constexpr int RESET_LOG_INTERVAL_SECONDS = 60;
    enum LogSite { SITE_RECOVERY = 0, SITE_PEER_SWITCH, SITE_RECOVERY_DEFERRED, SITE_CLEAR_ABOVE_TIP, SITE_CLEAR_ABOVE_STUCK, SITE_COUNT };
    std::chrono::steady_clock::time_point m_site_log_time[SITE_COUNT]{};
    SyncStallReason m_site_log_reason[SITE_COUNT]{};
    bool m_site_logged[SITE_COUNT]{};
    // True when the site may print now; records the print. Stub in step (a): never prints.
    bool SiteLogDue(LogSite site, SyncStallReason reason);
    // Fills m_last_stall_report from the hang cause and the header manager break record.
    void RecordStall(SyncStallReason reason, int chain_height, int header_height, const uint256& block_hash);

    // HOSTLOOP C4: the stall governor (main loop only; runs at the end of Tick, after P5, on the download clock).
    //   ClassifyStall:        the live classification of why the tip is not moving, from the chain, the header map and
    //                         the last hang cause. No time in it. The gap recovery reads it too (slot ownership and the
    //                         fallback), so there is one answer to "is there a header gap".
    //   EvaluateStallGovernor: sec 2.4. Logs, publishes the snapshot the RPC reads; never disconnects, rotates or bans.
    static constexpr long long GOVERNOR_MIN_SECS = 600;
    static constexpr long long GOVERNOR_BLOCKTIME_MULT = 3;
    static constexpr long long GOVERNOR_EVAL_GAP_SECS = 30;   // two evaluations with headers ahead, at least this far apart
    long long GovernorIntervalSecs() const;
    SyncStallReport ClassifyStall() const;
    void EvaluateStallGovernor();
    bool m_gov_tip_known{false};
    uint256 m_gov_tip;                                  // the tip hash the governor's state belongs to
    bool m_gov_run_active{false};                       // headers have been ahead on every evaluation since m_gov_run_start
    CPeerDownloadClock::time_point m_gov_run_start{};
    bool m_gov_logged{false};                           // the ERROR line has printed for this tip
    CPeerDownloadClock::time_point m_gov_last_log{};
    bool m_gov_has_fallback_stamp{false};               // the governor first saw the gap fallback fire at m_gov_fallback_stamp
    CPeerDownloadClock::time_point m_gov_fallback_stamp{};
    bool m_gov_critical_logged{false};

    // WAITING_ON_PARENT_VALIDATION timeout: if parent stays in DB but unconnected
    // for too long, escalate to full recovery (clear tracker, rotate peer).
    // Tracks the specific parent (height + hash) so the timer resets when the
    // chain advances and a *different* parent becomes the bottleneck.
    int m_waiting_parent_height{-1};
    uint256 m_waiting_parent_hash{};
    std::chrono::steady_clock::time_point m_parent_validation_wait_start{};
    bool m_parent_validation_wait_active{false};
    static constexpr int PARENT_VALIDATION_TIMEOUT_SECS = 30;  // Max wait before escalation

    // BUG #158 FIX: Fork detection state
    // THREAD SAFETY FIX: Using atomic for thread-safe access
    std::atomic<int> m_fork_stall_cycles{0};  // Cycles where blocks aren't connecting
    // NETH-4 fold R5: m_fork_detected / m_fork_point are DELETED. The fork
    // ledger and the published flags are owned by ForkManager; every read here
    // is a locked ledger read (HasActiveFork / ActiveForkSnapshot).

    // THREE-LAYER FORK DETECTION (Professional fix)
    // Layer 1: Proactive O(1) chain mismatch (handled inline in DownloadBlocks)
    // Layer 2: Orphan block counter - consecutive orphans suggest fork
    std::atomic<int> m_consecutive_orphan_blocks{0};
    static constexpr int ORPHAN_FORK_THRESHOLD = 5;   // A3: Trigger fork check after 5 consecutive orphans (was 10)
    // B3: Block-flow timestamp for flow-aware Layer 3 gating
    // Uses atomic<int64_t> (steady_clock ticks) to avoid data race between
    // block-processing threads (write) and IBD thread (read).
    std::atomic<int64_t> m_last_block_connected_ticks;
    // Layer 3: Deep fork handling. A fork deeper than the consensus reorg cap is
    // refused here and routed to the CONSUMED rebuild path via
    // m_chainstate.FlagChainRebuild(DepthRejection) — polled by the node main loop
    // (Dilithion::MaybeTriggerChainRebuild). (F-2 fold: the former coordinator-local
    // m_requires_reindex flag had zero readers and was removed as a phantom.)
    // Max blocks to auto-reorg in place. Tracks the consensus reorg cap
    // (Consensus::MAX_REORG_DEPTH, currently 60) so the cheap in-place
    // DisconnectToHeight recovery branch fires for EVERY fork the consensus
    // cap will accept. If this exceeded the cap, forks in the (cap, this]
    // band would skip in-place recovery, get consensus-rejected, and force a
    // wasteful full datadir wipe + genesis re-sync.
    static constexpr int MAX_AUTO_REORG_DEPTH = Consensus::MAX_REORG_DEPTH;

    // Resync tracking for completion message
    bool m_resync_in_progress{false};
    int m_resync_fork_point{0};
    int m_resync_original_height{0};
    int m_resync_target_height{0};

    // Fork detection frequency control (reduce CPU overhead)
    // PERFORMANCE FIX: Increased thresholds to prevent triggering during normal validation lag
    // Normal IBD has 2-10 second validation lag - don't misinterpret as fork
    int m_last_checked_chain_height{-1};      // Last chain height when fork detection ran
    static constexpr int FORK_DETECTION_THRESHOLD = 60;  // Cycles before triggering fork detection (was 5)
    std::chrono::steady_clock::time_point m_last_fork_check;  // Issue #6: Throttle fork checks
    static constexpr int FORK_CHECK_MIN_INTERVAL_SECS = 30;   // Min seconds between fork checks (was 5)

    // NETH-4 fold R5: the BUG #261 cooldown (m_last_cancelled_fork_point,
    // m_fork_cancel_time, FORK_COOLDOWN_SECS) lives in ForkManager's ledger.

    // Issue #11 FIX: Request tracking as member variables (not static)
    int m_last_request_trigger{-1};
    bool m_initial_request_done{false};

    // Issue #7 FIX: Orphan scan frequency control
    std::chrono::steady_clock::time_point m_last_orphan_scan;
    static constexpr int ORPHAN_SCAN_INTERVAL_SECS = 30;      // Scan orphans every 30 seconds (was 10)

    // BUG #273: Fork recovery stuck when all fork blocks already in DB
    // Track consecutive cycles where all requested blocks are in DB but chain
    // can't advance (individual fork blocks have less work than current tip).
    // After threshold, escalate to DisconnectToHeight to roll back chain.
    int m_fork_all_in_db_cycles{0};
    uint256 m_fork_all_in_db_fork_id;   // NETH-4 fold R5: the counter is keyed to THIS fork
    static constexpr int MAX_FORK_ALL_IN_DB_CYCLES = 3;  // Escalate after 3 consecutive stuck cycles

    // BUG #278: Prevent infinite re-validation loop
    // Track block hashes that have been re-cleared by BUG #270 recovery and then
    // failed validation AGAIN. These blocks are genuinely invalid under current
    // consensus rules (not stale from an old binary) and must not be re-cleared.
    std::set<uint256> m_permanently_failed_blocks;

    // NETH-4 fold R5: the BUG #278 failed-fork-point record lives in ForkManager's ledger.

    // BUG #278: Count consecutive cycles where all blocks in range are permanently invalid.
    // After threshold, clear stale headers to re-fetch from correct-chain peers.
    int m_perm_failed_stuck_cycles{0};

    // BUG #261 FIX: Startup grace period for fork detection
    // Skip fork detection during first N seconds after creation to allow:
    // - Header population from local blockchain to complete
    // - Peer connections to stabilize
    // - Headers chain to be fully indexed
    std::chrono::steady_clock::time_point m_creation_time;
    static constexpr int STARTUP_GRACE_PERIOD_SECS = 60;      // Skip fork detection for 60 seconds on startup
};

#endif // DILITHION_NODE_IBD_COORDINATOR_H

