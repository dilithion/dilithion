// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_FORK_MANAGER_H
#define DILITHION_NODE_FORK_MANAGER_H

#include <node/fork_candidate.h>
#include <node/fork_stage_mutex.h>
#include <uint256.h>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <chrono>
#include <mutex>
#include <string>

// Forward declarations
class CBlock;
class CBlockchainDB;
class CChainState;
struct NodeContext;
enum class BlockProcessResult;

namespace Dilithion {
    class ChainParams;
}

/**
 * @brief Singleton manager for fork validation and chain switching
 *
 * ## Port-survival note (Phase 7 v0.3, 2026-05-01)
 *
 * The ForkManager + ForkCandidate pair is a Dilithion-specific
 * consensus-adjacent layer that wraps chain_selector. It is NOT present
 * in upstream Bitcoin Core: upstream relies on max-cumulative-work
 * selection alone, accepting transient reorg windows that the
 * 2026-04-25 incident demonstrated are unsafe at Dilithion's current
 * scale and miner topology. Validate-Before-Disconnect (this class) is
 * how Dilithion mitigates that.
 *
 * This file SURVIVES the v4.1 port via the LEGACY block-receive path.
 * Fork-staging fires when block_processing::ProcessNewBlock is invoked
 * (9 sites: dilithion-node.cpp x3, dilv-node.cpp x3, ibd_coordinator.cpp x3).
 * Post v4.3.4 Option C cut, all operational paths use the legacy
 * entry points (the port-CPeerManager-driven HandleBlock path that
 * could have bypassed fork-staging was retired in Block 6, and the
 * port::CPeerManager class itself was deleted in Block 7). Fork-
 * staging is therefore fully operational on every block-arrival path
 * under all flag values. The "Path A1 vs Path A2" bypass concern that
 * existed pre-cut is moot — there is no bypass path remaining.
 * Retirement of this file clusters with `ibd_coordinator` retirement
 * if/when v5 architectural review revisits IBD orchestration; see
 * the v5 architecture decision prep (internal).
 *
 * ## What ForkManager does
 *
 * The ForkManager implements "validate before disconnect" - fork blocks
 * are staged and pre-validated (PoW + MIK) before any chain changes occur.
 *
 * ## Workflow:
 * 1. Fork detected via header differences (in IBDCoordinator)
 * 2. CreateForkCandidate() called to start staging
 * 3. Blocks arrive and are routed to AddBlockToFork()
 * 4. Each block is pre-validated (PoW + MIK via PreValidateBlock)
 * 5. When all blocks received and pre-validated:
 *    - TriggerChainSwitch() calls ActivateBestChain
 *    - ActivateBestChain handles WAL, UTXO, disconnect/connect
 * 6. If any block fails pre-validation:
 *    - CancelFork() is called
 *    - Original chain remains untouched
 *
 * ## Thread Safety:
 * NETH-4 fold R3: ONE lock. See StageMutex() for the rule.
 *
 * ## Key Principle:
 * The current chain is NEVER disconnected until ALL fork blocks
 * are pre-validated and ready for activation.
 */
/**
 * NETH-4 fold R5: the outcome of a fork TRANSITION. ForkManager is the only
 * writer of the fork ledger and of the published fork flags; it commits them in
 * the same stage hold as the transition and returns this value naming the
 * outcome and the numbers of the fork ACTED ON. Callers keep no fork
 * bookkeeping: they run chain-state side effects only from a result that says
 * Cancelled, using that result's numbers.
 */
enum class ForkOutcome {
    Created,     // a new candidate is active
    Refused,     // not created / not run (active, cooldown, failed point, bad params, stage held)
    Cancelled,   // `expected` was the active fork and was cancelled
    Stale,       // no active fork, or a different fork than the caller's is active
    NotReady,    // received blocks not all pre-validated / nothing indexed+pre-validated yet
    Switched,    // ActivateBestChain accepted the fork tip and the fork was still ours
    Superseded,  // ActivateBestChain ran, but the fork was replaced meanwhile: ledger untouched
    Failed       // ActivateBestChain refused the fork tip (the ONLY validation failure)
};

enum class CancelReason {
    Timeout, ExcessiveMismatches, PrevalidationFailure, DepthCap, Escalation, Resolved, Operator
};

/// Verdict of a staged-block pre-validation. Skipped is "nothing to do" and must never be read as Passed.
/// RejectedTransient (fold R5, COORD A-2): rejected for a reason that may clear later (a future
/// timestamp); the caller drops the block but must NOT cancel the fork.
enum class StagedVerdict { Passed, Rejected, Skipped, RejectedTransient };

/// Fold R6 (seats B and C): the ONE classification of a rejection of a STAGED block, shared by the
/// production pre-validation, the ProcessNewBlock later-phase hook and the chain-selector adapter.
///   Definitive: the block itself can never be valid (block-intrinsic: PoW, merkle, coinbase, ...).
///   Transient : may clear later, or depends on this node's state (future timestamp, identity DB,
///               activation failure): the block is dropped, the fork is KEPT, nothing is invalidated.
///   NoOp      : not a rejection of the staged block; the candidate is left alone.
enum class RejectionClass { Definitive, Transient, NoOp };

struct ForkTransition {
    ForkOutcome outcome{ForkOutcome::Refused};
    std::shared_ptr<ForkCandidate> fork;   // the fork ACTED ON (Created/Cancelled/Switched/Superseded/Failed); null otherwise
    int32_t forkPoint{-1};                 // that fork's own point (never a parameter)
    int32_t expectedTip{-1};
    int32_t receivedCount{0};
    int     timeoutSecs{0};
    int32_t tipHeight{-1};                 // Switched/Superseded/Failed: the tip we tried
    bool    activated{false};              // ActivateBestChain returned true (Switched, or Superseded after a real reorg)
    bool    cooldownStarted{false};        // Cancelled: the ledger started a cooldown at forkPoint
    std::string detail;                    // Refused: why
    // Fold R6 (F4): for Superseded, `activated` says whether ActivateBestChain SUCCEEDED while the
    // fork was replaced; a Superseded result with activated == false is a FAILED activation.
    bool Cancelled() const { return outcome == ForkOutcome::Cancelled; }
};

class ForkManager {
public:
    static ForkManager& GetInstance();

    // Non-copyable, non-movable
    ForkManager(const ForkManager&) = delete;
    ForkManager& operator=(const ForkManager&) = delete;
    ForkManager(ForkManager&&) = delete;
    ForkManager& operator=(ForkManager&&) = delete;

    // ------------------------------------------------------------------
    // TRANSITIONS (NETH-4 fold R5). Each is ONE stage hold around identity
    // check + state change + ledger + publication, and returns a
    // ForkTransition carrying the acted-on fork's own numbers.
    // ------------------------------------------------------------------

    /**
     * Create a candidate. Refused (with detail) if one is active, if
     * forkPointHeight is the failed-switch point (BUG #278), if the cooldown at
     * forkPointHeight is live (BUG #261), or if the parameters are invalid.
     * `claimedWork` is the header chainwork at expectedTipHeight; it is
     * immutable after create and bounds the mining pause (COORD A-1).
     * Fold R6 (Q11 policy a): the MINING-PAUSE bit is set iff a candidate is
     * active AND at least one of its blocks ABOVE our tip height is
     * PREVALIDATED AND its claimed work exceeds our tip's work. Creation alone
     * pauses nothing. Creation reads NO tip state and publishes none (F2).
     */
    ForkTransition CreateForkCandidate(
        NodeContext& ctx,
        const uint256& forkTipHash,
        int32_t currentChainHeight,
        int32_t forkPointHeight,
        int32_t expectedTipHeight,
        const std::map<int32_t, uint256>& expectedHashes = {},
        const uint256& claimedWork = uint256());

    /**
     * Cancel `expected` (Stale if it is not the active fork). Commits, in the
     * same hold: the active-fork reset, the hash-keyed in-flight clear, the
     * cooldown per reason (Timeout: iff nothing was received; ExcessiveMismatches:
     * always; others: none) keyed on the CANCELLED fork's own point, and the
     * published-flag clear.
     */
    ForkTransition CancelFork(NodeContext& ctx, const std::shared_ptr<ForkCandidate>& expected,
                              CancelReason why, const std::string& detail);

    /// Check + cancel (reason Timeout) as ONE hold. outcome Stale = nothing timed out.
    ForkTransition CancelIfTimedOut(NodeContext& ctx);

    /// Cancel whatever is active (Resolved / Operator). Stale if nothing is.
    ForkTransition CancelActive(NodeContext& ctx, CancelReason why, const std::string& detail);

    /**
     * Switch to the fork's highest INDEXED, PREVALIDATED block via
     * ActivateBestChain, which runs with the stage lock RELEASED (release-mode
     * Refused if the calling thread holds it). Stale / NotReady are transient.
     * Fold R6 (F3): the index-ready selection AND the chainwork go/no-go live
     * HERE (callers hold no gate): NotReady also means "the indexed prevalidated
     * tip does not beat our tip's work", decided in the hold and re-checked
     * (cs_main only) just before ActivateBestChain.
     * Failed is reserved for ActivateBestChain refusing. If the fork was
     * replaced during the unlocked call the result is Superseded (F4: `activated`
     * carries whether ActivateBestChain succeeded) and the ledger and flags
     * (now someone else's) are untouched.
     */
    ForkTransition TriggerChainSwitch(NodeContext& ctx, CBlockchainDB& db,
                                      const std::shared_ptr<ForkCandidate>& expected);

    // ------------------------------------------------------------------
    // Ledger reads (one hold each) and T3 tick hooks
    // ------------------------------------------------------------------
    std::shared_ptr<ForkCandidate> GetActiveFork();
    bool HasActiveFork() const;

    struct ActiveSnapshot {
        std::shared_ptr<ForkCandidate> fork;
        uint256 forkId;
        int32_t forkPoint{-1};
        int32_t expectedTip{-1};
    };
    /// ONE hold: the active fork and its numbers, or nullopt.
    std::optional<ActiveSnapshot> ActiveForkSnapshot();

    /// True if forkPoint is the failed-switch point or its cooldown is live. Fold R6 (F5): a record
    /// suppresses only while the fork-point BLOCK it recorded (by hash) is still on our active chain.
    /// Fold R7 (A3): the failed-switch record is also keyed by the candidate's TIP hash; a different
    /// candidate tip at the same point is new evidence and is not suppressed. A null `candidateTip`
    /// means "unknown": the failed record applies (conservative).
    bool ForkPointSuppressed(int32_t forkPoint, std::string* why = nullptr,
                             const uint256& candidateTip = uint256()) const;

    /// Fold R7 (A3): clears the cooldown / failed records on progress of OUR chain from the tip recorded
    /// with them (our chain EXTENDED from that tip). A record is not progressed at creation, and a
    /// cancel does not move our chain. Reaching the same height through another branch clears nothing.
    /// `chainHeight` is advisory (logging).
    void OnChainAdvanced(NodeContext& ctx, int32_t chainHeight);
    void ClearCooldown();
    void ClearFailedForkPoint();

    /**
     * Fold R6 (F1): the chain-state side of a deliberate DEEP rollback (DisconnectToHeight to
     * `forkPoint` succeeded). Clears the cooldown record, forgets our tip knowledge (the next
     * OnTipAdvanced re-establishes it; until then a prevalidated candidate block pauses mining,
     * fail closed), and drops the stale headers / fetcher / tracker state above the point. Takes the
     * stage lock only for the ledger part; the collaborator clears run with no fork lock held.
     */
    void OnDeepRollback(NodeContext& ctx, int32_t forkPoint, const uint256& forkPointHash);

    /// RPC invalidateblock / reconsiderblock: cancel the active fork, drop the header bit, clear both records.
    void OperatorReset(NodeContext& ctx, const std::string& detail);

    // ------------------------------------------------------------------
    // Published flag producers. Neither takes the stage lock.
    // ------------------------------------------------------------------
    /// Header-level "unknown parent while synced" signal. Safe under cs_headers.
    /// Fold R6 (Q11 policy a): feeds ONLY the metrics gauge (m_headerSignal); it never pauses mining.
    void SetHeaderForkPending(bool pending);
    /**
     * COORD A-1 / fold R6 (F2): our tip advanced. THE ONLY WRITER of m_tipWork / m_tipHeight.
     * Takes ONLY the leaf m_publishMutex: safe under cs_main. A snapshot never moves our tip
     * knowledge BACKWARDS (lower work than already seen is dropped), so a slow caller that read
     * the tip before a concurrent advance cannot roll the pause bit back; a deliberate rollback
     * (OnDeepRollback / OperatorReset) forgets the knowledge first.
     */
    void OnTipAdvanced(const uint256& tipWork, int32_t tipHeight);

    /**
     * Fold R7 (A4): publish OUR tip under the lock that defines it. MainLockGuard (cs_main), read the
     * tip, OnTipAdvanced (the leaf publish mutex, taken inside cs_main). The read and the publish are
     * one cs_main hold, so a deliberate rollback (OnDeepRollback holds cs_main for its republish) is
     * totally ordered against it. Used at every publish site; no generation counter.
     */
    void PublishTipFromChainstate();

    bool IsBlockForActiveFork(const uint256& blockHash, int32_t height) const;

    /**
     * @brief Pre-validate a fork block (PoW + MIK, no chain changes) against
     * the candidate `fork` (a required parameter: the kernel never re-reads
     * the active fork).
     */
    bool PreValidateBlock(ForkBlock& forkBlock, CBlockchainDB& db, ForkCandidate& fork,
                          std::optional<std::pair<uint256, bool>> ownWorkForHash = std::nullopt);

    /**
     * The production pre-validation entry point. Under the stage lock: copy the
     * staged block at `height`, run the kernel on the COPY, commit the verdict
     * with SetBlockVerdict. `ownWorkForHash` = {hash, verdict} precomputed
     * OUTSIDE the hold (OwnWorkVerdict); it is used only when `hash` equals
     * the STAGED block's hash, else the kernel recomputes.
     *
     * Skipped = nothing to do (no block / not PENDING). RejectedTransient = a
     * rejection that may clear later (future timestamp): the staged block is
     * removed (not committed INVALID) and the caller must not cancel the fork.
     */
    StagedVerdict PreValidateStagedBlock(const std::shared_ptr<ForkCandidate>& fork, int32_t height,
                                         CBlockchainDB& db, uint256& stagedHashOut, std::string& reasonOut,
                                         std::optional<std::pair<uint256, bool>> ownWorkForHash = std::nullopt);

    /**
     * F2(b): called by ProcessNewBlock after its impl returns for a block that
     * PHASE 1.5 staged. A hash-matched DEFINITIVE rejection (INVALID_POW or
     * VALIDATION_ERROR that is not time-dependent) commits INVALID and cancels
     * the fork (or drops the slot if the hash does not match the expected
     * one). A non-cacheable rejection (nonCacheable) removes the block WITHOUT
     * cancelling (COORD A-2). Every other result does nothing.
     */
    void OnStagedBlockProcessed(NodeContext& ctx, const std::shared_ptr<ForkCandidate>& fork, int32_t height,
                                const uint256& hash, BlockProcessResult r, bool blockIntrinsic);

    /// Fold R6: the shared classifier (see RejectionClass). A result that is not INVALID_POW /
    /// VALIDATION_ERROR is NoOp; one of those is Definitive only when the rejecting site marked it
    /// `blockIntrinsic`, otherwise Transient (context-dependent).
    static RejectionClass ClassifyBlockResult(BlockProcessResult r, bool blockIntrinsic);
    static RejectionClass ClassifyStagedVerdict(StagedVerdict v);

    /**
     * Fold R6 (seats B and C): apply a classified rejection of the staged block `hash` at `height`
     * of `fork`, in ONE stage hold. Definitive: commit INVALID; cancel the fork (PrevalidationFailure)
     * ONLY if the hash matches the expected hash at that height (HashMatchesExpected), else drop the
     * slot and keep the fork. Transient: drop the slot, keep the fork. NoOp: nothing. Returns
     * Cancelled iff this call cancelled the fork; otherwise Refused (detail says why) or Stale.
     */
    ForkTransition ApplyStagedRejection(NodeContext& ctx, const std::shared_ptr<ForkCandidate>& fork, int32_t height,
                                        const uint256& hash, RejectionClass cls, const std::string& detail);

    /**
     * The ONE fork lock: ForkManager::StageMutex() (recursive). Every
     * ForkManager method and every mutating or state-reading ForkCandidate
     * method takes it. Held across stage -> pre-validate -> drop/cancel.
     * LOCK ORDER: stage is OUTERMOST; cs_main, cs_headers (-> cs_main),
     * cs_fetcher (-> tracker), cs_db and the leaf m_publishMutex are taken
     * inside it. NOT held across ActivateBestChain.
     */
    ForkStageMutex& StageMutex() { return m_stageMutex; }

    /// Debug-only (compiled out under NDEBUG): the calling thread owns the stage lock.
    void AssertStageHeld() const;
    /// Release-mode query: the calling thread owns the stage lock.
    bool StageHeldByThisThread() const { return m_stageMutex.HeldByThisThread(); }

    /**
     * @brief NETH-4: the full work section of PreValidateBlock, side-effect free.
     * See the fold R2/R4 notes in the .cpp.
     */
    bool PassesWorkGate(const CBlock& block, const uint256& hash, int32_t height,
                        std::optional<bool> ownWork = std::nullopt);

    /** The pure own-work verdict: ValidatePoW + the fixed-nBits rule. No fork state, no locks. */
    static bool OwnWorkVerdict(const CBlock& block, const uint256& hash, int32_t height);

    /// Cooldown before the same fork point is retried (was ibd_coordinator.h).
    static constexpr int FORK_COOLDOWN_SECS = 60;

    std::string GetStats() const;

private:
    friend struct ForkManagerTestAccess;  // R5: tests reach ClearInFlightState's branch logic directly (defined in test TUs only)
    ForkManager() = default;

    mutable ForkStageMutex m_stageMutex;  // NETH-4 R3: the ONE fork lock, see StageMutex()

    // Ledger, guarded by m_stageMutex.
    // Fold R6 (F5): a cooldown / failed record is keyed by the HASH of the fork-point block of OUR
    // chain (null = the point lay beyond our tip when recorded: the legacy height rule, documented).
    // Fold R7 (A3): the record also stores OUR tip at record time (tipHeight / tipHash, read under
    // cs_main): progress means our chain EXTENDED from that tip. `candTip` (failed record only) is the
    // failed candidate's tip hash.
    struct ForkRecord {
        bool set{false};
        int32_t point{-1};
        uint256 pointHash;
        int32_t tipHeight{-1};
        uint256 tipHash;
        uint256 candTip;
    };
    std::shared_ptr<ForkCandidate> m_activeFork;
    ForkRecord m_cooldown;
    std::chrono::steady_clock::time_point m_cooldownSince;
    ForkRecord m_failed;

    // Publication, guarded by m_publishMutex (a LEAF: nothing is taken inside it; the metrics
    // setters it calls are lock-free atomic stores, see PublishLocked).
    // Fold R6: two outputs that must not be confused.
    //   MINING-PAUSE bit (g_node_context.fork_detected): staged AND prevalidated-above-tip AND ahead.
    //   header signal    (m_headerSignal): metrics gauge only, never pauses mining.
    std::mutex m_publishMutex;
    bool m_stagedActive{false};        // a candidate is staged
    bool m_headerSignal{false};        // header-level unknown-parent signal (metrics only)
    bool m_claimedKnown{false};        // claimedWork supplied at Create
    uint256 m_claimedWork;             // immutable after Create
    int32_t m_prevalidatedHeight{-1};  // highest PREVALIDATED height of the candidate, -1 = none
    bool m_tipKnown{false};
    uint256 m_tipWork;                 // our tip's chainwork: written ONLY by OnTipAdvanced
    int32_t m_tipHeight{-1};           // our tip's height: written ONLY by OnTipAdvanced
    int32_t m_publishedDepth{0};
    int32_t m_publishedPoint{0};
    void PublishLocked();              // caller holds m_publishMutex
    void SetStagedActive(bool on, int32_t depth, int32_t point, bool claimedKnown, const uint256& claimed);
    /// Forget our tip knowledge (a deliberate rollback). Leaf mutex only.
    void ForgetTipKnowledge();
    /// Re-evaluate the candidate's highest prevalidated height (caller holds the stage lock).
    void RefreshPrevalidatedLocked();
    /// Hash of OUR active-chain block at `height`; null if unavailable. cs_main inside (a leaf under the stage lock).
    static uint256 OurHashAt(int32_t height);
    static ForkRecord MakeRecord(int32_t point, const uint256& candTip = uint256());
    /// The record's fork-point block is still our chain's block at that point (fold R7: no null-hash fallback).
    static bool RecordRelevant(const ForkRecord& rec);
    /// Fold R7 (A3): our chain EXTENDED from the tip recorded with the record.
    static bool RecordProgressed(const ForkRecord& rec);

    /// Hash-keyed (or height-keyed) in-flight clear; called by the transitions only.
    void ClearInFlightState(NodeContext& ctx, int32_t forkPointHeight, const ForkCandidate* fork = nullptr);
    /// Cancel body; caller holds the stage lock and has verified identity.
    ForkTransition CancelLocked(NodeContext& ctx, std::shared_ptr<ForkCandidate> fork,
                                CancelReason why, const std::string& detail);

    // Validation helpers
    static bool ValidatePoW(const CBlock& block, const uint256& hash, int32_t height);
    static bool CheckFixedNBitsWorkRule(const CBlock& block, int32_t height);
    /// `transientOut` (fold R7): set when the failure is node state (identity DB not initialised), not the block.
    bool ValidateMIK(const CBlock& block, int32_t height, ForkCandidate* fork, bool* transientOut = nullptr);
    bool ValidateBlockStructure(const CBlock& block, bool* transientOut = nullptr);
};

#endif // DILITHION_NODE_FORK_MANAGER_H
