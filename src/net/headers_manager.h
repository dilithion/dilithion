// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NET_HEADERS_MANAGER_H
#define DILITHION_NET_HEADERS_MANAGER_H

#include <primitives/block.h>
#include <node/block_index.h>     // CBlockIndex (was via chain_tips_tracker.h)
#include <net/headerssync.h>
// PR5.2.B (2026-04-26): chain_tips_tracker.h retired — setChainTips
// (std::set<uint256> below) alone serves as the canonical leaf set.
#include <chrono>
#include <condition_variable>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <deque>
#include <set>
#include <thread>
#include <optional>
#include <vector>
#include <atomic>

/**
 * @file headers_manager.h
 * @brief Headers-first synchronization manager for Initial Block Download (IBD)
 *
 * Implements Bitcoin Core-style headers-first sync:
 * 1. Download block headers before full blocks (lightweight)
 * 2. Validate header chain (PoW, timestamps, difficulty)
 * 3. Detect and handle forks (most-work chain selection)
 * 4. Generate block locators for efficient sync
 * 5. Track peer synchronization state
 *
 * This is Phase 1 of the IBD implementation (Bug #12).
 */

// Forward declarations
typedef int NodeId;

namespace NetProtocol {
    class CGetHeadersMessage;
}

// Test-only view of the locator height schedule (PR #194 regression test).
// The schedule is the single source of truth shared by the map-resolver and the
// walk; exposing it lets a test pin "one walk, not two" directly.
// P2P-16 F2: BulkLoadHeaders takes the active chain BY VALUE. Forward-declared
// rather than including consensus/chain.h, which would pull the chainstate into
// every TU that sees this header; an incomplete type is fine for a
// const-reference parameter in a declaration.
struct ActiveChainHeader;
class CChainState;

namespace hdrtest { std::vector<int> LocatorHeightPatternForTest(int startHeight); }

class CBlockTracker;

/// What QueueHeadersForValidation learned about one headers message (D5 E4 input). CONNECTED: the message's parent is in
/// our tree and the message was stored; `hashes` are every header's hash in message order. ORPHAN: the first header's
/// parent is not in our tree (nothing was stored). NONE: any other outcome (rate limit, rejection): no evidence.
struct HeadersMessageFacts {
    enum class Kind { NONE, CONNECTED, ORPHAN } kind = Kind::NONE;
    std::vector<uint256> hashes;
};

/**
 * @class CHeadersManager
 * @brief Manages header chain synchronization and validation
 *
 * Thread-safe class for downloading and validating block headers
 * before downloading full blocks. Enables parallel block downloads
 * and efficient fork detection.
 *
 * Memory efficient: Headers are ~80 bytes each, so 1M headers = ~80MB
 */
class CHeadersManager {
    // TEST-ONLY (F-2 fold): lets reorg_belt_rebuild_flag_tests seed the height
    // index directly (AddToHeightIndex is private) so FindForkPoint yields a
    // deeper-than-cap fork. No production code names this struct.
    friend struct IbdReorgBeltTestAccess;
    friend struct CmpctPregateTestAccess;    // TEST-ONLY (cmpct pre-gate tests): per-peer header-request state
    friend struct PollGapTestAccess;         // TEST-ONLY (pollgap tests): per-peer header-request state
    friend struct D5EvidenceTestAccess;      // TEST-ONLY (d5_evidence_tests): seeds the header tree without PoW
    friend struct ForkParentRequestTestAccess;   // NETH-4 fold R6 part B (F7): ages / inspects m_pendingParentRequests
    friend struct HeadersBackfillTestAccess;   // TEST-ONLY (headers_manager_backfill_tests): reads entries by hash
    friend struct HeadersActivationWorkTestAccess;   // TEST-ONLY (headers_manager_activation_work_tests): reads / seeds entries by hash
    friend struct HostLoopTestAccess;        // TEST-ONLY (hostloop_tests): reads the chain-break record, ages the log time points

public:
    CHeadersManager();

    /**
     * LP-10 deliverable 0b — ARMING THE PRESYNC GATE FOR TESTS.
     *
     * The default constructor reads nMinimumChainWork from g_chainParams, and
     * regtest and testnet are both deliberately ZERO (regtest chains are a
     * handful of blocks; a non-zero production default there would stop them
     * syncing). With no way to supply a threshold, every acceptance arm for the
     * gate is VACUOUS: at threshold zero `ChainWorkGreaterOrEqual(anything, 0)`
     * is unconditionally true, so "a chain below the threshold" cannot exist and
     * a reject test rejects nothing.
     *
     * This overload takes the threshold as an EXPLICIT DEPENDENCY instead of
     * reading ambient global state. It is not a test-only back door: an injected
     * parameter is the better design either way, production keeps the
     * chainparams-reading default, and no production default changes.
     */
    explicit CHeadersManager(const uint256& minimum_chain_work);

    ~CHeadersManager();  // Explicit destructor for proper cleanup order

    // Disable copying
    CHeadersManager(const CHeadersManager&) = delete;
    CHeadersManager& operator=(const CHeadersManager&) = delete;

    /**
     * @brief Process received headers from a peer
     *
     * Validates headers chain:
     * - PoW meets target
     * - Timestamps valid (not too far in future, after median of last 11)
     * - Difficulty transitions valid
     * - Parent blocks exist
     *
     * @param peer Peer ID that sent the headers
     * @param headers Vector of headers to process
     * @return true if headers processed successfully, false if invalid
     */
    bool ProcessHeaders(NodeId peer, const std::vector<CBlockHeader>& headers, bool budget_charged = false);

    /**
     * @brief Process headers with two-phase DoS protection (Bitcoin Core style)
     *
     * Uses HeadersSyncState for memory-safe IBD. Headers go through:
     * Phase 1 (PRESYNC): Build commitments, track chain work
     * Phase 2 (REDOWNLOAD): Verify headers match commitments
     *
     * @param peer Peer ID that sent the headers
     * @param headers Vector of headers to process
     * @return true if headers processed successfully
     */
    bool ProcessHeadersWithDoSProtection(NodeId peer, const std::vector<CBlockHeader>& headers);

    /**
     * @brief Which phase a peer's DoS-protected session is in, or nullopt if none.
     *
     * Reports the state machine's own field rather than a proxy. Needed because
     * ProcessHeadersWithDoSProtection returns true BOTH for a progressing sync and
     * for one just terminated by a non-full headers message, so its return value
     * cannot distinguish them.
     */
    std::optional<HeadersSyncState::State> GetHeadersSyncPhase(NodeId peer) const;

    /**
     * @brief Check if peer should use DoS-protected header sync
     *
     * Returns true if:
     * - Peer has an active HeadersSyncState, OR
     * - We're in IBD and peer claims significantly more headers
     *
     * @param peer Peer ID to check
     * @return true if DoS protection should be used
     */
    bool ShouldUseDoSProtection(NodeId peer) const;

    /**
     * @brief Initialize DoS-protected sync for a peer
     *
     * Creates HeadersSyncState for the peer. Call this when starting
     * IBD from a new peer.
     *
     * @param peer Peer ID
     * @param minimum_work Minimum chain work to require
     * @return true if state created successfully
     */
    bool InitializeDoSProtectedSync(NodeId peer, const uint256& minimum_work);

    /**
     * LP-10 deliverable 0b: the armed threshold, made OBSERVABLE.
     *
     * Acceptance arm A-4 requires proof that the value REACHED the gate, not
     * merely that it was configured. Without an accessor the only externally
     * visible evidence is a std::cout in headerssync.cpp, and an assertion on a
     * debug print is a log-string assertion. This is the observable to assert
     * against, and it is also what a §3 wiring call site should pass into
     * InitializeDoSProtectedSync.
     */
    uint256 GetMinimumChainWork() const;

    /**
     * @brief Validate a single header against its parent
     *
     * @param header Header to validate
     * @param pprev Parent header (nullptr for genesis)
     * @param height Height this header would occupy (pprev->height + 1). Selects
     *        the proof arm together with the chain params: RandomX is skipped ONLY
     *        for a VDF-version header at/after vdfActivationHeight.
     * @return true if header is valid
     */
    bool ValidateHeader(const CBlockHeader& header, const CBlockHeader* pprev, int height);

    // ========================================================================
    // BUG #125: Async Header Validation (Non-blocking)
    // ========================================================================

    /**
     * @brief Quick validation - structure check only (<1ms per header)
     *
     * Validates WITHOUT expensive RandomX PoW check:
     * - Version > 0
     * - nBits non-zero
     * - Parent exists in header chain
     * - Not a duplicate header
     *
     * Use this for immediate validation during ProcessHeaders().
     *
     * @param header Header to validate
     * @param pprev Parent header (nullptr for genesis)
     * @return true if structure is valid
     */
    bool QuickValidateHeader(const CBlockHeader& header, const CBlockHeader* pprev, int headerHeight = -1) const;

    /**
     * @brief Full validation - RandomX PoW check only (50-250ms per header)
     *
     * Performs expensive Proof-of-Work validation using RandomX.
     * Should be called from background validation thread.
     *
     * CHECKPOINT OPTIMIZATION: If height <= highest checkpoint, PoW validation
     * is skipped (returns true) since the block hash is trusted by checkpoint.
     *
     * @param header Header to validate
     * @param height Block height (for checkpoint-aware PoW skip)
     * @return true if PoW is valid (or skipped due to checkpoint)
     */
    bool FullValidateHeader(const CBlockHeader& header, int height);

    /**
     * @brief Queue headers for background PoW validation
     *
     * Headers are quick-validated immediately, then queued for
     * background PoW validation. Returns immediately (non-blocking).
     *
     * @param peer Peer ID that sent the headers
     * @param headers Headers to validate
     * @param budget_charged true when the caller already charged these headers
     *        to the peer's rate window (ChargeHeaderBudget), so the window is
     *        not charged twice; HEADERS messages leave it false
     * @param facts out: what the message taught us (D5 E4), or nullptr
     * @param from_headers_message true when `headers` arrived in a HEADERS message (the worker), false for a
     *        compact block's header (an announcement, not a reply). A connecting HEADERS message is the peer's
     *        reply to our GETHEADERS and clears that peer's outstanding-request entry (upstream
     *        net_processing.cpp:3142); no default, so every caller states which it is.
     * @return true if headers were queued successfully
     */
    bool QueueHeadersForValidation(NodeId peer, const std::vector<CBlockHeader>& headers,
                                   bool budget_charged, HeadersMessageFacts* facts, bool from_headers_message);

    /**
     * @brief D5 E1 ancestry fact: is `hash` the ancestor at height `h` of `best_known` in OUR header tree
     *        (ancestor_at(best_known, h) == hash)? Takes cs_headers itself; the caller holds NO clock section and no
     *        cs_headers (P6: the tree fact is computed with the clock released, then validated by token inside the
     *        admission transaction). Domain (E1): `hash` must be in the tree at exactly height `h`, and `best_known`
     *        in the tree at height >= h; anything else is "not announced" (an unevidenced request, never an error).
     *        A path of kAncestryCacheMinWalk or more steps is kept so that a run of requests along one chain walks
     *        the tree once, not once per request; the cache is cleared wherever mapHeaders erases.
     */
    bool IsAncestorAt(const uint256& best_known, int h, const uint256& hash);
    static constexpr size_t kAncestryCacheMinWalk = 64;
    static constexpr size_t kAncestryCacheMax = size_t(1) << 20;

    /**
     * @brief D5 E4 (headers evidence), once per headers MESSAGE: the connect / more-work decision, the ring records,
     *        the ancestry bits and the watermark repeat, then the clock commit. `facts` is what
     *        QueueHeadersForValidation reported for this message. Lock discipline (section 7 Q1): the connects /
     *        more_work / ancestry facts are computed under cs_headers, cs_headers is RELEASED, and only then is the
     *        tracker wrapper (m_mutex -> clock Txn) called. Called by HeaderProcessorThread, which handles one
     *        message at a time (so one E4 is in flight per peer). `tracker` null = no D5 state (nothing recorded).
     *        Also called by the message-handler thread (HandleCmpctBlock), so the whole call runs under
     *        m_evidence_commit_mutex: a lower-work verdict judged against a stale snapshot cannot overwrite a
     *        higher-work head committed in between.
     */
    void CommitHeadersEvidence(CBlockTracker* tracker, NodeId peer, const std::vector<CBlockHeader>& headers,
                               const HeadersMessageFacts& facts,
                               const std::function<void(bool first_pass)>& between_sections = nullptr);

    /**
     * @brief Queue raw headers for async processing (instant return)
     *
     * Queues headers for background processing without any computation.
     * P2P thread returns immediately (<1ms). Background thread handles
     * hash computation and validation.
     *
     * @param peer Peer ID that sent the headers
     * @param headers Headers to process
     * @return true if headers were queued
     */
    bool QueueRawHeadersForProcessing(NodeId peer, std::vector<CBlockHeader> headers);

    /**
     * @brief Start the background validation worker thread
     *
     * Call once during node initialization.
     *
     * @return true if started successfully
     */
    bool StartValidationThread();

    /**
     * @brief Stop the background validation worker thread
     *
     * Call during node shutdown. Waits for thread to finish.
     */
    void StopValidationThread();

    /**
     * @brief Check if validation thread is running
     *
     * @return true if validation thread is active
     */
    bool IsValidating() const { return m_validation_running.load(); }

    /**
     * @brief Get validation queue depth
     *
     * @return Number of headers waiting for PoW validation
     */
    size_t GetValidationQueueDepth() const;

    /**
     * TEST-ONLY send seam for the GETHEADERS push in RequestHeaders. When a hook is set it is called with
     * (peer, locator) in place of the real push, and its return value is the push verdict (true = queued).
     * Declared everywhere (no class-layout change); DEFINED only under DILITHION_TEST_HOOKS, in test_dilithion's
     * headers_manager object (`make check-no-test-hooks` proves the node binaries carry no such symbol).
     * Pass an empty function to clear.
     */
    static void SetGetHeadersSendHookForTest(std::function<bool(NodeId, const std::vector<uint256>&)> hook);

    /**
     * @brief Request headers from a peer
     *
     * Sends GETHEADERS message with block locator.
     * Locator uses exponential backoff to find common ancestor efficiently.
     *
     * @param peer Peer ID to request from
     * @param hashStart Starting hash for locator (usually current tip)
     * @return true only when the GETHEADERS was queued; false when the push was refused
     *         (peer gone, send queue at its hard cap) or there is no connection manager or message processor
     */
    bool RequestHeaders(NodeId peer, const uint256& hashStart);

    /// One constant for the per-peer GETHEADERS window (upstream HEADERS_RESPONSE_TIME, net_processing.cpp:62).
    static constexpr int HEADERS_RESPONSE_TIME_SECS = 120;

    /**
     * @brief Discovery entry point (port of Bitcoin Core MaybeSendGetHeaders): ask `peer` for headers unless a
     *        request to that same peer is outstanding and at most HEADERS_RESPONSE_TIME_SECS old.
     *
     * The check and the reservation are one critical section under cs_headers; the push happens after it is
     * released. A refused push erases the reservation (only if it is still ours, by token).
     * @return true only when the GETHEADERS was queued
     */
    bool MaybeSendGetHeaders(NodeId peer, const uint256& hashStart);

    /**
     * @brief Ask `peer` for headers with the locator built from the PARENT of our best header (port of the
     *        initial-sync request in Bitcoin Core net_processing.cpp:5942-5966, which uses pprev so that a peer
     *        on our chain answers with at least our tip). At genesis the best header has no parent and the
     *        ordinary locator from the tip is used. Goes through the same per-peer limiter as every other
     *        discovery request; no pipeline is started and the headers sync peer is not changed.
     * @return true only when the GETHEADERS was queued
     */
    bool MaybeSendGetHeadersFromBestParent(NodeId peer);

    /// An empty HEADERS message from `peer` is its answer to our request: clear that peer's entry
    /// (upstream net_processing.cpp:3078). Takes cs_headers; holds nothing else.
    void OnEmptyHeadersReply(NodeId peer);

    /// Erase entries older than `max_age_secs` (belt and braces over the write rule). Returns the number erased.
    size_t SweepGetHeadersOutstanding(int max_age_secs);

    /**
     * @brief Add header when block is activated in chain (Bug #40)
     *
     * Called by CChainState when a new block becomes the chain tip.
     * Updates HeadersManager's internal state to track newly activated blocks.
     *
     * @param header Block header that was activated
     * @param hash Hash of the activated block
     * @param indexHeight Height of the block in the block index, or -1 when the
     *        caller has no index entry
     * @param indexChainWork Cumulative chainwork of the block in the block index,
     *        or null when the caller has no index entry
     *
     * The block index is the record of an activated block's height and chainwork.
     * When both index values are present they are stored for a new entry, and
     * they correct an existing entry; the header map's own parent link is only
     * the fallback for callers without a chainstate (indexHeight < 0 or a null
     * indexChainWork).
     */
    void OnBlockActivated(const CBlockHeader& header, const uint256& hash,
                          int indexHeight = -1, const uint256& indexChainWork = uint256());

    /**
     * Back-fill the header map with the activated tip's ancestors that it is missing. Only the final tip of
     * an ActivateBestChain call reaches OnBlockActivated, so after a body-only reorg of depth >= 2 the
     * intermediate blocks are absent and a sibling branch forking at one of them is refused. Called by the
     * tip-update callback BEFORE OnBlockActivated(tip): when the tip's parent is already in the map nothing
     * more happens (one cs_headers hold). Otherwise the parent and its ancestors are read from the block
     * index by value (chainstate.GetActivatedAncestors: cs_main taken and released, at most
     * Consensus::MAX_REORG_DEPTH of them), and those above the first one already in the map are stored,
     * oldest first, with the index height and chainwork (AdmitHeader and the height index, the same stores
     * OnBlockActivated makes for a new entry; an ancestor whose index chainwork is null takes the
     * parent-derived height and work, the same fallback as OnBlockActivated, so a null work is never stored).
     *
     * Locks: cs_headers alone, then cs_main alone, then cs_headers alone: the three are taken in sequence and
     * never held together by this function. Inside the last cs_headers hold, with the chain selector on
     * (DILITHION_USE_NEW_CHAIN_SELECTOR=1) ProcessNewHeader runs per stored ancestor, and it takes cs_main
     * UNDER cs_headers. That is the same direction (cs_headers, then cs_main) as the existing
     * ProcessNewHeader call sites in headers_manager.cpp (the header-processing paths and OnBlockActivated's
     * own call), so it adds no edge and no cycle; "never nested" above means this function's own two lock scopes, not the callee's.
     * The best header is not moved here: the tip's own OnBlockActivated does that.
     *
     * INVARIANT the early return (parent present: stop) and the "first present ancestor" stop rely on: every
     * header in the map has its ancestry present within the bound (MAX_REORG_DEPTH), so a present header means
     * everything below it is present too. It holds, apart from the residual named in the second point, because
     *   - AdmitHeader refuses a header only on FixedNBitsHeaderCheck, and consensus requires that very nBits of
     *     every block of a fixed-nBits chain (GetNextWorkRequired returns genesisNBits for every DilV and
     *     regtest block: pow.cpp:1286-1291). An ancestor read from the block index is an activated, validated
     *     block, so AdmitHeader cannot refuse it;
     *   - the main doors insert only parent-connected headers (ProcessHeaders needs the parent present) or a
     *     contiguous run (BulkLoadHeaders: its run starts at the active chain's first block, so every entry has
     *     its parent in the map). Five other ways an entry with its ancestry absent can enter the map are
     *     named here, and the invariant does not claim they cannot happen:
     *       (1)-(2) the two below-checkpoint fast paths (the "skip the PoW check, but store" branches of
     *         ProcessHeaders and of the pipeline batch path) store a header at its expected height when its
     *         parent is absent;
     *       (3) the redownload store (the pow_validated_headers loop) stores one at height 1 with no parent;
     *       (4) this back-fill's own capped run: when the run is cut at the reorg depth, its oldest fetched
     *         ancestor is stored with its block-index height and work while its map parent is absent (at
     *         most MAX_REORG_DEPTH below the activated block; a later tip whose first present ancestor is
     *         that entry forks at or above it, and a fork below it is deeper than the reorg bound);
     *       (5) the pipeline batch path's ABOVE-checkpoint store, when the parent was erased while cs_headers
     *         was released across its STEP 1: both "BUG:" parent-lookup branches fall through with
     *         pprev == nullptr, the entry takes height 1 and is stored with no parent (a race window,
     *         pre-existing; headers_manager.cpp, the "Queue above-checkpoint" admit).
     *     Each is a header with its ancestry absent that the early return would trust. (1)-(3) are the
     *     contract's known residual 2A.2(b): recorded, not fixed by this change; (4) is bounded as stated and
     *     (5) is recorded, not fixed.
     * The `break` on a refusal is the right shape for the same reason: inserting the NEARER ancestors after a
     * refused older one would put a header in the map whose parent is absent, i.e. create the very gap the
     * invariant rules out. (The invariant can already be false for the parentless entries (1)-(5) named above; this
     * back-fill adds none beyond (4).)
     */
    void BackfillActivatedAncestors(const CChainState& chainstate, const CBlockHeader& tipHeader);

    /**
     * @brief Bulk-load headers from an already-validated chain during startup
     *
     * Much faster than calling OnBlockActivated per-block because it:
     * - Skips per-header UpdateBestHeader comparisons and logging
     * - Skips per-header fork detection
     * - Sets best header once at the end
     *
     * Safe because the chain is already validated and stored on disk.
     *
     * @param chain Blocks from genesis (front) to tip (back)
     */
    void BulkLoadHeaders(const std::vector<ActiveChainHeader>& chain);

    /**
     * @brief Generate block locator for sync
     *
     * Exponential backoff, in the shape of Bitcoin Core's:
     * - Start from the tip (or the headers height, whichever is higher)
     * - Ten single-height steps, then double: 1,1,...,1, 2, 4, 8, 16, ...
     * - Stop at 32 entries
     *
     * NOT "always include genesis" - that line was here and it is FALSE.
     * [censused, every start 0..200000] genesis is emitted if and only if
     * startHeight <= 10 OR startHeight == 8 + 2^m for m >= 2 - that is {0..10}
     * and {12, 16, 24, 40, 72, 136, 264, ...}, 27 values below 200000. For every
     * other start the doubling steps past zero and the loop exits without ever
     * emitting it (start 1000 stops at 480; start 250000 stops at 118920).
     * A peer whose fork point lies below the oldest entry cannot find a common
     * ancestor from this locator. That is PRE-EXISTING behaviour, identical on
     * origin/main, and changing it changes what goes on the wire - see the note
     * at LocatorHeightPattern.
     *
     * @param hashTip Caller's preferred starting point. NOT used to root the
     *        walk (BUG #178 Part 2 — see GetLocatorImpl); RequestHeaders
     *        prepends it to the returned locator.
     * @return Vector of block hashes for locator
     */
    std::vector<uint256> GetLocator(const uint256& hashTip);

    /**
     * @brief Check if node is currently syncing headers
     *
     * @return true if actively downloading headers from peers
     */
    bool IsSyncing() const;

    /**
     * @brief Get current header sync progress
     *
     * @return Percentage (0.0 to 1.0) of headers downloaded
     */
    double GetSyncProgress() const;

    /**
     * @brief Get best header (tip of header chain)
     *
     * @return Pointer to best header, nullptr if none
     */
    const CBlockHeader* GetBestHeader() const;

    /**
     * @brief Get best header hash
     *
     * @return Hash of best header
     */
    uint256 GetBestHeaderHash() const;

    /**
     * @brief Get best header height (VALIDATED headers)
     *
     * @return Height of best validated header chain
     */
    int GetBestHeight() const;

    /**
     * @brief Atomic sync-state snapshot — single cs_headers acquisition.
     *
     * Phase 10 PR10.2: eliminates the multi-lock-acquisition tip-skew race
     * documented at Phase 9 PR9.6-RT-MEDIUM-2 (a). Calling
     * GetSyncProgress() / GetBestHeight() / GetBestHeaderHash() in
     * sequence acquires cs_headers three times; a header arriving
     * between calls can shift the tip, leaving height + hash referring
     * to different blocks. This getter reads all three under ONE lock,
     * guaranteeing internal consistency of the returned snapshot.
     *
     * @return SyncSnapshot { progress, best_height, best_hash }
     */
    struct SyncSnapshot {
        double progress;       ///< 0.0–1.0; 0.0 if no peers
        int best_height;       ///< Best validated header chain tip height
        uint256 best_hash;     ///< Best validated header chain tip hash
    };
    SyncSnapshot GetSyncSnapshot() const;

    /**
     * @brief Get best header hash (from chain tips tracker)
     *
     * @return Hash of best validated header tip
     */
    uint256 GetBestHash() const;

    /** @brief Get total headers ever processed (monotonic counter for fork catch-up tracking) */
    uint64_t GetProcessedCount() const { return m_headers_processed_count.load(); }

    /**
     * @brief Clear pending header sync state (Bug #195 fix)
     *
     * Called when switching header sync peers after a stall. Clears m_last_request_hash
     * and m_last_sent_locator_hash so that:
     * 1. Next SyncHeadersFromPeer() uses hashBestHeader (our validated tip)
     * 2. Dedup check doesn't block the new request
     */
    void ClearPendingSync(const char* why);

    /**
     * HOSTLOOP C1: the last chain break a best-chain walk found (GetBestChainHashAtHeight returned null).
     * Returns false when none was recorded. Takes cs_headers; call without holding it.
     */
    bool GetChainBreak(int& height, uint256& missing_parent) const;

    /// HOSTLOOP C3: what RecoverHeaderGap did. SENT: the request was pushed. DEFERRED: the per-peer limiter refused (a
    /// request to that peer is outstanding); nothing else was touched. PUSH_FAILED: the limiter admitted it but the push
    /// was refused.
    enum class GapRecoveryResult { SENT, DEFERRED, PUSH_FAILED };

    /**
     * HOSTLOOP C3: the header-gap recovery request. Sends `peer` a GETHEADERS whose first locator entry is `hashStart`
     * (the active chain's tip, which is the first entry of a locator built from the connected prefix), through the
     * per-peer limiter. Only when the limiter admits the send: the pending-request state is cleared (ClearPendingSync)
     * and the recorded missing parent is erased from the rejected-hash memo, so a header this node once rejected can come
     * back in the reply. A refused firing changes nothing. Takes cs_headers; call without holding it.
     */
    GapRecoveryResult RecoverHeaderGap(NodeId peer, const uint256& hashStart);

    /// HOSTLOOP C3: recovery sends answered by a connecting reply from the peer they went to, since the last reset.
    int GapRecoveryConnectedReplies() const;
    void ResetGapRecoveryReplies();

    /**
     * @brief Get highest header height we've REQUESTED (not yet received/validated)
     *
     * Used for header prefetch pipeline - request next batch before current completes.
     *
     * @return Height of highest requested headers
     */
    int GetRequestedHeight() const { return m_headers_requested_height.load(); }

    /**
     * @brief Update the requested height after sending GETHEADERS
     *
     * @param height New requested height
     */
    void SetRequestedHeight(int height) { m_headers_requested_height.store(height); }

    /**
     * @brief Single entry point for requesting headers from a peer (SSOT)
     *
     * All header requests go through this function. It handles:
     * - Deduplication (won't request if already requested up to peer_height)
     * - Correct locator hash (uses m_last_request_hash, not validated tip)
     * - Tracking (updates m_headers_requested_height)
     *
     * @param peer Peer to request from
     * @param peer_height Peer's advertised height
     * @param force If true, bypass dedup check (used for INV-triggered requests)
     * @return true if a request was sent, false if skipped (already requested)
     */
    bool SyncHeadersFromPeer(NodeId peer, int peer_height, bool force = false);

    /**
     * @brief The INV-triggered header request (an announcement named a block we do not have). Builds the same locator
     *        and keeps the same tracking as a forced SyncHeadersFromPeer, behind the per-peer check-and-reserve of
     *        MaybeSendGetHeaders: a peer with a request outstanding for at most HEADERS_RESPONSE_TIME_SECS is not asked
     *        again. After a connecting reply the connected-path continuation asks that peer for more, an empty reply
     *        clears the entry on the handler thread, and other announcers are unaffected.
     * @return true only when the GETHEADERS was queued
     */
    bool RequestHeadersOnAnnouncement(NodeId peer, int peer_height);

    /**
     * @brief Get header by hash
     *
     * @param hash Block hash to lookup
     * @param header Output parameter for header
     * @return true if found
     */
    bool GetHeader(const uint256& hash, CBlockHeader& header) const;

    /**
     * @brief Check if we have a specific header
     *
     * @param hash Block hash to check
     * @return true if header exists in storage
     */
    bool HaveHeader(const uint256& hash) const;

    /**
     * @brief Get height for a given block hash (IBD optimization)
     *
     * Reverse lookup: given a RandomX hash, return the block height.
     * Used to identify incoming blocks by looking up their parent's height.
     *
     * @param hash RandomX hash of the block
     * @return Height of block, or -1 if not found
     */
    int GetHeightForHash(const uint256& hash) const;

    /**
     * @brief Get all headers at a specific height (for fork detection)
     *
     * @param height Block height
     * @return Vector of hashes at that height
     */
    std::vector<uint256> GetHeadersAtHeight(int height) const;

    /**
     * @brief Get the RandomX hash for block requests at a given height
     *
     * During IBD, headers are stored by FastHash. This function returns
     * the RandomX hash needed for GETDATA block requests.
     *
     * @param height Block height
     * @return RandomX hash of the block (for network requests)
     */
    uint256 GetRandomXHashAtHeight(int height) const;

    // Peer management

    /**
     * @brief Notify manager that a peer connected
     *
     * Initializes sync state for this peer
     *
     * @param peer Peer ID
     */
    void OnPeerConnected(NodeId peer);

    /**
     * @brief Notify manager that a peer disconnected
     *
     * Cleans up sync state for this peer
     *
     * @param peer Peer ID
     */
    void OnPeerDisconnected(NodeId peer);

    /**
     * @brief Charge n headers against the peer's HEADERS rate window (takes
     * cs_headers). The existing 5000/60s bound, exposed so the cmpctblock
     * pre-gate shares the budget with HEADERS messages.
     * @return false if the peer is over budget
     */
    bool ChargeHeaderBudget(NodeId peer, size_t n);

    /**
     * @brief The header-admission rules the HEADERS path applies beyond
     * QuickValidateHeader + FullValidateHeader, exposed so the cmpctblock
     * pre-gate judges a header by the same rules.
     *  - HeaderMeetsFixedNBitsRule: AdmitHeader's fixed-nBits rule (DilV /
     *    regtest, any version). Refused unscored on the HEADERS path.
     *  - HeaderMeetsCheckpoint: header-time checkpoint (CheckpointCheckHeader).
     *    Scored 20 on the HEADERS path.
     * (A previously-rejected hash is IsHashRejected, also scored 20.)
     */
    bool HeaderMeetsFixedNBitsRule(const CBlockHeader& header) const;
    bool HeaderMeetsCheckpoint(int height, const uint256& hash) const;

    //! Which proof checker this manager selected for the configured chain.
    //!
    //! Reports the DECISION, not the object, so it stays meaningful if the
    //! concrete checker types ever change. Exists because the selection was
    //! cross-wired — it keyed on IsDilV(), which is false on testnet and regtest
    //! even though both are VDF-from-genesis — and a defect nothing can observe
    //! is a defect nothing can regression-test. The alternative was asserting on
    //! a proxy, which would not have caught the original bug either.
    bool UsesVdfProofChecker() const { return m_uses_vdf_proof_checker; }

    /**
     * @brief False when NO correct proof checker exists for this network.
     *
     * True for DIL (RandomX) and for the VDF chains whose producer emits a
     * constant nBits (DilV, regtest). FALSE for a VDF-from-genesis network that
     * RETARGETS — testnet today — where the VDF checker's equality rule and the
     * RandomX checker's hash-under-target rule are both wrong.
     * InitializeDoSProtectedSync refuses when this is false.
     */
    bool ProofCheckerSupportsNetwork() const { return m_proof_checker_supports_network; }

    /**
     * @brief Check if we should fetch headers from this peer
     *
     * Rate limiting: Don't request too frequently from same peer
     *
     * @param peer Peer ID to check
     * @return true if we should request headers
     */
    bool ShouldFetchHeaders(NodeId peer) const;

    /**
     * @brief Mark peer as having sent us a header
     *
     * Updates peer sync state tracking
     *
     * @param peer Peer ID
     * @param hash Last header hash received
     * @param height Height of last header
     */
    void UpdatePeerState(NodeId peer, const uint256& hash, int height);

    /**
     * @brief Store peer's starting height from VERSION message (BUG #62)
     *
     * Called when receiving VERSION message to track peer's announced chain height.
     * Used to determine if we should request headers from this peer.
     *
     * @param peer Peer ID
     * @param height Peer's announced chain height from VERSION message
     */
    void SetPeerStartHeight(NodeId peer, int height);

    /**
     * @brief Get peer's starting height from VERSION message (BUG #62)
     *
     * @param peer Peer ID
     * @return Peer's announced starting height, or 0 if not known
     */
    int GetPeerStartHeight(NodeId peer) const;

    // Diagnostic/monitoring

    /**
     * @brief Get number of headers stored
     *
     * @return Count of headers in memory
     */
    size_t GetHeaderCount() const;

    /**
     * @brief Get estimated memory usage
     *
     * @return Bytes used by header storage
     */
    size_t GetMemoryUsage() const;

    /**
     * @brief Clear all headers (for testing or reorg)
     *
     * Warning: This clears the entire header chain!
     */
    void Clear();

    /**
     * @brief Clear headers above a given height (for fork resync)
     *
     * Keeps headers at heights 0 through keepHeight, removes all above.
     * Used during fork resync to preserve the common ancestor chain.
     *
     * BUG #194 FIX: When there are multiple headers at keepHeight (competing forks),
     * use preferredHash to select the correct one (matching chainstate).
     *
     * @param keepHeight The highest height to keep (fork point)
     * @param preferredHash If provided, select this hash at keepHeight when multiple exist
     */
    void ClearAboveHeight(int keepHeight, const uint256& preferredHash = uint256());

    // ========================================================================
    // Bug #150 Fix: Fork Management API
    // ========================================================================

    /**
     * @brief Check if we have competing chain forks
     *
     * @return true if more than one chain tip exists
     */
    bool HasCompetingForks() const;

    /**
     * @brief Get number of competing chain tips
     *
     * @return Number of chain tips (1 = no forks, >1 = competing forks)
     */
    size_t GetForkCount() const;

    /**
     * @brief Get debug info about all chain tips
     *
     * @return Human-readable fork status string
     */
    std::string GetForkDebugInfo() const;

    // PR5.2.B (2026-04-26): GetChainTipsTracker() retired. Callers wanting
    // tip enumeration should use HasCompetingForks() / GetForkCount() /
    // GetForkDebugInfo() which now derive from setChainTips directly.
    //
    // Two compatibility helpers for external callers (ibd_coordinator)
    // that previously walked ChainTipsTracker:
    //   GetBestHeaderChainWork() — max chain_work across known tips
    //   GetCompetingHeaderTips() — vector of (hash, height, chainWork) tuples
    // These walk setChainTips + mapHeaders. Phase 6 HeadersManager rewrite
    // retires both as ibd_coordinator stops needing them.

    /// Per-tip info exposed to external callers (formerly ChainTip from
    /// chain_tips_tracker.h).
    struct HeaderTipInfo {
        uint256 hash;
        int height;
        uint256 chainWork;
    };

    /// Returns the maximum chain_work observed across known tips, or
    /// uint256() if no tips are known.
    uint256 GetBestHeaderChainWork() const;

    /// Returns all known tips (one entry per setChainTips member).
    std::vector<HeaderTipInfo> GetCompetingHeaderTips() const;

    /**
     * @brief Build a map of storage hashes for a fork's ancestry
     *
     * Walks from tipHash down to (but not including) forkPointHeight,
     * returning the storage hash at each height. Used for fork membership
     * verification - blocks can check if their hash matches expected.
     *
     * @param tipHash       Storage hash of the fork tip (from competing tips)
     * @param forkPointHeight Height where fork diverges (exclusive - not included)
     * @param[out] ancestryHashes Map of height -> storage hash
     * @return true if ancestry walk succeeded, false if hash not found or broken chain
     */
    bool BuildForkAncestryHashes(const uint256& tipHash, int32_t forkPointHeight,
                                  std::map<int32_t, uint256>& ancestryHashes) const;

    /**
     * @brief Get the parent hash of a header (storage hash domain)
     *
     * @param hash Storage hash of the header
     * @param[out] parentHash Storage hash of the parent
     * @return true if header found and has a parent, false otherwise
     */
    bool GetParentHash(const uint256& hash, uint256& parentHash) const;

    /**
     * @brief Prune orphaned headers to bound memory usage
     *
     * Removes headers that are:
     * - Not on any chain with >=50% of best chain work
     * - More than ORPHAN_HEADER_EXPIRY_BLOCKS behind best tip
     * - Older than ORPHAN_HEADER_EXPIRY_SECONDS
     *
     * Called periodically during header processing.
     *
     * @return Number of headers pruned
     */
    size_t PruneOrphanedHeaders();

    /**
     * @brief Get count of headers not on the best chain
     *
     * @return Number of orphaned headers
     */
    size_t GetOrphanedHeaderCount() const;

    // ========================================================================
    // Rejected Hash Tracking (for blocks that failed validation)
    // ========================================================================

    /**
     * @brief Invalidate a header and all its descendants
     *
     * Called when a block fails DFMP/MIK validation. Removes the header
     * and all descendants from mapHeaders, and tracks the hashes to
     * prevent re-acceptance if the header is re-received.
     *
     * @param hash RandomX hash of the invalid header
     * @return Number of headers removed (including descendants)
     */
    size_t InvalidateHeader(const uint256& hash);

    /**
     * @brief Invalidate `hash` and its descendants as "refused, not scored".
     *
     * For a refusal that is no fault of the sender: a block whose reward shape is wrong (CheckRewardShape), which a
     * node that has not updated passes on honestly. Same as InvalidateHeader (the header and its stored descendants
     * are removed and remembered as refused), except that the two places that score a sender for a refused header
     * (the headers route and the compact block route) drop it with no score. A hash that is already refused for a
     * scoring reason stays scored.
     */
    size_t InvalidateHeaderUnscored(const uint256& hash);

    /**
     * @brief If `parent` is "refused, not scored", `hash` (a header or block that names it as its parent) is too: it is
     * remembered the same way and the answer is true. Otherwise nothing changes and the answer is false.
     *
     * The stored descendants of a refused block are refused with it (InvalidateHeaderUnscored); this is the same for one
     * that arrives later. A node that has not updated follows such a chain honestly and passes on every block of it. Its
     * parent can never be stored here, so without this each one would look like a block with an unknown parent: the peer
     * would be asked for headers again each time, and counted as relaying fork blocks, which scores.
     */
    bool RefuseChildOfUnscored(const uint256& parent, const uint256& hash);

    /**
     * @brief Invalidate `hash` (as InvalidateHeader) ONLY if the premise holds,
     * with cs_headers held across BOTH the premise and the invalidation, so the
     * action is atomic with its premise (v4.6.0 panel R2-1 / LF-1).
     *
     * `premise` runs under cs_headers and may take cs_main: that is the FORWARD
     * direction of the one rule (FORWARD = cs_headers -> cs_main; chain.h,
     * MainLockGuard "LOCK ORDER"). Under both it may take CIdentityDB::m_mutex (a
     * leaf) and nothing else. It must not call any CHeadersManager method
     * (cs_headers is a std::mutex: self-deadlock), take anything ordered before
     * cs_headers (net.h:459-462), or install a test pause that takes either lock.
     * The lock that makes its verdict true must still be held when the header is
     * invalidated, so the premise is handed `commit` and calls it from INSIDE its
     * own locked scope once the verdict is taken; `commit` invalidates under the
     * cs_headers this call already holds. A premise that does not hold returns
     * without calling it.
     * Measured: p2p14_lock_inversion_tsan_tests arm `invalidate-if`.
     *
     * @return true iff `commit` ran (the header was invalidated).
     */
    bool InvalidateHeaderIf(const uint256& hash,
                            const std::function<void(const std::function<void()>& commit)>& premise);

    /**
     * @brief Check if a hash was previously rejected
     *
     * @param hash RandomX hash to check
     * @return true if hash is in the rejected set
     */
    bool IsHashRejected(const uint256& hash) const;

    /**
     * @brief Refused for a scoring reason: the sender of such a header is scored 20. False for a hash refused only
     * as "refused, not scored" (InvalidateHeaderUnscored), and for a hash that is not refused at all.
     */
    bool IsHashRejectedScored(const uint256& hash) const;

    /** @brief Refused only as "refused, not scored": dropped with no score. */
    bool IsHashRejectedUnscored(const uint256& hash) const;

    /**
     * @brief Get count of rejected hashes
     *
     * @return Number of hashes in rejected set
     */
    size_t GetRejectedHashCount() const;

    /**
     * @brief Clear all rejected hashes (for testing/reset)
     */
    void ClearRejectedHashes();

    // ========================================================================
    // Fork Recovery Synchronization API
    // ========================================================================

    /**
     * @brief Pause header processing for fork recovery
     *
     * Blocks until all in-progress header processing completes.
     * Does NOT clear queues - work will resume when ResumeHeaderProcessing() is called.
     * Thread-safe: can be called from main thread while worker threads run.
     *
     * CRITICAL: Must be called before modifying chainstate during fork recovery
     * to prevent async workers from accessing invalidated CBlockIndex pointers.
     */
    void PauseHeaderProcessing();

    /**
     * @brief Resume header processing after fork recovery
     */
    void ResumeHeaderProcessing();

    /**
     * @brief Check if header processing is paused
     */
    bool IsHeaderProcessingPaused() const { return m_processing_paused.load(); }

    // Read-only observability: the number of this object's worker threads that
    // are currently inside their loop (a trivial const getter over the existing
    // atomic). UNCONDITIONAL -- never under a macro -- so the class layout is
    // identical in every translation unit (no ODR split); the unwind test
    // seam in main reads it for its startup barrier.
    int LiveThreadCount() const { return m_live_threads.load(); }
    // Read-only: threads (hash workers + the processor) successfully started by
    // the last StartValidationThread(), counted at LAUNCH.
    int SpawnedThreadCount() const { return m_spawned_threads.load(); }

private:
    /** InvalidateHeader's body. Caller MUST hold cs_headers. */
    size_t InvalidateHeaderLocked(const uint256& hash, bool scored = true);

    /** Insert into the refused list (and, when not scored, into the unscored subset), then trim. Caller holds cs_headers. */
    void AddRejectedLocked(const uint256& hash, bool scored);
    /** Evict the oldest half of the refused list when it is over its bound; the unscored subset follows. Caller holds cs_headers. */
    void TrimRejectedLocked();

    /**
     * @brief Build block locator - caller MUST hold cs_headers
     *
     * This is the implementation of GetLocator without lock acquisition.
     * Used internally by functions that already hold cs_headers to avoid deadlock.
     *
     * Resolves ancestor hashes BY VALUE under cs_main while holding cs_headers
     * (ResolveLocatorHashes): the FORWARD direction of the one lock rule
     * (FORWARD = cs_headers -> cs_main; chain.h, MainLockGuard "LOCK ORDER").
     * No CBlockIndex* survives the cs_main release (P2P-16).
     * [HISTORICAL: this used to read "DEADLOCK FIX: obtain the tip BEFORE
     * acquiring cs_headers to avoid cs_headers/cs_main deadlock". The deadlock
     * was the REVERSE edge, removed by #183; the pre-fetch survives for
     * pointer lifetime, not lock order.]
     *
     * @param hashTip UNUSED, on purpose. BUG #178 (Part 2): the locator is
     *        always exponential and never rooted at a caller hash, because a
     *        peer lacking that hash would fall back to genesis instead of
     *        finding the fork point. RequestHeaders prepends the caller's start
     *        to the finished locator instead. Kept so the call path reads
     *        coherently; see the note in GetLocatorImpl.
     * @param chainstateHashes P2P-16: height->hash for the chainstate side,
     *        resolved BY VALUE under cs_main before cs_headers was taken. This
     *        used to be a raw CBlockIndex* from GetTip(), which releases cs_main
     *        before returning — the walk then dereferenced it with no lock while
     *        the header thread could evict that index (use-after-free).
     * @param chainstateHeight Pre-fetched chainstate height
     * @return Vector of block hashes for locator
     */
public:
    /**
     * TEST-ONLY forwarder to GetLocatorImpl (PR #194 regression test).
     *
     * The defect being pinned is WIRING, not arithmetic: the walk must consume
     * the start it is GIVEN and look its chainstate entries up in the map the
     * caller resolved for that start. A test that exercises the height-schedule
     * function alone cannot see that — mine did not, and its RED arm survived.
     * This reaches the real code path.
     */
    /**
     * The hashStart prepend RequestHeaders applies to the exponential locator
     * (NETH-1 R2e). Returns true when it inserted. Static so the sent-locator size
     * (builder output + this prepend) is testable against the getheaders size row.
     */
    static bool PrependLocatorStart(std::vector<uint256>& locator, const uint256& hashStart);

    std::vector<uint256> GetLocatorImplForTest(const uint256& hashTip,
                                               int startHeight,
                                               const std::map<int, uint256>& chainstateHashes,
                                               int chainstateHeight) const
    {
        std::lock_guard<std::mutex> lock(cs_headers);
        return GetLocatorImpl(hashTip, startHeight, chainstateHashes, chainstateHeight);
    }

    /**
     * TEST-ONLY forwarder to ResolveChainstateHashes (external review r3, G8).
     *
     * The resolver-side regression tests go straight to
     * CChainState::ResolveLocatorHashes on a LOCAL chainstate, which leaves this
     * wrapper - the thing production actually calls - unpinned. This forwarder
     * lets one test assert the wrapper agrees with a single snapshot of the
     * resolver on the SAME chainstate, which is what makes the no-tip remap and
     * the null-dropping machine-held rather than comment-held.
     */
    std::map<int, uint256> ResolveChainstateHashesForTest(int headersHeight,
                                                          int* chainstateHeightOut) const
    {
        return ResolveChainstateHashes(headersHeight, chainstateHeightOut);
    }

private:
    std::vector<uint256> GetLocatorImpl(const uint256& hashTip,
                                        int startHeight,
                                        const std::map<int, uint256>& chainstateHashes,
                                        int chainstateHeight) const;

    /**
     * P2P-16 helper. Best-header height. CALLER MUST HOLD cs_headers.
     *
     * Named "...Locked" so a future reader cannot call it from an unlocked
     * context by accident — the two P2P-16 call sites take a short cs_headers
     * scope purely to ask this, then release before touching cs_main.
     */
    int BestHeaderHeightLocked() const;

    /**
     * P2P-16 helper. Resolve the chainstate half of a locator to VALUES.
     *
     * Takes NO lock itself and MUST be called with cs_headers NOT held: it goes
     * to the chainstate, which takes cs_main, and cs_main under cs_headers is
     * the inversion P2P-14/15 closed.
     */
    std::map<int, uint256> ResolveChainstateHashes(int headersHeight,
                                                   int* chainstateHeightOut) const;

    /**
     * @struct PeerSyncState
     * @brief Tracks basic synchronization state for each peer
     *
     * Note: For DoS-protected header sync, see HeadersSyncState class.
     */
    struct PeerSyncState {
        uint256 hashLastHeader;             ///< Last header received from this peer
        int nSyncHeight;                    ///< Height peer claims to have
        std::chrono::time_point<std::chrono::steady_clock> lastUpdate;  ///< Last time we heard from peer
        bool syncing;                       ///< Currently syncing from this peer

        PeerSyncState() : nSyncHeight(0), syncing(false) {
            lastUpdate = std::chrono::steady_clock::now();
        }
    };

    //! Per-peer DoS-protected header sync state (Bitcoin Core two-phase)
    // LP-10 §2.1b: SHARED ownership, deliberately, not unique.
    //
    // ProcessHeadersWithDoSProtection must call ProcessNextHeaders (header
    // validation, expensive) WITHOUT holding cs_headers, or it serialises the
    // header path. But OnPeerDisconnected erases from this map under cs_headers
    // from the net thread. With unique_ptr, a disconnect concurrent with that
    // call destroys the object mid-dereference -- a use-after-free, not merely a
    // race. A shared_ptr lets a caller take a reference under the lock, release
    // the lock, and keep the state alive for the duration of the call even if
    // the map entry is erased underneath it.
    std::map<NodeId, std::shared_ptr<HeadersSyncState>> mapHeadersSyncStates;

    /**
     * @struct HeaderWithChainWork
     * @brief Header with accumulated chain work for fork selection
     *
     * Bug #46 Fix: Added parent pointer to support multiple competing chains.
     * This enables proper chain reorganization when nodes have diverged chains.
     */
    struct HeaderWithChainWork {
        CBlockHeader header;
        uint256 chainWork;                  ///< Accumulated PoW from genesis
        int height;                         ///< Height in chain
        uint256 hashPrevBlock;              ///< Parent hash (cached from header)
        uint256 randomXHash;                ///< IBD: RandomX hash for block requests (learned from child)

        HeaderWithChainWork() : height(0) {
            hashPrevBlock = uint256();
            randomXHash = uint256();
        }
        HeaderWithChainWork(const CBlockHeader& h, int ht)
            : header(h), height(ht) {
            hashPrevBlock = h.hashPrevBlock;
            randomXHash = uint256();  // Populated later from child's hashPrevBlock
        }
    };

    // Header storage
    std::map<uint256, HeaderWithChainWork> mapHeaders;     ///< RandomX hash -> Header mapping
    std::map<int, std::set<uint256>> mapHeightIndex;       ///< Height -> RandomX hashes (for fork detection)

    // NOTE: mapRandomXToFastHash removed - we now use RandomX hash for all storage
    // This simplifies code and eliminates hash type mismatch bugs

    // Best header tracking
    uint256 hashBestHeader;                 ///< Hash of best header (most work)
    int nBestHeight;                        ///< Height of best header (VALIDATED)

    // Header prefetch tracking (for pipeline efficiency)
    std::atomic<int> m_headers_requested_height{0};  ///< Highest height we've REQUESTED (not yet received)
    uint256 m_last_request_hash;                     ///< Hash of last RECEIVED header (for locator) - protected by cs_headers
    uint256 m_last_sent_locator_hash;                ///< Hash we last SENT request for (for dedup) - protected by cs_headers

    // Per-peer GETHEADERS limiter (POLLGAP P1; replaces the node-wide 30 s header-sync flag). All under cs_headers.
    // Write rule: every entry is written BEFORE its push and never after; the only writes after a push are erases.
    struct GetHeadersEntry {
        std::chrono::steady_clock::time_point when;   ///< last reservation (a later reserve refreshes it)
        uint64_t token;                               ///< identifies the reservation, so a refusal erases only its own
    };
    std::map<NodeId, GetHeadersEntry> m_getHeadersOutstanding;
    uint64_t m_getHeadersTokenNext{0};

    /// Reserve (write the entry) for `peer`, overwriting any entry; returns the token. Caller holds cs_headers.
    uint64_t ReserveGetHeadersLocked(NodeId peer);
    /// Build the locator and push (or consult the test seam). On a refused push erase the entry only if its token
    /// is still `token`. Takes cs_headers briefly; the push itself runs with it released.
    bool RequestHeadersReserved(NodeId peer, const uint256& hashStart, uint64_t token);
    /// The P1 check-and-reserve of MaybeSendGetHeaders as one locked helper (the ORPHAN return uses it): an entry
    /// for `peer` at most HEADERS_RESPONSE_TIME_SECS old refuses (nothing returned); otherwise the entry is written
    /// and its token returned. Touches no other state and does not push. Caller holds cs_headers and pushes AFTER
    /// releasing it, through RequestHeadersReserved(peer, hash, token).
    std::optional<uint64_t> ReserveGetHeadersIfIdleLocked(NodeId peer);
    /// The body of SyncHeadersFromPeer / RequestHeadersOnAnnouncement. `gated` makes the request pass the per-peer
    /// check-and-reserve first (returning false, with no tracking touched, while this peer has a request outstanding).
    bool SyncHeadersFromPeerImpl(NodeId peer, int peer_height, bool force, bool gated);
    /// Erase `peer`'s entry, whatever its token. Caller holds cs_headers.
    void ClearGetHeadersOutstandingLocked(NodeId peer);
    /// As above, taking cs_headers.
    void ClearGetHeadersOutstanding(NodeId peer);

    // Fork catch-up tracking: counts headers processed even when nBestHeight doesn't change
    std::atomic<uint64_t> m_headers_processed_count{0};              ///< Total headers ever processed (monotonic)

    // Bug #46 Fix: Track multiple chain tips for competing chains
    std::set<uint256> setChainTips;         ///< All known chain tips (leaves in tree)

    // Phase 6 PR6.2: Per-tip last-seen timestamp for TTL aging.
    // Keyed by tip hash; value = unix-seconds when this tip was most recently
    // re-announced via UpdateChainTips(). Used by TTL-eviction to drop
    // stale tips that haven't been re-seen, regardless of chainWork.
    // Per-chain TTL: see ChainParams::ChainTipTTLSeconds().
    std::map<uint256, int64_t> m_chainTipsLastSeen;

    // Phase 6 PR6.1 (v1.5 §4 PR6.1): per-peer header rate limit.
    // Sliding window tracking pre-validation headers received per peer.
    // Caps an attacker from filling chain_selector's mapBlockIndex
    // (capped at 500K for DIL / 5M for DilV) faster than a sustainable
    // rate.
    //
    // Window + limit live in chainparams (Cursor v1.5+ per-spec fix B1):
    //   * ChainParams.nHeaderRateWindowSec       (default 60)
    //   * ChainParams.nHeaderRateLimitPerWindow  (default 5000, chainparams.h)
    //     NB: this comment said "default 1000" and had done since the v4.1 bump
    //     to 5000. Re-derived from chainparams.h rather than trusted - the same
    //     class of stale doc the rest of this PR has been correcting.
    // SSOT: per-chain tunable, no longer hardcoded here.
    struct PeerHeaderRate {
        int64_t window_start_unix_sec = 0;
        int     headers_in_window      = 0;
    };
    std::map<NodeId, PeerHeaderRate> m_peerHeaderRate;

    // Returns true if peer is within rate limit (header batch may proceed).
    // Returns false if peer has exceeded the rate limit; caller MUST drop
    // the batch and SHOULD report misbehavior via IPeerScorer.
    // Caller already holds cs_headers.
    bool CheckPeerHeaderRateLimit(NodeId peer, size_t batchSize);

    // Bug #46 Fix: Minimum chain work for DoS protection
    uint256 nMinimumChainWork;              ///< Reject chains below this work threshold

    // Phase 3: chain-agnostic proof checker. Owned here; non-owning pointer
    // passed to each HeadersSyncState. Picked at construction time.
    //
    // ⚠️ NOT "VDFHeaderProofChecker for DilV" — that was this comment until
    // 2026-09-11 and it named the defect, not the rule. The selection MIRRORS THE
    // PRODUCER: the VDF checker is chosen exactly where GetNextWorkRequired emits
    // a CONSTANT nBits, i.e. its branch `IsDilV() || IsRegtest()`
    // (pow.cpp:1142-1146). Regtest is a VDF chain whose network is not DILV, so
    // the old DilV-only wording left it on the RandomX checker, which demands a
    // hash under target from a header never mined against one.
    //
    // Do not "simplify" this to IsVdfFromGenesis(): testnet satisfies that and
    // RETARGETS, so the VDF checker's nBits-equality rule would reject its own
    // honest headers. See m_proof_checker_supports_network — such a network is
    // refused outright rather than handed either checker.
    std::unique_ptr<::dilithion::net::IHeaderProofChecker> m_proof_checker;

    //! Records which branch the constructor's checker selection took.
    bool m_uses_vdf_proof_checker{false};
    bool m_proof_checker_supports_network{false};

    // Bug #150 Fix: Best chain cache for fork-safe height lookups
    mutable std::map<int, uint256> m_bestChainCache;  ///< Height -> Hash on best chain
    mutable bool m_bestChainCacheDirty{true};          ///< Cache needs rebuild
    // HOSTLOOP C1 (under cs_headers): the last break, its print time (60 s limit) and the null returns since the last print.
    mutable int m_chainBreakHeight{-1};
    mutable uint256 m_chainBreakMissing;
    mutable bool m_chainBreakLogged{false};
    mutable std::chrono::steady_clock::time_point m_chainBreakLogTime{};
    mutable int m_chainBreakSinceLog{0};
    // The ClearPendingSync line: same 60 s limit.
    bool m_clearPendingLogged{false};
    std::chrono::steady_clock::time_point m_clearPendingLogTime{};
    // HOSTLOOP C3 (under cs_headers): the peer of the last admitted recovery send, whether its reply is still awaited, and
    // the count of those sends a connecting reply answered.
    NodeId m_gapRecoveryPeer{-1};
    bool m_gapAwaitingReply{false};
    int m_gapConnectedReplies{0};
    /// The body of ClearPendingSync; the caller holds cs_headers.
    void ClearPendingSyncLocked(const char* why);
    /// A connecting HEADERS reply from `peer` arrived (the caller holds cs_headers): counts it when it answers a recovery send.
    void NoteConnectingReplyLocked(NodeId peer);

    // PR5.2.B (2026-04-26): m_chainTipsTracker member retired. setChainTips
    // (declared above as std::set<uint256>) is the canonical leaf set;
    // chainWork lookups go through mapHeaders[tipHash].chainWork.

    // Peer synchronization state
    std::map<NodeId, PeerSyncState> mapPeerStates;        ///< Peer -> Basic sync state
    std::map<NodeId, int> mapPeerStartHeight;             ///< BUG #62: Peer -> Starting height from VERSION

    // Fork handling: Track missing parents we've requested ancestors for.
    // NETH-4 fold R6 (F7): each entry carries the time of its request and EXPIRES; the set is also
    // hard-capped (oldest evicted first). Before this an entry was erased only when its parent
    // arrived, so a peer that never sent the parent held the header-level fork signal forever.
    // Guarded by cs_headers.
    std::map<uint256, std::chrono::steady_clock::time_point> m_pendingParentRequests;  ///< Parents we've requested via GETHEADERS -> request time
public:
    /// How long a requested-but-unseen parent keeps the header-level fork signal alive. 120 s =
    /// twice the shortest fork-candidate timeout (ForkCandidate::GetTimeoutSeconds floors at 60 s):
    /// an honest peer delivers a requested ancestor within one GETHEADERS round trip plus the
    /// header-processing queue, far inside 60 s, so 120 s lets the slowest honest delivery land
    /// while a WITHHELD parent can keep even the metrics gauge for at most two minutes. The
    /// signal no longer pauses mining (policy a), so this bounds observability only.
    static constexpr int FORK_PARENT_REQUEST_TIMEOUT_SECS = 120;
    /// Hard cap on tracked unknown parents (oldest-first eviction). A competing-fork burst has a
    /// handful of distinct missing parents; 64 covers it with room, and bounds attacker-chosen growth.
    static constexpr size_t MAX_PENDING_PARENT_REQUESTS = 64;
    /// Expire stale entries; clears the header-level signal if that empties the set. Called from the
    /// IBD coordinator tick. Takes cs_headers, then the leaf ForkManager publish mutex; no other lock.
    /// Returns the number of entries expired.
    size_t ExpirePendingParentRequests();
    /// Fold R7 (A6): the ProcessNewBlock unknown-parent producer. Records `parent` (timestamped, capped,
    /// NOT refreshed if already present, so a peer re-sending the child cannot hold the signal open)
    /// and THEN sets the header-level fork signal, so ExpirePendingParentRequests clears it. Takes
    /// cs_headers, then the leaf ForkManager publish mutex; no other lock.
    void RecordUnknownParentRequest(const uint256& parent);
private:
    /// Insert with the cap (oldest evicted first). Caller holds cs_headers.
    void InsertPendingParentLocked(const uint256& parent);
    /// Erase `parent` if it is pending; if that leaves the map empty, clear the header-level fork
    /// signal (the leaf ForkManager publish mutex only; never the stage lock). The one place an
    /// entry is removed for a parent's arrival or a refused request, so the two cannot drift.
    /// Returns whether an entry was erased. Caller holds cs_headers.
    bool ErasePendingParentLocked(const uint256& parent);

    // Configuration
    static constexpr size_t MAX_HEADERS_BUFFER = 2000;     ///< Max headers per message (Bitcoin Core std)
    static constexpr int MAX_HEADERS_AGE_SECONDS = 7200;   ///< 2 hours max header age
    static constexpr int MEDIAN_TIME_SPAN = 11;            ///< Blocks for median time calculation

    // Bug #150: Orphan header pruning configuration
    static constexpr int ORPHAN_HEADER_EXPIRY_BLOCKS = 20;     ///< BUG #275: Prune orphans >20 blocks behind tip (was 100, too conservative for fast chains)
    static constexpr int ORPHAN_HEADER_MIN_WORK_PERCENT = 50;  ///< Keep chains with >=50% of best work
    static constexpr size_t PRUNE_BATCH_SIZE = 200;            ///< BUG #275: Prune after every 200 headers (was 1000, too infrequent for fast chains)
    mutable size_t m_headers_since_last_prune{0};              ///< Counter for triggering prune

    // Rejected hash tracking (blocks that failed validation)
    std::set<uint256> m_rejectedHashes;     ///< Hashes of blocks that failed validation
    static constexpr size_t MAX_REJECTED_HASHES = 10000;  ///< BUG #275: Limit to prevent unbounded growth
    /// The refused hashes that are "refused, not scored" (a wrong reward shape). Always a subset of m_rejectedHashes:
    /// whatever clears, erases or trims that list does the same here, so this one is bounded by it. Under cs_headers.
    std::set<uint256> m_unscoredRefusedHashes;
    /// The hashes refused only because their parent is (RefuseChildOfUnscoredLocked), oldest first. Such a header costs its
    /// sender nothing, so they have their own bound: over it the oldest is forgotten, and they never push out the others.
    /// A forgotten one is refused again when it comes back with its branch. Two full headers messages: a peer's full reply
    /// (2000 headers from the refused block up) must not push out the newest ones, or the next block announced on the branch
    /// would be asked about again. Under cs_headers.
    std::deque<uint256> m_refusedChildren;
    static constexpr size_t MAX_REFUSED_CHILDREN = 4000;
    bool RefuseChildOfUnscoredLocked(const uint256& parent, const uint256& hash);
    /// The same for headers[from] onwards, as far as each one names the one before it as its parent.
    void RefuseLinkedFromLocked(const std::vector<CBlockHeader>& headers, const std::vector<uint256>& hashes, size_t from);

    // Thread safety
    mutable std::mutex cs_headers;          ///< Protects all data members
    /// Serialises CommitHeadersEvidence across its two calling threads. Taken with cs_headers released; order:
    /// m_evidence_commit_mutex -> cs_headers (released before the commit) -> tracker / clock mutexes.
    std::mutex m_evidence_commit_mutex;
    /// IsAncestorAt path cache (under cs_headers): m_anc_chain[i] is the tree hash at height m_anc_top_h - i, contiguous.
    std::vector<uint256> m_anc_chain;
    int m_anc_top_h{-1};

    // ========================================================================
    // BUG #125: Async Validation Queue
    // ========================================================================

    /**
     * @struct PendingValidation
     * @brief Header awaiting PoW validation in background thread
     */
    struct PendingValidation {
        NodeId peer;                        ///< Peer that sent this header
        CBlockHeader header;                ///< Header to validate
        int height;                         ///< Height in chain (for logging)
        uint256 chainWork;                  ///< Accumulated chain work

        PendingValidation() : peer(-1), height(0) {}
        PendingValidation(NodeId p, const CBlockHeader& h, int ht, const uint256& work)
            : peer(p), header(h), height(ht), chainWork(work) {}
    };

    //! Queue of headers pending PoW validation
    std::queue<PendingValidation> m_validation_queue;

    //! Mutex protecting validation queue
    mutable std::mutex m_validation_mutex;

    //! Condition variable for validation queue
    std::condition_variable m_validation_cv;

    //! IBD Redesign Phase 2: Hash worker thread pool (N = CPU cores)
    //! Multiple threads compute RandomX hashes in parallel
    std::vector<std::thread> m_hash_workers;

    //! Number of hash worker threads (detected from CPU cores)
    size_t m_hash_worker_count{0};

    //! Flag indicating validation threads should run
    std::atomic<bool> m_validation_running{false};

    //! Count of successfully validated headers (for stats)
    std::atomic<size_t> m_validated_count{0};

    //! Count of failed validations (for stats)
    std::atomic<size_t> m_validation_failures{0};

    // Fork recovery synchronization
    std::atomic<bool> m_processing_paused{false};   ///< Flag to pause processing for fork recovery
    std::atomic<int> m_active_workers{0};           ///< Count of workers currently processing
    std::condition_variable m_pause_cv;             ///< CV to wait for workers to finish
    std::mutex m_pause_mutex;                       ///< Mutex for pause CV

    /**
     * @brief Background validation worker thread main loop
     *
     * Waits for headers in queue and validates PoW.
     * Uses per-thread RandomX VM via randomx_hash_thread().
     */
    void ValidationWorkerThread();

    // ========================================================================
    // Async Raw Header Processing (P2P thread offload)
    // ========================================================================

    /**
     * @struct PendingHeaders
     * @brief Raw headers awaiting hash computation in background thread
     */
    struct PendingHeaders {
        NodeId peer_id;                     ///< Peer that sent these headers
        std::vector<CBlockHeader> headers;  ///< Raw headers (no hashes computed yet)
    };

    //! Queue of raw headers pending processing
    std::queue<PendingHeaders> m_raw_header_queue;

    //! Mutex protecting raw header queue
    std::mutex m_raw_queue_mutex;

    //! Condition variable for raw header queue
    std::condition_variable m_raw_queue_cv;

    //! Background thread for header processing (hash computation)
    std::thread m_header_processor_thread;
    // v4.6.0 lane E: the hash workers and the header processor each hold a
    // LiveThreadScope on this (util/live_thread_count.h); StopValidationThread()
    // logs the count it saw.
    std::atomic<int> m_live_threads{0};
    // Observability only: threads successfully started, counted where each is
    // launched (so a later detach/removal cannot lower it); logged by the stop
    // marker as "spawned". Reset at each start.
    std::atomic<int> m_spawned_threads{0};

    //! Flag indicating header processor thread should run
    std::atomic<bool> m_processor_running{false};

    /**
     * @brief Background header processor thread main loop
     *
     * Dequeues raw headers and processes them (hash computation + validation queue).
     * This moves expensive hash computation off the P2P thread.
     */
    void HeaderProcessorThread();

    // Internal helpers

    /**
     * @brief Calculate accumulated chain work for a header
     *
     * @param header Header to calculate work for
     * @param pprev Parent header (for cumulative work)
     * @return Accumulated chain work (sum of all block work from genesis)
     */
    uint256 CalculateChainWork(const CBlockHeader& header, const HeaderWithChainWork* pprev) const;

    /**
     * @brief Calculate work required for a single block
     *
     * Work = 2^256 / (target + 1)
     *
     * @param nBits Compact difficulty target
     * @return Block work value
     */
    uint256 GetBlockWork(uint32_t nBits) const;

    // Bug #47 Fix: Removed GetTarget() - now using consensus CompactToBig() instead
    // The custom GetTarget() had incorrect byte ordering due to memcpy usage

    /**
     * @brief Check if block hash meets target (PoW validation)
     *
     * @param hash Block hash
     * @param nBits Target difficulty
     * @return true if hash < target
     */
    bool CheckProofOfWork(const uint256& hash, uint32_t nBits) const;

    /**
     * @brief Check if header timestamp is valid
     *
     * Rules:
     * - Not more than MAX_FUTURE_BLOCK_TIME in future (7200s pre-fork, 600s post-fork)
     * - Greater than median of last 11 blocks
     *
     * @param header Header to check
     * @param pprev Parent header
     * @param headerHeight Height of this header (-1 = use pre-fork 7200s limit)
     * @return true if timestamp valid
     */
    bool CheckTimestamp(const CBlockHeader& header, const HeaderWithChainWork* pprev, int headerHeight = -1) const;

    /**
     * @brief Get median timestamp of last N blocks
     *
     * @param pprev Starting block
     * @param span Number of blocks to consider (default 11)
     * @return Median timestamp
     */
    uint32_t GetMedianTimePast(const HeaderWithChainWork* pprev, int span = MEDIAN_TIME_SPAN) const;

    /**
     * @brief Update best header if new header has more work
     *
     * @param hash Hash of potential new best header
     * @return true if best header changed
     */
    bool UpdateBestHeader(const uint256& hash);

    /**
     * @brief Get hash on best-work chain at a specific height (FORK-SAFE)
     *
     * Walks backward from hashBestHeader to find the block at the target height.
     * This ensures we return the hash that's ON the best-work chain, not an
     * arbitrary fork member. Critical for correct locator generation and block requests.
     *
     * Bug #150 Fix: Replaces arbitrary *heightIt->second.begin() selection.
     *
     * @param height Target block height
     * @return Hash of block on best chain at that height, or null if not found
     */
    uint256 GetBestChainHashAtHeight(int height) const;

    /**
     * @brief Invalidate best chain cache (call when best header changes)
     *
     * Called by UpdateBestHeader() when chain tip changes.
     */
    void InvalidateBestChainCache();

    /**
     * @brief THE header-admission choke point (v4.5.3 parity): every insertion
     * into mapHeaders goes through here, except the constructor's genesis seed.
     * Stores nothing and returns false if the header fails the fixed-nBits
     * rule (DilV / regtest). Caller holds cs_headers.
     */
    bool AdmitHeader(const uint256& hash, const HeaderWithChainWork& headerData, const char* door);

    /**
     * @brief Add header to height index for fork tracking
     *
     * @param hash Header hash
     * @param height Header height
     */
    void AddToHeightIndex(const uint256& hash, int height);

    /**
     * @brief Remove header from height index
     *
     * @param hash Header hash
     * @param height Header height
     */
    void RemoveFromHeightIndex(const uint256& hash, int height);

    /**
     * @brief Set an existing entry's height and move its height-index membership with it
     *
     * The one writer of an existing entry's height. Keeps the invariant that a
     * hash's mapHeightIndex membership equals its entry's height. A no-op when
     * the height is unchanged. If the entry is the best header, the cached best
     * height and the best-chain cache follow. Caller holds cs_headers.
     */
    void SetEntryHeight(HeaderWithChainWork& entry, const uint256& hash, int newHeight);

    /**
     * @brief Update chain tips after adding a new header (Bug #46)
     *
     * When a new header is added:
     * - Remove its parent from chain tips (no longer a leaf)
     * - Add the new header as a chain tip (now a leaf)
     *
     * @param hashNew Hash of newly added header
     */
    void UpdateChainTips(const uint256& hashNew);

    /**
     * @brief Calculate cumulative work with proper uint256 addition (Bug #46)
     *
     * Implements same logic as CBlockIndex::BuildChainWork()
     *
     * @param blockProof Work for this block
     * @param parentChainWork Cumulative work of parent
     * @return Total cumulative work
     */
    uint256 AddChainWork(const uint256& blockProof, const uint256& parentChainWork) const;
};

/**
 * Global IBD manager pointer (Bug #12)
 */
// REMOVED: g_headers_manager extern - use NodeContext::headers_manager instead

#endif // DILITHION_NET_HEADERS_MANAGER_H
