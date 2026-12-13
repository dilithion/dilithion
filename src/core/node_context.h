// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_CORE_NODE_CONTEXT_H
#define DILITHION_CORE_NODE_CONTEXT_H

#include <memory>
#include <optional>
#include <functional>
#include <atomic>
#include <string>
#include <map>
#include <set>
#include <mutex>
#include <vector>
#include <chrono>
#include <net/block_tracker.h>   // CBlockTracker::TIMEOUT_SECONDS (cmpct mark ttl)
#include <net/peer_download_clock.h>  // the ONE per-peer download clock (D5)

// Forward declarations
class CChainState;
class CPeerManager;
class CConnman;  // Phase 2: Event-driven connection manager
class CNetMessageProcessor;
class CHeadersManager;
class COrphanManager;
class CBlockFetcher;
class CAsyncBroadcaster;
class CBlockValidationQueue;  // Phase 2: Async block validation queue
// REMOVED: class CMessageProcessorQueue - unused (CConnman handles messages directly)
class CRPCServer;
class CMiningController;
class CWallet;
class CSocket;
class CHttpServer;
class CBlockchainDB;  // IBD HANG FIX #14: Block serving needs database access
class CBlockTracker;  // IBD Redesign: Single source of truth for block download state
class CIbdCoordinator;  // Phase 5.1: IBD state machine coordinator
class PartiallyDownloadedBlock;  // BIP 152: Compact block reconstruction state
class uint256;  // Forward declaration for block hash
class CVDFMiner;         // VDF fair mining controller
class CCooldownTracker;  // VDF cooldown rate limiter
class CPeerMIKTracker;   // Sybil defense: block relay source tracking

// Phase 5: chain selector (frozen interface from Phase 0).
// Phase 6 PR6.5a: ISyncCoordinator adapter (Bitcoin Core PeerManager port).
//
// Full includes required because unique_ptr needs the complete type for default_delete.
// (Pre-existing forward declarations of IChainSelector and ISyncCoordinator broke
// test_dilithion builds — gcc 11+ instantiates ~unique_ptr<T> at struct-definition time
// even when the class destructor is defined out-of-line via the Pimpl pattern.
// The out-of-line ~NodeContext() in node_context.cpp keeps working for production
// binaries because that TU sees complete types; test TUs do not. Switching to full
// includes mirrors the digital_dna pattern below. Discovered during cut → main
// integration merge 2026-05-09; was latent on cut because cut's ci.yml workflow
// — which is the only one that runs `make test_dilithion` — had never run on
// the cut branch.)
#include <consensus/ichain_selector.h>
#include <net/port/sync_coordinator.h>

// Digital DNA: Sybil-resistant identity system
// Full include required because unique_ptr needs the complete type for default_delete
#include <digital_dna/dna_registry_db.h>
#include <digital_dna/trust_score.h>
#include <digital_dna/verification_manager.h>
#include <digital_dna/mik_pubkey_cache.h>  // Phase 1.5: MIK -> Dilithium3 pubkey cache

/**
 * NodeContext - Bitcoin Core-style global state management
 *
 * Consolidates all global pointers into a single struct to:
 * 1. Prevent static initialization order bugs (like BUG #85)
 * 2. Enable explicit initialization/shutdown
 * 3. Improve testability (can swap implementations)
 * 4. Make dependencies explicit
 *
 * Pattern from Bitcoin Core src/node/context.h
 */
struct NodeContext {
    // Core blockchain state
    CChainState* chainstate{nullptr};

    // Phase 5: chain selector adapter (block-index-tree based selection).
    // Owned here; ChainSelectorAdapter holds a non-owning CChainState&
    // reference, so this MUST be reset before chainstate is freed.
    std::unique_ptr<dilithion::consensus::IChainSelector> chain_selector;

    // P2P networking
    std::unique_ptr<CPeerManager> peer_manager;
    std::unique_ptr<CConnman> connman;  // Phase 2: Event-driven connection manager
    CNetMessageProcessor* message_processor{nullptr};

    // IBD (Initial Block Download) managers
    std::unique_ptr<CHeadersManager> headers_manager;
    std::unique_ptr<COrphanManager> orphan_manager;
    std::unique_ptr<CBlockFetcher> block_fetcher;
    std::unique_ptr<CBlockValidationQueue> validation_queue;  // Phase 2: Async block validation
    std::unique_ptr<CBlockTracker> block_tracker;  // IBD Redesign: Single source of truth for block state
    CIbdCoordinator* ibd_coordinator{nullptr};  // Phase 5.1: IBD state machine (raw ptr, owned by main)

    // Phase 6 PR6.5a: ISyncCoordinator adapter — stable surface used by
    // ~37 production touch sites that previously called ibd_coordinator
    // directly. Always backed by CIbdCoordinatorAdapter (wrapping legacy
    // CIbdCoordinator) post v4.3.4 Option C cut: the alternate
    // port::CPeerManager backing was retired (Block 7) along with the
    // --usenewpeerman flag (Block 8). Lifetime: owned by main()
    // alongside ibd_coordinator.
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync_coordinator;

    // Transaction relay
    CAsyncBroadcaster* async_broadcaster{nullptr};
    // REMOVED: CMessageProcessorQueue* message_queue - unused

    // Node services
    CRPCServer* rpc_server{nullptr};
    CMiningController* miner{nullptr};
    CWallet* wallet{nullptr};
    CSocket* p2p_socket{nullptr};
    CHttpServer* http_server{nullptr};

    // IBD HANG FIX #14: Block database for serving blocks to peers
    CBlockchainDB* blockchain_db{nullptr};

    // VDF Fair Mining
    CVDFMiner* vdf_miner{nullptr};              // VDF miner controller (raw ptr, owned by main)
    CCooldownTracker* cooldown_tracker{nullptr}; // VDF cooldown tracker (raw ptr, owned by main)

    // Sybil Defense Phase 1: Block relay source tracker
    CPeerMIKTracker* peer_mik_tracker{nullptr};

    // Digital DNA: Sybil-resistant identity system
    std::unique_ptr<digital_dna::DNARegistryDB> dna_registry;
    std::unique_ptr<digital_dna::TrustScoreManager> trust_manager;
    // Phase 2: Verification & attestation
    std::unique_ptr<digital_dna::verification::VerificationManager> verification_manager;
    // Phase 1.5: signed sample envelope — pubkey cache for signature verification.
    // Populated by block-connect callbacks, read-through fallback to DFMP::g_identityDb.
    std::unique_ptr<digital_dna::MikPubkeyCache> mik_pubkey_cache;
    // Phase 4: Trust-weighted network — resolves peer_id to trust score
    // Returns 0.0-100.0 if known, -1.0 if unknown (grace period)
    std::function<double(int)> GetPeerTrustScore;
    // DNA collector accessors (storage is a separate global to avoid NodeContext memory stomps)
    std::shared_ptr<digital_dna::DigitalDNACollector> GetDNACollector() const;
    void SetDNACollector(std::shared_ptr<digital_dna::DigitalDNACollector> new_collector);

    // Node state flags
    std::atomic<bool> running{false};
    std::atomic<bool> new_block_found{false};
    std::atomic<bool> mining_enabled{false};
    std::atomic<bool> fork_detected{false};  // Fork handling: pause mining during fork resolution
    std::atomic<bool> tip_diverged{false};   // Tip divergence: our chain tip differs from all peers
    std::atomic<bool> headers_chain_invalid{false};  // BUG #248: Signal to resync headers from different peer

    // BIP 152: compact-block in-flight state (Core QueuedBlock
    // net_processing.cpp:185-190 + mapBlocksInFlight :1074, keyed (hash, peer)).
    // An entry is created BEFORE the decode (MarkCmpctInFlight), so a replay of
    // the same announcement from the same peer is refused before InitData; the
    // partial block, when there is one, is a field of the entry. An entry lives
    // until the block is held (ReleaseCmpctInFlight), the peer disconnects
    // (DropCmpctInFlightOnDisconnect), or - for a LIVE entry (PENDING / PARKED) - the
    // coordinator's in-flight timeout disconnects the announcer (v4.6.0 lane D5,
    // CIbdCoordinator::CheckInFlightTimeouts), which then drops it. A REJECTED
    // tombstone alone is erased by age (ExpireCmpctInFlight, ttl below). A live
    // entry is never aged out.
    //
    // Peer ids are monotonic and never reused (CPeerManager::next_peer_id), so
    // (hash, peer) names one connection forever and no generation is needed; a
    // reused id would only inherit a <=120 s tombstone (liveness, not safety).
    //
    // Locking: every method below is one critical section under cs_cmpct_in_flight;
    // it is never held across InitData, FillMissingTxs, GetBlock, ProcessNewBlock
    // or any other lock, and the things that nest under it are the innermost
    // download-clock mutex (CPeerDownloadClock), which never calls out, and - ONLY
    // inside PublishCmpctRequest (F6-R9 item 1) - the enqueue of the one request the
    // publication stands for (CConnman::PushMessage: cs_vNodes released, then the
    // node's cs_vSendMsg). That nesting is proved acyclic in the F7 lock graph and
    // pinned by a source guard (scripts/check_d5_source_guards.sh).
    struct CmpctInFlight {
        // PENDING: decode running or full-block getdata sent; PARKED: GETBLOCKTXN
        // sent and `partial` holds the state; REJECTED: tombstone (bad peer, or
        // the block was rejected before it was stored).
        enum class State { PENDING, PARKED, REJECTED };
        int peer_id{-1};
        State state{State::PENDING};
        std::chrono::steady_clock::time_point since{};  // mark time; never refreshed
        uint64_t clock_seq{0};  // this LIVE entry's seq in download_clock; 0 once a tombstone
        std::unique_ptr<PartiallyDownloadedBlock> partial;  // non-null iff PARKED
    };
    // key: block hash hex. OCCUPANCY bound: at most MAX_CMPCT_IN_FLIGHT_PER_BLOCK
    // non-REJECTED entries per hash at any instant (a REJECTED entry frees its
    // slot, so over time more than 3 peers can have been marked for one hash).
    // MAX_CMPCT_IN_FLIGHT_PER_PEER bounds the work and memory one peer retains
    // (REJECTED entries count against their owner).
    //
    // Tombstone expiry is `now - since > ttl`, evaluated on the sync coordinator's
    // Tick cadence: a REJECTED entry becomes ELIGIBLE for erase once its age exceeds
    // the ttl and is erased at the next Tick, so its observable lifetime is
    // ttl < age <= ttl + one Tick interval (acquisition latency is separate).
    std::map<std::string, std::vector<CmpctInFlight>> cmpct_in_flight;
    mutable std::mutex cs_cmpct_in_flight;
    static constexpr size_t MAX_CMPCT_IN_FLIGHT_PER_BLOCK = 3;   // Core net_processing.h:33
    static constexpr size_t MAX_CMPCT_IN_FLIGHT_PER_PEER = 16;   // Core net_processing.cpp:108
    static constexpr int CMPCT_IN_FLIGHT_TIMEOUT_SECONDS = CBlockTracker::TIMEOUT_SECONDS;

    enum class MarkResult { MARKED, ALREADY_THIS_PEER, PER_BLOCK_FULL, PER_PEER_FULL, ALREADY_HAVE };
    /** Core BlockRequested (1347-1380) + the bound at 4842. */
    MarkResult MarkCmpctInFlight(const uint256& hash, int peer_id, std::optional<int> height,
                                 CPeerDownloadClock::AdmissionToken* tok, bool provisional);   // F6-R8 (6): NO defaults, every call site states `provisional`  // F6-R5: provisional = an inline admission, no request sent yet (not judged)  // R3-1: tok receives the admission (gen, epoch) on MARKED   // fold R5: samples the clock itself, no time parameter
    /** D5 E2 step 1-2 / E3: record that `peer_id` announced `hash` (known = the header is in our tree) and promote every
     *  unannounced slot the ring now announces. With a tracker: CBlockTracker::RecordAnnouncement (tracker m_mutex -> clock
     *  Txn, deltas applied in scope). Without one there are no tracker entries to project, so a clock-only Txn{TRACKER}
     *  runs and its deltas are dropped. The caller holds no clock section and no cs_headers. */
    void RecordAnnouncement(int peer_id, const uint256& hash, bool known);
    /** PENDING -> PARKED, taking the partial. False (partial untouched) if the mark is gone or not PENDING. */
    bool AttachCmpctPartial(const uint256& hash, int peer_id,
                            std::unique_ptr<PartiallyDownloadedBlock>& partial,
                            const CPeerDownloadClock::AdmissionToken* tok = nullptr);   // F6-R7: with a token, a stale admission is a no-op (false, partial untouched)
    /** PARKED -> PENDING, moving the partial out. Null if this peer has no PARKED entry (Core 3639-3651). */
    std::unique_ptr<PartiallyDownloadedBlock> TakeCmpctPartial(const uint256& hash, int peer_id);
    /** E11 / E12a: a delivered block that we rejected. By slot state: a block-kind key (S1-S8, S11) is stamped and ends
     *  as E11 (tombstone); a blocktxn-kind mark (S9/S10) is E12a, no slot effect; no slot is a noop. */
    void MarkCmpctRejected(const uint256& hash, int peer_id);
    /** The same end for the REAL frame stamp the socket thread issued (matched == false: E12a, no slot effect). */
    void MarkCmpctRejected(const uint256& hash, int peer_id, const CPeerDownloadClock::Stamp& stamp);
    /** The legacy handler stand-in: the stamp a frame that was complete at handler time would have carried (an
     *  unmatched stamp when the slot is not an obligation of a stampable kind). Used ONLY by the unstamped
     *  overloads kept for older callers; the node mains pass the real stamp. */
    CPeerDownloadClock::Stamp SynthesizeHandlerStamp(int peer_id, const uint256& hash);
    /** E2.d: the admitted S9 mark whose announcement was INVALID or whose inline reconstruction was rejected becomes a
     *  tombstone (E20 in the same Txn). False, nothing written, when the own admission is gone. */
    bool RejectAdmittedMark(const uint256& hash, int peer_id, const CPeerDownloadClock::AdmissionToken* tok = nullptr);
    /** E2.b: the admitted S9 mark whose decode FAILED is born S11 (generation 2). False when the own admission is gone
     *  (the caller then sends nothing). */
    bool FallbackAdmittedMark(const uint256& hash, int peer_id, CPeerDownloadClock::AdmissionToken* tok = nullptr);   // on success `tok` becomes the finalised incarnation (for the publication)
    enum class PublishResult { PUBLISHED, STALE, SEND_FAILED };
    /** F6-R9 (1): PUBLICATION is activate, then enqueue, with rollback. Under cs_cmpct_in_flight, in one critical section:
     *  (1) ONE clock transaction checks the token and ACTIVATES the own mark (prov off, fresh seq, anchor := now); a stale
     *  admission is STALE and `enqueue` is NEVER called (nothing is sent); (2) the clock is released and `enqueue()` queues the
     *  GETBLOCKTXN / GETDATA; (3) on false the own incarnation is withdrawn = SEND_FAILED, else PUBLISHED. `enqueue` runs with
     *  cs_cmpct_in_flight held and the clock RELEASED; it may only enqueue a message (CConnman::PushMessage), see
     *  LOCK_GRAPH_F7: nothing that holds cs_vNodes or a node send lock ever takes cs_cmpct_in_flight. */
    PublishResult PublishCmpctRequest(const uint256& hash, int peer_id, const CPeerDownloadClock::AdmissionToken& tok,
                                      const std::function<bool()>& enqueue);
    /** E10: a matched garbage blocktxn re-phases the mark S10 -> S11 (the stamp is emulated until the socket thread
     *  stamps). False when the slot is gone (the caller then sends nothing). */
    bool FallbackMarkOnBlockTxn(const uint256& hash, int peer_id, CPeerDownloadClock::AdmissionToken* tok = nullptr);   // F6-R8 (4): the mark stays PROVISIONAL; on success `tok` becomes the new incarnation (for the publication)
    /** E10 by the REAL stamp: re-phases only when the slot at (peer, hash) is still the stamp incarnation (S10, kind
     *  blocktxn, same gen and epoch); otherwise false, nothing written, no Violation. */
    bool FallbackMarkOnBlockTxn(const uint256& hash, int peer_id, const CPeerDownloadClock::Stamp& stamp,
                                CPeerDownloadClock::AdmissionToken* tok = nullptr);
    /** Erase every peer's entry for hash (Core RemoveBlockRequest(hash, nullopt)); RECEIPT for
     *  each live entry's peer clock. */
    void ReleaseCmpctInFlight(const uint256& hash, int from_peer, const CPeerDownloadClock::AdmissionToken* tok = nullptr,
                              const CPeerDownloadClock::Stamp* stamp = nullptr,
                              CPeerDownloadClock::Outcome outcome = CPeerDownloadClock::Outcome::ACCEPTED);
    /** E18, DISCONNECT ONLY: the single entry point (called once from the CPeerManager::OnPeerDisconnected
     *  fan-out). ONE clock Txn{TRACKER|CMPCT}: the peer's slots, its tracker entries, its marks and
     *  tombstones all go together. Lock order m_mutex -> cs_cmpct_in_flight -> clock. */
    std::vector<int> OnPeerDisconnectedAll(int peer_id);
    /** The one end route for a delivered/rejected block or cmpctblock (EndAndRelieve): see node_context.cpp. */
    CBlockTracker::EndInfo EndSlot(int peer_id, const uint256& hash, CPeerDownloadClock::Outcome outcome,
                                   const CPeerDownloadClock::Stamp* stamp,
                                   const CPeerDownloadClock::AdmissionToken* tok = nullptr);
    /** Owner-side Delta apply for the compact-block projection (caller holds cs_cmpct_in_flight, Txn alive). */
    void ApplyCmpctDeltasLocked(const std::vector<CPeerDownloadClock::Delta>& d);
    /** R4-1: erase ONLY the (hash, peer_id) entry, whatever its state (the handler's
     *  self-erase when the connection was gone before it marked). Leaf lock alone. */
    void UnmarkCmpctInFlight(const uint256& hash, int peer_id, const CPeerDownloadClock::AdmissionToken* tok = nullptr);
    /** E19: erase tombstones past their ttl (the clock decides); live entries are never aged out. */
    size_t ExpireCmpctInFlight();
    /** Read-only inspection (const, leaf lock, mutates nothing). Production does not
     *  call these: they are kept here, not under DILITHION_TEST_HOOKS, because
     *  test_dilithion's ibd_coordinator_tests object is not hook-compiled. Entries
     *  for hash (all states); and the state of (hash, peer) as int(State), or -1. */
    size_t CountCmpctInFlight(const uint256& hash) const;
    int CmpctInFlightState(const uint256& hash, int peer_id) const;

    /** The ONE per-peer download clock (Core m_downloading_since) over BOTH in-flight
     *  structures: this set's live entries and CBlockTracker's. Shared with the tracker
     *  (Init attaches it). Its own mutex is the INNERMOST lock: this set calls it while
     *  holding cs_cmpct_in_flight, it never calls out. */
    std::shared_ptr<CPeerDownloadClock> download_clock = std::make_shared<CPeerDownloadClock>();

    /** Test builds only (gated by the clock test-mode): registers the release-boundary projection checker, which
     *  compares the tracker's by-height map and this set's marks / tombstones with the clock at every Txn close. */
    void InstallProjectionCheckerForTest();


    /**
     * Check if node is fully initialized
     */
    bool IsInitialized() const {
        return chainstate != nullptr &&
               peer_manager != nullptr &&
               headers_manager != nullptr &&
               orphan_manager != nullptr &&
               block_fetcher != nullptr;
    }

    /**
     * Initialize node context
     * 
     * Sets up all required components. Must be called before using the node.
     * 
     * @param datadir Data directory path for peer manager
     * @param chainstate_ptr Pointer to chain state (must outlive NodeContext)
     * @return true on success, false on failure
     */
    bool Init(const std::string& datadir, CChainState* chainstate_ptr);

    /**
     * Phase 11 A1: enable fork-staging dispatch on the chain selector adapter.
     *
     * Called by node startup AFTER blockchain_db has been wired (after
     * NodeContext::Init returns). Replaces the Phase-5 chain_selector with
     * a fork-staging-enabled adapter that routes fork blocks through
     * ForkManager::PreValidateBlock + TriggerChainSwitch instead of calling
     * ActivateBestChain directly.
     *
     * Idempotent. Safe to call before blockchain_db is wired (returns false,
     * leaves the Phase-5 adapter in place). Production callers (dilithion-node.cpp,
     * dilv-node.cpp) MUST call this once blockchain_db is set, or fork-staging
     * stays disabled on the port path and the 2026-04-25-class incident
     * mitigation is lost.
     *
     * @return true if fork-staging dispatch was wired; false if prerequisites
     *         (chainstate / blockchain_db) are not yet ready.
     */
    bool WireForkStaging();

    /**
     * Shutdown node context
     *
     * Gracefully shuts down all components and releases resources.
     * Safe to call multiple times. Begins with QuiesceAndDetach(DETACH_ALL),
     * so nothing below it can free an object a producer is still reading.
     */
    void Shutdown();

    // ------------------------------------------------------------------
    // v4.6.0 lane E: SHUTDOWN ORDERING.
    //
    // The rule: stop every PRODUCER -- a thread that can run validation
    // (ConnectTip and the chain callbacks), network, mining or RPC code --
    // BEFORE nulling or freeing anything those producers read. Both node mains
    // used to null consensus-read pointers (cooldown_tracker, sync_coordinator,
    // ibd_coordinator), free the fee estimator and free NodeContext members
    // while the block validation queue and the net threads were still running
    // (lane E items E1, E2, E3 and their siblings). These two calls are the
    // one place that order is written down; scripts/check_shutdown_order.sh
    // pins that the mains go through them.
    // ------------------------------------------------------------------

    /**
     * Stop and JOIN every producer reachable from this context, in this order:
     *   1. work CREATORS: the MIK registration worker, the VDF miner, the
     *      RandomX miner (`miner`), the RPC server (workers + WebSocket), the
     *      HTTP API server, then the CConnman net THREADS (socket, message,
     *      open-connections, headers and blocks workers). RPC and HTTP go
     *      before CConnman, as in Bitcoin Core: an RPC handler holds raw
     *      CNode* (e.g. getpeerinfo's and getpeertrust's pnode->fInbound).
     *   2. the block validation queue -- the queue that drains them (its
     *      worker runs ConnectTip and then reads sync_coordinator OUTSIDE
     *      cs_main, so only this join excludes it);
     *   3. the threads that only react: the headers-manager threads, the async
     *      broadcaster, the mempool expiration thread (it reads
     *      g_fee_estimator without a lock).
     * It FREES NOTHING, and in particular no CNode: CConnman::StopThreads(),
     * not Stop(). A node main's P2P maintenance thread holds CNode* and is
     * joined by the main, so the CNode free waits for CConnman::StopNodes()
     * (NodeContext::Shutdown(), or the main's normal path after
     * QuiesceAndDetach(DETACH_ALL)) -- on an unwind that is the
     * NodeContextShutdownGuard, declared before every such thread and local.
     *
     * A producer that is absent (null) or already stopped is skipped. Every
     * step is idempotent, so the scope-exit guards below may call this many
     * times. noexcept: a step that throws is logged and the rest still run.
     *
     * Returns TRUE only if EVERY step completed without throwing. FALSE means
     * a producer may still be running: the caller must not detach or free
     * anything a producer reads. When a node main has adopted its shutdown
     * policy (AdoptNodeMainShutdownPolicy), a FALSE never returns: the process
     * logs the failed step loudly and ends WITHOUT teardown
     * (Dilithion::ShutdownProgress::kExitProducerStopUnconfirmed), because the
     * main's try-scope locals would otherwise be destroyed under the live
     * thread -- leaking them is the only safe outcome.
     *
     * On an early return or an exception (the watchdog not yet armed by the
     * main's normal shutdown sequence) the first call also arms the shutdown
     * watchdog and names each step as a ShutdownProgress stage, so the joins
     * on that path are bounded exactly as on the normal path (policy only).
     *
     * The caller must NOT hold cs_main (the joins would deadlock). Must run on
     * a thread that is not itself one of these producers.
     */
    bool StopProducers() noexcept;

    /** Pointers QuiesceAndDetach() can detach; OR them together. */
    enum DetachField : unsigned {
        DETACH_NONE              = 0,
        DETACH_COOLDOWN_TRACKER  = 1u << 0,
        DETACH_VDF_MINER         = 1u << 1,
        DETACH_PEER_MIK_TRACKER  = 1u << 2,
        DETACH_IBD_COORDINATOR   = 1u << 3,  // ibd_coordinator AND sync_coordinator
        DETACH_MINER             = 1u << 4,
        DETACH_RPC_SERVER        = 1u << 5,
        DETACH_HTTP_SERVER       = 1u << 6,
        DETACH_ASYNC_BROADCASTER = 1u << 7,
        DETACH_FEE_ESTIMATOR     = 1u << 8,  // the global g_fee_estimator
        DETACH_WALLET            = 1u << 9,
        DETACH_MESSAGE_PROCESSOR = 1u << 10, // this field AND g_message_processor
        DETACH_ALL               = (1u << 11) - 1
    };

    /**
     * StopProducers() FIRST -- unconditionally, so no caller can detach under
     * a live producer -- then, holding cs_main (the lock ConnectTip and every
     * chain callback read these under), set the selected pointers to null.
     * sync_coordinator is MOVED OUT under the lock and destroyed after it is
     * released. Afterwards a chain callback either finished before the detach
     * or reads null; there is no check-then-dereference window.
     *
     * The normal shutdown path calls this with DETACH_ALL once every producer
     * AND each main's own reader threads (the P2P maintenance thread, the
     * stats thread) are joined. The scope-exit NodeQuiesceGuard calls it with
     * only the field(s) of the local it protects: a thread a main joins by
     * its own guard (the maintenance thread reads cooldown_tracker, wallet and
     * message_processor) may still be running when a LATER-declared guard
     * fires during unwinding, so a guard detaches only its own local.
     *
     * If StopProducers() did not complete (it returned false), NOTHING is
     * detached and this returns false. (Under a node main's policy
     * StopProducers() ends the process instead of returning false.) LIMIT,
     * stated because the guarantee is only as wide as that return value: it
     * covers the stops StopProducers() runs. A producer's Stop() that a main
     * calls DIRECTLY on its normal path and that throws in its join has
     * usually cleared its running flag already, so a later StopProducers()
     * sees it as stopped and returns true. That needs join() to throw on a
     * joinable thread that is not the caller -- not a known production
     * condition.
     *
     * The main's legacy copies of these pointers (g_node_state.*,
     * g_async_broadcaster) are detached in the same critical section through
     * the policy's legacy-detach hook.
     * noexcept; the caller must NOT hold cs_main.
     */
    bool QuiesceAndDetach(unsigned fields) noexcept;

    // ------------------------------------------------------------------
    // v4.6.0 lane E fold: what a NODE MAIN opts into. Tests and tools leave
    // all of it off, so a unit test never arms a process-killing watchdog or
    // exits on an injected failure.
    // ------------------------------------------------------------------

    /** unwind_watchdog_timeout value that means "never arm" (the default). */
    static constexpr int kNoUnwindWatchdog = -1;

    /** E1: the deadline StopProducers() arms (ShutdownProgress::ArmWatchdog)
     *  when it is reached before the main's normal shutdown sequence armed
     *  one, i.e. on an early return or an exception. 0 = own the sequence
     *  with no deadline (--shutdowntimeout=0). */
    std::atomic<int> unwind_watchdog_timeout{kNoUnwindWatchdog};

    /** E5: end the process without teardown when a producer could not be
     *  confirmed stopped (see StopProducers()). */
    std::atomic<bool> exit_on_unconfirmed_stop{false};

    /** E6: the main's own legacy copies of the pointers QuiesceAndDetach()
     *  detaches (g_node_state.{rpc_server,http_server,miner,wallet},
     *  g_async_broadcaster). Called with the fields being detached, inside
     *  the same cs_main critical section. Each main owns its NodeState
     *  layout, so the main -- not this file -- writes those fields. */
    using LegacyDetachFn = void (*)(unsigned fields) noexcept;
    std::atomic<LegacyDetachFn> legacy_detach{nullptr};

    /** Set once StopProducers() took ownership of the shutdown watchdog on an
     *  unwind; the main's NodeContextShutdownGuard then still names its
     *  stage although its own ArmWatchdog() call finds the watchdog armed. */
    std::atomic<bool> unwind_owns_shutdown{false};

    /** Set once an unwind pass has named its steps as stages, so the next
     *  guards (whose steps are all no-ops by then) do not repeat them. */
    std::atomic<bool> unwind_steps_staged{false};

    /**
     * A node main calls this at try-scope depth BEFORE it declares its first
     * NodeQuiesceGuard (and before any early exit that calls StopProducers()):
     * E1 unwind watchdog with the main's --shutdowntimeout, E5 fail-closed
     * exit, E6 legacy-copy detach. scripts/check_shutdown_order.sh pins it.
     */
    void AdoptNodeMainShutdownPolicy(int shutdown_timeout_seconds,
                                     LegacyDetachFn legacy_detach_fn) noexcept;

    /**
     * Destructor — defined in node_context.cpp where unique_ptr member types are complete.
     * This is the standard C++ pattern (pimpl) for forward-declared types in unique_ptr.
     */
    ~NodeContext();

    /**
     * Reset all pointers (for shutdown or testing)
     * Note: Defined in node_context.cpp because unique_ptr::reset() requires complete types
     */
    void Reset();
};

/**
 * Global node context instance
 * 
 * Replaces scattered g_* global pointers with centralized state.
 * Initialized in main() and passed to components that need it.
 */
extern NodeContext g_node_context;

/**
 * v4.6.0 lane E (E4 and the unwind paths): scope-exit quiesce.
 *
 * Declared in each node main IMMEDIATELY AFTER every try-scope local that a
 * producer reads (through a global, a NodeContext pointer, or a callback that
 * captured it by reference), naming that local's field(s). Locals are
 * destroyed in reverse declaration order, so on an early `return` or an
 * exception the guard runs just before its local dies: it stops every
 * producer (g_node_context.StopProducers()) and detaches that local's
 * pointer under cs_main. Without it, e.g., `wallet` was destroyed while the
 * validation queue could still fire the [&wallet] chain callbacks: the
 * NodeContext guard that stops the queue is declared EARLIER, so it ran LATER.
 * On the normal path everything is already stopped and detached; the guard
 * is then a no-op. scripts/check_shutdown_order.sh pins each declaration.
 */
class NodeQuiesceGuard {
public:
    explicit NodeQuiesceGuard(unsigned fields) : m_fields(fields) {}
    ~NodeQuiesceGuard();   // g_node_context.QuiesceAndDetach(m_fields)
    NodeQuiesceGuard(const NodeQuiesceGuard&) = delete;
    NodeQuiesceGuard& operator=(const NodeQuiesceGuard&) = delete;
private:
    unsigned m_fields;
};

namespace shutdown_test {
/**
 * TEST BUILDS ONLY. Declared everywhere, DEFINED only when node_context.cpp is
 * compiled with DILITHION_SHUTDOWN_STEP_SEAM -- which the Makefile does for
 * test_dilithion's node_context_fdsettest.o alone. A production binary that
 * called it would fail to link; `make check-no-test-hooks` also proves the
 * node binaries carry no such symbol.
 *
 * The seam is called with each StopProducers() step's name just before the
 * step runs (after the step's unwind stage, if any, is entered). It may throw,
 * which StopProducers() treats exactly as that step's stop throwing (E5
 * failure injection). nullptr uninstalls it.
 */
using StopStepSeam = void (*)(const char* step);
void SetStopStepSeam(StopStepSeam seam);
}  // namespace shutdown_test

#endif // DILITHION_CORE_NODE_CONTEXT_H

