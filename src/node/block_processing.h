// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_BLOCK_PROCESSING_H
#define DILITHION_NODE_BLOCK_PROCESSING_H

#include <primitives/block.h>
#include <uint256.h>
#include <net/peer_download_clock.h>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

// Forward declarations
class CBlockchainDB;
class CChainState;
class CHeadersManager;
struct NodeContext;

/**
 * @brief Result codes for ProcessNewBlock()
 *
 * More informative than simple bool for debugging and metrics tracking.
 * Each result indicates a specific outcome for the block processing attempt.
 */
enum class BlockProcessResult {
    ACCEPTED,           // Block accepted and activated on chain
    ACCEPTED_ASYNC,     // Block queued for async validation (IBD)
    ALREADY_HAVE,       // Block already in chain (duplicate)
    INVALID_POW,        // Proof of work validation failed
    ORPHAN,             // Missing parent, stored as orphan
    DB_ERROR,           // Database write failed
    CHAINSTATE_ERROR,   // Failed to add to chainstate
    VALIDATION_ERROR,   // ActivateBestChain failed
    REJECTED_TRANSIENT  // NETH-4 fold R6: a staged fork block dropped for a reason that may clear later
                        // (future timestamp). Not a validation failure: no invalidation, no peer penalty.
};

/**
 * @brief Process a new block received from the network or reconstructed from compact block
 *
 * Unified block processing function that handles all phases:
 * 1. Hash computation (from headers_manager or RandomX, or use precomputed)
 * 2. PoW validation (with checkpoint optimization)
 * 3. Duplicate detection (BUG #114, #150 fixes)
 * 4. Database persistence
 * 5. Block index creation / orphan handling (BUG #12, #148, #149 fixes)
 * 6. Validation routing (async queue vs sync)
 * 7. Chain activation + mining update + relay (BUG #43 fix)
 *
 * Thread-safe: Uses cs_main lock internally for chainstate access.
 *
 * @param ctx              NodeContext with all required components
 * @param db               Blockchain database for persistence
 * @param peer_id          ID of peer that sent the block (-1 for local/reconstructed)
 * @param block            The block to process
 * @param precomputed_hash Optional precomputed hash (avoids RandomX for compact blocks)
 * @return BlockProcessResult indicating outcome
 */
BlockProcessResult ProcessNewBlock(
    NodeContext& ctx,
    CBlockchainDB& db,
    int peer_id,
    const CBlock& block,
    const uint256* precomputed_hash = nullptr
);

/**
 * @brief BIP 152 cmpctblock handler (shared by both node binaries). Pre-gate (parent known, header
 * accepted, window), then dedup, then decode.
 */
class CBlockHeaderAndShortTxIDs;
void HandleCmpctBlock(NodeContext& ctx, CBlockchainDB& db, int peer_id,
                      const CBlockHeaderAndShortTxIDs& cmpctblock);

/**
 * @brief Called from the verack handler of both node binaries: when the node is synced, ask this peer for
 * headers once (the per-peer limit applies). While not synced the coordinator's single headers sync peer keeps
 * the pipeline, and the NOT SYNCED -> SYNCED transition in CIbdCoordinator::UpdateState asks every connected
 * peer once instead. No pipeline is started and the headers sync peer is not changed.
 * @return true only when a GETHEADERS was queued
 */
bool RequestHeadersOnHandshake(NodeContext& ctx, int peer_id);

/**
 * @brief BIP 152 blocktxn handler (shared by both node binaries). Only the
 * sending peer's own PARKED in-flight entry is eligible (Core 3630-3710).
 */
struct BlockTransactions;
void HandleBlockTxn(NodeContext& ctx, CBlockchainDB& db, int peer_id,
                    const BlockTransactions& resp);
/** The stamped form (TRANSITIONS section 6): `stamp` is the receipt stamp the socket thread issued for this frame. An
 *  unmatched stamp is E12a / E12d: no slot effect, no punishment, the PARKED partial untouched. A matched garbage
 *  frame is E10; a matched good one ends E9 (E8 when the block is already held). */
void HandleBlockTxn(NodeContext& ctx, CBlockchainDB& db, int peer_id,
                    const BlockTransactions& resp, const CPeerDownloadClock::Stamp& stamp);

/**
 * @brief BIP 152 getblocktxn serving handler (shared by both node binaries; NETH-1
 * R2d moved it out of the two main files so a test drives the production code).
 * Replies with a blocktxn for the requested indexes; an index past the block's
 * transaction count scores Misbehaving(100) and sends nothing (Core v28 discourages at once);
 * a block deeper than MAX_BLOCKTXN_DEPTH is answered with the full block via getdata.
 */
struct BlockTransactionsRequest;
void HandleGetBlockTxn(NodeContext& ctx, CBlockchainDB& db, int peer_id,
                       const BlockTransactionsRequest& req);

/**
 * @brief getdata serving handler, shared by both node binaries (NETH-1 R2i: moved verbatim
 * out of the two SetGetDataHandler lambdas, which were identical apart from brace placement;
 * there is NO DIL/DilV difference). For each MSG_BLOCK_INV item: reads the block from `db`
 * and pushes it to `peer_id` through ctx.connman; an unknown block is logged and skipped.
 * Other item types are ignored. Rate limiting, dedup and scoring happen before this, in
 * CNetMessageProcessor::ProcessGetDataMessage.
 */
namespace NetProtocol { struct CInv; }
void HandleGetData(NodeContext& ctx, CBlockchainDB& db, int peer_id,
                   const std::vector<NetProtocol::CInv>& requested_items);

/**
 * @brief NETH-1 R2e. Core net_processing.cpp:4430: a getblocktxn is answered with a
 * blocktxn only when blockHeight >= tipHeight - NetProtocol::MAX_BLOCKTXN_DEPTH. Pure
 * so the boundary is testable on both sides.
 */
bool BlockTxnWithinServeDepth(int blockHeight, int tipHeight);

/**
 * @brief Release every peer's cmpctblock in-flight mark for hash iff the block is
 * held (indexed, or its bytes are stored). Returns whether it was held. Locks are
 * taken one at a time; the set's leaf lock last.
 */
bool ReleaseCmpctInFlightIfHeld(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash,
                                const CPeerDownloadClock::AdmissionToken* tok = nullptr,
                                const CPeerDownloadClock::Stamp* stamp = nullptr,
                                CPeerDownloadClock::Outcome outcome = CPeerDownloadClock::Outcome::ACCEPTED);

/**
 * @brief How the in-flight mark of a delivery ends (RULING_E11_AT_MARK section 1). A held block, or one that was
 * pooled as an ORPHAN or queued for async validation, is a GOOD delivery: the slot ends by hash (E9 / E12b /
 * E12c), with the memo and the relief for every other peer. Only a block that validation REJECTED is a reject
 * (by slot state: E11 at a block-kind key, E12a at a blocktxn mark). A failure on our side (DB / chainstate) is
 * neither: the admission is revoked, no memo, no tombstone.
 */
enum class DeliveryEnd { GOOD, REJECTED, OUR_SIDE };
DeliveryEnd EndMarkAtDelivery(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash, BlockProcessResult result,
                              const CPeerDownloadClock::AdmissionToken* tok = nullptr,
                              const CPeerDownloadClock::Stamp* stamp = nullptr);

/**
 * @brief The BLOCK handler's release (both node binaries): EndMarkAtDelivery, and for a REJECTED
 * result the delivering peer's slot is judged by its state (E11 / E12a). Returns whether the delivery was
 * good (held, ORPHAN, async-queued).
 */
bool ReleaseCmpctInFlightOrReject(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash,
                                  BlockProcessResult result);
/** The stamped form (both node mains' BLOCK handler): the real receipt stamp decides the row. matched_now: ALREADY_HAVE
 *  ends E8 (ignored, no memo, no relief), a good block E9 (accepted), a rejected one E11. Not matched_now: a good
 *  block ends by hash (E12b, or E12c when already held), a rejected one is E12a (no slot effect). */
bool ReleaseCmpctInFlightOrReject(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash,
                                  BlockProcessResult result, const CPeerDownloadClock::Stamp& stamp);

/**
 * @brief DilV BLOCK handler, VDF fact-repair arm (lane D5 fold R2 item 3). That arm
 * returns before ProcessNewBlock, so it skipped BOTH receipts the normal path performs.
 * DeliverVDFFactRepairBlock returns true only after AcceptVDFFactRepairBlock stored the
 * bytes (or found good stored bytes) under an indexed hash, so the block is HELD: this
 * releases every request for it in the tracker (block_fetcher->MarkBlockReceived, the
 * normal path's receipt) and every cmpct in-flight mark (ReleaseCmpctInFlightOrReject).
 */
void ReleaseInFlightAfterVDFRepairDelivery(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash);
void ReleaseInFlightAfterVDFRepairDelivery(NodeContext& ctx, CBlockchainDB& db, int peer_id, const uint256& hash,
                                           const CPeerDownloadClock::Stamp& stamp);

#ifdef DILITHION_TEST_HOOKS
/**
 * @brief TEST-ONLY: number of cmpctblocks that passed the pre-gate and every
 * already-have guard and entered the mempool-copy/decode path.
 */
uint64_t TestOnlyCmpctDecodeCount();
//! TEST-ONLY: unknown-parent cmpctblocks that triggered a getheaders request.
uint64_t TestOnlyCmpctGetHeadersCount();
//! TEST-ONLY: full-block getdata fallbacks issued by the handler.
uint64_t TestOnlyCmpctGetDataCount();
//! TEST-ONLY: header registrations attempted at step 6b (HaveHeader false).
uint64_t TestOnlyCmpctRegisterCount();
//! TEST-ONLY: override InitData's status (a ReadStatus value); -1 clears.
void TestOnlyForceCmpctInitStatus(int status);
//! TEST-ONLY: GETBLOCKTXN requests the handler decided to send (after the partial parked).
uint64_t TestOnlyCmpctGetBlockTxnCount();
//! TEST-ONLY: treat this peer id as already removed from connman (R4-1); -1 clears.
void TestOnlyCmpctSetGonePeer(int peer_id);
//! TEST-ONLY (D5 fold R1): make every post-mark send (GETBLOCKTXN, full-block GETDATA) report failure.
void TestOnlyCmpctForceSendFailure(bool fail);
//! TEST-ONLY (F6 fold 3): runs between the two lock acquisitions of an E2.c / E2.d (the admission, then the end of
//! the mark), so a test can land an E17 in the gap. Empty clears. Single-threaded tests only.
void TestOnlyCmpctSetBetweenAcquisitionsHook(std::function<void()> hook);
void TestOnlyCmpctSetAfterFallbackHook(std::function<void()> hook);
#endif

/**
 * @brief The block-bytes lock: every read-judge-act on the bytes stored under a
 * hash, and every store of block bytes under a hash made while blocks are
 * processed (ProcessNewBlock, the block validation queue, the repairblocks
 * RPC), runs under it.
 * Lock order (contract Amendment L1-D): cs_main -> this mutex -> the
 * database's internal mutex. A judgement that is followed by an act on the
 * bytes AND on the hash's block index (EVICT, REPAIR, repairblocks) holds
 * cs_main (CChainState::MainLockGuard) and then this mutex for the whole
 * judge-and-act. A store that changes no index takes this mutex alone. While
 * it is held nothing else may be acquired except the database's own internal
 * mutex: never cs_main, cs_headers, chain activation or a network call.
 */
std::mutex& StoredBlockBytesMutex();

/**
 * @brief What StoreCommittingBlockBytes did.
 */
enum class StoredBytesAction {
    NOTHING_STORED,          // nothing is stored under the hash and no store was asked for
    WRITTEN,                 // nothing was stored under the hash; the block's bytes were written
    UNCHANGED,               // the stored bytes are a committing body for the hash: left alone
    REPLACED,                // stored bytes that are not a committing body for the hash were overwritten
    REFUSED_CONNECTED,       // the hash's index is connected: its stored bytes are never changed here
    REFUSED_NOT_COMMITTING,  // the block's body does not commit to its header: nothing was stored
    WRITE_FAILED,            // a database write failed: the bytes are unchanged
    STAMP_CLEAR_OWED,        // the bytes are a committing body, but the failure stamp that removed
                             // bytes earned could not be cleared: the clear is owed and retried
    KEPT_UNREADABLE,         // the stored value cannot be read and the index is stamped: nothing
                             // changed (the value says nothing about what earned the stamp); retried
    REFUSED_STAMPED,         // the index is stamped and the caller has not run the arrival checks a
                             // stamp clear relies on (repairblocks): nothing changed
    REFUSED_NOT_THIS_HASH,   // MAINTENANCE only: the hash is not the block's own, or an index under it
                             // names another header: nothing changed
};

/**
 * @brief Who calls StoreCommittingBlockBytes, and so what it may rely on.
 */
enum class StoredBytesCaller {
    // ProcessNewBlock's REPAIR: the hash is the block's identity (A-17 / A-18,
    // or its own hash), its body passed the commitment gate, and every arrival
    // check ran, so a stamp the replaced bytes earned may be cleared.
    ARRIVAL,
    // repairblocks: nothing is established. The function checks the identity
    // (block.GetHash() == hash, and an index under the hash names this
    // block's header) and the commitment itself, refuses a stamped index, and
    // never retries an owed clear.
    MAINTENANCE,
};

/**
 * @brief Store a committing block's bytes under its hash (REPAIR, and the
 * repairblocks RPC). Under cs_main and then the block-bytes lock, as one
 * critical section: resolve the hash's index; refuse a connected index; read
 * and judge the stored bytes; overwrite them when they are not a committing
 * body for the hash (another header, a body that fails the commitment
 * predicate, or a value that cannot be read), or write the block when nothing
 * is stored and @p storeIfAbsent; and clear the failure stamp that replaced
 * bytes earned (through MarkBlockAsValid), in the same section. Stored bytes
 * that ARE a committing body are never changed. A stamp is cleared only when
 * the bytes that earned it were judged readable and not a committing body. An
 * unreadable value under a STAMPED index is left alone (KEPT_UNREADABLE): the
 * value says nothing about what earned the stamp, and replacing it would leave
 * a stamp that no later arrival can clear.
 *
 * Identity, in-function, for a MAINTENANCE caller: `hash` must be
 * block.GetHash(), and an index under `hash` must hold a header field-equal to
 * the block's; otherwise REFUSED_NOT_THIS_HASH and nothing changes. An ARRIVAL's
 * hash is its identity already, so an index naming another header under it is
 * the corrupt side, and REPAIR replaces the foreign bytes there.
 *
 * @param hash          the block's own hash (the identity its header names)
 * @param storeIfAbsent write the block when nothing is stored under the hash
 * @param caller        ARRIVAL (ProcessNewBlock's REPAIR) or MAINTENANCE
 *                      (repairblocks); see StoredBytesCaller
 */
StoredBytesAction StoreCommittingBlockBytes(CBlockchainDB& db, const uint256& hash, const CBlock& block,
                                            bool storeIfAbsent, StoredBytesCaller caller);

/**
 * @brief Does the block's body commit to its header? The predicate the
 * ProcessNewBlock gate and ConnectTip apply (the shared decoder, merkle root ==
 * the header's, no duplicate txid). A pure function of the block's bytes.
 */
bool BlockBodyCommitsToItsHeader(const CBlock& block, std::string& error);

/**
 * @brief Fold R7 (A1 residual): EVICT the stored bytes of a LOCAL re-feed that failed
 * BlockBodyCommitsToItsHeader (the stored-bytes protocol's evict: one critical section under cs_main
 * then the block-bytes lock, bytes erased only if they are byte-identical to `block`, the index
 * transition and any failure stamp cleared with them). The IBD re-feed of a DB-resident fork block
 * calls it exactly as ProcessNewBlock's gate does for a local re-feed (peer_id < 0).
 */
void EvictFailingReFeed(CBlockchainDB& db, const uint256& hash, const CBlock& block);

/**
 * @brief Convert a StoredBytesAction to a string (for logging and RPC output)
 */
const char* StoredBytesActionToString(StoredBytesAction action);

/**
 * @brief TEST-ONLY pause seam of the stored-bytes protocol. DEFINED only when
 * block_processing.cpp is compiled with -DDILITHION_TEST_HOOKS (the
 * test_dilithion object, Makefile); a production binary has no definition, so
 * any caller fails to link, and `make check-no-test-hooks` checks the node
 * binary for the symbol. The function is called, on the processing thread and
 * with every lock of the section held, at the points
 * "evict-before-index-write" (EVICT has judged and changed the index in
 * memory; the record is not yet written), "evict-after-index-write" (the
 * record write has returned; its result is not yet acted on),
 * "evict-after-erase" (EVICT has
 * erased the bytes; its stamp clear has not run), "repair-after-write" (REPAIR
 * has written the bytes; its stamp handling has not run), "owed-tick-before-clear"
 * (the owed-clear tick has judged an entry clearable and is about to clear it,
 * with the bytes lock held), "repair-clears-stamp"
 * (REPAIR is about to clear a stamp it attributed to the replaced bytes), and,
 * with no lock
 * held, "phase3-after-snapshot" (PHASE 3 has taken its unlocked existence
 * snapshot; PHASE 4 has not run). The interleaving arms pause there. The fork
 * staging section (PHASE 1.5) adds "fork-stage-enter" (immediately before the
 * fork stage lock is taken, so NO lock is held and the active fork has not been
 * read), and, with the stage lock held, "fork-stage-held" (the section's first
 * statement after the active-fork snapshot) and "fork-stage-end" (its last).
 */
void SetTestStoredBytesPause(std::function<void(const char* point)> pause);

/**
 * @brief TEST-ONLY (DILITHION_TEST_HOOKS): called inside
 * DFMPIdentityFailIsActionable after the unlocked identity pre-filter returned
 * FAIL and BEFORE cs_main is taken for the premise and the recompute. The LF-1
 * interleaving arm changes the identity DB there (a reorg's effect).
 */
void SetTestIdentityVerdictPause(std::function<void()> pause);

/**
 * @brief TEST-ONLY (DILITHION_TEST_HOOKS): called inside
 * DFMPIdentityFailIsActionable AFTER the locked verdict returned FAIL and
 * BEFORE the header is invalidated, with cs_headers and cs_main both held (the
 * panel R2-1 action window). The R2-1 interleaving arm tries to connect the
 * block, or reconnect its registration, from another thread there.
 */
void SetTestIdentityActionPause(std::function<void()> pause);

/**
 * @brief `hash` is a block marked failed, or a block on one. If the lowest failed block under it was refused for its reward
 * shape, remember that one as "refused, not scored" with everything stored on it, so its headers are no longer the ones the
 * node follows. The answer is whether that was done.
 *
 * Arrival does this itself. This is for a block that was stored before the node updated and then refused at connect, which
 * only marks the block. It reads the stored block; false, before any read, on DIL and on DilV below the rule's height.
 * Takes cs_main and cs_headers one at a time; call it with neither held.
 */
bool RememberStoredShapeRefusal(NodeContext& ctx, CBlockchainDB& db, const uint256& hash);

/**
 * @brief v4.6.0 D-15 arrival identity verdict (panel LF-1 / LF-2 / R2-1): true
 * when the block's DFMP identity verdict is FAIL, computed under the SAME
 * cs_main hold that confirms its parent is on the active chain (ancestry from
 * the tip, not the BLOCK_VALID_CHAIN bit) and the block is not already
 * connected. When true and `headers` is non-null, the header has been
 * invalidated INSIDE that hold (cs_headers taken first, then cs_main: the
 * ratified order), so the action is atomic with its premise.
 */
bool DFMPIdentityFailIsActionable(CChainState& chainstate, CHeadersManager* headers, const CBlock& block,
                                  const uint256& blockHash, int blockHeight, int dfmpActivationHeight, bool fIBD,
                                  bool fAnchored);

/**
 * @brief TEST-ONLY (DILITHION_TEST_HOOKS, like SetTestStoredBytesPause): forget
 * every owed stamp clear and the owed-clear tick's cursor and last-run time, so
 * an arm starts from no obligation regardless of what earlier arms left.
 */
void TestOnlyResetOwedStampClears();

/**
 * @brief TEST-ONLY (DILITHION_TEST_HOOKS): make the owed-clear tick due at the
 * next committing arrival, as if kOwedStampClearsTickInterval had passed.
 */
void TestOnlyExpireOwedStampClearsTick();

/**
 * @brief Convert result to human-readable string (for logging)
 */
const char* BlockProcessResultToString(BlockProcessResult result);

/**
 * @brief MIK ban management (node policy, NOT consensus)
 * Blocks from banned MIKs are rejected locally and not relayed.
 */
void BanMIK(const std::string& mikHex);
void UnbanMIK(const std::string& mikHex);
std::vector<std::string> ListBannedMIKs();
bool IsMIKBanned(const std::string& mikHex);

/**
 * @brief Callback type for chain tip updates
 *
 * Called when a new block becomes the chain tip (either new block or reorg).
 * Used by the main node to update mining templates without creating a
 * compile-time dependency on node-specific code.
 *
 * @param db         Reference to blockchain database
 * @param new_height The new chain tip height
 * @param is_reorg   True if this was a reorg, false for new block
 */
using ChainTipUpdateCallback = std::function<void(CBlockchainDB& db, int new_height, bool is_reorg)>;

/**
 * @brief Set the callback for chain tip updates
 *
 * Called by the main node at startup to register a handler for chain tip changes.
 *
 * @param callback The callback function (or nullptr to disable)
 */
void SetChainTipUpdateCallback(ChainTipUpdateCallback callback);

#endif // DILITHION_NODE_BLOCK_PROCESSING_H
