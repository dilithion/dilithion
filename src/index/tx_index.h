// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_INDEX_TX_INDEX_H
#define DILITHION_INDEX_TX_INDEX_H

#include <primitives/block.h>
#include <uint256.h>
#include <leveldb/db.h>
#include <leveldb/write_batch.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

class CBlockchainDB;
class CChainState;

// Transaction index: txid -> (block hash, position).
//
// Bitcoin Core port: the SYNC MECHANISM is `src/index/base.{h,cpp}` BaseIndex
// (the reference text is checked in under src/index/upstream_ref/, fetched
// 2026-09-18 from bitcoin/bitcoin master 0e9018e8). The record layout and the
// disconnect path are Dilithion's own.
//
// The mechanism, in one paragraph. The index tracks the identity of the last
// block it wrote — its BEST BLOCK — as a hash persisted in the meta record.
// The sync thread advances one block per step: under ONE cs_main hold it
// resolves the best block, asks "is it still on the active chain, and what
// follows it" (NextSyncStep), copies the answer out BY VALUE and releases the
// lock. If the best block has left the active chain, the step returns the
// blocks to unwind (best down to the fork) and the thread Rewinds them —
// erasing each through EraseBlock — before continuing on the new branch. When
// the best block IS the tip, the thread re-runs the same question with cs_main
// HELD and stores m_synced=true only if the answer is still "at tip", so a
// block connected in the hand-off window is caught by one path or the other.
// After that, the connect callback (BlockConnected) keeps the index in step
// using the same ancestor check and Rewind that upstream's BlockConnected
// uses. Nothing reads `pnext` off the lock, no CBlockIndex* survives a lock
// release, and the index never guesses a block by height.
class CTxIndex {
public:
    CTxIndex();
    ~CTxIndex();

    CTxIndex(const CTxIndex&) = delete;
    CTxIndex& operator=(const CTxIndex&) = delete;

    bool Init(const std::string& datadir, CBlockchainDB* chain_db);

    // WriteBlock: a txid already recorded for a DIFFERENT block that is still
    // on the active chain keeps that record (first owner wins; the write-side
    // twin of EraseBlock's ownership check). MUST NOT be called with m_mutex
    // held; takes cs_main (briefly, m_mutex released) only on a collision.
    bool WriteBlock(const CBlock& block, int height, const uint256& block_hash);
    bool EraseBlock(const CBlock& block, int height, const uint256& block_hash);

    // False for "no record" AND for a record that could not be read. Panel
    // 16b8b807 (R3): `read_error`, when given, is set true for an IO error,
    // an undecodable record, a condemned index and a closed database, so a
    // caller can report "could not be read" instead of "not found". Every
    // caller (getrawtransaction, gettransaction, REST /tx, gettxoutproof)
    // passes it.
    bool FindTx(const uint256& txid, uint256& block_hash, uint32_t& tx_pos,
                bool* read_error = nullptr) const;

    int  LastIndexedHeight() const;
    bool IsBuiltUpToHeight(int h) const;
    bool IsSynced() const;

    /** The hash of the last block the index wrote (null when cold). */
    uint256 BestBlockHash() const;

    // PR-7G R2: sticky corruption flag set on a leveldb-write failure in
    // WriteBlock / EraseBlock, and (this port) whenever the index can no
    // longer vouch for its records: the best block cannot be resolved, a
    // Rewind cannot read a block, a connected block does not extend the
    // index's chain, or the connect callback's own write fails. While set,
    // WriteBlock, EraseBlock and both callbacks refuse to touch the DB.
    // PERSISTED (fold r1, MEDIUM-3): MarkCorrupted also writes a marker key
    // in the SAME leveldb, so a restart cannot silently clear the signal --
    // Init sees the marker and wipes (the --reindex path), logging why. The
    // marker is deleted only by WipeIndex. Never auto-cleared at runtime.
    bool IsCorrupted() const;

    /**
     * The node's N2 gate, hoisted so both binaries share it: a COLD index on
     * a non-empty chain requires --reindex to acknowledge a multi-hour
     * rebuild -- EXCEPT when this very start wiped a pre-port (schema v1)
     * index ("wipe AND rebuild"). The operator
     * did not opt into that rebuild; the node must not refuse to start.
     */
    bool RequiresReindexAcknowledgement(int tip_height, bool reindex_flag) const;

    /** True iff Init wiped a schema-v1 index on this start (AC-8). */
    bool MigratedFromOldSchema() const;

    /**
     * True iff Init wiped the index on THIS start for ANY reason (schema v1,
     * persisted corruption marker, meta bounds, null best hash, C7). Fold r2
     * MEDIUM-3: every wipe exempts the N2 gate -- the cost the gate exists to
     * warn about is already sunk when the predicate is evaluated. The reason
     * is kept for the operator line (StartupWipeReason).
     */
    bool WipedThisStart() const;
    std::string StartupWipeReason() const;

    /**
     * DURABLE record of the most recent wipe (review finding). WipedThisStart() means exactly "THIS process
     * wiped"; a rebuild interrupted by a crash used to leave no trace on the
     * next start. WipeIndex writes this record in the SAME WriteBatch as the
     * wipe itself, so it exists iff the wipe committed. It persists until a
     * later wipe supersedes it; there is no acknowledgement path yet (no RPC
     * clears it). Empty / 0 when the index has never been wiped by a binary
     * that records it. The reason is sanitised (printable ASCII, capped).
     */
    std::string LastWipeReason() const;
    int64_t LastWipeTime() const;   // unix seconds; 0 = none recorded

    /**
     * DURABLE record of a sync that STOPPED short of the tip without
     * declaring the index corrupt: the
     * sync thread bailed on inconsistent chain links (R6), could not read a
     * block body from the chain database, could not write a block, or could
     * not be (re)spawned. The index stays consistent up to its best block and
     * unsynced; before this record the operator saw only `synced:false`.
     * Written when the stop happens, loaded by Init, deleted when a later
     * sync reaches the tip (and by a wipe). Empty / 0 when none. Sanitised.
     */
    std::string SyncStopReason() const;
    int64_t SyncStopTime() const;   // unix seconds; 0 = none recorded

    void StartBackgroundSync();
    void Interrupt();
    void Stop();

    void IncrementMismatches();
    uint64_t MismatchCount() const;

    // ---- Chain callbacks (BaseIndex::BlockConnected shape) ----------------
    //
    // These are the BODIES of the block connect / disconnect callbacks. They
    // used to be two lambda copies, one per node binary; they live here so
    // there is exactly one registration site (RegisterChainCallbacks) and the
    // two binaries cannot drift.
    //
    // Both fire with cs_main HELD by the caller (ConnectTip / DisconnectTip
    // run inside ActivateBestChain's function-scope guard; cs_main is
    // recursive). Both are gated on the m_synced LATCH and on !m_corrupted --
    // NOT on IsSynced(), which additionally re-derives "best block == tip"
    // and the callback wiring for readers (panel 16b8b807 R11): until the
    // sync thread has caught up and stored the latch it is the SOLE writer to
    // the index (PR-7G R1).
    //
    // BlockConnected: if the index's best block is not the new block's
    // parent, the index rewinds to the parent first (the backstop for a
    // reorg whose disconnects it did not erase); if the new block does not
    // descend from the index's chain at all, the index marks itself corrupt
    // rather than write a record it cannot vouch for.
    void BlockConnected(const CBlock& block, int height, const uint256& block_hash);
    void BlockDisconnected(const CBlock& block, int height, const uint256& block_hash);

    /**
     * Register the connect/disconnect callbacks with the chainstate. The
     * registered lambdas forward to the global g_tx_index and are no-ops
     * when it is null (the node releases the global at shutdown but cannot
     * unregister a callback). Each lambda reads the global ONCE, under
     * g_chainstate's cs_main, and makes its call inside that same hold;
     * ReleaseTxIndexGlobal() detaches the global under the same lock, so a
     * callback never reaches an index whose destruction has begun. ONE site
     * for both node binaries (AC-12).
     */
    static void RegisterChainCallbacks(CChainState& chainstate);

private:
    // 't' record layout version. Unchanged by the BaseIndex port.
    static constexpr uint8_t SCHEMA_VERSION = 0x01;
    // Meta record layout version. v2 carries the FULL 32-byte best-block
    // hash (v1 carried 8 truncated bytes, which cannot resolve a block).
    // A v1 meta is wiped on sight: an index built without best-block
    // tracking may hold records from an abandoned branch that nothing can
    // see, and a prefix match cannot prove it clean.
    static constexpr uint8_t META_SCHEMA_VERSION = 0x02;
    static constexpr uint8_t META_SCHEMA_V1 = 0x01;
    static constexpr size_t TX_KEY_SIZE = 33;       // 't' + 32-byte raw txid
    static constexpr size_t TX_VALUE_SIZE = 40;     // ver(1) + hash(32) + pos(4) + reserved(3)
    static constexpr size_t META_VALUE_SIZE = 37;   // ver(1) + height(4) + best_hash(32)
    static constexpr size_t META_V1_VALUE_SIZE = 13;

    static const std::string META_KEY;              // "\x00meta" — 5 bytes literal
    static const std::string CORRUPT_KEY;           // NUL + "corrupt" (8 bytes) — persisted corruption marker
    static const std::string LAST_WIPE_KEY;         // NUL + "lastwipe" (9 bytes) — durable last-wipe record
    static const std::string SYNC_STOP_KEY;         // NUL + "syncstop" (9 bytes) — durable sync-stopped record

    std::unique_ptr<leveldb::DB> m_db;
    CBlockchainDB* m_chain_db = nullptr;
    std::string m_datadir;   // set by Init; MarkCorruptedLocked's DestroyDB target

    mutable std::mutex m_mutex;

    std::atomic<bool>     m_synced{false};
    std::atomic<int>      m_last_height{-1};
    std::atomic<bool>     m_interrupt{false};
    std::atomic<uint64_t> m_mismatches_observed{0};

    // The index's best block, BY HASH (BaseIndex keeps a CBlockIndex*;
    // under Dilithion's deferred-reclamation scheme a retained pointer pins
    // the graveyard, so the hash is stored and resolved under cs_main per
    // step). GUARDED BY m_mutex. Null iff m_last_height == -1.
    // m_last_height is DERIVED from it (the height of this block) and is
    // kept as an atomic for the lock-free getters.
    uint256 m_best_hash;

    // PR-7G R2: sticky corruption flag (see IsCorrupted() above). Set ONLY
    // through MarkCorrupted, which also persists the marker.
    std::atomic<bool>     m_corrupted{false};

    // Set by Init when it wiped a schema-v1 index (see MigratedFromOldSchema).
    std::atomic<bool>     m_migrated_from_v1{false};
    // Set by Init on EVERY wipe path (fold r2 MEDIUM-3); reason under m_mutex.
    std::atomic<bool>     m_wiped_this_start{false};
    std::string           m_startup_wipe_reason;
    // Durable last-wipe record (LastWipeReason); loaded by Init, updated by
    // WipeIndex after its batch commits. GUARDED BY m_mutex.
    std::string           m_last_wipe_reason;
    int64_t               m_last_wipe_time{0};
    // Durable sync-stopped record (SyncStopReason). GUARDED BY m_mutex.
    std::string           m_sync_stop_reason;
    int64_t               m_sync_stop_time{0};
    // Panel 16b8b807 (R9): a record may be on disk while the in-memory one
    // is empty (Init could not decode it); ClearSyncStop deletes whenever
    // this is set. GUARDED BY m_mutex.
    bool                  m_sync_stop_on_disk{false};
    // Cleared at Stop()'s ENTRY, set at its EXIT (fold r3). Together with
    // m_interrupt it tells a spawner which of three states it is in:
    //   interrupt && !stop_returned  Stop in flight -> decline (never clear
    //                                its interrupt; it would join a rebuild)
    //   interrupt &&  stop_returned  Stop returned -> Start may clear both
    //                                (Start-after-Stop, SEC-MD-2); Resume
    //                                refuses (never spawn after Stop returned)
    //   !interrupt                   nothing in flight
    std::atomic<bool>     m_stop_returned{false};

    // SEC-MD-1, generalised by folds r2/r3 into the spawn-vs-stop HANDSHAKE
    // shared by StartBackgroundSync and ResumeSyncFromCallback: a spawner
    // PUBLISHES this with exchange(true), then re-reads m_interrupt; Stop()
    // stores m_interrupt, then spins on this. Both seq_cst, so one side always
    // sees the other's write (Dekker). A StartingGate clears it on EVERY exit
    // of the spawner, throws included, so the spin can never be orphaned.
    std::atomic<bool>     m_starting{false};

    std::thread m_sync_thread;

    // Panel pack 1 (SetTip after registration): under ONE cs_main hold, is
    // the index's best block the chain tip? Part of IsSynced(). Must not be
    // called with m_mutex held (it takes cs_main, then m_mutex).
    bool BestIsChainTip() const;

    // Panel pack 1 (frozen-unsynced exit): persist / clear the sync-stopped
    // record. Both take m_mutex; call with m_mutex NOT held (cs_main may be).
    // Panel 16b8b807 (R2): both are noexcept and catch internally -- they run
    // on the raw sync thread (an escaping exception is std::terminate) and
    // inside StartBackgroundSync's catch handler.
    void RecordSyncStop(const std::string& why) noexcept;
    void ClearSyncStop() noexcept;
    // Every call site goes through this: the reason is built inside the
    // try, so a throwing concatenation cannot escape either (R2).
    template <typename MakeReason>
    void RecordSyncStopWith(MakeReason&& make_reason) noexcept;

    static std::string MakeTxKey(const uint256& txid);

    bool WriteMeta(leveldb::WriteBatch& batch, int height, const uint256& hash);

    // Single-WriteBatch wipe: collects Deletes for every 't'-prefix key plus
    // the meta key and the corruption marker, and a Put of the durable
    // last-wipe record carrying `why`; issues one m_db->Write. Caller must
    // NOT hold m_mutex (it is taken briefly after the commit).
    bool WipeIndex(const std::string& why);

    /**
     * Set the sticky corruption flag AND persist the marker key. `why` is
     * stored as the marker's value for the operator line at the next Init.
     * If the marker cannot be written the index FAILS CLOSED: its database
     * is closed and destroyed, so no restart can resume from records it has
     * declared untrustworthy (panel pack 1). MarkCorrupted takes m_mutex;
     * MarkCorruptedLocked requires it held (WriteBlock / EraseBlock).
     */
    void MarkCorrupted(const char* why);
    void MarkCorruptedLocked(const char* why);

    // Fold r4 (LOW-2 r4): join a moved-out sync-thread handle; a join that
    // throws marks the index corrupt and abandons the handle -- never
    // detach. Catches its own failure; noexcept (r5 LOW-1) because it runs
    // inside two catch handlers (Resume's, and Stop() from the destructor):
    // an allocation failure there terminates instead of escaping into
    // ConnectTip under cs_main or skipping m_stop_returned.
    void JoinOrCondemn(std::thread& t, const char* where) noexcept;

    // Fold r2 (MEDIUM-3): called by every wipe path in Init.
    void NoteStartupWipe(const std::string& why);

    /**
     * D-1 / N-2: unwind the best block through the chain database until a
     * parent resolves in the block index (bounded by MAX_REORG_DEPTH). Used
     * by Init and by SyncLoop's BestUnresolved arm. No lock may be held.
     */
    bool UnwindThroughChainDB(uint256& best_hash, int& best_height, int& erased,
                              std::string& stop_reason);

    /**
     * HIGH-1 (fold r1): hand a deep rewind to the sync thread instead of
     * doing it inside the connect callback under cs_main. Clears m_synced
     * (the callbacks gate off), joins the finished sync thread and respawns
     * it; SyncLoop then finds the best block off the active chain and rewinds
     * OUTSIDE cs_main, exactly as it does during a reindex. Called with
     * cs_main held by the callback's caller; takes m_mutex only briefly
     * (cs_main -> m_mutex is the edge every callback already creates).
     */
    void ResumeSyncFromCallback();

    /** One block to unwind: (hash, height). Rewind lists are top-down. */
    using RewindList = std::vector<std::pair<uint256, int>>;

    /**
     * The answer to "what does the sync thread do next", computed under ONE
     * cs_main hold and returned BY VALUE so no CBlockIndex* leaves the lock.
     * Port of BaseIndex's NextSyncBlock; the Rewind case carries what
     * upstream's Sync() derives from `pindex_next->pprev != pindex`.
     */
    struct SyncStep {
        enum class Kind {
            Next,            // write next_hash at next_height
            AtTip,           // best block == chain tip
            Rewind,          // best block left the active chain: erase `rewind`, then continue from fork
            Bail,            // chain links inconsistent (R6: never guess) — stop, m_synced stays false
            BestUnresolved,  // best block not in the block index (evicted) — fail closed (S-2)
            NoTip            // chainstate has no tip (shutdown / not populated)
        };
        Kind kind = Kind::NoTip;
        uint256 next_hash;
        int next_height = -1;
        int tip_height = -1;
        RewindList rewind;
        uint256 fork_hash;
        int fork_height = -1;
        std::string detail;
    };

    /**
     * REQUIRES cs_main HELD by the caller (CChainState::MainLockGuard). Every
     * pointer it resolves dies before it returns.
     */
    SyncStep NextSyncStep(const uint256& best_hash, int best_height) const;

    /**
     * Erase `blocks` (top-down) through EraseBlock, reading each block from
     * m_chain_db by hash, then check the best block is `new_best`. Returns
     * false on interrupt (clean — the index is consistent at every erase
     * boundary because each erase is one WriteBatch) or on a read/erase
     * failure (the caller marks the index corrupt).
     */
    bool Rewind(const RewindList& blocks, const uint256& new_best);

    // Reindex thread body (BaseIndex::Sync). Spawned by StartBackgroundSync
    // (first start, or Start-after-Stop once that Stop has RETURNED -- a Start
    // landing while a Stop is in flight declines) and respawned by
    // ResumeSyncFromCallback after a deep live reorg.
    // Takes cs_main (via MainLockGuard) and m_mutex (via WriteBlock /
    // EraseBlock / the best-block snapshot) but NEVER m_mutex across
    // cs_main (R1 / AC-10). Honors m_interrupt between blocks.
    void SyncLoop();
};

extern std::unique_ptr<CTxIndex> g_tx_index;

/**
 * Release g_tx_index: detach it from the global WHILE HOLDING g_chainstate's
 * cs_main, then destroy it (Stop() + join of the sync thread) with cs_main
 * RELEASED. The ONLY way production code clears the global (the node mains
 * call it, directly or through ReleaseNodeIndexes() in index_teardown.h;
 * scripts/check_index_teardown_guard.sh rejects a bare reset in a main).
 *
 * Why the lock (register row INDEX-CALLBACK-LAMBDA-READS-GLOBAL-UNIQUE-PTR-
 * UNSYNCHRONISED-AT-SHUTDOWN): the chain callbacks read the global and call
 * into the index under cs_main. A bare reset() was a write to the unique_ptr
 * racing that read, and Stop() joins only the sync thread -- not a callback
 * already inside BlockConnected -- so the destructor could free the index
 * under an in-flight callback. Detaching under cs_main waits out any
 * callback in flight, and every later callback reads null.
 *
 * Why NOT destroy under the lock: the destructor joins the sync thread, and
 * that thread takes cs_main every step -- joining it under cs_main
 * deadlocks. The caller therefore must NOT hold cs_main (no node main does).
 *
 * Scope, stated: this excludes CHAIN CALLBACKS. RPC handlers read the global
 * without cs_main; they are excluded by ORDERING -- the RPC server is stopped
 * (its workers joined) before any release on the node's shutdown paths. See
 * CRPCServer::RPC_GetIndexInfo's race-safety note for the one residual.
 *
 * noexcept: a failure to take cs_main (std::system_error, which a valid
 * recursive mutex does not produce) terminates rather than falling back to
 * an unsynchronised release.
 */
void ReleaseTxIndexGlobal() noexcept;

#endif // DILITHION_INDEX_TX_INDEX_H
