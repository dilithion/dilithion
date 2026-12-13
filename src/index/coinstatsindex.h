// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_INDEX_COINSTATSINDEX_H
#define DILITHION_INDEX_COINSTATSINDEX_H

// PR-BA-2: UTXO-set statistics index.
//
// Bitcoin Core port: `src/index/coinstatsindex.{h,cpp}` (v28.0) for the
// records; `src/index/base.{h,cpp}` BaseIndex for the SYNC MECHANISM (the
// reference text is checked in under src/index/upstream_ref/, fetched
// 2026-09-18 from bitcoin/bitcoin master 0e9018e8).
//
// Records per-block UTXO-set statistics in a leveldb instance separate from
// txindex's database. For each indexed height H, we persist:
//
//   - `hashChainCommitment`  SHA3-256 chain-path commitment after the block
//                            (NOT a UTXO-set state hash; see kernel/coinstats.h)
//   - `coinsCount`           number of UTXOs after the block
//   - `totalAmount`          sum of UTXO output values after the block
//   - `blockAdditions`     per-block count of new UTXOs
//   - `blockRemovals`      per-block count of spent UTXOs
//   - `blockTotalOut`      block output sum (new outputs)
//   - `blockTotalIn`       block input sum (spent prevouts)
//   - `blockSubsidyFees`   coinbase output total (subsidy + fees claimed)
//
// The index reuses CTxIndex's BaseIndex mechanism verbatim (see tx_index.h
// for the one-paragraph description):
//
//   - The index tracks its BEST BLOCK by hash (meta record). The sync thread
//     resolves it under ONE cs_main hold per step, follows `pnext` on the
//     active chain, and REWINDS (EraseBlock per block, top-down) when the
//     best block has left the active chain. m_synced is stored only inside
//     a cs_main-held re-check of "best block == tip".
//
//   - Live connect/disconnect callbacks (BlockConnected / BlockDisconnected,
//     registered ONCE by RegisterChainCallbacks for both binaries) are GATED
//     on the `m_synced` LATCH and on `!m_corrupted` -- not on `IsSynced()`,
//     which additionally re-derives "best block == tip" and the callback
//     wiring for readers (panel 16b8b807 R11). While the latch is false the
//     sync thread is the SOLE writer. BlockConnected checks the new block descends from the index's
//     chain and rewinds to its parent if the best block is not the parent.
//
//   - WriteBlock's parent check compares the block's hashPrevBlock with the
//     index's OWN best block (upstream CoinStatsIndex::CustomAppend compares
//     against m_current_block_hash) and FAILS CLOSED: there is no chain-side
//     comparison and no "no candidate at height-1" escape (contract AC-7).
//
//   - Sticky `m_corrupted` flag set on EraseBlock leveldb-write failure, on a
//     parent mismatch, and whenever the best block cannot be resolved.
//     Never auto-cleared at runtime; reset only by `WipeIndex` (the C7 /
//     `--reindex` path) or process restart with a fresh `g_coin_stats_index`.
//
//   - C7 startup integrity check: the meta's best block must exist in the
//     block index at the recorded height; otherwise wipe and reset to -1.
//     A meta written by the pre-port schema (v1) is wiped on sight.
//
//   - R5 meta-height bound check: reject pathological INT_MAX values.
//
// --- Concurrency --------------------------------------------------------
//
// Same threading model as `CTxIndex`. Three call sites:
//
//   1. Connect callback (chain validator). Holds `cs_main`. Calls
//      `BlockConnected`, which writes only when the `m_synced` latch is set
//      and the index is not corrupted.
//   2. Disconnect callback (chain validator). Holds `cs_main` (recursive;
//      see chain.cpp's DisconnectTip comment). Calls `BlockDisconnected`,
//      which erases only under the same two conditions.
//   3. Reindex thread (`m_sync_thread`). Spawned by `StartBackgroundSync`.
//      Holds `cs_main` (MainLockGuard) around each resolve; acquires
//      `m_mutex` only inside `WriteBlock` / `EraseBlock` and the best-block
//      snapshot; NEVER `m_mutex` across `cs_main`.
//
// --- hashChainCommitment vs BC's hash_serialized ------------------------
//
// `hashChainCommitment` is a CHAIN-PATH commitment (SHA3-256 fold of
// parent || delta), NOT BC v28.0's `hash_serialized` (which is a canonical-
// traversal STATE hash). The two have different invariants: two chains
// reaching the same UTXO set via different orderings produce different
// chain-path commitments. Useful for reorg detection, NOT for cross-
// validation against from-scratch UTXO walks. See kernel/coinstats.h for
// the full caveat list and PR-BA-3-design TODO.

#include <kernel/coinstats.h>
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
class CUTXOSet;

class CCoinStatsIndex {
public:
    CCoinStatsIndex();
    ~CCoinStatsIndex();

    CCoinStatsIndex(const CCoinStatsIndex&) = delete;
    CCoinStatsIndex& operator=(const CCoinStatsIndex&) = delete;

    /**
     * Open / re-open the leveldb at `datadir`, validate the schema/meta,
     * and run the C7 startup integrity check against the live chainstate.
     *
     * `chain_db` provides `ReadBlock(hash)` for the reindex thread.
     * `utxo_set` provides `ReadUndoBlock(hash)` for delta computation.
     *
     * @return true on success; false on unrecoverable open / parse error.
     *         A failed Init leaves the instance with `m_db == nullptr`.
     */
    bool Init(const std::string& datadir,
              CBlockchainDB* chain_db,
              const CUTXOSet* utxo_set);

    /**
     * Apply a block to the index. Called from BlockConnected (gated on the
     * m_synced latch and !m_corrupted) and from the reindex thread. The block must extend the
     * index's best block: `height == LastIndexedHeight()+1` and, for
     * height > 0, `block.hashPrevBlock == BestBlockHash()`; a parent
     * mismatch sets the sticky corrupt flag and refuses the write.
     *
     * @return true on success; false on a leveldb write failure, undo-
     *         data unavailability, or a parent mismatch. Failure during
     *         reindex stops the walk.
     */
    bool WriteBlock(const CBlock& block, int height, const uint256& block_hash);

    /**
     * Roll back a block from the index. Called from BlockDisconnected
     * (gated on the m_synced latch and !m_corrupted) and from Rewind.
     *
     * @return true on success (or no-op for monotonicity guard); false on
     *         leveldb write failure (sets sticky `m_corrupted`).
     */
    bool EraseBlock(const CBlock& block, int height, const uint256& block_hash);

    /**
     * Look up the per-block stats for a given height. Returns false if the
     * height is not yet indexed, or if the index is corrupted (panel
     * 16b8b807 R4: a corrupted index serves nothing).
     */
    bool LookupStats(int height, CoinStats& out) const;

    int  LastIndexedHeight() const;
    bool IsBuiltUpToHeight(int h) const;
    bool IsSynced() const;

    /** The hash of the last block the index wrote (null when cold). */
    uint256 BestBlockHash() const;

    /**
     * Sticky corruption flag. See the class docblock above. PERSISTED (fold
     * r1, MEDIUM-3): MarkCorrupted writes a marker key in the same leveldb;
     * Init wipes on sight of it. Deleted only by WipeIndex.
     */
    bool IsCorrupted() const;

    /** The node's N2 gate, hoisted; see CTxIndex::RequiresReindexAcknowledgement. */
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

    /** Durable last-wipe record; see CTxIndex::LastWipeReason (panel pack 2 finding 4). */
    std::string LastWipeReason() const;
    int64_t LastWipeTime() const;   // unix seconds; 0 = none recorded

    /** Durable sync-stopped record; see CTxIndex::SyncStopReason (panel pack 1). */
    std::string SyncStopReason() const;
    int64_t SyncStopTime() const;   // unix seconds; 0 = none recorded

    void StartBackgroundSync();
    void Interrupt();
    void Stop();

    void IncrementMismatches();
    uint64_t MismatchCount() const;

    // ---- Chain callbacks (BaseIndex::BlockConnected shape) ----------------
    // Same contract as CTxIndex::BlockConnected / BlockDisconnected: both
    // fire with cs_main HELD by the caller, both are gated on the m_synced
    // latch and !m_corrupted (not on IsSynced(); panel 16b8b807 R11).
    void BlockConnected(const CBlock& block, int height, const uint256& block_hash);
    void BlockDisconnected(const CBlock& block, int height, const uint256& block_hash);

    /**
     * Register the connect/disconnect callbacks with the chainstate. The
     * registered lambdas forward to the global g_coin_stats_index and are
     * no-ops when it is null. Each lambda reads the global ONCE, under
     * g_chainstate's cs_main, and makes its call inside that same hold;
     * ReleaseCoinStatsIndexGlobal() detaches the global under the same lock.
     * ONE site for both node binaries (AC-12).
     */
    static void RegisterChainCallbacks(CChainState& chainstate);

private:
    // Per-height record layout version. Unchanged by the BaseIndex port.
    static constexpr uint8_t SCHEMA_VERSION = 0x01;
    // Meta record layout version (v2: full best-block hash). A v1 meta is
    // wiped on sight; see CTxIndex for the reasoning.
    static constexpr uint8_t META_SCHEMA_VERSION = 0x02;
    static constexpr uint8_t META_SCHEMA_V1 = 0x01;

    // Per-height key: 1 byte 'h' prefix + 4-byte big-endian height. The
    // big-endian height ensures lexicographic order matches numeric order
    // across the whole 32-bit range, so an iterator scan returns blocks
    // in height-ascending order without sorting.
    static constexpr size_t H_KEY_SIZE = 5;

    // Per-height value layout (versioned):
    //   byte 0:        schema version (0x01)
    //   bytes 1..32:   hashChainCommitment  (32 bytes, raw SHA-3 output)
    //   bytes 33..40:  coinsCount           (uint64_t LE)
    //   bytes 41..48:  totalAmount          (uint64_t LE)
    //   bytes 49..56:  blockAdditions       (uint64_t LE)
    //   bytes 57..64:  blockRemovals        (uint64_t LE)
    //   bytes 65..72:  blockTotalOut        (uint64_t LE)
    //   bytes 73..80:  blockTotalIn         (uint64_t LE)
    //   bytes 81..88:  blockSubsidyFees     (uint64_t LE)
    static constexpr size_t H_VALUE_SIZE = 1 + 32 + 8 * 7;

    // Meta record (matches txindex layout, v2):
    //   byte 0:        meta schema version (0x02)
    //   bytes 1..4:    last_indexed_height  (int32_t LE; -1 = cold)
    //   bytes 5..36:   best block hash (32 bytes, full)
    static constexpr size_t META_VALUE_SIZE = 37;
    static constexpr size_t META_V1_VALUE_SIZE = 13;

    static const std::string META_KEY;   // "\x00meta" -- 5-byte literal
    static const std::string CORRUPT_KEY; // NUL + "corrupt" (8 bytes) -- persisted corruption marker
    static const std::string LAST_WIPE_KEY; // NUL + "lastwipe" (9 bytes) -- durable last-wipe record
    static const std::string SYNC_STOP_KEY; // NUL + "syncstop" (9 bytes) -- durable sync-stopped record

    std::unique_ptr<leveldb::DB> m_db;
    CBlockchainDB*               m_chain_db = nullptr;
    const CUTXOSet*              m_utxo_set = nullptr;
    std::string                  m_datadir;   // set by Init; MarkCorruptedLocked's DestroyDB target

    mutable std::mutex m_mutex;

    std::atomic<bool>     m_synced{false};
    std::atomic<int>      m_last_height{-1};
    std::atomic<bool>     m_interrupt{false};
    std::atomic<uint64_t> m_mismatches_observed{0};

    // The index's best block, BY HASH. GUARDED BY m_mutex.
    // Null iff m_last_height == -1. m_last_height is derived from it.
    uint256 m_best_hash;

    // Sticky corruption flag. See class docblock above. Set ONLY through
    // MarkCorrupted, which also persists the marker.
    std::atomic<bool>     m_corrupted{false};

    // Set by Init when it wiped a schema-v1 index (see MigratedFromOldSchema).
    std::atomic<bool>     m_migrated_from_v1{false};
    // Set by Init on EVERY wipe path (fold r2 MEDIUM-3); reason under m_mutex.
    std::atomic<bool>     m_wiped_this_start{false};
    std::string           m_startup_wipe_reason;
    // Durable last-wipe record; loaded by Init, updated by WipeIndex after
    // its batch commits. GUARDED BY m_mutex.
    std::string           m_last_wipe_reason;
    int64_t               m_last_wipe_time{0};
    // Durable sync-stopped record (SyncStopReason). GUARDED BY m_mutex.
    std::string           m_sync_stop_reason;
    int64_t               m_sync_stop_time{0};
    // Panel 16b8b807 (R9): see CTxIndex::m_sync_stop_on_disk.
    bool                  m_sync_stop_on_disk{false};
    // Cleared at Stop()'s entry, set at its exit (fold r3); see CTxIndex.
    std::atomic<bool>     m_stop_returned{false};

    // Spawn-vs-stop race gate (mirrors txindex SEC-MD-1).
    std::atomic<bool>     m_starting{false};

    // In-memory running stats. Updated on WriteBlock (additive) and on
    // EraseBlock (rollback). Protected by m_mutex. The on-disk per-height
    // record is the authoritative source; this is a hot-path cache.
    CoinStats m_running;

    std::thread m_sync_thread;

    // Panel pack 1: see CTxIndex::BestIsChainTip. Part of IsSynced().
    bool BestIsChainTip() const;

    // Panel pack 1: see CTxIndex::RecordSyncStop / ClearSyncStop (noexcept:
    // panel 16b8b807 R2).
    void RecordSyncStop(const std::string& why) noexcept;
    void ClearSyncStop() noexcept;
    // Every call site goes through this: the reason is built inside the
    // try, so a throwing concatenation cannot escape either (R2).
    template <typename MakeReason>
    void RecordSyncStopWith(MakeReason&& make_reason) noexcept;

    static std::string MakeHeightKey(int height);

    // Encode/decode the per-height record body.
    static void   EncodeHeightValue(const CoinStats& s, char out[H_VALUE_SIZE]);
    static bool   DecodeHeightValue(const std::string& v, CoinStats& s);

    bool WriteMeta(leveldb::WriteBatch& batch, int height, const uint256& hash);
    bool WriteHeightRecord(leveldb::WriteBatch& batch,
                           int height,
                           const CoinStats& s);

    // Single-WriteBatch wipe: collects Deletes for every 'h'-prefix key
    // plus the meta key and the corruption marker, and a Put of the durable
    // last-wipe record carrying `why`; issues one m_db->Write. Caller must
    // NOT hold m_mutex (it is taken briefly after the commit).
    bool WipeIndex(const std::string& why);

    // Set the sticky flag AND persist the marker; fail closed (destroy the
    // DB) if it cannot be written. See CTxIndex::MarkCorrupted. Locked
    // variant: m_mutex held (WriteBlock / EraseBlock).
    void MarkCorrupted(const char* why);
    void MarkCorruptedLocked(const char* why);

    // Fold r4 (LOW-2 r4): see CTxIndex::JoinOrCondemn (noexcept: r5 LOW-1).
    void JoinOrCondemn(std::thread& t, const char* where) noexcept;

    // HIGH-1 (fold r1): hand a deep rewind to the sync thread; see
    // CTxIndex::ResumeSyncFromCallback.
    void ResumeSyncFromCallback();

    /**
     * D-1 / N-2: unwind the best block through the chain database until a
     * parent resolves in the block index (bounded by MAX_REORG_DEPTH). Used
     * by Init and by SyncLoop's BestUnresolved arm. No lock may be held.
     */
    bool UnwindThroughChainDB(uint256& best_hash, int& best_height, int& erased,
                              std::string& stop_reason);

    /** One block to unwind: (hash, height). Rewind lists are top-down. */
    using RewindList = std::vector<std::pair<uint256, int>>;

    // Mirrors CTxIndex::SyncStep; see tx_index.h.
    struct SyncStep {
        enum class Kind { Next, AtTip, Rewind, Bail, BestUnresolved, NoTip };
        Kind kind = Kind::NoTip;
        uint256 next_hash;
        int next_height = -1;
        int tip_height = -1;
        RewindList rewind;
        uint256 fork_hash;
        int fork_height = -1;
        std::string detail;
    };

    // REQUIRES cs_main HELD by the caller (CChainState::MainLockGuard).
    SyncStep NextSyncStep(const uint256& best_hash, int best_height) const;

    // Erase `blocks` (top-down) through EraseBlock; see CTxIndex::Rewind.
    bool Rewind(const RewindList& blocks, const uint256& new_best);

    // Reindex thread body. Mirrors CTxIndex::SyncLoop.
    void SyncLoop();

    // Compute the after-block CoinStats for the supplied (block, height).
    // Reads the undo data via m_utxo_set->ReadUndoBlock(block_hash) and
    // deserialises the block transactions. Returns false on undo-data
    // unavailability or deserialisation failure.
    bool ComputeBlockStats(const CBlock& block,
                           int height,
                           const uint256& block_hash,
                           CoinStats& parent_stats,
                           CoinStats& after_stats) const;
};

extern std::unique_ptr<CCoinStatsIndex> g_coin_stats_index;

/**
 * Release g_coin_stats_index: detach under g_chainstate's cs_main, destroy
 * (Stop() + join) with cs_main released. The twin of ReleaseTxIndexGlobal();
 * the reasoning, the caller contract (never hold cs_main) and the scope (chain
 * callbacks are excluded by the lock, RPC readers by shutdown ordering) are
 * on that declaration in tx_index.h.
 */
void ReleaseCoinStatsIndexGlobal() noexcept;

#endif // DILITHION_INDEX_COINSTATSINDEX_H
