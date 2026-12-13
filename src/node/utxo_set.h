// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_UTXO_SET_H
#define DILITHION_NODE_UTXO_SET_H

#include <primitives/transaction.h>
#include <primitives/block.h>
#include <node/undo_data.h>
#include <leveldb/db.h>
#include <string>
#include <memory>
#include <mutex>
#include <map>
#include <list>
#include <vector>
#include <cstdint>
#include <atomic>
#include <utility>
#include <functional>

// Forward declaration — VerifyUndoDataInRange takes CBlockIndex* without needing the full type.
class CBlockIndex;

/**
 * v4.4: Result info for chainstate integrity walk failure.
 * Populated by CUTXOSet::VerifyUndoDataInRange when the walk detects a missing
 * or corrupt undo record. The cause field distinguishes failure modes for
 * operator diagnostics + auto-rebuild marker reason text.
 *
 * `transient`: true ONLY when the underlying LevelDB read failed with an
 * IsIOError() status (a recoverable storage-layer fault — open-file-handle
 * exhaustion, an EIO blip, an AV file lock on Windows) that may clear across
 * the monitor's retry loop. The periodic ChainstateIntegrityMonitor uses this
 * flag to AVOID self-bricking a healthy node on a transient fault: a transient
 * failure that does not clear across retries is logged + tolerated, never
 * marker-written.
 *
 * IsCorruption() is deliberately NOT transient. It is LevelDB's signal for REAL
 * on-disk data damage (a failed SST CRC32C checksum, a bad block handle, a
 * corrupt manifest); it reproduces on every read, so it survives the retry loop
 * and must route through the corruption gate -> marker + shutdown + rebuild.
 * Treating it as transient would mask genuine corruption forever (the inverse,
 * more-dangerous failure mode). It is hard-fail, like checksum_mismatch /
 * size_invalid.
 */
struct UndoIntegrityFailure {
    int height = -1;
    uint256 blockHash;
    std::string cause;  // "missing" | "checksum_mismatch" | "size_invalid" | "io_error" | "io_corruption" | "db_not_open" | "block_index_missing"
    bool transient = false;  // true => recoverable IsIOError storage blip (do NOT brick); false => hard-fail
    bool notFound = false;   // true => the walk's own read of the record key returned a clean "not found" status (set on every non-ok status, false otherwise)
};

/**
 * v4.4: Classify a non-ok leveldb::Status from an undo-record Get() into the
 * (cause, transient) taxonomy. Extracted as a free, side-effect-free function so
 * the safety-critical mapping can be unit-tested directly with synthetic
 * leveldb::Status values (a real on-disk IsCorruption is otherwise impractical
 * to inject). Sets failure_out.cause and failure_out.transient; callers fill in
 * height/blockHash. MUST be called only when st is NOT ok.
 *
 * Mapping (see definition for full rationale):
 *   IsCorruption() -> cause="io_corruption", transient=false  (real on-disk damage; hard-fail)
 *   IsIOError()    -> cause="io_error",      transient=true   (recoverable storage blip)
 *   else           -> cause="missing",       transient=false  (absent key / fail-safe default)
 */
void ClassifyUndoFetchStatus(const leveldb::Status& st, UndoIntegrityFailure& failure_out);

/**
 * v4.4 test-only fault injection for the undo-fetch seam.
 *
 * When g_undo_fetch_fault_injector is non-null, FetchAndVerifyUndo consults it
 * BEFORE the real db->Get(): the hook may return a non-ok leveldb::Status to
 * simulate a storage-layer fault (IsCorruption / IsIOError) that is otherwise
 * impractical to produce on real on-disk data. Returning an ok() Status means
 * "no injected fault — proceed with the real read". This lets the integrity
 * tests drive the full ChainstateIntegrityMonitor retry/tolerate/confirm
 * routing through a synthetic persistent-Corruption or transient-IOError fault.
 *
 * COMPILED OUT OF PRODUCTION (external review, unanimous review).
 * The whole symbol — declaration, definition, and the FetchAndVerifyUndo call
 * site — lives inside `#ifdef DILITHION_ENABLE_FAULT_INJECTION`. That macro is
 * defined ONLY for the dedicated test object built by the Makefile's
 * `chainstate_integrity_tests` target (a private recompile of utxo_set.cpp);
 * the production `dilithion-node` / `dilv-node` link the normal CORE
 * `utxo_set.o`, where this mutable `extern std::function` seam does not exist at
 * all and therefore cannot be reassigned to steer the monitor's corruption
 * routing. There is intentionally no runtime path that touches the injector in a
 * shipped binary.
 *
 * It is a std::function so a test can decrement a counter per call (persistent
 * vs clears-on-retry).
 */
#ifdef DILITHION_ENABLE_FAULT_INJECTION
extern std::function<leveldb::Status()> g_undo_fetch_fault_injector;

/**
 * CON-21(a) — TEST-ONLY injector for a POST-COMMIT flush failure.
 *
 * Same construction, same guard, same production-exclusion as the undo injector
 * above: declaration, definition and every consult site all live inside
 * DILITHION_ENABLE_FAULT_INJECTION, so a shipped binary contains no symbol and
 * no reachable path. Consulted at ApplyBlock step 8, at BOTH of UndoBlock's
 * post-commit flushes (main path and the BUG #271 coinbase-only reconstruction
 * path — the undo-side mirror of CON-21(a)), and in Close() (to suppress the
 * stats write-back that would otherwise mask part (1)).
 *
 * WHY A SEAM IS UNAVOIDABLE HERE. ApplyBlock's step-7 commit and step-8 Flush()
 * write through the SAME open leveldb::DB handle. Filesystem permissions are
 * checked at OPEN time, not per write, so an environmental fault (read-only dir,
 * ACL) either affects neither write or would have failed the commit first — and
 * a failed commit destroys the precondition under test, which is precisely
 * "commit SUCCEEDED, flush FAILED". There is no external way to land a fault
 * between two writes to one handle.
 *
 * WHAT IT MEASURES, and it is both halves of CON-21(a) at once:
 *   - part (2): ApplyBlock must return TRUE when Flush() fails after the commit.
 *   - part (1): stats must STILL be durable in that same world, because they
 *     were folded into the step-7 batch rather than left to Flush().
 * Part (1) is NOT observable in the healthy path — Flush() writes the stats key
 * unconditionally, so it masks the fold. One fault, or neither part is measured.
 *
 * Returning ok() means "no injected fault — perform the real flush".
 */
extern std::function<leveldb::Status()> g_flush_fault_injector;
#endif

/**
 * UTXO (Unspent Transaction Output) entry
 * Stores information about a single unspent output
 */
struct CUTXOEntry {
    CTxOut out;           // The transaction output itself
    uint32_t nHeight;     // Block height where this UTXO was created
    bool fCoinBase;       // True if this is from a coinbase transaction

    CUTXOEntry() : nHeight(0), fCoinBase(false) {}
    CUTXOEntry(const CTxOut& outIn, uint32_t nHeightIn, bool fCoinBaseIn)
        : out(outIn), nHeight(nHeightIn), fCoinBase(fCoinBaseIn) {}

    bool IsNull() const { return out.IsNull(); }
    void SetNull() { out.SetNull(); nHeight = 0; fCoinBase = false; }
};

/**
 * UTXO Set Statistics
 * Tracks overall UTXO set metrics
 */
struct CUTXOStats {
    uint64_t nUTXOs;           // Total number of UTXOs
    uint64_t nTotalAmount;     // Total amount in all UTXOs
    uint32_t nHeight;          // Current block height

    CUTXOStats() : nUTXOs(0), nTotalAmount(0), nHeight(0) {}
};

/**
 * UTXO Set Database
 *
 * Manages the set of all unspent transaction outputs (UTXOs) using LevelDB.
 * This is critical infrastructure for transaction validation and wallet balance calculation.
 *
 * Features:
 * - Persistent storage via LevelDB
 * - Memory cache for frequently accessed UTXOs
 * - Batch operations for block application/rollback
 * - Thread-safe operations
 * - Coinbase maturity handling
 */
class CUTXOSet
{
private:
    std::unique_ptr<leveldb::DB> db;
    // TX-001 FIX: Changed to recursive_mutex to prevent deadlock when ApplyBlock/UndoBlock
    // call other member functions (like GetUTXO) that also acquire the lock
    mutable std::recursive_mutex cs_utxo;
    std::string datadir;

    // RPCH PR-1: the identity of the committed view. Both are written under
    // cs_utxo; the generation is atomic so that a reader which must not queue
    // behind a long pass over the set can still read it. The
    // generation rises at every commit point that changes the set (ApplyBlock,
    // UndoBlock, Clear, Open) and the height is the height of the view after
    // that commit. A reader that sees the same generation before and after a
    // pass over the set saw one unchanged view (a block applied then undone
    // still moves the generation).
    std::atomic<uint64_t> m_viewGeneration{0};
    int m_viewHeight{0};

    // TX-004 FIX: Proper LRU cache implementation
    // Memory cache for frequently accessed UTXOs with LRU eviction policy
    // Using list for LRU ordering (front = most recently used, back = least recently used)
    // and map for O(1) lookup with iterator to list position
    mutable std::list<COutPoint> lru_list;
    mutable std::map<COutPoint, std::pair<CUTXOEntry, std::list<COutPoint>::iterator>> cache;

    // Phase 3.2: Increased cache from 10K to 1M entries (~100MB RAM)
    // This provides ~50% faster UTXO lookups for recent transactions
    static const size_t MAX_CACHE_SIZE = 1000000;

    // Track modifications for batch updates
    std::map<COutPoint, CUTXOEntry> cache_additions;
    std::map<COutPoint, bool> cache_deletions;  // bool is just a placeholder

    // Statistics
    CUTXOStats stats;

    // Coinbase maturity requirement (100 blocks like Bitcoin)
    static const uint32_t COINBASE_MATURITY = 100;

    // Helper functions for serialization
    std::string SerializeOutPoint(const COutPoint& outpoint) const;
    std::string SerializeUTXOEntry(const CUTXOEntry& entry) const;
    bool DeserializeUTXOEntry(const std::string& data, CUTXOEntry& entry, bool silent = false) const;

    // Internal cache management
    void UpdateCache(const COutPoint& outpoint, const CUTXOEntry& entry) const;
    void RemoveFromCache(const COutPoint& outpoint) const;
    // Cache step I-2: drops from the read cache the outpoint whose serialised
    // key equals `undoKey` (a 37-byte key starting with 'u'); any other key is
    // ignored. Called where a block's undo record is written or deleted, so a
    // cached answer never outlives the database value at that key.
    void DropCachedLookupAtKey(const std::string& undoKey) const;
    bool GetFromCache(const COutPoint& outpoint, CUTXOEntry& entry) const;

public:
    CUTXOSet();
    ~CUTXOSet();

    /**
     * Open the UTXO database at the specified path
     * @param path Directory path for the UTXO database
     * @param create_if_missing Create database if it doesn't exist
     * @return true if successful
     */
    bool Open(const std::string& path, bool create_if_missing = true);

    /**
     * Close the UTXO database
     */
    void Close();

    /**
     * Check if the database is open
     * @return true if database is open
     */
    bool IsOpen() const;

    /**
     * Outcome of a UTXO lookup.
     *
     * GetUTXO's boolean return conflates FOUR conditions, only one of which is
     * a statement about the caller's data:
     *   - the database is not open                       -> UNAVAILABLE
     *   - LevelDB returned a non-NotFound error (IO/corruption) -> UNAVAILABLE
     *   - the stored value failed to deserialize (corruption)   -> UNAVAILABLE,
     *     except at a key in the "undo_" range                  -> NOT_FOUND
     *     (a damaged value there therefore reads NOT_FOUND; LookupUTXO logs
     *     one shorter than its first four bytes require as damage)
     *   - the coin genuinely is not in the set           -> NOT_FOUND
     *
     * The connect-path validator brands a block BLOCK_FAILED_VALID on a failed
     * lookup. Doing that for the UNAVAILABLE cases permanently exiles valid
     * blocks on a corrupted/unopened chainstate and defeats the BUG #277
     * recovery path, which deliberately does NOT brand blocks when the UTXO
     * layer misbehaves. This tri-state lets the caller tell the two apart.
     */
    enum class LookupResult {
        FOUND,        // coin present and returned in `entry`
        NOT_FOUND,    // no coin under this key (absent, or a key in the "undo_" range whose value does not parse)
        UNAVAILABLE   // this node cannot answer: db closed / IO error / corrupt record
    };

    /**
     * Lookup a UTXO by outpoint, reporting WHY a lookup failed.
     * @param outpoint The transaction output point to lookup
     * @param entry Reference to store the UTXO entry if found
     * @return FOUND / NOT_FOUND / UNAVAILABLE (see LookupResult)
     */
    LookupResult LookupUTXO(const COutPoint& outpoint, CUTXOEntry& entry) const;

    /**
     * Lookup a UTXO by outpoint
     * @param outpoint The transaction output point to lookup
     * @param entry Reference to store the UTXO entry if found
     * @return true if UTXO exists and is unspent
     *
     * Thin wrapper over LookupUTXO (== FOUND). Every pre-existing caller keeps
     * its exact behaviour; only the connect-path validator needs the tri-state.
     */
    bool GetUTXO(const COutPoint& outpoint, CUTXOEntry& entry) const;

    /**
     * Check if a UTXO exists without retrieving it
     * @param outpoint The transaction output point to check
     * @return true if UTXO exists and is unspent
     */
    bool HaveUTXO(const COutPoint& outpoint) const;

    /**
     * Add a new UTXO to the set
     * @param outpoint The transaction output point
     * @param out The transaction output data
     * @param height Block height where this UTXO was created
     * @param fCoinBase Whether this is from a coinbase transaction
     * @return true if successful
     */
    bool AddUTXO(const COutPoint& outpoint, const CTxOut& out, uint32_t height, bool fCoinBase);

    /**
     * Spend (remove) a UTXO from the set
     * @param outpoint The transaction output point to spend
     * @return true if successful (UTXO existed and was removed)
     */
    bool SpendUTXO(const COutPoint& outpoint);

    /**
     * Apply all transactions from a block to the UTXO set
     * This adds all outputs and spends all inputs (except coinbase)
     * @param block The block to apply
     * @param height The height of this block
     * @param blockHash Block hash (passed to avoid RandomX recomputation)
     * @return true if successful
     */
    bool ApplyBlock(const CBlock& block, uint32_t height, const uint256& blockHash);

    /**
     * Undo all transactions from a block (for chain reorganization)
     * This reverses the effects of ApplyBlock
     * @param block The block to undo
     * @param blockHash Block hash from block index (used for undo data lookup;
     *                  must match the hash passed to ApplyBlock)
     * @return true if successful
     */
    bool UndoBlock(const CBlock& block, const uint256& blockHash);

    /**
     * v4.0.19: Cheap probe for whether undo data exists for a given block hash.
     * Reads the value from LevelDB to confirm presence (no atomicity guarantees
     * against concurrent writes, but used at startup before block processing
     * begins, so concurrency is not a concern).
     * Used by CChainState::VerifyRecentUndoIntegrity during startup to detect
     * the missing-undo-data corruption mode (incident 2026-04-25).
     * @param blockHash The block hash to probe
     * @return true if an undo_<blockhash> entry exists in LevelDB
     */
    bool HasUndoData(const uint256& blockHash) const;

    /**
     * Read undo data for a block as a structured CBlockUndo.
     *
     * Read-only accessor on the existing on-disk format (key "undo_<blockhash>"
     * written by ApplyBlock; consumed and deleted by UndoBlock). Does NOT
     * mutate disk or the UTXO cache.
     *
     * Layout, validation, and the deviation from Bitcoin Core's per-tx
     * grouping are documented in node/undo_data.h. The SHA3-256 footer is
     * verified before parsing; corruption surfaces as a `false` return with
     * `undo_out` left in an unspecified state, never a crash.
     *
     * Foundational accessor for block-analytics consumers (per-block fee
     * aggregation, coinstatsindex). PR-BA-1 in the block-analytics bundle.
     *
     * Behaviour notes for downstream consumers (PR-BA-2 / PR-BA-3):
     *
     *   - **Reorged-out blocks return false.** UndoBlock deletes the entry
     *     after applying the rollback. A successful write followed by a
     *     reorg produces "missing-block" on this reader. Consumers querying
     *     historical blocks should ensure the block is on the active chain
     *     before invoking; otherwise a false-negative window exists during
     *     reorg processing.
     *   - **Memory bounds.** Allocates O(spentCount) records; with the
     *     writer's current block-size cap (`maxBlockSize` in chainparams)
     *     this is bounded by ~maxBlockSize / kMinRecordBytes records and
     *     ~maxBlockSize bytes of script payload. Consumers should not call
     *     this in unbounded loops over arbitrary blockhashes; rate-limit at
     *     the caller (e.g. RPC handler) if invoked from operator input.
     *   - **No schema version byte.** The on-disk format is the writer's
     *     existing layout (see node/undo_data.h). Any future writer-side
     *     schema change must be coordinated with all readers in the same
     *     commit (currently `UndoBlock` and `ReadUndoBlock`); a content-
     *     compatible-shape change without a version byte will be silently
     *     misparsed by stale readers.
     *
     * @param blockHash The block hash whose undo data to read
     * @param undo_out  Filled with the parsed block undo on success
     * @return true on success; false if the entry is missing (never
     *         written or reorged out), truncated, or the SHA3-256 footer
     *         fails to verify.
     */
    bool ReadUndoBlock(const uint256& blockHash, CBlockUndo& undo_out) const;

    /**
     * v4.4: Walk the chain backward from pindexFrom via pprev, verifying every
     * block in the inclusive height range [fromHeight, toHeight] has its undo
     * record present in LevelDB and SHA3-256-checksummed correctly. Used by
     * CChainState::VerifyRecentUndoIntegrity (delegator) and
     * ChainstateIntegrityMonitor (periodic) to detect the missing/corrupt
     * undo-data corruption mode (incident 2026-04-25).
     *
     * Walk pattern: pindexFrom, pindexFrom->pprev, ... — RT F-1 fix; explicitly
     * NOT lambda-per-height GetAncestor (would be O(N log N)) or naive
     * retry-from-tip (O(N^2)). Total cost is O(N) where N = (toHeight - fromHeight + 1).
     *
     * Lock discipline: the caller is responsible for cs_main (or for guaranteeing
     * pindexFrom is otherwise stable, e.g. during single-threaded startup before
     * block processing begins). This method acquires cs_utxo internally.
     *
     * @param pindexFrom    Starting CBlockIndex (typically pindexTip). Walk pprev from here.
     * @param fromHeight    Inclusive lower bound of verification window.
     * @param toHeight      Inclusive upper bound of verification window.
     * @param failure_out   Populated on failure with height + blockHash + cause.
     * @return true iff every block in [fromHeight, toHeight] has valid undo data.
     */
    bool VerifyUndoDataInRange(CBlockIndex* pindexFrom,
                               int fromHeight,
                               int toHeight,
                               UndoIntegrityFailure& failure_out);

    /**
     * v4.4 Block 6: walk a caller-supplied (height, blockHash) snapshot,
     * verifying every entry has a present, SHA3-checksummed undo record.
     * Used by ChainstateIntegrityMonitor's periodic check; the snapshot is
     * built under cs_main by CChainState::SnapshotIntegrityWindow before the
     * walk, so this method is lock-free w.r.t. cs_main (acquires cs_utxo
     * internally for the LevelDB reads).
     *
     * Stop-flag discipline (Inverse Adversarial trap 3B): if abortFlag is
     * non-null and reads true with std::memory_order_seq_cst, the walk
     * returns early with cause="aborted_for_shutdown". Checked between every
     * 10 LevelDB reads so mid-walk shutdown latency is bounded by ~10 reads
     * (millisecond range), not the full walk duration.
     *
     * @param snapshot      Vector of (height, blockHash) pairs to verify.
     * @param failure_out   Populated on failure with height + blockHash + cause.
     * @param abortFlag     Optional shutdown signal; nullable.
     * @return true iff every entry has valid undo data; false on first failure
     *         OR shutdown abort.
     */
    bool VerifyUndoDataFromSnapshot(
        const std::vector<std::pair<int, uint256>>& snapshot,
        UndoIntegrityFailure& failure_out,
        const std::atomic<bool>* abortFlag = nullptr);

    /**
     * A walk found no record at block H (height h, hash hashH): decide whether
     * the gap is accounted for. True iff a block above h in chainAbove (nearest
     * first) has a record that verifies (ReadUndoBlock) and lists H's record
     * key. Writes one line on acceptance. readsSinceCheck is the walk's own
     * read counter; abortFlag is checked at its 10-read interval and sets
     * `aborted`. Reads no activation height; changes nothing.
     */
    bool IsRecordGapAccountedFor(int h, const uint256& hashH,
                                 const std::vector<std::pair<int, uint256>>& chainAbove,
                                 int& readsSinceCheck,
                                 const std::atomic<bool>* abortFlag,
                                 bool& aborted) const;

    /**
     * v4.4 test-only: write a synthetic undo record for the given block hash.
     * The payload is SHA3-256-framed (P1-3 protocol) before write so it passes
     * VerifyUndoChecksum. Production code MUST NOT call this; it exists for
     * chainstate-integrity test fixtures only.
     */
    bool WriteFramedUndoForTesting(const uint256& blockHash,
                                   const std::vector<uint8_t>& payload);

    /**
     * v4.4 test-only: delete the undo record for the given block hash.
     * Simulates the missing-undo corruption mode (incident 2026-04-25).
     */
    bool DeleteUndoForTesting(const uint256& blockHash);

    /**
     * v4.4 test-only: corrupt the undo record for the given block hash by
     * flipping one byte in the payload (NOT the trailing 32-byte checksum).
     * After this call, VerifyUndoChecksum returns ChecksumMismatch on the entry.
     */
    bool CorruptUndoForTesting(const uint256& blockHash);

    /**
     * Flush all pending changes to disk
     * This writes all cached additions/deletions to LevelDB
     * @return true if successful
     */
    bool Flush();

    /**
     * Get UTXO set statistics
     * @return Current UTXO statistics
     */
    CUTXOStats GetStats() const;

    /**
     * Update statistics by scanning the entire UTXO set
     * This is expensive and should only be called during initialization
     * or periodic consistency checks
     * @return true if successful
     */
    bool UpdateStats();

    /**
     * Iterate over all UTXOs in the set (WS-002)
     * Calls callback for each UTXO
     * @param callback Function to call for each UTXO: bool callback(COutPoint, CUTXOEntry)
     *                 Return true to continue iteration, false to stop
     * @return Number of UTXOs processed
     */
    template<typename Callback>
    size_t ForEach(Callback callback) const;

    /**
     * Check if a coinbase UTXO is mature (can be spent)
     * Coinbase outputs require the maturity of the coin (CoinbaseMaturityForCoin:
     * keyed on the height the coin was created at; COINBASE_MATURITY without params)
     * @param outpoint The UTXO to check
     * @param currentHeight Current blockchain height
     * @return true if UTXO is spendable at currentHeight
     */
    bool IsCoinBaseMature(const COutPoint& outpoint, uint32_t currentHeight) const;

    /**
     * Verify UTXO set consistency
     * Checks internal data structures for corruption
     * @return true if UTXO set is consistent
     */
    bool VerifyConsistency() const;

    /**
     * Clear all UTXOs (use with caution - for testing/reindexing only)
     * @return true if successful
     */
    bool Clear();

    /**
     * Get the total number of UTXOs in the set
     * @return UTXO count
     */
    uint64_t GetUTXOCount() const { return stats.nUTXOs; }

    /**
     * Identity of the view the set holds right now: a generation that rises at
     * every commit and the height of that view. Both are read under cs_utxo
     * (recursive, so this may be called from inside a ForEach callback).
     */
    struct ViewIdentity {
        uint64_t generation;
        int height;
    };
    ViewIdentity GetViewIdentity() const {
        std::lock_guard<std::recursive_mutex> lock(cs_utxo);
        return ViewIdentity{m_viewGeneration.load(), m_viewHeight};
    }

    /**
     * The generation alone, without cs_utxo: it never waits behind a scan or a
     * commit. A value read here is only compared with another value of the
     * same counter.
     */
    uint64_t ViewGeneration() const { return m_viewGeneration.load(); }

    /**
     * Get the total amount in all UTXOs (monetary supply)
     * @return Total amount in ions
     */
    uint64_t GetTotalAmount() const { return stats.nTotalAmount; }
};

// ============================================================================
// Reserved transaction-id range (tier G11, consensus/activation.h)
// ============================================================================
//
// A transaction id whose outpoints' lookup keys fall in the undo key range
// (stored bytes 0..3 are 6E 64 6F 5F). Such an id is reserved: from the
// v4.6.0 activation height no
// block may carry a transaction with one, and no input may spend an outpoint
// with one. The stored bytes are compared, not the displayed hex (which is
// reversed: a displayed id in the range ends 5f6f646e).
inline bool IsUndoRangeTxid(const uint256& txid)
{
    return txid.data[0] == 0x6E && txid.data[1] == 0x64 &&
           txid.data[2] == 0x6F && txid.data[3] == 0x5F;
}
inline bool IsUndoRangeOutpoint(const COutPoint& outpoint)
{
    return IsUndoRangeTxid(outpoint.hash);
}

// ============================================================================
// Template Implementation (WS-002)
// ============================================================================

template<typename Callback>
size_t CUTXOSet::ForEach(Callback callback) const {
    std::lock_guard<std::recursive_mutex> lock(cs_utxo);

    if (!db) {
        return 0;
    }

    size_t count = 0;
    // Owned, so the iterator is released on EVERY exit: the normal ends, the
    // early stop, and an exception out of `callback` (a caller's allocation
    // failing mid-scan). A raw pointer released by hand leaked the iterator on
    // a throw, and a later close of the database then tripped leveldb's own
    // "DB destroyed with a live iterator" assertion.
    std::unique_ptr<leveldb::Iterator> it(db->NewIterator(leveldb::ReadOptions()));

    // Seek to first UTXO key (prefix "u")
    std::string prefix = "u";
    it->Seek(prefix);

    while (it->Valid()) {
        leveldb::Slice key = it->key();
        leveldb::Slice value = it->value();

        // Check if we're still in UTXO keys (start with "u")
        if (key.size() == 0 || key.data()[0] != 'u') {
            break;
        }

        // Key format: "u" + 32-byte hash + 4-byte index = 37 bytes
        if (key.size() != 37) {
            it->Next();
            continue;
        }

        // Deserialize COutPoint from key
        COutPoint outpoint;
        const uint8_t* keyData = reinterpret_cast<const uint8_t*>(key.data());

        // Skip "u" prefix, read 32-byte hash
        std::copy(keyData + 1, keyData + 33, outpoint.hash.begin());

        // Read 4-byte index (little-endian)
        outpoint.n = keyData[33] | (keyData[34] << 8) | (keyData[35] << 16) | (keyData[36] << 24);

        // Tier G11: entries whose key falls in the undo key range are skipped;
        // their values are not parsed.
        if (IsUndoRangeOutpoint(outpoint)) {
            it->Next();
            continue;
        }

        // Deserialize CUTXOEntry from value
        CUTXOEntry entry;
        std::string valueStr(value.data(), value.size());

        if (DeserializeUTXOEntry(valueStr, entry, true)) {
            // Call callback - if it returns false, stop iteration
            if (!callback(outpoint, entry)) {
                return count;
            }
            count++;
        }

        it->Next();
    }

    return count;
}

#endif // DILITHION_NODE_UTXO_SET_H
