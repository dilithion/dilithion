// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_BLOCKCHAIN_STORAGE_H
#define DILITHION_NODE_BLOCKCHAIN_STORAGE_H

#include <primitives/block.h>
#include <node/block_index.h>
#include <leveldb/db.h>
#include <atomic>
#include <cstdint>
#include <string>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

namespace Dilithion {
/**
 * Free-space floor CBlockchainDB::Open() requires before it will open the block
 * database. Defined HERE, beside the check that enforces it, and consumed by the
 * chain-migration pre-flight (node/chain_migration.h FreeSpacePermitsReset).
 *
 * SINGLE SOURCE ON PURPOSE. The pre-flight refuses to wipe when free space is
 * below this floor, precisely because Open() would then fail and leave the node
 * unbootable with its chain already deleted. The pre-flight's comment claimed the
 * two values "cannot drift apart silently" while this side was still a bare
 * literal -- so they could, and raising one without the other reinstates exactly
 * the wipe-then-brick the pre-flight exists to prevent.
 */
inline constexpr std::uintmax_t kReopenFloorBytes = 5ULL * 1024 * 1024 * 1024;
}  // namespace Dilithion

class CBlockchainDB
{
private:
    std::unique_ptr<leveldb::DB> db;
    mutable std::mutex cs_db;
    // Single source of the block-index value bytes (WriteBlockIndex + batch).
    static void SerializeBlockIndexValue(const CBlockIndex& index, std::string& value);
    std::string datadir;
    static std::atomic<uint64_t> s_blockReads;

    // DB-004 FIX: Path validation helper
    bool ValidateDatabasePath(const std::string& path, std::string& canonical_path);

public:
    CBlockchainDB();
    ~CBlockchainDB();

    bool Open(const std::string& path, bool create_if_missing = true);
    void Close();
    bool IsOpen() const;

    // Original single-operation methods
    bool WriteBlock(const uint256& hash, const CBlock& block);
    bool ReadBlock(const uint256& hash, CBlock& block);
    // Number of ReadBlock calls this process has made, for every caller and
    // every database instance. Incremented unconditionally on entry (not a
    // test-build switch); a request path that touches block storage is
    // measured here, whichever helper it goes through.
    static uint64_t BlockReadCount()
    {
        return s_blockReads.load(std::memory_order_relaxed);
    }
    bool WriteBlockIndex(const uint256& hash, const CBlockIndex& index);
    bool ReadBlockIndex(const uint256& hash, CBlockIndex& index);
    // Atomic synced batch of index records (same bytes as WriteBlockIndex).
    bool WriteBlockIndexBatch(const std::vector<std::pair<uint256, const CBlockIndex*>>& records);
    bool WriteBestBlock(const uint256& hash);
    bool ReadBestBlock(uint256& hash);
    bool BlockExists(const uint256& hash);
    bool EraseBlock(const uint256& hash);

    // DB-002 FIX: Atomic batch write for block + index
    bool WriteBlockWithIndex(const uint256& hash, const CBlock& block,
                             const CBlockIndex& index, bool setBest = false);

    // DB-010 FIX: Disk space checking
    bool CheckDiskSpace(uint64_t min_bytes = 1ULL * 1024 * 1024 * 1024) const;

    // Phase 4.2: Fsync verification
    /**
     * Verify that a write operation was successfully persisted to disk
     * 
     * This performs a read-back verification to ensure data was actually
     * written to disk, not just buffered in memory.
     * 
     * @param key Key that was written
     * @param expected_value Expected value that should be on disk
     * @return true if verification succeeds, false otherwise
     */
    bool VerifyWrite(const std::string& key, const std::string& expected_value) const;

    // Phase 4.2: Reindex support
    /**
     * Rebuild block index from blocks on disk
     * 
     * This scans all blocks in the database and rebuilds the block index.
     * Used by -reindex flag to recover from corruption.
     * 
     * @return true on success, false on failure
     */
    bool RebuildBlockIndex();

    /**
     * IBD BLOCK FIX #3: Migrate existing blocks to dual-hash storage
     *
     * Reads all blocks and re-writes them with both FastHash and RandomX hash keys.
     * This ensures blocks can be looked up by either hash type during IBD.
     *
     * @return true on success, false on failure
     */
    bool MigrateToDualHashStorage();

    /**
     * Get all block hashes in the database
     *
     * @param block_hashes Output vector to store block hashes
     * @return true on success, false on failure
     */
    bool GetAllBlockHashes(std::vector<uint256>& block_hashes) const;
};

#endif
