// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license
//
// P1-4 FIX: Write-Ahead Logging for Atomic Chain Reorganizations
// This prevents database corruption if the node crashes during a reorg.

#ifndef DILITHION_CONSENSUS_REORG_WAL_H
#define DILITHION_CONSENSUS_REORG_WAL_H

#include <uint256.h>
#include <vector>
#include <string>
#include <fstream>
#include <cstdint>

/**
 * Reorg phases for progress tracking
 */
enum class ReorgPhase : uint8_t {
    INITIALIZED = 0,    // WAL written, reorg not started
    DISCONNECTING = 1,  // Disconnecting old chain blocks
    CONNECTING = 2,     // Connecting new chain blocks
    COMPLETED = 3       // Reorg finished successfully
};

/**
 * Write-Ahead Log for Chain Reorganizations
 *
 * SECURITY RATIONALE (P1-4 / CONS-CRIT-004):
 * Without a WAL, a crash during reorganization leaves the database in an
 * inconsistent state:
 *   - Some blocks disconnected, some not
 *   - UTXO set partially updated
 *   - Best block pointer points to non-existent chain
 *
 * With WAL:
 *   1. Before reorg: Write intent to disk (fsync)
 *   2. During reorg: Update progress atomically
 *   3. After reorg: Delete WAL
 *   4. On startup: If WAL exists, detect incomplete reorg and recover
 *
 * Recovery strategy:
 *   - If phase == INITIALIZED: Safe to ignore (reorg never started)
 *   - If phase == DISCONNECTING/CONNECTING: Require -reindex (safest)
 *   - If phase == COMPLETED: Delete WAL and continue
 *   - If the file exists but cannot be read (corrupt or truncated): KEEP it and
 *     require -reindex. An unreadable record is evidence of an interrupted
 *     record write, never of a clean state; deleting it would let the node adopt
 *     a best-block pointer that a reorg had left behind the UTXO set.
 *
 * Every write of the record is atomic: the new bytes go to a temp file next to
 * the record, are flushed to stable storage, and then replace the record in one
 * step (POSIX rename plus a directory fsync; Windows MoveFileEx with
 * MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH). A crash at any point
 * leaves the previous record or the new one, whole. A leftover temp file is the
 * debris of a write that did not finish; it is never the record, and startup
 * removes it.
 */
class CReorgWAL {
private:
    std::string m_walPath;
    std::string m_tmpPath;      // m_walPath + TMP_SUFFIX: where a write is staged
    bool m_active;
    // The record file existed at construction but could not be read (corrupt or
    // truncated). The file is kept and counts as an incomplete reorg.
    bool m_unreadableOnDisk{false};

    // WAL file format constants
    static constexpr char MAGIC[16] = "DILITHION_WAL_1";
    static constexpr uint32_t VERSION = 1;

    // Current reorg state
    uint256 m_forkPointHash;
    uint256 m_currentTipHash;
    uint256 m_targetTipHash;
    std::vector<uint256> m_disconnectHashes;
    std::vector<uint256> m_connectHashes;
    ReorgPhase m_phase;
    uint32_t m_disconnectedCount;
    uint32_t m_connectedCount;

    // Write WAL to disk with fsync
    bool WriteWAL();

    // Read WAL from disk
    bool ReadWAL();

    // Compute SHA3-256 checksum of WAL data
    void ComputeChecksum(uint8_t* checksum) const;

public:
    // Name of the record inside <dataDir>/wal, and the suffix of the temp file a
    // write is staged in (the temp file sits next to the record).
    static constexpr const char* RECORD_FILE_NAME = "reorg_pending.dat";
    static constexpr const char* TMP_SUFFIX = ".tmp";

    /**
     * Construct a ReorgWAL instance
     * @param dataDir The data directory (e.g., ~/.dilithion-testnet)
     */
    explicit CReorgWAL(const std::string& dataDir);

    /**
     * -reindex: remove the record file and any leftover temp file from
     * <dataDir>/wal. Called AFTER the chain data has been deleted, so a crash
     * in between leaves the record in place and the next start refuses again.
     * (The directory itself is not removed: it is the directory the record
     * lives in, and a remove() of it fails while it holds the record.)
     * @return true if neither file exists afterwards
     */
    static bool DiscardRecordFiles(const std::string& dataDir);

    /**
     * True when the record file existed at construction but could not be read.
     * The file was KEPT; HasIncompleteReorg() is true while it exists.
     */
    bool HasUnreadableRecord() const { return m_unreadableOnDisk; }

    ~CReorgWAL();

    /**
     * Check if an incomplete reorg exists on startup
     * @return true if incomplete reorg detected: a record in the DISCONNECTING
     *         or CONNECTING phase, or a record file that could not be read.
     *         False for no file, INITIALIZED (nothing had changed) and COMPLETED.
     */
    bool HasIncompleteReorg() const;

    /**
     * Get information about incomplete reorg for logging
     * @return Human-readable description of incomplete state
     */
    std::string GetIncompleteReorgInfo() const;

    /**
     * Begin a new reorg - write intent to WAL
     *
     * @param forkPoint Hash of fork point (last common block)
     * @param currentTip Current chain tip (will disconnect back to fork)
     * @param targetTip Target chain tip (will connect from fork to this)
     * @param disconnectBlocks Hashes of blocks to disconnect (tip -> fork order)
     * @param connectBlocks Hashes of blocks to connect (fork -> tip order)
     * @return true if WAL written successfully. False has two causes that look
     *         alike: (a) a record is already active (another operation's, or
     *         one left by a crash): nothing is touched and that record must
     *         stay; (b) this call's own write failed: the record is marked
     *         active with phase INITIALIZED and the disk is unchanged. A caller
     *         may close the record (AbortReorg) only when HasIncompleteReorg()
     *         is false, which is true of (b) and of a record that never left
     *         INITIALIZED, and false of every record a restart would refuse.
     */
    bool BeginReorg(const uint256& forkPoint,
                    const uint256& currentTip,
                    const uint256& targetTip,
                    const std::vector<uint256>& disconnectBlocks,
                    const std::vector<uint256>& connectBlocks);

    /**
     * Update progress - entering disconnect phase
     * @return true if WAL updated successfully
     */
    bool EnterDisconnectPhase();

    /**
     * Update disconnect progress
     * @param count Number of blocks disconnected so far
     * @return true if WAL updated successfully
     */
    bool UpdateDisconnectProgress(uint32_t count);

    /**
     * Re-plan the open reorg as a pure connect of `connectBlocks` ending at
     * `targetTip`, from the fork point: the disconnect side is finished (the
     * chain is at the fork point) and the blocks to connect are different from
     * the ones the record was begun with. Used by the Case 2.5 re-apply of a
     * displaced tip, so the record on disk names what is about to be connected.
     * Phase and counters are reset to the start of the disconnect phase; the
     * caller follows with EnterConnectPhase().
     * @return true if WAL updated successfully (false: no reorg open, or the
     *         write failed; the previous record, if any, is still on disk)
     */
    bool Retarget(const uint256& targetTip, const std::vector<uint256>& connectBlocks);

    /**
     * Update progress - entering connect phase
     * @return true if WAL updated successfully
     */
    bool EnterConnectPhase();

    /**
     * Update connect progress
     * @param count Number of blocks connected so far
     * @return true if WAL updated successfully
     */
    bool UpdateConnectProgress(uint32_t count);

    /**
     * Complete the reorg - delete WAL
     * @return true if WAL deleted successfully
     */
    bool CompleteReorg();

    /**
     * Abort the reorg - delete WAL without completing
     * Use when reorg is rolled back in-memory before any changes persisted
     * @return true if WAL deleted successfully
     */
    bool AbortReorg();

    /**
     * Check if WAL is currently active (reorg in progress)
     */
    bool IsActive() const { return m_active; }

    /**
     * Get current phase
     */
    ReorgPhase GetPhase() const { return m_phase; }

    /**
     * Get fork point hash (for recovery logging)
     */
    const uint256& GetForkPointHash() const { return m_forkPointHash; }

    /**
     * Get target tip hash (for recovery logging)
     */
    const uint256& GetTargetTipHash() const { return m_targetTipHash; }
};

#endif // DILITHION_CONSENSUS_REORG_WAL_H
