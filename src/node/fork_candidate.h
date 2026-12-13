// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_NODE_FORK_CANDIDATE_H
#define DILITHION_NODE_FORK_CANDIDATE_H

#include <node/fork_stage_mutex.h>
#include <primitives/block.h>
#include <uint256.h>
#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

/**
 * @brief Status of a block within a fork candidate
 *
 * Tracks the validation state of each block in the staged fork.
 */
enum class ForkBlockStatus {
    PENDING,      // Downloaded, awaiting validation
    POW_VALID,    // PoW check passed
    PREVALIDATED, // PoW + MIK/DFMP passed (ready for chain switch)
    INVALID       // Failed validation
};

/**
 * @brief Convert ForkBlockStatus to string for logging
 */
inline const char* ForkBlockStatusToString(ForkBlockStatus status) {
    switch (status) {
        case ForkBlockStatus::PENDING:      return "PENDING";
        case ForkBlockStatus::POW_VALID:    return "POW_VALID";
        case ForkBlockStatus::PREVALIDATED: return "PREVALIDATED";
        case ForkBlockStatus::INVALID:      return "INVALID";
        default:                            return "UNKNOWN";
    }
}

/// Fold R7 (A2): the CLASS of a pre-validation rejection, recorded by the kernel (not recovered from
/// the reason string). Definitive = intrinsic to the block; Transient = may clear later or depends on
/// this node's state (future timestamp, identity DB not initialised).
enum class ForkRejectKind { None, Definitive, Transient };

/**
 * @brief A single block within a fork candidate
 *
 * Contains the block data, its validation status, and any error information.
 */
struct ForkBlock {
    CBlock block;               // The actual block data
    uint256 hash;               // Block hash (precomputed for efficiency)
    int32_t height;             // Block height
    ForkBlockStatus status;     // Current validation status
    std::string invalidReason;  // Reason for rejection (if INVALID)
    ForkRejectKind rejectKind{ForkRejectKind::None};  // fold R7: set by the kernel with every rejection

    ForkBlock() : height(0), status(ForkBlockStatus::PENDING) {}

    ForkBlock(const CBlock& blk, const uint256& h, int32_t ht)
        : block(blk), hash(h), height(ht), status(ForkBlockStatus::PENDING) {}

    bool IsPrevalidated() const { return status == ForkBlockStatus::PREVALIDATED; }
    bool IsInvalid() const { return status == ForkBlockStatus::INVALID; }
};

/**
 * @brief Tracks a potential fork being validated
 *
 * A ForkCandidate represents a competing chain that has been detected via
 * header differences. Blocks are staged here and pre-validated (PoW + MIK)
 * before any chain switch is attempted.
 *
 * Key principle: The current chain is NEVER disconnected until ALL fork
 * blocks are pre-validated and ready for activation via ActivateBestChain.
 *
 * Thread-safety (NETH-4 fold R3, ONE lock): every mutating or state-reading
 * method takes the manager's stage mutex (ForkStageMutex, recursive), passed
 * to the constructor. There is no per-candidate mutex. No method hands out a
 * pointer or reference into fork state: a ForkBlock is observed only by value
 * (CopyForkBlockAtHeight) or by status (GetBlockStatus), and its verdict is
 * written only by SetBlockVerdict under the lock. Immutable-after-construction
 * accessors (GetForkId, GetForkPointHeight, GetExpectedTipHeight,
 * GetTimeoutSeconds, GetBlockCount) are lock-free.
 */
class ForkCandidate {
public:
    /**
     * @brief Construct a new fork candidate
     *
     * @param forkTipHash     Storage hash of the fork's tip block (from competing tips)
     * @param forkPointHeight Height where fork diverges from main chain
     * @param expectedTipHeight Expected height of fork tip
     * @param expectedHashes  Map of height -> storage hash for fork ancestry.
     *                        NETH-4 fold R3: a PARTIAL map (one that does not cover
     *                        EXACTLY every height in (forkPoint, expectedTip]) is
     *                        dropped to empty, so a fork is either fully
     *                        hash-mapped or hash-less, never mixed.
     */
    ForkCandidate(ForkStageMutex& stageLock, const uint256& forkTipHash, int32_t forkPointHeight,
                  int32_t expectedTipHeight,
                  const std::map<int32_t, uint256>& expectedHashes = {});

    // Accessors
    uint256 GetForkId() const { return m_forkId; }  // by value: no reference into fork state escapes
    int32_t GetForkPointHeight() const { return m_forkPointHeight; }
    int32_t GetExpectedTipHeight() const { return m_expectedTipHeight; }
    int32_t GetBlockCount() const { return m_expectedTipHeight - m_forkPointHeight; }

    /**
     * @brief Add a block to the fork candidate
     *
     * @param block  The block to add
     * @param hash   Precomputed block hash
     * @param height Block height
     * @return true if added successfully, false if duplicate or out of range
     */
    bool AddBlock(const CBlock& block, const uint256& hash, int32_t height);

    /// NETH-4 fold R3: the pointer accessors (GetBlockAtHeight, GetBlocksInOrder)
    /// are DELETED. A staged block is observed by value or by status, under the
    /// stage lock; its verdict is committed only by SetBlockVerdict.
    bool HasBlockAtHeight(int32_t height) const;

    /// nullopt = no block staged at `height`.
    std::optional<ForkBlockStatus> GetBlockStatus(int32_t height) const;

    /// A value copy of the staged ForkBlock (block, hash, height, status, reason);
    /// nullopt = none. Never a pointer into m_blocks.
    std::optional<ForkBlock> CopyForkBlockAtHeight(int32_t height) const;

    /**
     * @brief Commit a pre-validation verdict onto the staged block.
     *
     * Under the stage lock: if no block is staged at `height` or the staged
     * block is not `hash`, log and return false; else write status/reason,
     * and on PREVALIDATED stamp the activity clock (the stamp follows the
     * block, so it can never land on a different candidate than the block).
     */
    bool SetBlockVerdict(int32_t height, const uint256& hash, ForkBlockStatus status,
                         const std::string& reason);

    /// NETH-4: true only if this fork HAS expected hashes and `hash` is the
    /// (current) expected hash at `height`. Unlike IsExpectedBlock, a height-only
    /// acceptance (no expected hashes / no entry at the height) is NOT a match.
    bool HashMatchesExpected(const uint256& hash, int32_t height) const;

    /// NETH-4: snapshot of the expected hashes (height -> hash).
    std::map<int32_t, uint256> GetExpectedHashesSnapshot() const;

    /// NETH-4 fold R1 (F-5): every hash this fork ever REQUESTED -- the current
    /// expected hashes plus those UpdateExpectedHash superseded. The hash-keyed
    /// in-flight clear must release all of them (a superseded request is still
    /// this fork's, and would otherwise hold its height slot until it stalls).
    std::vector<uint256> GetRequestedHashesSnapshot() const;

    /// NETH-4 fold R1: value-copy accessors. They never hand out a pointer
    /// into m_blocks, so a concurrent RemoveBlockIfHash cannot dangle them.
    bool GetBlockHashAtHeight(int32_t height, uint256& hashOut) const;
    bool CopyBlockAtHeight(int32_t height, CBlock& blockOut, uint256& hashOut) const;

    /// NETH-4: drop the staged block at `height` iff it is the block `hash`
    /// (a failed non-matching block must not squat the slot of the real one).
    bool RemoveBlockIfHash(int32_t height, const uint256& hash);

    /**
     * @brief Check if all expected blocks have been received
     */
    bool HasAllBlocks() const;

    /**
     * @brief Check if all received blocks are pre-validated (requires HasAllBlocks)
     */
    bool AllBlocksPrevalidated() const;

    /**
     * @brief Check if all RECEIVED blocks are pre-validated (doesn't require all blocks)
     *
     * This is used for early chain switching - we can switch as soon as we have
     * enough prevalidated blocks to beat the current chain, even if more blocks
     * are still coming.
     */
    bool AllReceivedBlocksPrevalidated() const;

    /**
     * @brief Get the highest height block that is prevalidated
     * @return The highest prevalidated height, or -1 if none
     */
    int32_t GetHighestPrevalidatedHeight() const;

    /**
     * NETH-4 fold R5 (F2): the highest PREVALIDATED height whose block hash
     * satisfies `indexed` (the caller passes "has a block index"), copied out
     * in ONE hold: scan and copy cannot disagree, so there is no copy-failure
     * branch. Returns false if no staged block qualifies.
     */
    bool CopyHighestIndexedPrevalidated(const std::function<bool(const uint256&)>& indexed,
                                        CBlock& blockOut, uint256& hashOut, int32_t& heightOut) const;

    /**
     * @brief Get the number of blocks currently received
     */
    int32_t GetReceivedBlockCount() const;

    /**
     * @brief Check if fork has timed out (60s of no blocks)
     */
    bool IsTimedOut() const;

    /**
     * @brief Update the last block received timestamp. Production stamps it
     *        via SetBlockVerdict (PREVALIDATED), not PreValidateBlock.
     */
    void TouchLastBlockTime();

    /**
     * @brief NETH-4 fold R1 (F-2): hash-keyed mismatch count.
     *
     * Counts `hash` once per fork: a hash already counted returns 0 and does
     * not advance the counter, so replaying one work-bearing block cannot walk
     * the fork toward MAX_HASH_MISMATCHES.
     *
     * @return the new count, or 0 if this hash was already counted
     */
    int RecordHashMismatch(const uint256& hash);

    /// NETH-4 fold R1 (F-2): true if `hash` was already counted as a mismatch.
    bool IsMismatchCounted(const uint256& hash) const;

    /**
     * @brief Check if too many hash mismatches have occurred
     *
     * @return true if mismatch count exceeds threshold
     */
    bool HasExcessiveHashMismatches() const;

    /// Hash mismatches recorded so far (NETH-4 test/diagnostic accessor).
    int GetHashMismatchCount() const;

    /**
     * @brief Get fork statistics for logging
     */
    std::string GetStats() const;

    /**
     * @brief Check if a block hash belongs to this fork
     *
     * Uses the expected hashes map (storage hashes from ancestry walk).
     * This is the reliable way to verify fork membership - not just height range.
     *
     * @param hash   Storage hash of the block
     * @param height Block height
     * @return true if this hash is expected at this height in the fork
     */
    bool IsExpectedBlock(const uint256& hash, int32_t height) const;

    /**
     * @brief Check if expected hashes are available for fork membership checks
     */
    bool HasExpectedHashes() const;

    /**
     * @brief Get expected hash at a height (if available)
     * @return The expected storage hash, or null hash if not available
     */
    uint256 GetExpectedHashAtHeight(int32_t height) const;

    /**
     * @brief Update an expected hash after discovering it was stale
     *
     * Called when a hash mismatch occurs and the headers manager provides
     * a fresh hash for that height. This allows the fork to recover from
     * stale expected hashes without cancellation.
     *
     * @param height Block height to update
     * @param newHash Fresh storage hash from headers manager
     */
    void UpdateExpectedHash(int32_t height, const uint256& newHash);

    /**
     * @brief Get dynamic timeout based on fork size
     * @return Timeout in seconds (60s base + 5s per 10 blocks, max 600s)
     */
    int GetTimeoutSeconds() const;

    /**
     * @brief Test-only seam: rewrite the timeout reference point.
     *
     * IsTimedOut() compares steady_clock::now() to m_lastBlockTime against
     * GetTimeoutSeconds(). Production code touches m_lastBlockTime via
     * TouchLastBlockTime() (called by SetBlockVerdict when a block is committed PREVALIDATED). Tests
     * exercising the timeout predicate need to backdate m_lastBlockTime
     * without sleeping — this seam writes it directly.
     *
     * **PR8.6-RT-MEDIUM-1 hardening (Layer-2 red-team finding 2026-05-01):**
     *   Annotated `[[deprecated]]` so any production caller (RPC handler,
     *   debug helper, future maintainer who didn't read the rationale)
     *   gets a compile-time warning. Test files silence the warning
     *   locally with a #pragma. This is the lighter-weight alternative
     *   to an `#ifdef DILITHION_TEST_HOOKS` gate (which would require
     *   splitting CORE_OBJECTS into prod-vs-test compilation modes — a
     *   bigger Makefile restructuring than the MEDIUM warrants).
     *
     *   Misuse risk being mitigated: IsTimedOut() is consumed by the
     *   production timeout path, ForkManager::CancelIfTimedOut.
     *   A misuse from any future caller could artificially fire the
     *   timeout path on a live fork → premature cancellation → reorg-
     *   window misbehavior. The deprecated attribute makes the foot-gun
     *   visible at compile time.
     *
     * @param t New value for m_lastBlockTime.
     */
    [[deprecated("test-only seam — do NOT call from production code (PR8.6-RT-MEDIUM-1)")]]
    void SetLastBlockTimeForTest(std::chrono::steady_clock::time_point t);

    /**
     * @brief Add a MIK identity registration to the temporary fork cache
     *
     * Called when pre-validating a registration block. Later reference blocks
     * can look up this identity even though it's not in the main database.
     *
     * @param identity The 20-byte identity
     * @param pubkey   The public key for this identity
     */
    void AddForkIdentity(const std::vector<uint8_t>& identity, const std::vector<uint8_t>& pubkey);

    /**
     * @brief Look up a MIK identity in the temporary fork cache
     *
     * @param identity The 20-byte identity to look up
     * @param pubkey   Output: the public key if found
     * @return true if identity was found in fork cache
     */
    bool GetForkIdentity(const std::vector<uint8_t>& identity, std::vector<uint8_t>& pubkey) const;

private:
    uint256 m_forkId;                  // Storage hash of fork tip (unique identifier)
    int32_t m_forkPointHeight;         // Height where fork diverges
    int32_t m_expectedTipHeight;       // Expected tip height

    // NETH-4 fold R3: the ONE fork lock (the manager's stage mutex). Guards
    // m_blocks (membership AND ForkBlock contents), m_expectedHashes,
    // m_retiredHashes, m_forkIdentities, m_countedMismatchHashes,
    // m_hashMismatchCount and m_lastBlockTime. m_forkId / m_forkPointHeight /
    // m_expectedTipHeight are immutable after construction (lock-free reads).
    ForkStageMutex& m_lock;
    std::map<int32_t, ForkBlock> m_blocks;  // height -> ForkBlock

    std::map<int32_t, uint256> m_expectedHashes;  // height -> expected storage hash

    // Temporary identity cache for fork pre-validation
    // Captures MIK registrations from earlier fork blocks so later blocks can reference them
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> m_forkIdentities;  // identity bytes -> pubkey

    int m_hashMismatchCount{0};                    // Blocks arriving with wrong hash (m_lock)

    std::chrono::steady_clock::time_point m_lastBlockTime;  // For timeout detection
    std::set<uint256> m_countedMismatchHashes;  // NETH-4 R1: hashes already counted (guarded by m_lock)
    std::vector<uint256> m_retiredHashes;       // NETH-4 R1: expected hashes UpdateExpectedHash superseded (m_lock)

    static constexpr int MAX_HASH_MISMATCHES = 10;    // Cancel fork after this many mismatches
};

#endif // DILITHION_NODE_FORK_CANDIDATE_H
