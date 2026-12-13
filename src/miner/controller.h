// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_MINER_CONTROLLER_H
#define DILITHION_MINER_CONTROLLER_H

#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <dfmp/mik.h>

#include <atomic>
#include <thread>
#include <vector>
#include <memory>
#include <mutex>
#include <condition_variable>
#include <functional>
#include <optional>
#include <set>
#include <string>

/**
 * MIK Data for Coinbase - DFMP v2.0
 *
 * Contains the MIK information to be embedded in coinbase scriptSig.
 * Passed from the wallet to the mining controller.
 */
struct CMIKCoinbaseData {
    /** True if MIK data is present */
    bool hasMIK = false;

    /** True if this is a registration (first block with this MIK) */
    bool isRegistration = false;

    /** MIK identity (20 bytes) */
    DFMP::Identity identity;

    /** MIK public key (1952 bytes, only for registration) */
    std::vector<uint8_t> pubkey;

    /** MIK signature (3309 bytes) */
    std::vector<uint8_t> signature;

    /** DFMP v3.0: Registration PoW nonce (only for registration blocks) */
    uint64_t registrationNonce = 0;
};

/**
 * Mining statistics tracking
 *
 * MINE-014 FIX: Statistics use relaxed memory ordering
 * These are monitoring values only (not used for correctness)
 * Values may be slightly inconsistent during concurrent access
 * but this is acceptable for display purposes.
 */
struct CMiningStats {
    std::atomic<uint64_t> nHashesComputed{0};
    std::atomic<uint64_t> nBlocksFound{0};
    std::atomic<uint64_t> nStartTime{0};
    std::atomic<uint64_t> nLastHashRate{0};

    CMiningStats() = default;

    // MINE-014 FIX: Copy constructor with relaxed memory ordering
    // Uses memory_order_relaxed for performance (stats are approximate)
    CMiningStats(const CMiningStats& other) {
        nHashesComputed.store(other.nHashesComputed.load(std::memory_order_relaxed),
                              std::memory_order_relaxed);
        nBlocksFound.store(other.nBlocksFound.load(std::memory_order_relaxed),
                          std::memory_order_relaxed);
        nStartTime.store(other.nStartTime.load(std::memory_order_relaxed),
                        std::memory_order_relaxed);
        nLastHashRate.store(other.nLastHashRate.load(std::memory_order_relaxed),
                           std::memory_order_relaxed);
    }

    // MINE-014 FIX: Copy assignment with relaxed memory ordering
    CMiningStats& operator=(const CMiningStats& other) {
        if (this != &other) {
            nHashesComputed.store(other.nHashesComputed.load(std::memory_order_relaxed),
                                 std::memory_order_relaxed);
            nBlocksFound.store(other.nBlocksFound.load(std::memory_order_relaxed),
                              std::memory_order_relaxed);
            nStartTime.store(other.nStartTime.load(std::memory_order_relaxed),
                            std::memory_order_relaxed);
            nLastHashRate.store(other.nLastHashRate.load(std::memory_order_relaxed),
                               std::memory_order_relaxed);
        }
        return *this;
    }

    void Reset() {
        nHashesComputed = 0;
        // NOTE: nBlocksFound is intentionally NOT reset here.
        // "This session" means the entire node run, and Reset() is called
        // every time mining restarts (after finding a block, template update, etc.)
        nStartTime = 0;
        nLastHashRate = 0;
    }

    uint64_t GetHashRate() const { return nLastHashRate; }
    uint64_t GetUptime() const;
};

/**
 * Block template for mining
 *
 * BUG #109 FIX: Added version counter to prevent race condition
 * Mining threads check this version before using the template
 * If version mismatches the global counter, threads abort and get new template
 */
struct CBlockTemplate {
    CBlock block;
    uint256 hashTarget;
    uint32_t nHeight;
    uint64_t nVersion{0};  // BUG #109: Template version for race detection

    CBlockTemplate() : nHeight(0), nVersion(0) {}
    CBlockTemplate(const CBlock& blk, const uint256& target, uint32_t height, uint64_t version = 0)
        : block(blk), hashTarget(target), nHeight(height), nVersion(version) {}
};

class CUTXOSet;

/**
 * P1 template self-check loop (v4.6.0 activation discipline, INV-5 "miner =
 * validator"; Bitcoin Core's TestBlockValidity). Builds a template through
 * `build`, checks it with CheckBlockTemplate (consensus/connect_checks.h) at
 * the template's own height under cs_main, and on a failure that names a
 * transaction adds it to the exclusion set and rebuilds. When eviction cannot
 * fix it (no single transaction to blame, the UTXO layer could not answer, or
 * the eviction budget is spent) it rebuilds ONCE with every mempool
 * transaction excluded (TemplateExclusion::all): a coinbase-only template
 * reads no UTXO. Only a template that fails as a block even then is never
 * returned. A null utxoSet FAILS CLOSED: no template is built or returned
 * (an unchecked template is never handed out; fold round 3, P1).
 *
 * Used by all three template builders: the DIL and DilV node builders
 * (BuildMiningTemplate) and CMiningController::CreateBlockTemplate. Each
 * builder skips every mempool transaction for which Excludes() is true.
 */
struct TemplateExclusion {
    std::set<uint256> txids;   // named by the self-check: evict and rebuild
    bool all{false};           // coinbase-only rebuild: exclude every mempool tx
    bool Excludes(const uint256& txid) const { return all || txids.count(txid) > 0; }
};
using TemplateBuildFn = std::function<std::optional<CBlockTemplate>(const TemplateExclusion& excluded)>;
std::optional<CBlockTemplate> BuildSelfCheckedTemplate(const TemplateBuildFn& build,
                                                       CUTXOSet* utxoSet,
                                                       std::string* pError = nullptr);

/**
 * Mining controller - manages CPU mining threads and hash rate monitoring
 *
 * Features:
 * - Multi-threaded CPU mining using thread pool
 * - RandomX proof-of-work algorithm
 * - Real-time hash rate monitoring
 * - Block template management
 * - Start/stop controls
 *
 * Usage:
 *   CMiningController miner(4); // 4 threads
 *   miner.SetBlockFoundCallback([](const CBlock& block) {
 *       // Handle found block
 *   });
 *   miner.StartMining(blockTemplate);
 *   // ... mining runs in background
 *   auto stats = miner.GetStats();
 *   miner.StopMining();
 */
class CMiningController {
private:
    // Mining state
    std::atomic<bool> m_mining{false};
    std::vector<std::thread> m_workers;
    std::atomic<uint32_t> m_nThreads{0};

    // Current block template
    std::unique_ptr<CBlockTemplate> m_pTemplate;
    std::mutex m_templateMutex;

    // Mining statistics
    CMiningStats m_stats;

    // Callbacks
    std::function<void(const CBlock&)> m_blockFoundCallback;
    std::mutex m_callbackMutex;

    // Hash rate monitoring thread
    std::thread m_monitorThread;
    std::atomic<bool> m_monitoring{false};
    // Interruptible sleep for HashRateMonitor: StopMining() clears m_monitoring
    // under m_monitorMutex and notifies, so the join does not wait out the 1 s tick.
    // INVARIANT: every writer that clears m_monitoring holds m_monitorMutex and notifies m_monitorCv.
    std::mutex m_monitorMutex;
    std::condition_variable m_monitorCv;

    // MINE-005 FIX: RandomX initialization synchronization
    // Protects randomx_init_for_hashing() and randomx_cleanup() calls
    std::mutex m_randomxMutex;

    // MINE-016 FIX: Configurable RandomX key for testnet/regtest flexibility
    std::string m_randomxKey;

    /**
     * Mining worker function - runs in separate thread
     * @param threadId Thread identifier (0 to m_nThreads-1)
     */
    void MiningWorker(uint32_t threadId);

    /**
     * Hash rate monitoring function - tracks and updates hash rate
     */
    void HashRateMonitor();

    /**
     * Check if block hash meets target difficulty
     */
    bool CheckProofOfWork(const uint256& hash, const uint256& target) const;

public:
    /**
     * Constructor
     * @param nThreads Number of mining threads (0 = auto-detect CPU cores)
     * @param randomxKey RandomX key for PoW (default: "Dilithion" for mainnet)
     *
     * MINE-016 FIX: RandomX key is now configurable for testnet/regtest
     * Mainnet uses "Dilithion", testnets can use different keys
     */
    explicit CMiningController(uint32_t nThreads = 0,
                               const std::string& randomxKey = "Dilithion");

    /**
     * Destructor - ensures clean shutdown
     */
    ~CMiningController();

    // Prevent copying
    CMiningController(const CMiningController&) = delete;
    CMiningController& operator=(const CMiningController&) = delete;

    /**
     * Start mining with given block template
     * @param blockTemplate Template containing block header and target
     * @return true if mining started successfully
     */
    bool StartMining(const CBlockTemplate& blockTemplate);

    /**
     * Stop mining and wait for threads to complete
     */
    void StopMining();

    /**
     * Update block template (e.g., new transactions)
     * @param blockTemplate New template to use
     */
    void UpdateTemplate(const CBlockTemplate& blockTemplate);

    /**
     * Check if currently mining
     */
    bool IsMining() const { return m_mining; }

    /**
     * Get current mining statistics
     */
    CMiningStats GetStats() const { return m_stats; }

    /**
     * Set callback for when a valid block is found
     *
     * MAINNET SAFETY REQUIREMENTS:
     * - Callback is called from mining worker thread with m_callbackMutex held
     * - Callback MUST NOT call StopMining() (would deadlock on m_callbackMutex)
     * - Callback MUST NOT delete the CMiningController instance
     * - Callback should complete quickly to avoid blocking mining
     * - Callback may throw exceptions (caught and logged by mining thread)
     *
     * @param callback Function to call with found block
     */
    void SetBlockFoundCallback(std::function<void(const CBlock&)> callback);

    /**
     * Get number of mining threads
     */
    uint32_t GetThreadCount() const { return m_nThreads; }

    /**
     * Set number of mining threads (only when not mining)
     */
    bool SetThreadCount(uint32_t nThreads);

    /**
     * Get current hash rate in hashes per second
     */
    uint64_t GetHashRate() const { return m_stats.GetHashRate(); }

    /**
     * CreateBlockTemplate - Generate mining template with mempool transactions
     *
     * Creates a block template by:
     * 1. Selecting transactions from mempool (ordered by fee rate)
     * 2. Validating transactions against UTXO set
     * 3. Calculating total fees
     * 4. Creating coinbase transaction with subsidy + fees
     * 5. Building complete block with merkle root
     *
     * This is the core of transaction integration with mining.
     *
     * @param mempool Transaction mempool to pull transactions from
     * @param utxoSet UTXO set for validating transaction inputs
     * @param hashPrevBlock Hash of previous block (chain tip)
     * @param nHeight Height of block being mined
     * @param nBits Difficulty target in compact format
     * @param minerAddress Address to receive coinbase reward
     * @param mikData MIK data for DFMP v2.0 (optional, empty if no MIK)
     * @param error String to store error message on failure
     * @return Optional block template if successful, nullopt on error
     *
     * Thread Safety: This method is thread-safe if mempool and utxoSet
     * are properly synchronized by caller
     */
    std::optional<CBlockTemplate> CreateBlockTemplate(
        class CTxMemPool& mempool,
        class CUTXOSet& utxoSet,
        const uint256& hashPrevBlock,
        uint32_t nHeight,
        uint32_t nBits,
        const std::vector<uint8_t>& minerAddress,
        const CMIKCoinbaseData& mikData,
        std::string& error
    );

private:
    // The template as built, before the P1 self-check (BuildSelfCheckedTemplate).
    std::optional<CBlockTemplate> CreateBlockTemplateUnchecked(
        class CTxMemPool& mempool,
        class CUTXOSet& utxoSet,
        const uint256& hashPrevBlock,
        uint32_t nHeight,
        uint32_t nBits,
        const std::vector<uint8_t>& minerAddress,
        const CMIKCoinbaseData& mikData,
        std::string& error,
        const TemplateExclusion& excluded
    );

    // Friend declarations for unit tests
    friend void test_block_subsidy_calculation();
    friend void test_coinbase_transaction_creation();
    friend void test_merkle_root_calculation();
    friend void test_block_validation_no_duplicates();
    friend void test_subsidy_consistency();
    // BUG-003 F-06: Bug-B regression test drives SelectTransactionsForBlock /
    // CreateCoinbaseTransaction directly. Test-access only; no behaviour change.
    friend void test_template_overshoot_regression_bug_b();

    /**
     * SelectTransactionsForBlock - Choose transactions from mempool
     *
     * Implements greedy algorithm to maximize fees while respecting size limit.
     * Skips transactions with missing inputs (dependencies).
     *
     * @param mempool Transaction mempool
     * @param utxoSet UTXO set for input validation
     * @param nHeight Current block height (for coinbase maturity validation)
     * @param maxBlockSize Maximum block size in bytes (0 = use Consensus::MAX_BLOCK_SIZE fallback).
     *        Must be 0 or a sane value >= the coinbase reserve; a tiny positive value
     *        yields a budget smaller than the coinbase seed and selects zero transactions.
     * @param coinbaseReserve Real serialized size of the coinbase transaction
     *        (BUG-003: replaces the old flat 200-byte estimate). The size budget
     *        is seeded from this so a saturated template cannot overshoot the cap.
     * @param totalFees Output: total fees from selected transactions
     * @return Vector of selected transactions
     */
    std::vector<CTransactionRef> SelectTransactionsForBlock(
        CTxMemPool& mempool,
        CUTXOSet& utxoSet,
        uint32_t nHeight,
        size_t maxBlockSize,
        size_t coinbaseReserve,
        uint64_t& totalFees,
        const TemplateExclusion* excluded = nullptr
    );

    /**
     * CreateCoinbaseTransaction - Build coinbase TX with subsidy + fees
     *
     * @param nHeight Block height (for subsidy calculation)
     * @param totalFees Total transaction fees collected
     * @param minerAddress Address to pay coinbase reward to
     * @param mikData MIK data for DFMP v2.0 (optional)
     * @return Coinbase transaction reference
     */
    CTransactionRef CreateCoinbaseTransaction(
        uint32_t nHeight,
        uint64_t totalFees,
        const std::vector<uint8_t>& minerAddress,
        const CMIKCoinbaseData& mikData
    );

    /**
     * CalculateBlockSubsidy - Get block mining subsidy
     *
     * Implements halving schedule: 50 DIL initial, halving every 210,000 blocks
     *
     * @param nHeight Block height
     * @return Subsidy amount in ions
     */
    uint64_t CalculateBlockSubsidy(uint32_t nHeight) const;

    /**
     * BuildMerkleRoot - Calculate merkle root from transactions
     *
     * @param transactions Vector of all transactions (coinbase first)
     * @return Merkle root hash
     */
    uint256 BuildMerkleRoot(const std::vector<CTransactionRef>& transactions) const;
};

#endif // DILITHION_MINER_CONTROLLER_H
