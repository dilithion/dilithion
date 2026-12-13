// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_RPC_REST_API_H
#define DILITHION_RPC_REST_API_H

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include <primitives/transaction.h>
#include <uint256.h>

// Forward declarations
class CTxMemPool;
class CBlockchainDB;
class CUTXOSet;
class CChainState;
class CRateLimiter;
class CDilithiumAddress;
class CBlock;

/**
 * REST API for Light Wallets
 *
 * Provides a public REST API for light wallet clients to:
 * - Query balances and UTXOs by address
 * - Get transaction and blockchain info
 * - Broadcast signed raw transactions
 *
 * Security Model:
 * - Private keys NEVER touch the server
 * - Clients sign locally, server only provides blockchain data and transaction relay
 * - Rate limited per endpoint
 * - No authentication required (public read-only + broadcast)
 *
 * Endpoints:
 * - GET  /api/v1/balance/{address}  - Get confirmed balance
 * - GET  /api/v1/utxos/{address}    - Get unspent outputs
 * - GET  /api/v1/tx/{txid}          - Get transaction details
 * - POST /api/v1/broadcast          - Broadcast raw transaction
 * - GET  /api/v1/info               - Get blockchain info
 * - GET  /api/v1/fee                - Get recommended fee rate
 */
class CRestAPI {
private:
    // Component references (borrowed, not owned)
    CTxMemPool* m_mempool;
    CBlockchainDB* m_blockchain;
    CUTXOSet* m_utxo_set;
    CChainState* m_chainstate;
    CRateLimiter* m_rateLimiter;
    bool m_testnet{false};

    // ------------------------------------------------------------------
    // Resource bounds for the UTXO-set scan endpoints (RPCH PR-1, RPC-2/3).
    // /balance and /utxos iterate the whole UTXO set under cs_utxo, the lock
    // ApplyBlock holds for a whole block. Three controls, all here:
    //   * a single-flight gate: at most ONE scan in flight; a second request
    //     that needs a scan gets HTTP 503 + Retry-After (the shape of Core's
    //     bounded work queue, "Work queue depth exceeded");
    //   * a result cache keyed (address, UTXO view generation), TTL 15 s, LRU 1024
    //     entries, CONFIRMED matches only -- the mempool part (spent filter,
    //     unconfirmed balance) is recomputed on every request;
    //   * per-IP token buckets in ratelimiter.cpp.
    // ------------------------------------------------------------------
    struct ScanMatch
    {
        COutPoint outpoint;
        int64_t value{0};
        uint32_t height{0};
        bool coinbase{false};
        bool strictP2PKH{false};  // matched the stricter /balance rule
    };
    // What ONE pass over the UTXO set yields for one address. Bounded while it
    // is built: at most kScanRetainMax matches are ever held (the same bound
    // /utxos always had on its response), and /balance totals are summed as
    // the set streams past, so a balance is never cut short by the bound.
    struct ScanView
    {
        std::vector<ScanMatch>
            matches;  // first <= kScanRetainMax matches the mempool did not spend
        bool overflow{false};  // more matches existed than were retained
        bool droppedSpent{false};  // a match was left out: the mempool spends it
        // Identity of the UTXO view this scan read: the UTXO set's own
        // generation and height, sampled while the scan held cs_utxo. The
        // confirmations and maturity of every match are counted against
        // viewHeight, and the cache key is the generation.
        int viewHeight{0};
        uint64_t viewGeneration{0};
        int64_t streamConfirmed{0};  // strict /balance totals, mempool state at scan time
        int64_t streamImmature{0};
        // True when `matches` is the complete, mempool-independent set: it may
        // be cached, and the per-request mempool filter is applied on top.
        bool Complete() const
        {
            return !overflow && !droppedSpent;
        }
    };
    struct ScanCacheEntry
    {
        std::string key;
        std::chrono::steady_clock::time_point stored;
        ScanView view;
    };
    enum class ScanOutcome { OK, BUSY, UNAVAILABLE };

    std::atomic<bool> m_scanInFlight{false};
    std::mutex m_scanCacheMutex;
    std::list<ScanCacheEntry> m_scanLru;  // front = most recent
    std::unordered_map<std::string, std::list<ScanCacheEntry>::iterator> m_scanIndex;
    size_t m_scanCachedMatches{0};  // sum of matches over all entries (guarded by m_scanCacheMutex)
    size_t m_cacheMaxTotalMatches{kScanCacheMaxTotalMatches};  // test seam lowers it

    // Cache identity: a cached view is bound to the UTXO state it read by the
    // UTXO set's own generation (CUTXOSet::GetViewIdentity), which rises at every
    // commit. The key is (address, generation); a view is published only when
    // the generation read after the scan equals the one read inside it.

    // Test seams (inert in production: counters are cheap atomics, the hooks
    // are empty std::function). The setters are for tests only and must be
    // called before request threads start: the hooks are plain members, not
    // synchronised. This tree has no test-build switch to gate them behind.
    std::atomic<uint64_t> m_scanCount{0};
    std::atomic<int> m_scansActive{0};
    std::atomic<int> m_scansMaxActive{0};
    std::atomic<size_t> m_scanMaxRetained{
        0};  // largest ScanView::matches size seen during any scan
    std::function<void()> m_scanEntryHook;  // inside ForEach, cs_utxo held
    std::function<void()> m_preGateHook;  // after the first cache check, before the gate
    std::function<std::chrono::steady_clock::time_point()> m_testClock;
    std::function<bool(const uint256&, CBlock&)> m_txBlockReader;

    bool CacheLookup(const std::string& key, ScanView& out);
    std::string ScanKey(const std::string& addrString, uint64_t viewGeneration) const;
    std::chrono::steady_clock::time_point Now() const;
    ScanOutcome GetAddressMatches(
        const CDilithiumAddress& addr, const std::string& addrString, ScanView& out);

    // Endpoint handlers
    std::string HandleBalance(const std::string& address, const std::string& clientIP);
    std::string HandleUTXOs(const std::string& address, const std::string& clientIP);
    std::string HandleTransaction(const std::string& txid, const std::string& clientIP);
    std::string HandleBroadcast(const std::string& body, const std::string& clientIP);
    std::string HandleInfo(const std::string& clientIP);
    std::string HandleFee(const std::string& clientIP);

    // Helper methods
    std::string BuildJSONResponse(int statusCode, const std::string& body);
    std::string BuildErrorResponse(int httpCode, int errorCode, const std::string& message);
    std::string EscapeJSON(const std::string& str) const;
    std::string FormatAmount(int64_t amount) const;
    bool ValidateAddress(const std::string& address) const;
    bool ValidateTxid(const std::string& txid) const;

    // Rate limit check
    bool CheckRateLimit(const std::string& clientIP, const std::string& endpoint);

public:
    CRestAPI();
    ~CRestAPI() = default;

    // Prevent copying
    CRestAPI(const CRestAPI&) = delete;
    CRestAPI& operator=(const CRestAPI&) = delete;

    /**
     * Register component references
     */
    void RegisterMempool(CTxMemPool* mempool) { m_mempool = mempool; }
    void RegisterBlockchain(CBlockchainDB* blockchain) { m_blockchain = blockchain; }
    void RegisterUTXOSet(CUTXOSet* utxo_set) { m_utxo_set = utxo_set; }
    void RegisterChainState(CChainState* chainstate) { m_chainstate = chainstate; }
    void RegisterRateLimiter(CRateLimiter* rateLimiter) { m_rateLimiter = rateLimiter; }
    void SetTestnet(bool testnet) { m_testnet = testnet; }

    // Scan-bound parameters (RPCH PR-1).
    static constexpr int kScanBusyRetryAfterSeconds = 2;
    static constexpr int kScanCacheTtlSeconds = 15;
    static constexpr size_t kScanCacheMaxEntries = 1024;
    // Retention bound while a scan runs (== the /utxos response cap).
    static constexpr size_t kScanRetainMax = 1000;
    // Total cache memory bound: matches summed over ALL cached entries.
    // Worst case = kScanCacheMaxTotalMatches * sizeof(ScanMatch) (56 bytes)
    // = 2.8 MB, plus at most kScanCacheMaxEntries entry headers (~0.3 MB).
    static constexpr size_t kScanCacheMaxTotalMatches = 50000;

    // Test seams.
    uint64_t ScanCountForTest() const
    {
        return m_scanCount.load();
    }
    size_t MaxRetainedForTest() const
    {
        return m_scanMaxRetained.load();
    }
    size_t CachedMatchesForTest()
    {
        std::lock_guard<std::mutex> lk(m_scanCacheMutex);
        return m_scanCachedMatches;
    }
    int ScansActiveForTest() const
    {
        return m_scansActive.load();
    }
    void SetCacheTotalMatchesCapForTest(size_t cap)
    {
        m_cacheMaxTotalMatches = cap;
    }
    void SetPreGateHookForTest(std::function<void()> hook)
    {
        m_preGateHook = std::move(hook);
    }
    int MaxConcurrentScansForTest() const
    {
        return m_scansMaxActive.load();
    }
    void SetScanEntryHookForTest(std::function<void()> hook)
    {
        m_scanEntryHook = std::move(hook);
    }
    void SetClockForTest(std::function<std::chrono::steady_clock::time_point()> clock)
    {
        m_testClock = std::move(clock);
    }
    void SetBlockReaderForTest(std::function<bool(const uint256&, CBlock&)> reader)
    {
        m_txBlockReader = std::move(reader);
    }

    /**
     * Check if a request path is a REST API request
     * @param path HTTP request path (e.g., "/api/v1/info")
     * @return true if this is a REST API request
     */
    static bool IsRESTRequest(const std::string& path);

    /**
     * Handle a REST API request
     * @param method HTTP method (GET, POST)
     * @param path HTTP request path (e.g., "/api/v1/balance/Dxxxx")
     * @param body Request body (for POST requests)
     * @param clientIP Client IP address for rate limiting
     * @return HTTP response (headers + body)
     */
    std::string HandleRequest(const std::string& method,
                              const std::string& path,
                              const std::string& body,
                              const std::string& clientIP);

    /**
     * Build HTTP response with CORS headers for browser access
     * @param statusCode HTTP status code
     * @param body Response body (JSON)
     * @return Complete HTTP response
     */
    static std::string BuildHTTPResponse(
        int statusCode, const std::string& body, const std::string& extraHeaders = std::string());

    /**
     * Build HTTP 503 "busy" response with Retry-After (UTXO scan gate)
     */
    static std::string BuildBusyResponse();

    /**
     * Build HTTP 429 Too Many Requests response
     */
    static std::string BuildRateLimitResponse();

    /**
     * Build HTTP 404 Not Found response
     */
    static std::string BuildNotFoundResponse();

    /**
     * Build HTTP 405 Method Not Allowed response
     */
    static std::string BuildMethodNotAllowedResponse();
};

#endif // DILITHION_RPC_REST_API_H
