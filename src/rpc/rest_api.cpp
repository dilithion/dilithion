// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <consensus/activation.h>
#include <consensus/chain.h>
#include <consensus/fees.h>
#include <consensus/tx_validation.h>
#include <node/blockchain_storage.h>
#include <node/mempool.h>
#include <net/net.h>   // AnnounceTransactionToPeers
#include <node/utxo_set.h>
#include <primitives/transaction.h>
#include <rpc/ratelimiter.h>
#include <rpc/rest_api.h>
#include <rpc/server.h>
#include <util/strencodings.h>
#include <wallet/wallet.h>

#include <sstream>
#include <iomanip>
#include <iostream>
#include <algorithm>
#include <cmath>

// Rate limit endpoint names (matched in ratelimiter.cpp)
static const std::string ENDPOINT_BALANCE = "api_balance";
static const std::string ENDPOINT_UTXOS = "api_utxos";
static const std::string ENDPOINT_TX = "api_tx";
static const std::string ENDPOINT_BROADCAST = "api_broadcast";
static const std::string ENDPOINT_INFO = "api_info";
static const std::string ENDPOINT_FEE = "api_fee";

// Maximum UTXOs to return per request (DoS protection)
static const size_t MAX_UTXOS_PER_RESPONSE = 1000;

namespace {
// One copy of the block-reward maturity rule, shared by /balance, the scan
// totals and /utxos: a reward is still maturing while the view height is below
// its creation height plus the maturity for that creation height. Any other
// coin is never immature.
bool IsImmatureCoinbase(bool coinbase, unsigned int viewHeight, unsigned int coinHeight)
{
    return coinbase &&
           viewHeight < coinHeight + CoinbaseMaturityForCoin(Dilithion::g_chainParams, coinHeight);
}

// Compute Dilithion difficulty from compact nBits relative to max target (0x1f060000),
// matching RPC_GetBlockchainInfo / RPC_GetBlock.
double ComputeDifficultyFromBits(uint32_t nBits)
{
    const uint32_t maxBits = 0x1f060000;  // Dilithion max target
    const int maxExp = static_cast<int>(maxBits >> 24);
    const uint32_t maxMantissa = maxBits & 0x007fffff;

    const int curExp = static_cast<int>(nBits >> 24);
    const uint32_t curMantissa = nBits & 0x007fffff;

    if (curMantissa == 0 || (nBits & 0x00800000) != 0) {
        return 0.0;
    }

    const double difficulty =
        (static_cast<double>(maxMantissa) / static_cast<double>(curMantissa)) *
        std::pow(256.0, maxExp - curExp);
    return std::isfinite(difficulty) ? difficulty : 0.0;
}
}  // namespace

CRestAPI::CRestAPI()
    : m_mempool(nullptr)
    , m_blockchain(nullptr)
    , m_utxo_set(nullptr)
    , m_chainstate(nullptr)
    , m_rateLimiter(nullptr)
{
}

bool CRestAPI::IsRESTRequest(const std::string& path) {
    return path.find("/api/v1/") == 0;
}

std::string CRestAPI::HandleRequest(const std::string& method,
                                    const std::string& path,
                                    const std::string& body,
                                    const std::string& clientIP) {
    // Parse the endpoint from path
    // Expected paths:
    // - /api/v1/balance/{address}
    // - /api/v1/utxos/{address}
    // - /api/v1/tx/{txid}
    // - /api/v1/broadcast
    // - /api/v1/info
    // - /api/v1/fee

    std::string endpoint;
    std::string param;

    // Remove /api/v1/ prefix
    std::string subpath = path.substr(8);  // Skip "/api/v1/"

    // Strip any query string. REST endpoints take their argument as a PATH
    // segment (e.g. /api/v1/balance/{address}), not as a query, so a trailing
    // `?...` must not bleed into the path param. The standalone CHttpServer now
    // hands this handler a query-preserving path (to keep x402's /dna-attest
    // query intact); strip it here so /api/v1/balance/ADDR?foo parses ADDR, not
    // "ADDR?foo". (The RPC server passes the raw target through too — same fix.)
    size_t qmark = subpath.find('?');
    if (qmark != std::string::npos) {
        subpath = subpath.substr(0, qmark);
    }

    // Find first slash to separate endpoint from parameter
    size_t slash = subpath.find('/');
    if (slash != std::string::npos) {
        endpoint = subpath.substr(0, slash);
        param = subpath.substr(slash + 1);
    } else {
        endpoint = subpath;
    }

    // Route to appropriate handler
    if (endpoint == "balance" && method == "GET") {
        if (param.empty()) {
            return BuildErrorResponse(400, 1001, "Missing address parameter");
        }
        return HandleBalance(param, clientIP);
    }
    else if (endpoint == "utxos" && method == "GET") {
        if (param.empty()) {
            return BuildErrorResponse(400, 1001, "Missing address parameter");
        }
        return HandleUTXOs(param, clientIP);
    }
    else if (endpoint == "tx" && method == "GET") {
        if (param.empty()) {
            return BuildErrorResponse(400, 1002, "Missing txid parameter");
        }
        return HandleTransaction(param, clientIP);
    }
    else if (endpoint == "broadcast" && method == "POST") {
        return HandleBroadcast(body, clientIP);
    }
    else if (endpoint == "info" && method == "GET") {
        return HandleInfo(clientIP);
    }
    else if (endpoint == "fee" && method == "GET") {
        return HandleFee(clientIP);
    }
    else if (method != "GET" && method != "POST") {
        return BuildMethodNotAllowedResponse();
    }
    else {
        return BuildNotFoundResponse();
    }
}

bool CRestAPI::CheckRateLimit(const std::string& clientIP, const std::string& endpoint) {
    if (!m_rateLimiter) {
        return true;  // No rate limiter = allow all
    }
    return m_rateLimiter->AllowMethodRequest(clientIP, endpoint);
}

std::chrono::steady_clock::time_point CRestAPI::Now() const
{
    return m_testClock ? m_testClock() : std::chrono::steady_clock::now();
}

// RAII release of the single-flight scan gate.
namespace {
struct ScanGateRelease
{
    std::atomic<bool>& flag;
    explicit ScanGateRelease(std::atomic<bool>& f) : flag(f)
    {
    }
    ~ScanGateRelease()
    {
        flag.store(false);
    }
};
// RAII for the "scans active" gauge: raised on the first ForEach callback,
// lowered on every exit path (including an exception out of the callback).
struct ScanActiveGuard
{
    std::atomic<int>& gauge;
    bool entered{false};
    explicit ScanActiveGuard(std::atomic<int>& g) : gauge(g)
    {
    }
    ~ScanActiveGuard()
    {
        if (entered)
            gauge.fetch_sub(1);
    }
};
}  // namespace

// Cache lookup under the cache mutex: a fresh entry is promoted and copied
// out; a stale one is erased.
bool CRestAPI::CacheLookup(const std::string& key, ScanView& out)
{
    std::lock_guard<std::mutex> lock(m_scanCacheMutex);
    auto it = m_scanIndex.find(key);
    if (it == m_scanIndex.end())
        return false;
    const auto age = Now() - it->second->stored;
    if (age < std::chrono::seconds(kScanCacheTtlSeconds)) {
        m_scanLru.splice(m_scanLru.begin(), m_scanLru, it->second);
        out = it->second->view;
        return true;
    }
    m_scanCachedMatches -= it->second->view.matches.size();
    m_scanLru.erase(it->second);
    m_scanIndex.erase(it);
    return false;
}

std::string CRestAPI::ScanKey(const std::string& addrString, uint64_t viewGeneration) const
{
    return addrString + "|" + std::to_string(viewGeneration);
}

// One answer for both /balance and /utxos: the UTXO-set entries that pay
// `addr`, in key order, taken from the (address, view generation) cache when
// fresh, otherwise from ONE gated scan of the UTXO set. Retention during the
// scan is bounded (ScanView). The view identity (generation and height) is the
// UTXO set's own, read inside the scan while cs_utxo is held, so the matches
// and the height they are reported against come from one committed view.
CRestAPI::ScanOutcome CRestAPI::GetAddressMatches(
    const CDilithiumAddress& addr, const std::string& addrString, ScanView& out)
{
    out = ScanView();

    // No tip means the chain is not initialised: answer before any keying.
    {
        CChainState::MainLockGuard main_lock(*m_chainstate);
        if (m_chainstate->GetTip() == nullptr)
            return ScanOutcome::UNAVAILABLE;
    }
    std::string key = ScanKey(addrString, m_utxo_set->ViewGeneration());

    if (CacheLookup(key, out))
        return ScanOutcome::OK;

    if (m_preGateHook)
        m_preGateHook();

    // Single-flight gate: one UTXO scan in flight across balance + utxos.
    bool expected = false;
    if (!m_scanInFlight.compare_exchange_strong(expected, true)) {
        return ScanOutcome::BUSY;
    }
    ScanGateRelease release(m_scanInFlight);

    // Another request may have scanned and published this key while this one
    // waited for the gate: look again (on the generation as it is now) before
    // paying for, and counting, a scan.
    key = ScanKey(addrString, m_utxo_set->ViewGeneration());
    if (CacheLookup(key, out))
        return ScanOutcome::OK;

    m_scanCount.fetch_add(1);

    const std::vector<uint8_t>& addrData = addr.GetData();
    ScanActiveGuard active(m_scansActive);
    m_utxo_set->ForEach([&](const COutPoint& outpoint, const CUTXOEntry& entry) {
        if (!active.entered) {
            // First callback == cs_utxo is held by this scan.
            active.entered = true;
            const int now = m_scansActive.fetch_add(1) + 1;
            int prev = m_scansMaxActive.load();
            while (now > prev && !m_scansMaxActive.compare_exchange_weak(prev, now)) {
            }
            const CUTXOSet::ViewIdentity id = m_utxo_set->GetViewIdentity();
            out.viewHeight = id.height;
            out.viewGeneration = id.generation;
            if (m_scanEntryHook)
                m_scanEntryHook();
        }
        if (entry.out.IsNull() || entry.out.scriptPubKey.size() < 20 || addrData.size() < 21) {
            return true;
        }
        const std::vector<uint8_t>& script = entry.out.scriptPubKey;
        bool loose = false;
        bool strict = false;
        if (script.size() == 20) {
            loose = strict =
                std::equal(addrData.begin() + 1, addrData.begin() + 21, script.begin());
        } else if (script.size() >= 23 && script[0] == 0x76 && script[1] == 0xa9 &&
            script[2] == 0x14) {
            loose = std::equal(addrData.begin() + 1, addrData.begin() + 21, script.begin() + 3);
            strict = loose && script.size() == 25 && script[23] == 0x88 && script[24] == 0xac;
        }
        if (!loose)
            return true;

        // An output the mempool already spends is not part of the answer
        // (balance would overstate, a light wallet would re-select it). It
        // makes the view mempool-dependent, so it cannot be cached.
        if (m_mempool && m_mempool->IsSpent(outpoint)) {
            out.droppedSpent = true;
            return true;
        }
        if (strict) {
            if (IsImmatureCoinbase(entry.fCoinBase, static_cast<unsigned int>(out.viewHeight),
                                   entry.nHeight)) {
                out.streamImmature += entry.out.nValue;
            } else {
                out.streamConfirmed += entry.out.nValue;
            }
        }
        if (out.matches.size() < kScanRetainMax) {
            ScanMatch m;
            m.outpoint = outpoint;
            m.value = entry.out.nValue;
            m.height = entry.nHeight;
            m.coinbase = entry.fCoinBase;
            m.strictP2PKH = strict;
            out.matches.push_back(m);
            size_t seen = m_scanMaxRetained.load();
            while (out.matches.size() > seen &&
                !m_scanMaxRetained.compare_exchange_weak(seen, out.matches.size())) {
            }
        } else {
            out.overflow = true;
        }
        return true;  // Continue iteration
    });

    // Publish only a view that is bound to the UTXO state it read: the
    // generation read after the scan must equal the one read inside it. A
    // block applied (or applied and undone) during the scan moves it, so such a
    // view is answered but never cached. A scan whose callback never ran (an
    // empty set) read no identity and is not cached either.
    if (active.entered && out.Complete() && m_utxo_set->ViewGeneration() == out.viewGeneration) {
        key = ScanKey(addrString, out.viewGeneration);
        std::lock_guard<std::mutex> lock(m_scanCacheMutex);
        auto it = m_scanIndex.find(key);
        if (it != m_scanIndex.end()) {
            m_scanCachedMatches -= it->second->view.matches.size();
            m_scanLru.erase(it->second);
            m_scanIndex.erase(it);
        }
        ScanCacheEntry e;
        e.key = key;
        e.stored = Now();
        e.view = out;
        m_scanCachedMatches += e.view.matches.size();
        m_scanLru.push_front(std::move(e));
        m_scanIndex[key] = m_scanLru.begin();
        while (m_scanLru.size() > kScanCacheMaxEntries ||
            m_scanCachedMatches > m_cacheMaxTotalMatches) {
            m_scanCachedMatches -= m_scanLru.back().view.matches.size();
            m_scanIndex.erase(m_scanLru.back().key);
            m_scanLru.pop_back();
        }
    }
    return ScanOutcome::OK;
}

std::string CRestAPI::HandleBalance(const std::string& address, const std::string& clientIP) {
    // Rate limit check
    if (!CheckRateLimit(clientIP, ENDPOINT_BALANCE)) {
        return BuildRateLimitResponse();
    }

    // Validate address
    if (!ValidateAddress(address)) {
        return BuildErrorResponse(400, 1003, "Invalid address format");
    }

    if (!m_utxo_set || !m_chainstate) {
        return BuildErrorResponse(503, 2001, "UTXO set not available");
    }

    // Parse address to get pubkey hash
    CDilithiumAddress addr;
    if (!addr.SetString(address)) {
        return BuildErrorResponse(400, 1003, "Invalid address format");
    }

    // Sum UTXOs for this address, separating mature and immature coinbase
    int64_t confirmed = 0;
    int64_t immature = 0;
    int64_t unconfirmed = 0;

    // Confirmed matches: cached per (address, view generation) or from ONE gated scan.
    ScanView view;
    const ScanOutcome outcome = GetAddressMatches(addr, address, view);
    if (outcome == ScanOutcome::BUSY) {
        return BuildBusyResponse();
    }
    if (outcome == ScanOutcome::UNAVAILABLE) {
        return BuildErrorResponse(503, 2001, "Blockchain not initialized");
    }
    if (view.Complete()) {
        // Every match was retained: the mempool filter is a per-request part.
        const unsigned int currentHeight = static_cast<unsigned int>(view.viewHeight);
        for (const ScanMatch& m : view.matches) {
            if (!m.strictP2PKH)
                continue;
            if (m_mempool && m_mempool->IsSpent(m.outpoint)) {
                continue;
            }
            if (IsImmatureCoinbase(m.coinbase, currentHeight, m.height)) {
                immature += m.value;
            } else {
                confirmed += m.value;
            }
        }
    } else {
        // More matches than the retention bound (or some spent by the mempool):
        // the totals were summed while the set streamed past, so they are
        // complete whatever the match count.
        confirmed = view.streamConfirmed;
        immature = view.streamImmature;
    }

    // Add unconfirmed balance from mempool transactions
    if (m_mempool) {
        auto mempool_txs = m_mempool->GetOrderedTxs();
        for (const auto& tx : mempool_txs) {
            for (const auto& vout : tx->vout) {
                if (!vout.IsNull() && vout.scriptPubKey.size() >= 20) {
                    const std::vector<uint8_t>& script = vout.scriptPubKey;
                    const std::vector<uint8_t>& addrData = addr.GetData();
                    if (addrData.size() >= 21) {
                        bool matches = false;
                        if (script.size() == 25 &&
                            script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
                            script[23] == 0x88 && script[24] == 0xac) {
                            matches = std::equal(addrData.begin() + 1, addrData.begin() + 21, script.begin() + 3);
                        } else if (script.size() == 20) {
                            matches = std::equal(addrData.begin() + 1, addrData.begin() + 21, script.begin());
                        }
                        if (matches) {
                            unconfirmed += vout.nValue;
                        }
                    }
                }
            }
        }
    }

    // Build response
    std::ostringstream oss;
    oss << "{";
    oss << "\"address\":\"" << EscapeJSON(address) << "\",";
    oss << "\"confirmed\":" << confirmed << ",";
    oss << "\"immature\":" << immature << ",";
    oss << "\"unconfirmed\":" << unconfirmed << ",";
    oss << "\"confirmed_formatted\":\"" << FormatAmount(confirmed) << "\",";
    oss << "\"immature_formatted\":\"" << FormatAmount(immature) << "\",";
    oss << "\"unconfirmed_formatted\":\"" << FormatAmount(unconfirmed) << "\"";
    oss << "}";

    return BuildHTTPResponse(200, oss.str());
}

std::string CRestAPI::HandleUTXOs(const std::string& address, const std::string& clientIP) {
    // Rate limit check
    if (!CheckRateLimit(clientIP, ENDPOINT_UTXOS)) {
        return BuildRateLimitResponse();
    }

    // Validate address
    if (!ValidateAddress(address)) {
        return BuildErrorResponse(400, 1003, "Invalid address format");
    }

    if (!m_utxo_set || !m_chainstate) {
        return BuildErrorResponse(503, 2001, "UTXO set not available");
    }

    // Parse address
    CDilithiumAddress addr;
    if (!addr.SetString(address)) {
        return BuildErrorResponse(400, 1003, "Invalid address format");
    }

    // Collect UTXOs for this address: cached per (address, view generation) or from
    // ONE gated scan; the mempool spent-filter is applied per request. The
    // height the confirmations are counted against is the one the scan saw.
    std::vector<std::string> utxoJsons;
    size_t count = 0;

    ScanView view;
    const ScanOutcome outcome = GetAddressMatches(addr, address, view);
    if (outcome == ScanOutcome::BUSY) {
        return BuildBusyResponse();
    }
    if (outcome == ScanOutcome::UNAVAILABLE) {
        return BuildErrorResponse(503, 2001, "Blockchain not initialized");
    }
    const int currentHeight = view.viewHeight;
    for (const ScanMatch& m : view.matches) {
        if (count >= MAX_UTXOS_PER_RESPONSE) {
            break;
        }
        // Skip UTXOs already spent by an in-flight mempool tx. Light
        // wallets have no independent view of the mempool, so without
        // this filter they re-select these outputs and the next
        // broadcast is rejected as a double-spend.
        if (m_mempool && m_mempool->IsSpent(m.outpoint)) {
            continue;
        }

        int confirmations =
            (m.height > 0 && currentHeight >= (int)m.height) ? (currentHeight - m.height + 1) : 0;

        std::ostringstream utxo;
        utxo << "{";
        utxo << "\"txid\":\"" << m.outpoint.hash.GetHex() << "\",";
        utxo << "\"vout\":" << m.outpoint.n << ",";
        utxo << "\"amount\":" << m.value << ",";
        utxo << "\"amount_formatted\":\"" << FormatAmount(m.value) << "\",";
        utxo << "\"confirmations\":" << confirmations << ",";
        utxo << "\"coinbase\":" << (m.coinbase ? "true" : "false") << ",";
        // Spendable now? A block reward is not until it has matured; a browser
        // wallet must not select a coin whose "mature" is false.
        utxo << "\"mature\":"
             << (IsImmatureCoinbase(m.coinbase, static_cast<unsigned int>(currentHeight), m.height)
                     ? "false" : "true");
        utxo << "}";

        utxoJsons.push_back(utxo.str());
        count++;
    }

    // Build response
    std::ostringstream oss;
    oss << "{";
    oss << "\"address\":\"" << EscapeJSON(address) << "\",";
    oss << "\"utxos\":[";
    for (size_t i = 0; i < utxoJsons.size(); i++) {
        if (i > 0) oss << ",";
        oss << utxoJsons[i];
    }
    oss << "],";
    oss << "\"count\":" << utxoJsons.size() << ",";
    oss << "\"truncated\":"
        << ((count >= MAX_UTXOS_PER_RESPONSE || view.overflow) ? "true" : "false");
    oss << "}";

    return BuildHTTPResponse(200, oss.str());
}

std::string CRestAPI::HandleTransaction(const std::string& txid, const std::string& clientIP) {
    // Rate limit check
    if (!CheckRateLimit(clientIP, ENDPOINT_TX)) {
        return BuildRateLimitResponse();
    }

    // Validate txid
    if (!ValidateTxid(txid)) {
        return BuildErrorResponse(400, 1004, "Invalid transaction ID format");
    }

    if (!m_mempool || !m_blockchain || !m_chainstate) {
        return BuildErrorResponse(503, 2002, "Blockchain not available");
    }

    uint256 hash;
    hash.SetHex(txid);

    // Mempool -> healthy txindex -> 404. No block walk: this endpoint used to
    // read up to 1000 block bodies per request (RPCH PR-1, RPC-2/3).
    TxLookupResult found;
    std::string lookupErr;
    if (!CRPCServer::LookupTransaction(m_mempool, m_blockchain, m_chainstate, hash, nullptr, found,
            lookupErr, m_txBlockReader)) {
        // A definitive miss (and a node run without txindex, as before) is a
        // 404. "Index still syncing", "index unusable" and "chain not
        // initialized" are the node's state, so a client (explorer, relayer)
        // retries or alerts on a 503 that carries the reason instead of
        // concluding the tx does not exist.
        if (found.status == TxLookupStatus::MISS || found.status == TxLookupStatus::NO_INDEX) {
            return BuildErrorResponse(404, 3001, "Transaction not found");
        }
        return BuildErrorResponse(503, 2002, lookupErr);
    }

    std::ostringstream oss;
    oss << "{";
    oss << "\"txid\":\"" << hash.GetHex() << "\",";
    if (found.in_mempool) {
        oss << "\"confirmations\":0,";
        oss << "\"in_mempool\":true";
    } else {
        oss << "\"blockhash\":\"" << found.block_hash.GetHex() << "\",";
        oss << "\"blockheight\":" << found.height << ",";
        oss << "\"in_active_chain\":" << (found.in_active_chain ? "true" : "false") << ",";
        oss << "\"confirmations\":" << found.confirmations << ",";
        oss << "\"in_mempool\":false";
    }
    oss << "}";
    return BuildHTTPResponse(200, oss.str());
}

std::string CRestAPI::HandleBroadcast(const std::string& body, const std::string& clientIP) {
    // Rate limit check (critical endpoint)
    if (!CheckRateLimit(clientIP, ENDPOINT_BROADCAST)) {
        return BuildRateLimitResponse();
    }

    if (!m_mempool || !m_utxo_set || !m_chainstate) {
        return BuildErrorResponse(503, 2003, "Node not ready for broadcasts");
    }

    // Parse JSON body to get rawtx
    // Expected: {"rawtx":"hex-encoded-transaction"}
    size_t rawtx_pos = body.find("\"rawtx\"");
    if (rawtx_pos == std::string::npos) {
        return BuildErrorResponse(400, 1005, "Missing rawtx parameter");
    }

    size_t colon = body.find(":", rawtx_pos);
    size_t quote1 = body.find("\"", colon);
    size_t quote2 = body.find("\"", quote1 + 1);
    if (quote1 == std::string::npos || quote2 == std::string::npos) {
        return BuildErrorResponse(400, 1005, "Invalid rawtx parameter format");
    }

    std::string hex_str = body.substr(quote1 + 1, quote2 - quote1 - 1);

    // Deserialize transaction
    std::vector<uint8_t> tx_data = ParseHex(hex_str);
    if (tx_data.empty()) {
        return BuildErrorResponse(400, 1006, "Invalid hex string");
    }

    CTransaction tx;
    std::string deserialize_error;
    if (!tx.Deserialize(tx_data.data(), tx_data.size(), &deserialize_error)) {
        return BuildErrorResponse(400, 1007, "Failed to deserialize transaction: " + deserialize_error);
    }

    // Validate transaction
    CTransactionValidator txValidator;
    std::string validation_error;
    CAmount tx_fee = 0;
    unsigned int current_height = m_chainstate->GetHeight();

    if (!txValidator.CheckTransaction(tx, *m_utxo_set, current_height, tx_fee, validation_error)) {
        return BuildErrorResponse(400, 1008, "Transaction validation failed: " + validation_error);
    }

    // Create shared pointer and add to mempool
    CTransactionRef txRef = MakeTransactionRef(tx);
    uint256 txid = txRef->GetHash();

    std::string mempool_error;
    int64_t current_time = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();

    if (!m_mempool->AddTx(txRef, tx_fee, current_time, current_height, &mempool_error)) {
        return BuildErrorResponse(400, 1009, "Failed to add to mempool: " + mempool_error);
    }

    // Success: announce to peers now, as the wallet send does (the rebroadcast loop is only the backstop).
    AnnounceLocalTransaction(txid);
    std::ostringstream oss;
    oss << "{";
    oss << "\"txid\":\"" << txid.GetHex() << "\",";
    oss << "\"accepted\":true";
    oss << "}";

    return BuildHTTPResponse(200, oss.str());
}

std::string CRestAPI::HandleInfo(const std::string& clientIP) {
    // Rate limit check
    if (!CheckRateLimit(clientIP, ENDPOINT_INFO)) {
        return BuildRateLimitResponse();
    }

    if (!m_blockchain || !m_chainstate) {
        return BuildErrorResponse(503, 2002, "Blockchain not available");
    }

    int height = m_chainstate->GetHeight();
    uint256 bestBlockHash;
    if (!m_blockchain->ReadBestBlock(bestBlockHash)) {
        return BuildErrorResponse(503, 2004, "Failed to read best block");
    }

    // Get chain name from configuration
    std::string chain = m_testnet ? "test" : "main";

    // Calculate difficulty (consistent with RPC getblockchaininfo / getblock)
    double difficulty = 0.0;
    CBlock bestBlock;
    if (m_blockchain->ReadBlock(bestBlockHash, bestBlock)) {
        difficulty = ComputeDifficultyFromBits(bestBlock.nBits);
    }

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(8);
    oss << "{";
    oss << "\"height\":" << height << ",";
    oss << "\"bestblockhash\":\"" << bestBlockHash.GetHex() << "\",";
    oss << "\"chain\":\"" << chain << "\",";
    // "chain" is only main or test: DIL and DilV both answer "main". "network" is the node's own network name
    // (mainnet, dilv, testnet, regtest), the one answer that tells the two coins apart. A wallet that must be
    // sure which coin it is paying (a bridge deposit) reads this field.
    oss << "\"network\":\""
        << (Dilithion::g_chainParams ? Dilithion::g_chainParams->GetNetworkName() : "unknown") << "\",";
    oss << "\"difficulty\":" << difficulty;
    oss << "}";

    return BuildHTTPResponse(200, oss.str());
}

std::string CRestAPI::HandleFee(const std::string& clientIP) {
    // Rate limit check
    if (!CheckRateLimit(clientIP, ENDPOINT_FEE)) {
        return BuildRateLimitResponse();
    }

    // Fee estimation (ions per KB) — dynamic based on mempool state.
    // Floor is consensus minimum: FEE_PER_BYTE (5 ions/byte) * 1000 = 5000 ions/KB.
    // Anything below this gets rejected by Consensus::CheckFee — clients that trusted
    // a sub-consensus value here produced txs that failed validation.
    const int64_t kConsensusMinRate = static_cast<int64_t>(Consensus::FEE_PER_BYTE) * 1000;
    int64_t recommended = kConsensusMinRate;
    int64_t minimum = kConsensusMinRate;

    if (m_mempool) {
        size_t pool_size = 0, pool_bytes = 0;
        double min_fee_rate = 0.0, max_fee_rate = 0.0;
        m_mempool->GetStats(pool_size, pool_bytes, min_fee_rate, max_fee_rate);

        if (pool_size > 0 && min_fee_rate > 0) {
            // Use mempool fee rates: minimum is the floor, recommended
            // is 2x the current minimum to ensure priority confirmation.
            minimum = std::max(static_cast<int64_t>(min_fee_rate * 1000), kConsensusMinRate);
            recommended = std::max(minimum * 2, kConsensusMinRate);
        }
    }

    std::ostringstream oss;
    oss << "{";
    oss << "\"recommended\":" << recommended << ",";
    oss << "\"minimum\":" << minimum << ",";
    oss << "\"unit\":\"ions_per_kb\"";
    oss << "}";

    return BuildHTTPResponse(200, oss.str());
}

// Helper methods

std::string CRestAPI::BuildHTTPResponse(
    int statusCode, const std::string& body, const std::string& extraHeaders)
{
    std::string statusText;
    switch (statusCode) {
        case 200: statusText = "OK"; break;
        case 400: statusText = "Bad Request"; break;
        case 404: statusText = "Not Found"; break;
        case 405: statusText = "Method Not Allowed"; break;
        case 429: statusText = "Too Many Requests"; break;
        case 503: statusText = "Service Unavailable"; break;
        default: statusText = "Unknown"; break;
    }

    std::ostringstream response;
    response << "HTTP/1.1 " << statusCode << " " << statusText << "\r\n";
    response << "Content-Type: application/json\r\n";
    response << "Content-Length: " << body.size() << "\r\n";
    // CVE-2026-RPC-CORS: NO CORS headers. Same-origin only. Browsers cannot
    // read REST responses cross-origin, preventing drive-by data exfil.
    response << "Cache-Control: no-cache\r\n";
    response << extraHeaders;
    response << "Connection: close\r\n";
    response << "\r\n";
    response << body;

    return response.str();
}

std::string CRestAPI::BuildRateLimitResponse() {
    return BuildHTTPResponse(429, "{\"error\":{\"code\":4001,\"message\":\"Rate limit exceeded\"}}");
}

std::string CRestAPI::BuildBusyResponse()
{
    return BuildHTTPResponse(503,
        "{\"error\":{\"code\":4003,\"message\":\"Busy: a UTXO scan is already in progress, retry "
        "shortly\"}}",
        "Retry-After: " + std::to_string(kScanBusyRetryAfterSeconds) + "\r\n");
}

std::string CRestAPI::BuildNotFoundResponse() {
    return BuildHTTPResponse(404, "{\"error\":{\"code\":4004,\"message\":\"Endpoint not found\"}}");
}

std::string CRestAPI::BuildMethodNotAllowedResponse() {
    return BuildHTTPResponse(405, "{\"error\":{\"code\":4005,\"message\":\"Method not allowed\"}}");
}

std::string CRestAPI::BuildErrorResponse(int httpCode, int errorCode, const std::string& message) {
    std::ostringstream oss;
    oss << "{\"error\":{\"code\":" << errorCode << ",\"message\":\"" << EscapeJSON(message) << "\"}}";
    return BuildHTTPResponse(httpCode, oss.str());
}

std::string CRestAPI::EscapeJSON(const std::string& str) const {
    std::ostringstream escaped;
    for (char c : str) {
        switch (c) {
            case '\"': escaped << "\\\""; break;
            case '\\': escaped << "\\\\"; break;
            case '\b': escaped << "\\b"; break;
            case '\f': escaped << "\\f"; break;
            case '\n': escaped << "\\n"; break;
            case '\r': escaped << "\\r"; break;
            case '\t': escaped << "\\t"; break;
            default:
                if ('\x00' <= c && c <= '\x1f') {
                    escaped << "\\u" << std::hex << std::setfill('0') << std::setw(4) << (int)c;
                } else {
                    escaped << c;
                }
        }
    }
    return escaped.str();
}

std::string CRestAPI::FormatAmount(int64_t amount) const {
    // Format amount as DIL with 8 decimal places
    bool negative = amount < 0;
    if (negative) amount = -amount;

    int64_t whole = amount / 100000000;
    int64_t frac = amount % 100000000;

    std::ostringstream oss;
    if (negative) oss << "-";
    oss << whole << "." << std::setfill('0') << std::setw(8) << frac << " DIL";
    return oss.str();
}

bool CRestAPI::ValidateAddress(const std::string& address) const {
    // Basic validation: Dilithion addresses start with 'D' and are ~34 chars
    if (address.empty() || address[0] != 'D') {
        return false;
    }
    if (address.size() < 25 || address.size() > 40) {
        return false;
    }
    // Check for valid Base58 characters
    for (char c : address) {
        if (!((c >= '1' && c <= '9') || (c >= 'A' && c <= 'H') ||
              (c >= 'J' && c <= 'N') || (c >= 'P' && c <= 'Z') ||
              (c >= 'a' && c <= 'k') || (c >= 'm' && c <= 'z'))) {
            return false;
        }
    }
    return true;
}

bool CRestAPI::ValidateTxid(const std::string& txid) const {
    // Transaction IDs are 64 hex characters
    if (txid.size() != 64) {
        return false;
    }
    for (char c : txid) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}
