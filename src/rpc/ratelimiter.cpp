// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#include <rpc/ratelimiter.h>

#include <core/chainparams.h>  // for g_chainParams->seedAttestationIPs (red-team F-01)

// Configuration constants
const std::chrono::seconds CRateLimiter::WINDOW_DURATION(60);  // 1 minute
const std::chrono::seconds CRateLimiter::AUTH_LOCKOUT_BASE(60);  // 1 minute base
const std::chrono::seconds CRateLimiter::AUTH_LOCKOUT_MAX(900);  // 15 minutes max
// C-13: quiet period after which prior auth failures are forgiven. Deliberately
// > AUTH_LOCKOUT_MAX so decay can never cut an ACTIVE lockout short.
const std::chrono::seconds CRateLimiter::AUTH_FAILURE_DECAY_WINDOW(3600);  // 1 hour

// FIX-013 (RPC-002): Default rate limit for unconfigured methods
// 1000/min = 16.67 tokens/sec, capacity 10 for burst
const CRateLimiter::MethodRateLimit CRateLimiter::DEFAULT_METHOD_LIMIT = {
    10.0,      // capacity (max burst)
    16.67,     // refillRate (1000/min = 16.67/sec)
    1.0        // costPerRequest
};

// FIX-013 (RPC-002): Per-method rate limit configuration
// Organized by risk level: CRITICAL → HIGH → MEDIUM → LOW
const std::map<std::string, CRateLimiter::MethodRateLimit> CRateLimiter::METHOD_LIMITS = {
    // === CRITICAL: Authentication/Security (5-10/min) ===
    {"walletpassphrase",       {5.0,  0.083, 1.0}},  // 5/min - brute force target
    {"walletpassphrasechange", {5.0,  0.083, 1.0}},  // 5/min - credential manipulation
    {"encryptwallet",          {5.0,  0.083, 1.0}},  // 5/min - critical state change

    // === CRITICAL: Transaction Sending (10/min) ===
    {"sendtoaddress",          {10.0, 0.167, 1.0}},  // 10/min - financial operations
    {"sendrawtransaction",     {10.0, 0.167, 1.0}},  // 10/min - financial operations

    // === HIGH: Wallet State Changes (20/min) ===
    // P3-R3 FIX: Reduced getnewaddress from 100/min to 20/min
    // Prevents address enumeration attacks (probing wallet for addresses)
    {"getnewaddress",          {20.0, 0.333, 1.0}},  // 20/min - address enumeration protection
    {"createhdwallet",         {20.0, 0.333, 1.0}},  // 20/min - wallet state manipulation
    {"restorehdwallet",        {20.0, 0.333, 1.0}},  // 20/min - wallet state manipulation
    {"exportmnemonic",         {20.0, 0.333, 1.0}},  // 20/min - sensitive data export
    {"dumpprivkey",            {5.0,  0.083, 1.0}},  // 5/min - sensitive key export
    {"importprivkey",          {5.0,  0.083, 1.0}},  // 5/min - wallet key import
    // v4.0.19: forcerebuild triggers wipe + IBD; 1/min is intentionally conservative.
    {"forcerebuild",           {1.0,  0.0167, 1.0}}, // 1/min - destructive operator action

    // === HIGH: Mining Control (20/min) ===
    {"startmining",            {20.0, 0.333, 1.0}},  // 20/min - resource intensive
    {"stopmining",             {20.0, 0.333, 1.0}},  // 20/min - service disruption
    {"generatetoaddress",      {20.0, 0.333, 1.0}},  // 20/min - computationally expensive

    // === MEDIUM: Transaction/Wallet Queries (200/min) ===
    {"signrawtransaction",     {200.0, 3.33, 1.0}},  // 200/min - CPU intensive
    {"gettransaction",         {200.0, 3.33, 1.0}},  // 200/min
    {"listtransactions",       {200.0, 3.33, 1.0}},  // 200/min
    {"listunspent",            {200.0, 3.33, 1.0}},  // 200/min
    {"getaddresses",           {200.0, 3.33, 1.0}},  // 200/min
    {"listhdaddresses",        {200.0, 3.33, 1.0}},  // 200/min

    // === C-17 (2026-08-20): EXPENSIVE PUBLIC READ — gettopholders (60/min) ===
    // C-16 mapped gettopholders to READ_BLOCKCHAIN so the block explorer's
    // holders/rich-list pages work again under the demoted published
    // credential. But RPC_GetTopHolders does an UNCACHED full UTXO-set scan
    // with a std::map aggregation on EVERY call, so it is expensive and gets
    // a dedicated per-method limit (60/min) instead of DEFAULT_METHOD_LIMIT
    // (1000/min).
    //
    // 60/min is chosen against the REAL consumer, not as a round number:
    // explorer/api/holders.php caches its result for 30s (so ~2/min), while
    // explorer/api/search.php:79 calls it UNCACHED on every address-prefix
    // search. Rate limits are per-IP and the node only ever sees the
    // explorer's single IP, so 60/min leaves ~58 uncached searches/min of
    // headroom above realistic use while keeping the scan cost bounded.
    // Deliberately NOT tighter: throttling the explorer would repeat the
    // exact fix-breaks-a-consumer mistake C-16 exists to correct.
    //
    // getholdercount (tip-hash cached) and getmikdistribution (in-memory heat
    // tracker) were widened by C-16 too but are cheap, so they intentionally
    // stay on the default limit — see docs/RPC-CONSUMER-INVENTORY.md.
    {"gettopholders",          {10.0,  1.0,  1.0}},  // 60/min - uncached full UTXO scan

    // === MEDIUM: testmempoolaccept (100/min) ===
    // T1.B-2 (BC v28.0 port). Validation is non-trivial (CTransactionValidator
    // + mempool checks) and the request can include up to 25 raw txs per call,
    // so 100/min keeps the worst-case validation budget bounded while still
    // allowing wallets/exchanges a healthy preview rate. Matches gettransaction
    // tier roughly; tightened from the 1000/min default to bound DoS surface.
    {"testmempoolaccept",      {100.0, 1.667, 1.0}}, // 100/min

    // === MEDIUM: Blockchain Queries (500/min) ===
    {"getblock",               {500.0, 8.33, 1.0}},  // 500/min - I/O intensive
    // RPCH PR-1 (L353): getrawtransaction is mempool/txindex/one-block only now
    // (no chain walk), but it is still a disk read per call for a confirmed txid.
    // Same class as gettopholders: burst 10, 1.0/s = 60/min. Only loopback
    // (127.0.0.1, ::1) is exempt from per-method limits. Seed-mesh IPs are
    // NOT exempt here (F-03: the exemption covers the per-IP bucket only), so
    // cross-host callers, seeds included, are limited on this method; an
    // explorer on the node's own host is not.
    {"getrawtransaction",      {10.0,  1.0,  1.0}},  // 60/min
    {"decoderawtransaction",   {500.0, 8.33, 1.0}},  // 500/min

    // === REST API Endpoints (Light Wallet API) ===
    // These are public endpoints for light wallet clients
    // RPCH PR-1 (RPC-2/RPC-3): balance and utxos are O(UTXO set) scans that hold
    // cs_utxo for the whole iteration (see CRestAPI single-flight gate + cache);
    // burst 10, 0.5/s = 30/min per IP. api_tx is O(1) now (mempool/txindex only):
    // burst 10, 1.0/s = 60/min.
    {"api_balance",            {10.0,  0.5,  1.0}},   // 30/min - UTXO-set scan (cached 15s)
    {"api_utxos",              {10.0,  0.5,  1.0}},   // 30/min - UTXO-set scan (cached 15s)
    {"api_tx",                 {10.0,  1.0,  1.0}},   // 60/min - transaction lookup
    {"api_broadcast",          {10.0,  0.167, 1.0}},  // 10/min - CRITICAL (same as sendrawtransaction)
    {"api_info",               {1000.0, 16.67, 1.0}}, // 1000/min - lightweight read
    {"api_fee",                {1000.0, 16.67, 1.0}}, // 1000/min - lightweight read

    // === LOW: Read-Only Info (default 1000/min applies to unconfigured methods) ===
    // getbalance, getblockchaininfo, getblockcount, etc. - use DEFAULT_METHOD_LIMIT

    // === LONG-POLL: wait-* RPCs (10/min) ===
    // PR #38 red-team C4: the wait-* RPCs hold an RPC worker thread for
    // up to 5 minutes (their max timeout). With ~8 worker threads in the
    // dispatcher pool, a single misbehaving caller could exhaust the
    // pool with a 10-request burst and lock out other RPC traffic.
    // 10/min per IP keeps legitimate explorer / wallet usage flowing
    // (tip-change polling at 1-2 calls/sec is normal for actively-used
    // explorers) while bounding the worker-pool exposure. The default
    // 1000/min from DEFAULT_METHOD_LIMIT is too permissive for blocking
    // RPCs.
    {"waitfornewblock",        {10.0, 0.167, 1.0}},
    {"waitforblock",           {10.0, 0.167, 1.0}},
    {"waitforblockheight",     {10.0, 0.167, 1.0}},
};

// Seed-mesh IPs exempt from the per-IP request token bucket. Same trust
// model as the 127.0.0.1 exemption — these hosts mutually trust each other
// for status polling (Explorer-on-NYC fan-out to LDN/SGP/SYD; cross-seed
// health checks). The list comes from the chain params seed-attestation
// IP list — Dilithion::g_chainParams->seedAttestationIPs — which is the
// single storage-of-record for "who is a seed". When a seed rotates IP,
// chainparams updates and this exemption follows automatically.
//
// IPv4-only string compare is acceptable today because the network-layer
// ExtractAddress unwraps IPv4-mapped IPv6 ("::ffff:138.197.68.128" → the
// IPv4 literal) before the IP reaches the rate limiter (see the IPv6
// smoke tests). If seeds ever get AAAA records this helper needs to be
// extended; chain params is the right place to add the parallel v6 list.
//
// Defense in depth: if g_chainParams is not yet initialized (call path
// before InitChainParams), the helper returns false — meaning no IP is
// exempted — so we never accidentally over-grant under a missing-init
// invariant violation.
static bool IsSeedMeshIP(const std::string& ip) {
    if (ip.empty()) return false;
    const auto* cp = Dilithion::g_chainParams;
    if (!cp) return false;
    for (const auto& seedIP : cp->seedAttestationIPs) {
        if (seedIP == ip) return true;
    }
    return false;
}

bool CRateLimiter::AllowRequest(const std::string& ipAddress) {
    // Exempt localhost from rate limiting (local services like block explorer)
    if (ipAddress == "127.0.0.1" || ipAddress == "::1") {
        return true;
    }
    if (IsSeedMeshIP(ipAddress)) {
        return true;
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    // Get or create record for this IP
    RequestRecord& record = GetRecord(ipAddress);

    // RPC-008 FIX: Token bucket rate limiting with burst control
    // Refill tokens based on time elapsed since last refill
    auto now = std::chrono::steady_clock::now();
    double elapsed = std::chrono::duration<double>(now - record.lastRefill).count();

    // Add tokens based on elapsed time (1 token per second)
    record.tokens += elapsed * TOKEN_REFILL_RATE;

    // Cap at bucket capacity (prevent token hoarding)
    if (record.tokens > TOKEN_BUCKET_CAPACITY) {
        record.tokens = TOKEN_BUCKET_CAPACITY;
    }

    record.lastRefill = now;

    // Check if we have enough tokens for this request
    if (record.tokens < TOKEN_COST_PER_REQUEST) {
        return false;  // Rate limit exceeded (burst or sustained)
    }

    // Deduct token cost and allow request
    record.tokens -= TOKEN_COST_PER_REQUEST;

    // Legacy counter (for monitoring)
    if (IsWindowExpired(record)) {
        record.count = 0;
        record.windowStart = now;
    }
    record.count++;

    return true;
}

bool CRateLimiter::AllowMethodRequest(const std::string& ipAddress, const std::string& method) {
    // Exempt localhost from rate limiting (local services like block explorer)
    if (ipAddress == "127.0.0.1" || ipAddress == "::1") {
        return true;
    }
    // NOTE: seed-mesh exemption is INTENTIONALLY NOT extended to per-method
    // rate limits. Cross-seed polling only needs the low-tier methods
    // (getblockchaininfo, getconnectioncount, getnetworkinfo) — well inside
    // every per-method default. Exempting seed IPs at the per-method layer
    // too would broaden the wallet-method attack surface (walletpassphrase,
    // dumpprivkey, sendtoaddress, forcerebuild) in a recycled-IP scenario
    // where a deprovisioned seed IP gets handed to a new cloud tenant. The
    // per-IP bucket exemption in AllowRequest already covers the legitimate
    // fan-out cost; per-method buckets stay enforced as a defense-in-depth
    // layer (red-team F-03, 2026-05-22).

    std::lock_guard<std::mutex> lock(m_mutex);

    // Get or create record for this IP
    RequestRecord& record = GetRecord(ipAddress);

    // Get rate limit for this method
    const MethodRateLimit& limit = GetMethodLimit(method);

    // Get or initialize method token bucket
    auto& methodTokens = record.methodTokens;
    auto& methodRefillTimes = record.methodRefillTimes;

    // Initialize if first request for this method from this IP
    if (methodTokens.find(method) == methodTokens.end()) {
        methodTokens[method] = limit.capacity;
        methodRefillTimes[method] = Now();
    }

    // Calculate elapsed time and refill tokens
    auto now = Now();
    double elapsed = std::chrono::duration<double>(now - methodRefillTimes[method]).count();

    methodTokens[method] += elapsed * limit.refillRate;

    // Cap at capacity (prevent token hoarding)
    if (methodTokens[method] > limit.capacity) {
        methodTokens[method] = limit.capacity;
    }

    methodRefillTimes[method] = now;

    // Check if sufficient tokens available
    if (methodTokens[method] < limit.costPerRequest) {
        return false;  // Rate limited for this method
    }

    // Deduct token cost and allow request
    methodTokens[method] -= limit.costPerRequest;
    return true;
}

// C-13 FIX (2026-08-16): a loopback client must never be able to lock out the
// node's OWN local clients. The explorer, the monitor and the forensic
// scanners all share 127.0.0.1, so a lockout keyed on that address would
// affect every local client at once, and correct credentials cannot clear it
// because the gate is checked BEFORE authentication. Loopback is therefore
// exempt from auth lockout; failures decay.
//
// Why exempting loopback does not weaken security: a process that can open a
// loopback socket to this node is already ON the machine and can simply READ
// the credential out of dilithion.conf / the cookie file, so a lockout adds
// nothing for loopback. Non-loopback IPs keep the full lockout, DNS-rebinding is handled
// separately by the Host allowlist. Note that 127.0.0.1 and ::1 are ALSO exempt
// from the token buckets (AllowRequest / AllowMethodRequest above), so for those
// two addresses this IS an un-throttled path; the argument above is why that is
// acceptable. (An earlier version of this comment said loopback stayed
// rate-limited; the code above says otherwise.)
bool CRateLimiter::IsLoopbackAddress(const std::string& ipAddress) {
    return ipAddress == "127.0.0.1" || ipAddress == "::1" ||
           ipAddress == "0:0:0:0:0:0:0:1" || ipAddress == "localhost" ||
           ipAddress.rfind("127.", 0) == 0;  // the whole 127.0.0.0/8 loopback range
}

void CRateLimiter::RecordAuthFailure(const std::string& ipAddress) {
    std::lock_guard<std::mutex> lock(m_mutex);

    RequestRecord& record = GetRecord(ipAddress);

    // C-13 FIX: DECAY. Without this, failedAttempts only ever grows, so an IP
    // that failed 5 times months ago is one stale request away from a 15-minute
    // lockout forever. A quiet period means the earlier failures are no longer
    // evidence of an attack in progress.
    const auto now = std::chrono::steady_clock::now();
    if (record.failedAttempts > 0 &&
        std::chrono::duration_cast<std::chrono::seconds>(now - record.lastFailedTime) >=
            AUTH_FAILURE_DECAY_WINDOW) {
        record.failedAttempts = 0;
        record.lockoutCount = 0;  // the backoff escalation decays with it
    }

    record.failedAttempts++;
    record.lastFailedTime = now;

    // RPC-006 FIX: Increment lockout count when reaching threshold
    // This tracks how many times this IP has been locked out for exponential backoff
    if (record.failedAttempts >= MAX_FAILED_AUTH_ATTEMPTS) {
        record.lockoutCount++;
    }
}

void CRateLimiter::RecordAuthSuccess(const std::string& ipAddress) {
    std::lock_guard<std::mutex> lock(m_mutex);

    RequestRecord& record = GetRecord(ipAddress);

    // RPC-006 FIX: Reset both failed attempts and lockout count on successful auth
    // This gives the user a fresh start after successful authentication
    record.failedAttempts = 0;
    record.lockoutCount = 0;  // Reset exponential backoff
}

bool CRateLimiter::IsLockedOut(const std::string& ipAddress) const {
    // C-13 FIX: loopback is NEVER locked out (rationale at IsLoopbackAddress).
    // Checked BEFORE taking the lock and before any record lookup so a local
    // client cannot be starved by a peer sharing its address.
    if (IsLoopbackAddress(ipAddress)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_records.find(ipAddress);
    if (it == m_records.end()) {
        return false;  // No record = not locked out
    }

    const RequestRecord& record = it->second;

    // Check if exceeded max failed attempts
    if (record.failedAttempts < MAX_FAILED_AUTH_ATTEMPTS) {
        return false;
    }

    // C-13 FIX: DECAY on the read path too — a lockout whose failures are older
    // than the decay window is stale and must not still be gating. (The write
    // path decays on the next failure; without this, an IP that stopped failing
    // stays locked for the full exponential backoff even after going quiet.)
    if (std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - record.lastFailedTime) >=
        AUTH_FAILURE_DECAY_WINDOW) {
        return false;
    }

    // RPC-006 FIX: Exponential backoff calculation
    // Lockout duration = BASE * 2^(lockoutCount - 1), capped at MAX
    // 1st lockout: 60s * 2^0 = 60s (1 minute)
    // 2nd lockout: 60s * 2^1 = 120s (2 minutes)
    // 3rd lockout: 60s * 2^2 = 240s (4 minutes)
    // 4th lockout: 60s * 2^3 = 480s (8 minutes)
    // 5th+ lockout: capped at 900s (15 minutes)

    size_t exponent = (record.lockoutCount > 0) ? (record.lockoutCount - 1) : 0;
    if (exponent > 10) exponent = 10;  // Prevent overflow (2^10 = 1024)

    int64_t lockoutSeconds = AUTH_LOCKOUT_BASE.count() * (1 << exponent);

    // Cap at maximum lockout duration
    if (lockoutSeconds > AUTH_LOCKOUT_MAX.count()) {
        lockoutSeconds = AUTH_LOCKOUT_MAX.count();
    }

    std::chrono::seconds lockoutDuration(lockoutSeconds);

    // Check if lockout period has expired
    auto now = std::chrono::steady_clock::now();
    auto timeSinceLastFail = std::chrono::duration_cast<std::chrono::seconds>(
        now - record.lastFailedTime
    );

    if (timeSinceLastFail >= lockoutDuration) {
        return false;  // Lockout expired
    }

    return true;  // Still locked out
}

size_t CRateLimiter::GetRequestCount(const std::string& ipAddress) const {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_records.find(ipAddress);
    if (it == m_records.end()) {
        return 0;
    }

    const RequestRecord& record = it->second;

    // If window expired, return 0
    if (IsWindowExpired(record)) {
        return 0;
    }

    return record.count;
}

size_t CRateLimiter::GetMethodTokenCount(const std::string& ipAddress) const {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_records.find(ipAddress);
    if (it == m_records.end()) {
        return 0;
    }

    return it->second.methodTokens.size();
}

void CRateLimiter::CleanupOldRecords() {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto now = std::chrono::steady_clock::now();
    const std::chrono::hours ONE_HOUR(1);

    // Remove records older than 1 hour
    for (auto it = m_records.begin(); it != m_records.end(); ) {
        auto age = std::chrono::duration_cast<std::chrono::hours>(
            now - it->second.windowStart
        );

        if (age >= ONE_HOUR) {
            it = m_records.erase(it);
        } else {
            ++it;
        }
    }
}

// Private methods

CRateLimiter::RequestRecord& CRateLimiter::GetRecord(const std::string& ipAddress) {
    // If record doesn't exist, create it
    if (m_records.find(ipAddress) == m_records.end()) {
        RequestRecord newRecord;

        // RPC-008 FIX: Initialize token bucket with full capacity
        newRecord.tokens = TOKEN_BUCKET_CAPACITY;
        newRecord.lastRefill = std::chrono::steady_clock::now();

        // RPC-006 FIX: Initialize exponential backoff tracking
        newRecord.failedAttempts = 0;
        newRecord.lockoutCount = 0;
        newRecord.lastFailedTime = std::chrono::steady_clock::time_point::min();

        // Legacy fields
        newRecord.count = 0;
        newRecord.windowStart = std::chrono::steady_clock::now();

        m_records[ipAddress] = newRecord;
    }

    return m_records[ipAddress];
}

bool CRateLimiter::IsWindowExpired(const RequestRecord& record) const {
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - record.windowStart
    );

    return elapsed >= WINDOW_DURATION;
}

const CRateLimiter::MethodRateLimit& CRateLimiter::GetMethodLimit(const std::string& method) const {
    // Look up method-specific limit
    auto it = METHOD_LIMITS.find(method);

    if (it != METHOD_LIMITS.end()) {
        return it->second;  // Return configured limit
    }

    // Return default limit for unconfigured methods
    return DEFAULT_METHOD_LIMIT;
}
