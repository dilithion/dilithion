// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

#ifndef DILITHION_RPC_RATELIMITER_H
#define DILITHION_RPC_RATELIMITER_H

#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <string>

/**
 * RPC Rate Limiter
 *
 * Prevents brute force attacks and DoS on RPC endpoints by limiting
 * requests per IP address over time windows.
 *
 * Design Philosophy:
 * - Simple: Easy to integrate and understand
 * - Robust: Thread-safe, handles edge cases
 * - Safe: Prevents resource exhaustion
 * - 10/10: Production-ready implementation
 */

class CRateLimiter {
private:
    // FIX-013 (RPC-002): Per-method rate limit configuration
    struct MethodRateLimit {
        double capacity;          // Max burst tokens
        double refillRate;        // Tokens per second
        double costPerRequest;    // Cost per request (usually 1.0)
    };

    // Request tracking per IP
    struct RequestRecord {
        // RPC-008 FIX: Token bucket rate limiting (prevents burst attacks)
        double tokens;                   // Current token balance (burst allowance)
        std::chrono::steady_clock::time_point lastRefill;  // Last token refill time

        // FIX-013 (RPC-002): Per-method rate limiting
        std::map<std::string, double> methodTokens;  // Per-method token buckets
        std::map<std::string, std::chrono::steady_clock::time_point> methodRefillTimes;

        // RPC-006 FIX: Exponential backoff tracking
        size_t failedAttempts;           // Consecutive failed auth attempts
        size_t lockoutCount;             // Number of times locked out (for exponential backoff)
        std::chrono::steady_clock::time_point lastFailedTime;  // Last failed attempt

        // Legacy fields (kept for compatibility)
        size_t count;                    // Number of requests in current window
        std::chrono::steady_clock::time_point windowStart;  // Window start time
    };

    std::map<std::string, RequestRecord> m_records;
    mutable std::mutex m_mutex;
    std::function<std::chrono::steady_clock::time_point()>
        m_testClock;  // test seam; empty in production
    std::chrono::steady_clock::time_point Now() const
    {
        return m_testClock ? m_testClock() : std::chrono::steady_clock::now();
    }

    // RPC-008 FIX: Token bucket configuration (prevents burst DoS)
    static constexpr double TOKEN_BUCKET_CAPACITY = 10.0;    // Max burst: 10 requests instantly
    static constexpr double TOKEN_REFILL_RATE = 1.0;         // 1 token/second = 60/minute steady
    static constexpr double TOKEN_COST_PER_REQUEST = 1.0;    // Each request costs 1 token

    // Configuration
    static const size_t MAX_REQUESTS_PER_MINUTE = 60;     // 60 requests/minute (steady state)
    static const size_t MAX_REQUESTS_PER_HOUR = 1000;     // 1000 requests/hour
    static const std::chrono::seconds WINDOW_DURATION;     // 60 seconds
    static const size_t MAX_FAILED_AUTH_ATTEMPTS = 5;     // 5 failed attempts before lockout

    // RPC-006 FIX: Exponential backoff base (the MAX and the decay window are
    // PUBLIC below so the C-13 invariant between them can be machine-pinned).
    static const std::chrono::seconds AUTH_LOCKOUT_BASE;     // 60 seconds (1 minute base)

    // FIX-013 (RPC-002): Per-method rate limit definitions
    static const std::map<std::string, MethodRateLimit> METHOD_LIMITS;
    static const MethodRateLimit DEFAULT_METHOD_LIMIT;

public:
    // Auth-lockout policy constants — PUBLIC so the C-13 invariant
    // (AUTH_FAILURE_DECAY_WINDOW > AUTH_LOCKOUT_MAX) is asserted by a test
    // rather than trusted to this comment. A decay window shorter than the max
    // lockout would silently cut active lockouts short and weaken brute-force
    // defense; that is exactly the comment-enforced-invariant class this
    // codebase has been bitten by, so it is machine-checked.
    static const std::chrono::seconds AUTH_LOCKOUT_MAX;           // 900 s (15 min max)
    // After this much quiet, prior auth failures stop counting. Without decay,
    // failedAttempts/lockoutCount only ever grow, so a long-lived node
    // accumulates permanent hair-triggers: one stale request from an IP that
    // failed months ago re-arms a 15-minute lockout.
    static const std::chrono::seconds AUTH_FAILURE_DECAY_WINDOW;  // 3600 s (1 hour)

    CRateLimiter() = default;

    /**
     * Check if request from IP should be allowed (global rate limit)
     *
     * @param ipAddress IP address of requestor
     * @return true if request allowed, false if rate limited
     */
    bool AllowRequest(const std::string& ipAddress);

    /**
     * FIX-013 (RPC-002): Check if method request from IP should be allowed
     *
     * Implements per-method rate limiting with independent token buckets
     * for each RPC method. Sensitive methods (walletpassphrase, sendtoaddress)
     * have stricter limits than read-only methods (getbalance, getblockcount).
     *
     * Token Bucket Algorithm:
     * - Each method has its own capacity and refill rate
     * - Tokens refill continuously at configured rate
     * - Request consumes 1 token, rejected if insufficient tokens
     *
     * @param ipAddress IP address of requestor
     * @param method RPC method name (e.g., "walletpassphrase", "getbalance")
     * @return true if request allowed, false if rate limited
     */
    bool AllowMethodRequest(const std::string& ipAddress, const std::string& method);

    /**
     * Test seam: replace the clock AllowMethodRequest reads. Install before any
     * request thread starts (the function object is not synchronised). Empty =
     * std::chrono::steady_clock::now().
     */
    void SetClockForTest(std::function<std::chrono::steady_clock::time_point()> clock)
    {
        m_testClock = std::move(clock);
    }

    /**
     * Record authentication failure from IP
     * Implements exponential backoff after multiple failures
     *
     * @param ipAddress IP address of failed auth
     */
    void RecordAuthFailure(const std::string& ipAddress);

    /**
     * Record successful authentication from IP
     * Resets failed attempt counter
     *
     * @param ipAddress IP address of successful auth
     */
    void RecordAuthSuccess(const std::string& ipAddress);

    /**
     * Check if IP is currently locked out due to failed auth
     *
     * @param ipAddress IP address to check
     * @return true if locked out, false otherwise
     */
    bool IsLockedOut(const std::string& ipAddress) const;

    /**
     * C-13 FIX (2026-08-16): is this a loopback address?
     *
     * Loopback clients are exempt from the auth LOCKOUT (never from rate
     * limiting). A process that can reach the node on loopback is already on
     * the machine and can read the credential from dilithion.conf, so lockout
     * buys no security there, and a lockout keyed on loopback would
     * lock out the explorer, the monitor and the forensic scanners together.
     * Public so callers/tests
     * can assert the policy directly.
     */
    static bool IsLoopbackAddress(const std::string& ipAddress);

    /**
     * Get current request count for IP
     * (for monitoring/debugging)
     *
     * @param ipAddress IP address to check
     * @return current request count in window
     */
    size_t GetRequestCount(const std::string& ipAddress) const;

    /**
     * Test/monitoring seam: number of distinct method names
     * with an active token bucket for this IP. Does NOT create a record —
     * an IP never seen before reports 0. Used to pin the invariant that an
     * unrecognised method name never allocates a methodTokens entry (see
     * CRPCServer::ExecuteBatchRPC, which checks m_handlers before calling
     * AllowMethodRequest).
     *
     * @param ipAddress IP address to check
     * @return count of methodTokens entries for ipAddress, or 0 if no record exists
     */
    size_t GetMethodTokenCount(const std::string& ipAddress) const;

    /**
     * Clear old records (periodic cleanup)
     * Removes records older than 1 hour
     */
    void CleanupOldRecords();

private:
    /**
     * Get or create record for IP
     */
    RequestRecord& GetRecord(const std::string& ipAddress);

    /**
     * Check if current window has expired
     */
    bool IsWindowExpired(const RequestRecord& record) const;

    /**
     * FIX-013 (RPC-002): Get rate limit for specific method
     * Returns method-specific limit or default if not configured
     */
    const MethodRateLimit& GetMethodLimit(const std::string& method) const;
};

#endif // DILITHION_RPC_RATELIMITER_H
