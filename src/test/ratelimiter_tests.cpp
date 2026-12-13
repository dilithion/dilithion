// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Regression tests for CRateLimiter — added 2026-05-22 per review finding F-05
// during v4.4.3 hotfix work. The fix changed two surfaces:
//   1. Auth credential cache (commit a) — covered by rpc_auth_tests + live
//      behavioral checks.
//   2. Per-IP rate limit exemption for seed-mesh IPs (commit b) — this file.
//
// What we lock in:
//   - 127.0.0.1 / ::1 stay exempt (no regression in localhost behavior).
//   - Seed-mesh IPs are exempt at the PER-IP layer (AllowRequest) — read
//     from chainparams.seedAttestationIPs.
//   - Seed-mesh IPs are NOT exempt at the PER-METHOD layer (AllowMethodRequest)
//     — defense-in-depth against recycled-IP attack on wallet-tier methods.
//   - Non-seed, non-localhost IPs drain after the 10-token burst capacity.
//   - Non-seed IPs recover after a refill window.
//
// Per the project's fold-don't-defer rule for test infra, the test infra was
// folded into the same PR as the production fix rather than queued.

#include <rpc/ratelimiter.h>
#include <rpc/server.h>
#include <core/chainparams.h>

#include <cassert>
#include <chrono>
#include <iostream>
#include <vector>
#include <thread>

namespace {

// Minimal in-memory ChainParams shim for tests. The production
// g_chainParams is normally initialized by InitChainParams at node
// startup; tests need to populate seedAttestationIPs without dragging in
// the full chainparams init path. We allocate a ChainParams on the heap
// and point g_chainParams at it for the duration of the test.
struct TestParamsHandle {
    Dilithion::ChainParams* m_owned;
    Dilithion::ChainParams* m_prev;

    TestParamsHandle(std::vector<std::string> seedIPs) {
        m_owned = new Dilithion::ChainParams();
        m_owned->seedAttestationIPs = std::move(seedIPs);
        m_prev = Dilithion::g_chainParams;
        Dilithion::g_chainParams = m_owned;
    }
    ~TestParamsHandle() {
        Dilithion::g_chainParams = m_prev;
        delete m_owned;
    }
};

const std::string SEED_NYC = "138.197.68.128";
const std::string SEED_LDN = "167.172.56.119";
const std::string SEED_SGP = "165.22.103.114";
const std::string SEED_SYD = "134.199.159.83";
const std::string OUTSIDER = "203.0.113.42";  // RFC 5737 TEST-NET-3

} // namespace

void TestLocalhostAlwaysExempt() {
    std::cout << "Testing 127.0.0.1 / ::1 stay exempt..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});

    CRateLimiter limiter;
    // 100 rapid calls — would drain the 10-token bucket twice over for a
    // non-exempt IP. Exempt IPs must never return false.
    for (int i = 0; i < 100; i++) {
        assert(limiter.AllowRequest("127.0.0.1"));
        assert(limiter.AllowRequest("::1"));
    }
    std::cout << "  ✓ 127.0.0.1 and ::1 never rate-limited" << std::endl;
}

void TestSeedMeshIPsExemptInAllowRequest() {
    std::cout << "\nTesting seed-mesh IPs exempt from per-IP token bucket..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});

    CRateLimiter limiter;
    for (const auto& seedIP : {SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD}) {
        for (int i = 0; i < 50; i++) {
            assert(limiter.AllowRequest(seedIP));
        }
    }
    std::cout << "  ✓ All 4 seed IPs from chainparams exempt at AllowRequest layer" << std::endl;
}

void TestNonSeedIPDrains() {
    std::cout << "\nTesting non-seed IP drains after 10-burst capacity..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});

    CRateLimiter limiter;

    // Bucket capacity is 10; refill 1/sec. Burst 10 requests fast → all
    // should pass, the 11th should fail (no time for any refill in a tight
    // loop).
    int allowed = 0;
    for (int i = 0; i < 11; i++) {
        if (limiter.AllowRequest(OUTSIDER)) allowed++;
    }
    assert(allowed >= 10 && allowed <= 11);
    // 11th call could squeak through if a millisecond of refill happened
    // between calls (very tight margin). The invariant we care about: not
    // all 11 pass when sustained — verify by a 12th call after no sleep.
    bool eleventh_or_twelfth_blocked = false;
    for (int i = 0; i < 3 && !eleventh_or_twelfth_blocked; i++) {
        if (!limiter.AllowRequest(OUTSIDER)) eleventh_or_twelfth_blocked = true;
    }
    assert(eleventh_or_twelfth_blocked);
    std::cout << "  ✓ Outsider IP (" << OUTSIDER << ") rate-limited after burst" << std::endl;
}

void TestNonSeedIPRefills() {
    std::cout << "\nTesting non-seed IP recovers after refill window..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});

    CRateLimiter limiter;
    const std::string ip = "198.51.100.7";  // RFC 5737 TEST-NET-2

    // Drain the bucket.
    while (limiter.AllowRequest(ip)) { /* drain */ }

    // Sleep ~1.2 seconds — should refill at least 1 token.
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    assert(limiter.AllowRequest(ip));
    std::cout << "  ✓ Drained outsider IP recovers after refill interval" << std::endl;
}

void TestSeedMeshNOTExemptPerMethod() {
    std::cout << "\nTesting seed-mesh IPs are NOT exempt at per-method layer..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});

    CRateLimiter limiter;
    // 'walletpassphrase' has a strict per-method limit. Drain it from a
    // seed IP; it MUST eventually rate-limit. If seed IPs were exempt at
    // the per-method layer, this loop would never terminate.
    int allowed = 0;
    for (int i = 0; i < 200 && limiter.AllowMethodRequest(SEED_NYC, "walletpassphrase"); i++) {
        allowed++;
    }
    assert(allowed < 200);  // must hit the limit
    bool blocked = !limiter.AllowMethodRequest(SEED_NYC, "walletpassphrase");
    assert(blocked);
    std::cout << "  ✓ Seed IP " << SEED_NYC << " rate-limited on walletpassphrase ("
              << "allowed " << allowed << " then blocked) — recycled-IP wallet "
              << "attack surface stays bounded" << std::endl;
}

void TestEmptyChainparamsFailsClosed() {
    std::cout << "\nTesting g_chainParams=nullptr falls closed (no IP exempt)..." << std::endl;
    // Clear g_chainParams to simulate pre-init state. IsSeedMeshIP must
    // return false → no over-grant.
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;

    CRateLimiter limiter;
    // Drain a "seed" IP — under nullptr params, it's no longer exempt,
    // so the 10-token bucket must drain.
    int allowed = 0;
    for (int i = 0; i < 15 && limiter.AllowRequest(SEED_NYC); i++) {
        allowed++;
    }

    Dilithion::g_chainParams = saved;
    assert(allowed <= 11);
    std::cout << "  ✓ Missing chainparams → no IP gets exempt status" << std::endl;
}

void TestEmptyIPRejected() {
    std::cout << "\nTesting empty IP string is not exempt..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});

    CRateLimiter limiter;
    int allowed = 0;
    for (int i = 0; i < 15 && limiter.AllowRequest(""); i++) {
        allowed++;
    }
    assert(allowed <= 11);
    std::cout << "  ✓ Empty IP string drained by bucket like any other non-exempt source" << std::endl;
}

// ---------------------------------------------------------------------------
// C-13 (2026-08-16): loopback is never locked out, and auth failures decay.
//
// Local clients (explorer, monitor, scanners) all connect from 127.0.0.1, so a
// lockout keyed on that address must not apply to loopback: one local client
// with a bad credential must not block the other local clients. Remote
// lockout is deliberately UNCHANGED.
// ---------------------------------------------------------------------------
void TestLoopbackNeverLockedOut() {
    std::cout << "Testing loopback is never locked out (C-13)..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});
    CRateLimiter limiter;

    // Far more failures than MAX_FAILED_AUTH_ATTEMPTS (5), from every spelling
    // of loopback a client might present.
    for (const std::string& lo : {std::string("127.0.0.1"), std::string("::1"),
                                  std::string("127.0.0.53")}) {
        for (int i = 0; i < 25; i++) limiter.RecordAuthFailure(lo);
        assert(!limiter.IsLockedOut(lo));       // loopback must never be locked out
        assert(CRateLimiter::IsLoopbackAddress(lo));
    }
    std::cout << "  ✓ 25 auth failures from loopback → still not locked out" << std::endl;
}

void TestRemoteStillLockedOut() {
    std::cout << "Testing remote lockout is UNCHANGED (no security regression)..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});
    CRateLimiter limiter;

    assert(!limiter.IsLockedOut(OUTSIDER));
    for (int i = 0; i < 5; i++) limiter.RecordAuthFailure(OUTSIDER);
    // Brute-force protection for REMOTE peers must still bite — this is the
    // assertion that keeps the loopback exemption from removing the defence.
    assert(limiter.IsLockedOut(OUTSIDER));
    assert(!CRateLimiter::IsLoopbackAddress(OUTSIDER));
    std::cout << "  ✓ 5 failures from a remote IP → locked out (unchanged)" << std::endl;
}

void TestAuthSuccessClearsRemoteLockout() {
    std::cout << "Testing a successful auth clears a remote lockout..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});
    CRateLimiter limiter;

    for (int i = 0; i < 5; i++) limiter.RecordAuthFailure(OUTSIDER);
    assert(limiter.IsLockedOut(OUTSIDER));
    limiter.RecordAuthSuccess(OUTSIDER);
    assert(!limiter.IsLockedOut(OUTSIDER));   // and the backoff escalation resets too
    for (int i = 0; i < 4; i++) limiter.RecordAuthFailure(OUTSIDER);
    assert(!limiter.IsLockedOut(OUTSIDER));   // 4 < 5 ⇒ counter really was reset, not just the clock
    std::cout << "  ✓ success resets failedAttempts AND lockoutCount" << std::endl;
}

void TestDecayWindowIsLongerThanMaxLockout() {
    std::cout << "Testing decay cannot shorten an ACTIVE lockout..." << std::endl;
    // The decay window forgives QUIET failures; it must never cut short a
    // lockout that is still running, or it would weaken brute-force defense.
    assert(CRateLimiter::AUTH_FAILURE_DECAY_WINDOW > CRateLimiter::AUTH_LOCKOUT_MAX);
    std::cout << "  ✓ decay window (" << CRateLimiter::AUTH_FAILURE_DECAY_WINDOW.count()
              << "s) > max lockout (" << CRateLimiter::AUTH_LOCKOUT_MAX.count() << "s)"
              << std::endl;
}

// C-17 (2026-08-20): gettopholders must NOT sit on the permissive default limit.
//
// C-16 mapped gettopholders to READ_BLOCKCHAIN so the explorer's holders /
// rich-list pages work under the demoted published credential. RPC_GetTopHolders
// does an UNCACHED full UTXO-set scan on EVERY call, so leaving it on
// DEFAULT_METHOD_LIMIT (1000/min, burst 10 + 16.67 tokens/sec refill) made a
// needlessly expensive public method.
//
// Tested BEHAVIOURALLY through the public API (GetMethodLimit and
// MethodRateLimit are private), and RELATIVE to a known default-limited method
// rather than against hardcoded numbers — so the test still means something if
// the tuning is revised. gettopholders refills at 1.0/sec vs the default
// 16.67/sec, so after draining both buckets and waiting the same short
// interval, the default-limited method must recover strictly more requests.
//
// Mutation: delete the {"gettopholders", ...} entry from METHOD_LIMITS => RED.
void TestGetTopHoldersIsNotOnTheDefaultLimit() {
    const std::string IP = "203.0.113.77";  // TEST-NET-3, never a seed

    CRateLimiter limiter;

    // "getconnectioncount" was widened by C-16 too but is trivially cheap and
    // deliberately left on the default limit — our control.
    const std::string CHEAP = "getconnectioncount";
    const std::string SCAN  = "gettopholders";

    // Drain both buckets completely.
    int cheapBurst = 0, scanBurst = 0;
    while (limiter.AllowMethodRequest(IP, CHEAP) && cheapBurst < 5000) cheapBurst++;
    while (limiter.AllowMethodRequest(IP, SCAN)  && scanBurst  < 5000) scanBurst++;
    assert(cheapBurst > 0 && "control method allowed no burst at all");
    assert(scanBurst  > 0 && "gettopholders allowed no burst at all");

    // Let both refill for the same wall-clock interval.
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));

    int cheapRecovered = 0, scanRecovered = 0;
    while (limiter.AllowMethodRequest(IP, CHEAP) && cheapRecovered < 5000) cheapRecovered++;
    while (limiter.AllowMethodRequest(IP, SCAN)  && scanRecovered  < 5000) scanRecovered++;

    // The whole point of the C-17 entry: the expensive scan must refill
    // strictly slower than a default-limited method.
    assert(scanRecovered < cheapRecovered &&
           "gettopholders refilled as fast as a default-limited method - "
           "it is still on DEFAULT_METHOD_LIMIT, so C-16 left an uncached "
           "full-UTXO-scan reachable at 1000/min by the published credential");

    std::cout << "  ✓ gettopholders throttled below default (recovered "
              << scanRecovered << " vs control " << cheapRecovered << ")" << std::endl;
}

// RPCH PR-1 (L353 / RPC-2 / RPC-3): the public read methods that touch disk or
// scan the UTXO set sit on a burst-10 bucket with a slow refill, not on a
// 500/min one.
//
// Exact, on an injected clock (no sleeps, no wall-clock bounds): from one
// non-exempt IP exactly 10 requests are admitted and the 11th is refused with
// no time passing; then one second later getrawtransaction and api_tx (1.0/s)
// admit exactly one, api_balance and api_utxos (0.5/s) admit none, and a
// second later (2 s in total) those two admit exactly one.
//
// Mutation: delete an entry (falls to the 1000/min default, burst 10, refill
// 16.67/s) or loosen a rate => the refill step below admits a different count
// => RED. The api_balance 500/min regression is caught on the burst step.
void TestExpensivePublicReadsAreBurstLimited() {
    using Clock = std::chrono::steady_clock;
    const std::string IP = "203.0.113.88";   // TEST-NET-3, never a seed
    struct Row { const char* method; int after1s; int after2s; };
    const Row rows[] = {
        {"getrawtransaction", 1, 1},
        {"api_tx",            1, 1},
        {"api_balance",       0, 1},
        {"api_utxos",         0, 1},
    };
    auto drain = [](CRateLimiter& l, const std::string& ip, const char* m) {
        int n = 0;
        while (l.AllowMethodRequest(ip, m) && n < 5000) n++;
        return n;
    };
    for (const Row& r : rows) {
        CRateLimiter limiter;
        Clock::time_point now = Clock::now();
        limiter.SetClockForTest([&] { return now; });
        int burst = 0;
        for (int i = 0; i < 10; ++i) {
            if (limiter.AllowMethodRequest(IP, r.method)) burst++;
        }
        assert(burst == 10 && "first 10 requests must all be admitted");
        assert(!limiter.AllowMethodRequest(IP, r.method) && "the 11th in-burst request must be refused");
        now += std::chrono::seconds(1);
        const int got1 = drain(limiter, IP, r.method);
        assert(got1 == r.after1s && "refill after 1 s differs from the configured rate");
        now += std::chrono::seconds(1);
        const int got2 = drain(limiter, IP, r.method);
        assert(got2 == r.after2s && "refill after 2 s differs from the configured rate");
        std::cout << "  ok " << r.method << ": burst 10, 11th refused, refill " << got1 << " then " << got2
                  << " (exact, injected clock)" << std::endl;
    }
    // Loopback stays exempt (the explorer on the same host).
    CRateLimiter limiter;
    int allowed = 0;
    while (limiter.AllowMethodRequest("127.0.0.1", "getrawtransaction") && allowed < 500) allowed++;
    assert(allowed == 500 && "loopback must stay exempt from the per-method limit");
}

// A configured seed IP is NOT exempt from these per-method limits (only
// loopback is; the seed-mesh exemption covers the per-IP bucket, F-03).
void TestSeedIPLimitedOnExpensiveReads() {
    std::cout << "\nTesting a seed IP is refused at the 11th in-burst expensive read..." << std::endl;
    TestParamsHandle params({SEED_NYC, SEED_LDN, SEED_SGP, SEED_SYD});
    using Clock = std::chrono::steady_clock;
    for (const char* m : {"getrawtransaction", "api_tx", "api_balance", "api_utxos"}) {
        CRateLimiter limiter;
        Clock::time_point now = Clock::now();
        limiter.SetClockForTest([&] { return now; });
        int burst = 0;
        for (int i = 0; i < 10; ++i) {
            if (limiter.AllowMethodRequest(SEED_NYC, m)) burst++;
        }
        assert(burst == 10);
        assert(!limiter.AllowMethodRequest(SEED_NYC, m) && "seed IP must be limited on per-method buckets");
        std::cout << "  ok seed " << SEED_NYC << " " << m << ": 10 admitted, 11th refused" << std::endl;
    }
}

// ============================================================================
// JSON-RPC batch path must apply the per-method rate limit,
// not just the batch-level per-IP AllowRequest(). Before this fix,
// CRPCServer::ExecuteBatchRPC dispatched every element straight to
// ExecuteRPC() once the batch as a whole cleared AllowRequest() and the
// permission pre-check — a batch of N calls could otherwise exceed that
// method's real per-minute throughput.
//
// Driven through CRPCServer::ExecuteBatchRPCForTest (a test-only seam onto
// the private, otherwise HTTP-socket-only ExecuteBatchRPC) rather than at
// the bare CRateLimiter level, so the test exercises the SAME dispatch loop
// production traffic goes through, including the m_handlers lookup and the
// permission gate.
//
// Mutation: delete the `AllowMethodRequest` call added to the batch loop =>
// all 50 elements in TestBatchCapsPerMethodThroughput would come back
// without the RPC-RATE-LIMIT tag => RED.
void TestBatchCapsPerMethodThroughput() {
    const std::string IP = "203.0.113.90";  // TEST-NET-3, never a seed

    CRPCServer server(0);  // port 0: never bound, handler table populated in ctor

    std::vector<RPCRequest> batch;
    for (int i = 0; i < 50; ++i) {
        RPCRequest req;
        req.method = "walletpassphrase";
        req.params = "[\"x\",1]";
        req.id = std::to_string(i);
        batch.push_back(req);
    }

    std::vector<RPCResponse> responses =
        server.ExecuteBatchRPCForTest(batch, IP, "testuser", 0xFFFFFFFF /* ROLE_ADMIN-ish, irrelevant: m_permissions is null */);

    assert(responses.size() == 50 && "batch must return one response per element");

    size_t rateLimited = 0, notRateLimited = 0;
    for (const auto& r : responses) {
        if (r.error.find("RPC-RATE-LIMIT") != std::string::npos) {
            rateLimited++;
        } else {
            notRateLimited++;
        }
    }

    // walletpassphrase capacity is 5.0 tokens, cost 1.0/request, refill
    // 0.083/sec — negligible refill across a same-process loop, so AT MOST
    // 5 elements of a 50-element batch may clear the per-method gate.
    assert(notRateLimited <= 5 &&
           "batching let more than the method's real per-minute capacity "
           "through in a single request — the per-element AllowMethodRequest "
           "gate is missing or bypassed");
    assert(rateLimited >= 45 &&
           "expected the remaining batch elements to be rate-limited, not "
           "silently dropped or executed");

    std::cout << "  ✓ batch of 50 walletpassphrase: " << notRateLimited
              << " allowed, " << rateLimited << " rate-limited (capacity-bounded)"
              << std::endl;
}

// A-11 / AA-C28, P-06: an unrecognised method name in a batch must be
// rejected (RPC-METHOD-NOT-FOUND) WITHOUT ever allocating a rate-limiter
// token bucket for it. Before this fix, AllowMethodRequest() was called
// for every batch element regardless of whether m_handlers recognised the
// method, and AllowMethodRequest() unconditionally creates a
// methodTokens[method] entry (falling back to DEFAULT_METHOD_LIMIT) for ANY
// string — so a single large batch of distinct garbage method names could
// grow that per-IP map without bound.
//
// Mutation: move the m_handlers existence check to AFTER the
// AllowMethodRequest call (or delete it) => GetMethodTokenCountForTest
// jumps to 1000 => RED.
void TestBatchUnknownMethodNeverAllocatesToken() {
    const std::string IP = "203.0.113.91";  // TEST-NET-3, never a seed

    CRPCServer server(0);

    assert(server.GetMethodTokenCountForTest(IP) == 0 &&
           "precondition: fresh IP must start with no method-token record");

    std::vector<RPCRequest> batch;
    for (int i = 0; i < 1000; ++i) {
        RPCRequest req;
        req.method = "not_a_real_method_" + std::to_string(i);
        req.params = "[]";
        req.id = std::to_string(i);
        batch.push_back(req);
    }

    std::vector<RPCResponse> responses =
        server.ExecuteBatchRPCForTest(batch, IP, "testuser", 0xFFFFFFFF);

    assert(responses.size() == 1000);
    for (const auto& r : responses) {
        assert(r.error.find("RPC-METHOD-NOT-FOUND") != std::string::npos &&
               "unknown method in a batch must be rejected as method-not-found");
    }

    assert(server.GetMethodTokenCountForTest(IP) == 0 &&
           "1000 distinct unknown method names in one batch allocated a rate "
           "limiter token bucket per name - unbounded per-IP memory growth "
           "(AA-C28/P-06)");

    std::cout << "  ✓ 1000 unknown methods in one batch: all rejected, "
                 "methodTokens.size() unchanged (0)" << std::endl;
}

// A-11: a batch mixing a denied element (unknown method) with an allowed
// element must still execute the allowed element - a `continue` per
// element, never a short-circuit of the whole batch on the first denial.
void TestBatchMixedStillExecutesAllowedElements() {
    const std::string IP = "203.0.113.92";  // TEST-NET-3, never a seed

    CRPCServer server(0);

    std::vector<RPCRequest> batch;
    RPCRequest bad;
    bad.method = "definitely_not_a_method";
    bad.params = "[]";
    bad.id = "1";
    batch.push_back(bad);

    RPCRequest good;
    good.method = "getconnectioncount";  // default-limited, cheap, no wallet/chain needed
    good.params = "[]";
    good.id = "2";
    batch.push_back(good);

    std::vector<RPCResponse> responses =
        server.ExecuteBatchRPCForTest(batch, IP, "testuser", 0xFFFFFFFF);

    assert(responses.size() == 2);
    assert(responses[0].error.find("RPC-METHOD-NOT-FOUND") != std::string::npos &&
           "first (bad) element must be rejected as method-not-found");
    assert(responses[1].error.find("RPC-METHOD-NOT-FOUND") == std::string::npos &&
           responses[1].error.find("RPC-RATE-LIMIT") == std::string::npos &&
           "the allowed second element must still be dispatched to its "
           "handler, not skipped because an earlier batch element was denied");

    std::cout << "  ✓ mixed batch: denied element rejected, allowed element still executed"
              << std::endl;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "CRateLimiter Regression Tests (v4.4.3)" << std::endl;
    std::cout << "========================================" << std::endl;

    try {
        TestLoopbackNeverLockedOut();
        TestRemoteStillLockedOut();
        TestAuthSuccessClearsRemoteLockout();
        TestDecayWindowIsLongerThanMaxLockout();
        TestLocalhostAlwaysExempt();
        TestSeedMeshIPsExemptInAllowRequest();
        TestNonSeedIPDrains();
        TestNonSeedIPRefills();
        TestSeedMeshNOTExemptPerMethod();
        TestEmptyChainparamsFailsClosed();
        TestEmptyIPRejected();
        TestGetTopHoldersIsNotOnTheDefaultLimit();
        TestExpensivePublicReadsAreBurstLimited();
        TestSeedIPLimitedOnExpensiveReads();
        TestBatchCapsPerMethodThroughput();
        TestBatchUnknownMethodNeverAllocatesToken();
        TestBatchMixedStillExecutesAllowedElements();

        std::cout << "\n========================================" << std::endl;
        std::cout << "All CRateLimiter regression tests PASSED" << std::endl;
        std::cout << "========================================" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "❌ Test failed: " << e.what() << std::endl;
        return 1;
    }
}
