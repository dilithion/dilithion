// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// v4.6.0 hygiene fold: two data races lane M's TSan runs found in net.cpp.
//
//  * VERSION-NONCE-RNG-DATA-RACE: CreateVersionMessage drew the nonce from a
//    function-static std::mt19937_64 shared by every caller thread, unlocked.
//  * NETWORK-STATS-COUNTER-DATA-RACE: g_network_stats held plain size_t
//    counters bumped from several threads.
//
// Each case is a concurrency stress test. Without a sanitizer it can pass on
// the old (racy) shape: a data race is undefined behaviour, not a guaranteed
// wrong answer, so a duplicate nonce or a lost update is possible but never
// certain. The regression gate is the TSan run of this suite against the
// reverted-shape mutants (the race must be reported); the plain assertions are
// a secondary check.

#include <boost/test/unit_test.hpp>

#include <net/net.h>
#include <net/peers.h>
#include <net/serialize.h>
#include <core/chainparams.h>
#include <crypto/randomx_hash.h>
#include <test/scoped_randomx_key.h>

#include <cstring>

#include <atomic>
#include <cstdint>
#include <set>
#include <thread>
#include <vector>

BOOST_AUTO_TEST_SUITE(net_hygiene_tests)

BOOST_AUTO_TEST_CASE(version_nonce_is_distinct_across_concurrent_callers)
{
    constexpr int kThreads = 8;
    constexpr int kPerThread = 20000;
    std::vector<std::vector<uint64_t>> out(kThreads);
    std::atomic<bool> go{false};
    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t) {
        out[t].reserve(kPerThread);
        ts.emplace_back([&, t] {
            while (!go.load()) { std::this_thread::yield(); }
            for (int i = 0; i < kPerThread; ++i) out[t].push_back(GenerateVersionNonce());
        });
    }
    go.store(true);
    for (auto& th : ts) th.join();

    std::set<uint64_t> seen;
    size_t total = 0;
    for (auto& v : out) {
        total += v.size();
        seen.insert(v.begin(), v.end());
    }
    BOOST_CHECK_EQUAL(total, static_cast<size_t>(kThreads) * kPerThread);
    // 160,000 draws from a 64-bit space: a collision is ~1e-9 likely, so a
    // duplicate is strong evidence of shared engine state handing out the same
    // output (a statistical signal, not proof; the TSan run is the gate).
    BOOST_CHECK_EQUAL(seen.size(), total);
}

// The production wiring, not just the helper: CreateVersionMessage is the only
// VERSION nonce producer (net.cpp), so drive it from several threads and read
// each nonce back out of the serialized payload. A call site that reverted to a
// shared engine would race here under TSan; repeated nonces are one possible
// symptom, not a guaranteed one.
BOOST_AUTO_TEST_CASE(create_version_message_nonce_is_distinct_across_concurrent_callers)
{
    // CreateVersionMessage reads Genesis::GetGenesisHash(), which needs chain
    // params and a RandomX VM. Install the params only if no earlier suite did, and
    // put g_chainParams back on every exit path (a failed assertion that
    // throws included).
    static Dilithion::ChainParams s_params = Dilithion::ChainParams::Mainnet();
    struct ChainParamsGuard {
        Dilithion::ChainParams* const saved = Dilithion::g_chainParams;
        ~ChainParamsGuard() { Dilithion::g_chainParams = saved; }
    } chainParamsGuard;
    if (chainParamsGuard.saved == nullptr) Dilithion::g_chainParams = &s_params;
    // GetGenesisHash() recomputes the genesis under the production RandomX key,
    // which differs from the harness key test_dilithion.cpp installs, so the VM
    // must be re-keyed for this case (skipping it fails the genesis pin check).
    // Re-keying replaces the process-wide VM, so put the harness's key and mode
    // back on every exit path, or later suites would hash under ours.
    dilithion_test::ScopedRandomXKey randomXGuard(dilithion_test::ProductionRandomXKey(),
                                                dilithion_test::RandomXVm::Both);

    CPeerManager peer_manager;
    CNetMessageProcessor processor(peer_manager);
    NetProtocol::CAddress addr_recv;
    addr_recv.SetIPv4(0x7F000001);
    addr_recv.port = 8444;
    NetProtocol::CAddress addr_from;
    addr_from.SetIPv4(0x7F000002);
    addr_from.port = 8444;

    // Prime the process-wide genesis memo on this thread so the workers do not
    // all contend on its first (RandomX-hashing) initialisation.
    (void)processor.CreateVersionMessage(addr_recv, addr_from);

    constexpr int kThreads = 8;
    constexpr int kPerThread = 2000;
    std::vector<std::vector<uint64_t>> out(kThreads);
    std::atomic<bool> go{false};
    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t) {
        out[t].reserve(kPerThread);
        ts.emplace_back([&, t] {
            while (!go.load()) { std::this_thread::yield(); }
            for (int i = 0; i < kPerThread; ++i) {
                CNetMessage m = processor.CreateVersionMessage(addr_recv, addr_from);
                // VERSION payload: version(4) services(8) timestamp(8)
                // addr_recv(26) addr_from(26), then the 8-byte nonce.
                CDataStream ds(m.payload);
                ds.ReadInt32(); ds.ReadUint64(); ds.ReadInt64();
                ds.ReadUint64(); uint8_t ip[16]; ds.read(ip, 16); ds.ReadUint16();
                ds.ReadUint64(); ds.read(ip, 16); ds.ReadUint16();
                out[t].push_back(ds.ReadUint64());
            }
        });
    }
    go.store(true);
    for (auto& th : ts) th.join();

    std::set<uint64_t> seen;
    size_t total = 0;
    for (auto& v : out) {
        total += v.size();
        seen.insert(v.begin(), v.end());
    }
    BOOST_CHECK_EQUAL(total, static_cast<size_t>(kThreads) * kPerThread);
    BOOST_CHECK_EQUAL(seen.size(), total);
}

// R2-3: the OS-entropy fallback. The seam makes GetStrongRandBytes fail AND
// std::random_device throw, which is what a host with no entropy source does.
// The policy under test: GenerateVersionNonce never throws, and still hands
// out distinct nonces (seeded from clock, thread id and a counter alone).
struct NonceEntropyFailureGuard {
    NonceEntropyFailureGuard() { SetTestVersionNonceEntropyFailure(true); }
    ~NonceEntropyFailureGuard() { SetTestVersionNonceEntropyFailure(false); }
};

BOOST_AUTO_TEST_CASE(version_nonce_fallback_does_not_throw_when_os_entropy_fails)
{
    NonceEntropyFailureGuard failEntropy;
    std::set<uint64_t> seen;
    for (int i = 0; i < 5000; ++i) {
        uint64_t n = 0;
        BOOST_REQUIRE_NO_THROW(n = GenerateVersionNonce());
        seen.insert(n);
    }
    BOOST_CHECK_EQUAL(seen.size(), static_cast<size_t>(5000));
}

// Bijection pin: with the thread and the hook fixed, n -> nonce is a bijection,
// so same-thread calls are guaranteed distinct (not merely improbable to collide).
BOOST_AUTO_TEST_CASE(version_nonce_fallback_single_thread_is_distinct)
{
    NonceEntropyFailureGuard failEntropy;
    constexpr int kN = 10000;
    std::set<uint64_t> seen;
    for (int i = 0; i < kN; ++i) seen.insert(GenerateVersionNonce());
    BOOST_CHECK_EQUAL(seen.size(), static_cast<size_t>(kN));
}

// Positive control (R3-3): the fallback tests only mean something if the hook
// really diverts the call. Hook OFF: the OS path ran, the fallback count is
// unchanged. Hook ON: every call enters the fallback.
BOOST_AUTO_TEST_CASE(version_nonce_fallback_entry_count_tracks_the_hook)
{
    const uint64_t before_off = TestOnlyVersionNonceFallbackEntries();
    for (int i = 0; i < 100; ++i) (void)GenerateVersionNonce();
    BOOST_CHECK_EQUAL(TestOnlyVersionNonceFallbackEntries(), before_off);

    NonceEntropyFailureGuard failEntropy;
    const uint64_t before_on = TestOnlyVersionNonceFallbackEntries();
    for (int i = 0; i < 100; ++i) (void)GenerateVersionNonce();
    BOOST_CHECK_EQUAL(TestOnlyVersionNonceFallbackEntries(), before_on + 100);
}

BOOST_AUTO_TEST_CASE(version_nonce_fallback_is_distinct_across_concurrent_callers)
{
    NonceEntropyFailureGuard failEntropy;
    constexpr int kThreads = 8;
    constexpr int kPerThread = 2000;
    std::vector<std::vector<uint64_t>> out(kThreads);
    std::atomic<bool> go{false};
    std::atomic<int> threw{0};
    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t) {
        out[t].reserve(kPerThread);
        ts.emplace_back([&, t] {
            while (!go.load()) { std::this_thread::yield(); }
            for (int i = 0; i < kPerThread; ++i) {
                try {
                    out[t].push_back(GenerateVersionNonce());
                } catch (...) {
                    threw++;
                }
            }
        });
    }
    go.store(true);
    for (auto& th : ts) th.join();

    BOOST_CHECK_EQUAL(threw.load(), 0);
    std::set<uint64_t> seen;
    size_t total = 0;
    for (auto& v : out) {
        total += v.size();
        seen.insert(v.begin(), v.end());
    }
    BOOST_CHECK_EQUAL(total, static_cast<size_t>(kThreads) * kPerThread);
    // Cross-thread distinctness is probabilistic (~2^-64 per pair); the
    // same-thread guarantee is pinned by the single-thread test above.
    BOOST_CHECK_EQUAL(seen.size(), total);
}

BOOST_AUTO_TEST_CASE(network_stats_counters_lose_no_updates_under_concurrency)
{
    // Restore the process-wide counters on every exit path, including a
    // failed assertion that throws.
    struct StatsGuard {
        const CNetworkStats saved = g_network_stats;
        ~StatsGuard() { g_network_stats = saved; }
    } statsGuard;
    g_network_stats = CNetworkStats();

    constexpr int kThreads = 8;
    constexpr size_t kPerThread = 200000;
    std::atomic<bool> go{false};
    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t) {
        ts.emplace_back([&] {
            while (!go.load()) { std::this_thread::yield(); }
            for (size_t i = 0; i < kPerThread; ++i) {
                g_network_stats.messages_sent++;
                g_network_stats.bytes_sent += 24 + 7;
                g_network_stats.messages_recv++;
                g_network_stats.bytes_recv += 24;
            }
        });
    }
    go.store(true);
    for (auto& th : ts) th.join();

    const size_t n = static_cast<size_t>(kThreads) * kPerThread;
    BOOST_CHECK_EQUAL(static_cast<size_t>(g_network_stats.messages_sent), n);
    BOOST_CHECK_EQUAL(static_cast<size_t>(g_network_stats.bytes_sent), n * 31);
    BOOST_CHECK_EQUAL(static_cast<size_t>(g_network_stats.messages_recv), n);
    BOOST_CHECK_EQUAL(static_cast<size_t>(g_network_stats.bytes_recv), n * 24);
}

BOOST_AUTO_TEST_SUITE_END()
