// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

// CON-19: CBlockHeader::GetHash() memoised the block hash through a plain
// `mutable bool fHashCached` + `mutable uint256 cachedHash` — the same
// torn-read shape as CTransaction::GetHash(), which TSan reported on
// the first honest sanitizer run. Both memos are now one primitive, CHashMemo
// (primitives/hash_memo.h). This suite pins the header side of that contract:
//
//   1. concurrent GetHash() on one shared header returns one value from every
//      thread, and that value is the fresh recompute (ComputeHash) and an
//      independently computed hash of SerializeHeader() — for VDF headers
//      (SHA3-256) and legacy headers (RandomX);
//   2. the miner's loop shape: a working block COPIED from an already-hashed
//      template, nonce rewritten, InvalidateCache(), re-hashed — the hash
//      changes and equals the oracle (goes RED if invalidation is removed);
//      likewise for every other hashed field on a VDF header;
//   3. copy semantics: a copy of a warmed header carries the memo (no RandomX
//      recompute at the CBlockIndex / CBlock / miner seams), a copy of a cold
//      header starts cold and computes the right value, SetNull() invalidates;
//   4. the test seam SetCachedHashForTest() primes, InvalidateCache() clears.
//
// Honesty note (see the CON-19 fix report): without ThreadSanitizer, case 1
// cannot RELIABLY detect the original race on x86 — the racing writers store
// identical bytes, so a torn read is invisible to a value comparison. The
// load-bearing proof is the TSan run; case 1 exists so that run has something
// that hammers a cold memo from many threads at once, and so a regression
// that returns a visibly wrong value (a half-published cache) is caught even
// without TSan.

#include <boost/test/unit_test.hpp>

#include <crypto/randomx_hash.h>
#include <crypto/sha3.h>
#include <primitives/block.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

namespace {

CBlockHeader MakeHeader(uint32_t seed, bool vdf) {
    CBlockHeader h;
    h.nVersion = vdf ? CBlockHeader::VDF_VERSION : 1;
    for (int b = 0; b < 32; ++b) {
        h.hashPrevBlock.data[b] = static_cast<uint8_t>(seed * 7u + b);
        h.hashMerkleRoot.data[b] = static_cast<uint8_t>(seed * 13u + 101u + b);
        h.vdfOutput.data[b] = static_cast<uint8_t>(seed * 3u + 17u + b);
        h.vdfProofHash.data[b] = static_cast<uint8_t>(seed * 5u + 211u + b);
    }
    h.nTime = 1700000000u + seed;
    h.nBits = 0x1d00ffff;
    h.nNonce = seed * 65537u;
    return h;
}

// Independent oracle: the bytes the memo is supposed to cache, computed
// without going anywhere near GetHash()/ComputeHash().
uint256 IndependentHash(const CBlockHeader& h) {
    const std::vector<uint8_t> bytes = h.SerializeHeader();
    uint256 out;
    if (h.IsVDFBlock()) {
        SHA3_256(bytes.data(), bytes.size(), out.data);
    } else {
        randomx_hash_fast(bytes.data(), bytes.size(), out.data);
    }
    return out;
}

struct HammerResult {
    uint64_t observations{0};
    uint64_t mismatches{0};
};

// N threads, one shared const header, cold memo, released together through a
// spin barrier so they all enter the slow path at once.
HammerResult Hammer(const CBlockHeader& shared, const uint256& expected, int threads, int calls) {
    std::vector<uint256> seen(static_cast<size_t>(threads) * calls);
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};

    std::vector<std::thread> pool;
    pool.reserve(threads);
    for (int t = 0; t < threads; ++t) {
        pool.emplace_back([&, t]() {
            ready.fetch_add(1, std::memory_order_acq_rel);
            while (!go.load(std::memory_order_acquire)) { /* spin */ }
            for (int c = 0; c < calls; ++c) {
                seen[static_cast<size_t>(t) * calls + c] = shared.GetHash();
            }
        });
    }
    while (ready.load(std::memory_order_acquire) < threads) { std::this_thread::yield(); }
    go.store(true, std::memory_order_release);
    for (auto& th : pool) th.join();

    HammerResult r;
    for (const uint256& h : seen) {
        ++r.observations;
        if (!(h == expected)) ++r.mismatches;
    }
    return r;
}

} // namespace

BOOST_AUTO_TEST_SUITE(block_hash_cache_race_tests)

// (1a) VDF headers: SHA3-256, cheap, so many rounds.
BOOST_AUTO_TEST_CASE(concurrent_gethash_on_shared_vdf_header_is_identical_and_fresh) {
    constexpr int kThreads = 8;
    constexpr int kRounds = 200;
    constexpr int kCallsPerThread = 32;

    uint64_t total = 0, bad = 0;
    for (int round = 0; round < kRounds; ++round) {
        const CBlockHeader shared = MakeHeader(static_cast<uint32_t>(round), /*vdf=*/true);
        BOOST_REQUIRE(!shared.HasCachedHash());
        const uint256 expected = IndependentHash(shared);

        const HammerResult r = Hammer(shared, expected, kThreads, kCallsPerThread);
        total += r.observations;
        bad += r.mismatches;

        // The memo, once filled, must equal the fresh recompute AND the oracle.
        BOOST_CHECK(shared.HasCachedHash());
        BOOST_CHECK(shared.GetHash() == shared.ComputeHash());
        BOOST_CHECK(shared.ComputeHash() == expected);
        BOOST_CHECK(shared.GetHash() == shared.GetFastHash());  // VDF: same SHA3 preimage
    }
    BOOST_CHECK_EQUAL(total, static_cast<uint64_t>(kThreads) * kCallsPerThread * kRounds);
    BOOST_CHECK_EQUAL(bad, 0u);
}

// (1b) Legacy headers: RandomX (mutex-serialised inside randomx_hash_fast, so
// the compute window is wide and every thread is parked in the slow path
// together). Fewer rounds because each hash costs milliseconds in light mode.
BOOST_AUTO_TEST_CASE(concurrent_gethash_on_shared_legacy_header_is_identical_and_fresh) {
    constexpr int kThreads = 4;
    constexpr int kRounds = 6;
    constexpr int kCallsPerThread = 2;

    uint64_t total = 0, bad = 0;
    for (int round = 0; round < kRounds; ++round) {
        const CBlockHeader shared = MakeHeader(1000u + static_cast<uint32_t>(round), /*vdf=*/false);
        BOOST_REQUIRE(!shared.IsVDFBlock());
        const uint256 expected = IndependentHash(shared);

        const HammerResult r = Hammer(shared, expected, kThreads, kCallsPerThread);
        total += r.observations;
        bad += r.mismatches;

        BOOST_CHECK(shared.HasCachedHash());
        BOOST_CHECK(shared.GetHash() == shared.ComputeHash());
        BOOST_CHECK(shared.ComputeHash() == expected);
        BOOST_CHECK(!(shared.GetHash() == shared.GetFastHash()));  // legacy: RandomX != SHA3
    }
    BOOST_CHECK_EQUAL(total, static_cast<uint64_t>(kThreads) * kCallsPerThread * kRounds);
    BOOST_CHECK_EQUAL(bad, 0u);
}

// (2a) The miner's loop shape (miner/controller.cpp): the template is hashed,
// a per-thread working block is COPIED from it, the winning nonce is written
// into the copy, the cache is invalidated, and the callback hashes the copy.
// The hash must change and must be the oracle of the NEW fields — and the
// template itself must be untouched. Goes RED if InvalidateCache() stops
// invalidating (mutation MW1 in the report).
BOOST_AUTO_TEST_CASE(nonce_mutation_then_rehash_changes_hash_miner_loop_shape) {
    const CBlockHeader tmpl = MakeHeader(42, /*vdf=*/false);
    const uint256 h_template = tmpl.GetHash();
    BOOST_REQUIRE(h_template == IndependentHash(tmpl));
    BOOST_REQUIRE(tmpl.HasCachedHash());

    CBlockHeader working = tmpl;               // controller.cpp: currentBlock = m_pTemplate->block
    BOOST_CHECK(working.HasCachedHash());      // the copy carries the published memo
    BOOST_CHECK(working.GetHash() == h_template);

    working.nNonce = tmpl.nNonce + 1u;         // controller.cpp: currentBlock.nNonce = nonce32
    working.InvalidateCache();                 // the invalidation this fix adds at that site
    BOOST_CHECK(!working.HasCachedHash());

    const uint256 h_found = working.GetHash();
    BOOST_CHECK(!(h_found == h_template));
    BOOST_CHECK(h_found == working.ComputeHash());
    BOOST_CHECK(h_found == IndependentHash(working));

    // The template was never mutated: its memo is still the original hash.
    BOOST_CHECK(tmpl.HasCachedHash());
    BOOST_CHECK(tmpl.GetHash() == h_template);
    BOOST_CHECK(tmpl.GetHash() == IndependentHash(tmpl));
}

// (2b) Every hashed field of a VDF header: warm, mutate, invalidate, re-hash.
// Covers the VDF miner's nTime rewrite (vdf_miner.cpp) and FinalizeVDFBlock's
// vdfOutput / vdfProofHash / hashMerkleRoot writes.
BOOST_AUTO_TEST_CASE(every_field_mutation_then_invalidate_rehashes_vdf_header) {
    CBlockHeader h = MakeHeader(7, /*vdf=*/true);
    uint256 prev = h.GetHash();
    BOOST_REQUIRE(prev == IndependentHash(h));

    auto step = [&](const char* what, auto&& mutate) {
        mutate(h);
        h.InvalidateCache();
        const uint256 now = h.GetHash();
        BOOST_CHECK_MESSAGE(!(now == prev), what << ": hash did not change");
        BOOST_CHECK_MESSAGE(now == IndependentHash(h), what << ": hash != oracle");
        BOOST_CHECK_MESSAGE(now == h.ComputeHash(), what << ": hash != ComputeHash");
        prev = now;
    };

    step("nNonce",         [](CBlockHeader& x) { x.nNonce += 1; });
    step("nTime",          [](CBlockHeader& x) { x.nTime += 1; });
    step("nBits",          [](CBlockHeader& x) { x.nBits ^= 0x1; });
    step("hashPrevBlock",  [](CBlockHeader& x) { x.hashPrevBlock.data[3] ^= 0x80; });
    step("hashMerkleRoot", [](CBlockHeader& x) { x.hashMerkleRoot.data[31] ^= 0x01; });
    step("vdfOutput",      [](CBlockHeader& x) { x.vdfOutput.data[0] ^= 0xFF; });
    step("vdfProofHash",   [](CBlockHeader& x) { x.vdfProofHash.data[15] ^= 0x10; });
    step("nVersion",       [](CBlockHeader& x) { x.nVersion = CBlockHeader::VDF_VERSION + 1; });
}

// (3) Copy semantics and SetNull.
BOOST_AUTO_TEST_CASE(copy_carries_published_memo_cold_copy_stays_cold_setnull_invalidates) {
    // Warm source -> copy-constructed and copy-assigned destinations carry it.
    const CBlockHeader warm = MakeHeader(11, /*vdf=*/true);
    const uint256 h_warm = warm.GetHash();
    BOOST_REQUIRE(warm.HasCachedHash());

    const CBlockHeader copied(warm);
    BOOST_CHECK(copied.HasCachedHash());
    BOOST_CHECK(copied.GetHash() == h_warm);
    BOOST_CHECK(copied.GetHash() == IndependentHash(copied));

    CBlockHeader assigned;
    assigned = warm;
    BOOST_CHECK(assigned.HasCachedHash());
    BOOST_CHECK(assigned.GetHash() == h_warm);

    CBlock blk(warm);                          // CBlock(const CBlockHeader&) assigns the header
    BOOST_CHECK(blk.HasCachedHash());
    BOOST_CHECK(blk.GetHash() == h_warm);

    // Cold source -> the copy is cold and computes the right value itself.
    // (Goes RED if the copy carried the bytes unconditionally: a cold memo's
    // bytes are zero.)
    const CBlockHeader cold = MakeHeader(12, /*vdf=*/true);
    BOOST_REQUIRE(!cold.HasCachedHash());
    const CBlockHeader cold_copy(cold);
    BOOST_CHECK(!cold_copy.HasCachedHash());
    BOOST_CHECK(cold_copy.GetHash() == IndependentHash(cold));
    BOOST_CHECK(!cold_copy.GetHash().IsNull());

    // Assigning a cold source over a warm destination leaves it cold.
    CBlockHeader dest = warm;
    BOOST_REQUIRE(dest.HasCachedHash());
    dest = cold;
    BOOST_CHECK(!dest.HasCachedHash());
    BOOST_CHECK(dest.GetHash() == IndependentHash(cold));

    // SetNull invalidates.
    CBlockHeader n = warm;
    BOOST_REQUIRE(n.HasCachedHash());
    n.SetNull();
    BOOST_CHECK(!n.HasCachedHash());
    BOOST_CHECK(n.IsNull());
}

// (4) The test seam: prime, read back, clear, recompute.
BOOST_AUTO_TEST_CASE(set_cached_hash_for_test_primes_and_invalidate_clears) {
    CBlockHeader h = MakeHeader(99, /*vdf=*/true);
    const uint256 real = IndependentHash(h);

    uint256 fake;
    std::memset(fake.data, 0xAB, 32);
    BOOST_REQUIRE(!(fake == real));

    h.SetCachedHashForTest(fake);
    BOOST_CHECK(h.HasCachedHash());
    BOOST_CHECK(h.GetHash() == fake);
    BOOST_CHECK(h.ComputeHash() == real);      // ComputeHash never consults the memo

    // Priming propagates through a copy like any published memo.
    const CBlockHeader c(h);
    BOOST_CHECK(c.GetHash() == fake);

    h.InvalidateCache();
    BOOST_CHECK(!h.HasCachedHash());
    BOOST_CHECK(h.GetHash() == real);
}

BOOST_AUTO_TEST_SUITE_END()
