// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// An activated block takes its height and chainwork from the block index.
//
// INVARIANT UNDER TEST. CHeadersManager::OnBlockActivated stores the block
// index's height and cumulative chainwork for an activated block (new entry),
// and corrects an existing entry from them (chainwork never falls, height is
// the index height, the height index follows the height, the best header and
// its cache follow too). The header map's own parent link is only the fallback
// for callers without a chainstate entry (indexHeight < 0 or a null
// indexChainWork).
//
// ONE FILE, TWO TREES. This file also compiles against the tree before the
// change (the inverse control). The four-argument OnBlockActivated is reached
// through a detection trait: on a tree without it the index values are dropped
// and the two-argument call is made, so the rows that must fail there fail on a
// named check, never by compile error.
//
// Assertion map (contract rows): A-1 reorg tip with an absent parent; A-2 an
// existing entry corrected from the index; A-2b monotone chainwork; A-3 the best
// header never below the tip; A-5 work identity; A-6 the replay of the observed
// 276998 shape; A-7 the fallback without index values; A-15 the height
// correction (five cases). The header-map back-fill rows (A-21..A-23) live in
// headers_manager_backfill_tests.cpp: they call an API the base tree lacks, so they
// cannot sit in this file and keep it compilable there.

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <consensus/chain.h>
#include <consensus/chain_work.h>
#include <consensus/pow.h>
#include <core/chainparams.h>
#include <net/headers_manager.h>
#include <primitives/block.h>
#include <test/scoped_chain_params.h>
#include <uint256.h>

#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <vector>

struct HeadersActivationWorkTestAccess {
    static uint256 StoredWork(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        auto it = m.mapHeaders.find(h);
        return it == m.mapHeaders.end() ? uint256() : it->second.chainWork;
    }
    static int StoredHeight(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        auto it = m.mapHeaders.find(h);
        return it == m.mapHeaders.end() ? -1 : it->second.height;
    }
    // How many heights of mapHeightIndex hold the hash.
    static int IndexMemberships(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        int n = 0;
        for (const auto& kv : m.mapHeightIndex) n += static_cast<int>(kv.second.count(h));
        return n;
    }
    // Direct mismatch on an existing entry (stored height only), the index membership left where it is.
    static void ForceHeight(CHeadersManager& m, const uint256& h, int height) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.mapHeaders[h].height = height;
    }
    // The cached best height only (the best-header hash and the entry are left as they are).
    static void ForceBestHeight(CHeadersManager& m, int height) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.nBestHeight = height;
    }
    // Plant an entry in the best-chain cache and mark the cache valid (the cache is then wrong on purpose).
    static void SeedBestChainCache(CHeadersManager& m, int height, const uint256& hash) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.m_bestChainCache[height] = hash;
        m.m_bestChainCacheDirty = false;
    }
};

namespace {

// Detection trait: the four-argument form when it exists, the two-argument form otherwise.
template <class M>
auto ActivateImpl(M& m, const CBlockHeader& hd, const uint256& h, int ih, const uint256& iw, int)
    -> decltype(m.OnBlockActivated(hd, h, ih, iw), void()) {
    m.OnBlockActivated(hd, h, ih, iw);
}
template <class M>
void ActivateImpl(M& m, const CBlockHeader& hd, const uint256& h, int, const uint256&, long) {
    m.OnBlockActivated(hd, h);
}
void Activate(CHeadersManager& m, const CBlockHeader& hd, const uint256& h, int ih, const uint256& iw) {
    ActivateImpl(m, hd, h, ih, iw, 0);
}

uint256 Id(uint32_t n) {
    uint256 h;
    std::memset(h.data, 0x5A, 32);
    h.data[0] = static_cast<uint8_t>(n);
    h.data[1] = static_cast<uint8_t>(n >> 8);
    h.data[2] = 0x7E;
    return h;
}

const uint32_t kBits = Dilithion::ChainParams::Regtest().genesisNBits;   // regtest admits only the fixed genesis nBits

CBlockHeader MakeHeader(const uint256& prev, uint32_t nonce) {
    CBlockHeader b;
    b.nVersion = 1;
    b.hashPrevBlock = prev;
    b.nTime = 1700000000 + nonce;
    b.nBits = kBits;
    b.nNonce = nonce;
    return b;
}

uint256 WorkOf(int blocks) {
    uint256 w = dilithion::consensus::ComputeChainWork(kBits);
    uint256 total;
    for (int i = 0; i < blocks; ++i) total = dilithion::consensus::AddChainWork(total, w);
    return total;
}

// A bulk-loaded linear chain 0..top. ids[i] is the stored hash at height i (fabricated, distinct).
struct Fx {
    dilithion_test::ScopedChainParams params{Dilithion::ChainParams::Regtest()};
    CHeadersManager hm;
    std::vector<ActiveChainHeader> chain;
    std::vector<uint256> ids;
    std::vector<CBlockHeader> hdrs;

    explicit Fx(int top) {
        uint256 prev;
        for (int i = 0; i <= top; ++i) {
            CBlockHeader b = MakeHeader(prev, 1000 + static_cast<uint32_t>(i));
            const uint256 id = Id(100 + static_cast<uint32_t>(i));
            hdrs.push_back(b);
            ids.push_back(id);
            chain.push_back(ActiveChainHeader{id, b, i});
            prev = id;
        }
        hm.BulkLoadHeaders(chain);
    }
    int Top() const { return static_cast<int>(ids.size()) - 1; }
};

std::string Hex16(const uint256& h) { return h.GetHex().substr(0, 16); }

} // namespace

BOOST_AUTO_TEST_SUITE(headers_manager_activation_work_tests)

// A-5: the pipeline-derived chainwork is (height+1)*W at every fixture height.
BOOST_AUTO_TEST_CASE(a5_work_identity) {
    Fx f(11);
    for (int i = 0; i <= f.Top(); ++i) {
        BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, f.ids[i]) == WorkOf(i + 1),
                            "height " << i << " carries (height+1) blocks of work");
    }
}

// A-1: a reorg tip whose parent never entered the header map.
BOOST_AUTO_TEST_CASE(a1_reorg_tip_with_absent_parent) {
    Fx f(11);
    BOOST_REQUIRE_EQUAL(f.hm.GetBestHeight(), 11);
    const uint256 Tprime = Id(900);                                  // T'(11): never seen by the header map
    const CBlockHeader C = MakeHeader(Tprime, 7777);
    const uint256 idC = Id(901);
    Activate(f.hm, C, idC, /*indexHeight=*/12, WorkOf(13));
    BOOST_CHECK_MESSAGE(f.hm.GetBestHeaderHash() == idC, "the activated tip is the best header (best is " << Hex16(f.hm.GetBestHeaderHash()) << ")");
    BOOST_CHECK_EQUAL(f.hm.GetBestHeight(), 12);
    BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, idC) == WorkOf(13), "stored work is the index value");
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, idC), 12);
}

// A-2: an existing entry (stored with one block's work, absent parent) is corrected from the index.
BOOST_AUTO_TEST_CASE(a2_existing_entry_corrected_from_index) {
    Fx f(11);
    const uint256 Tprime = Id(910);
    const CBlockHeader C = MakeHeader(Tprime, 7778);
    const uint256 idC = Id(911);
    Activate(f.hm, C, idC, -1, uint256());                           // stored without index values: height 1, one block's work
    BOOST_REQUIRE_EQUAL(f.hm.GetBestHeight(), 11);
    Activate(f.hm, C, idC, 12, WorkOf(13));                          // the block activates: the index knows more
    BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, idC) == WorkOf(13), "work corrected to the index value");
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, idC), 12);
    BOOST_CHECK_EQUAL(f.hm.GetBestHeight(), 12);
    BOOST_CHECK_MESSAGE(f.hm.GetBestHeaderHash() == idC, "the corrected entry is the best header");
}

// A-2b: stored chainwork never falls (F3, monotone).
BOOST_AUTO_TEST_CASE(a2b_chainwork_is_monotone) {
    Fx f(11);
    const CBlockHeader C = MakeHeader(Id(920), 7779);
    const uint256 idC = Id(921);
    Activate(f.hm, C, idC, 12, WorkOf(13));
    BOOST_REQUIRE(HeadersActivationWorkTestAccess::StoredWork(f.hm, idC) == WorkOf(13));
    Activate(f.hm, C, idC, 12, WorkOf(3));                           // a smaller index value must not lower it
    BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, idC) == WorkOf(13), "work did not fall");
}

// A-3: the best header is never below the tip across extend / 1-block reorg / 2-block reorg / same-height replacement.
BOOST_AUTO_TEST_CASE(a3_best_header_never_below_the_tip) {
    Fx f(11);
    int tip = 11;
    uint32_t n = 2000;
    auto step = [&](const uint256& parent, int height, const char* what) {
        const CBlockHeader b = MakeHeader(parent, n);
        const uint256 id = Id(n);
        ++n;
        Activate(f.hm, b, id, height, WorkOf(height + 1));
        tip = height;
        BOOST_CHECK_MESSAGE(f.hm.GetBestHeight() >= tip, what << ": best " << f.hm.GetBestHeight() << " tip " << tip);
        return id;
    };
    const uint256 e1 = step(f.ids[11], 12, "extend");
    // 1-block reorg: a sibling of height 12 whose parent (a replaced height 11) is not in the map, then its child.
    const uint256 absent = Id(7000);
    const uint256 r1 = step(absent, 12, "1-block reorg tip with an absent parent");
    // 2-block reorg: height 13, 14 on an absent parent chain.
    const uint256 r2 = step(Id(7001), 13, "2-block reorg first tip");
    const uint256 r3 = step(r2, 14, "2-block reorg second tip");
    // same-height replacement
    (void)step(Id(7002), 14, "same-height replacement");
    (void)e1; (void)r1; (void)r3;
}

// A-6: the observed 276998 shape: a chain loaded to the tip, the winner's child activated off an unknown parent.
BOOST_AUTO_TEST_CASE(a6_replay_of_the_observed_shape) {
    Fx f(30);
    const int tip = 30;
    const uint256 absentParent = Id(8000);
    const CBlockHeader c1 = MakeHeader(absentParent, 8001);
    const uint256 id1 = Id(8001);
    Activate(f.hm, c1, id1, tip + 1, WorkOf(tip + 2));
    const CBlockHeader c2 = MakeHeader(id1, 8002);
    const uint256 id2 = Id(8002);
    Activate(f.hm, c2, id2, tip + 2, WorkOf(tip + 3));
    BOOST_CHECK_MESSAGE(f.hm.GetBestHeight() > tip, "best header height " << f.hm.GetBestHeight() << " exceeds the pre-reorg tip " << tip);
    BOOST_CHECK_MESSAGE(f.hm.GetBestHeaderHash() == id2, "the winner's child is the best header");
}

// A-7: without index values the parent-derived behaviour is unchanged.
BOOST_AUTO_TEST_CASE(a7_fallback_without_index_values) {
    Fx f(11);
    const CBlockHeader c = MakeHeader(f.ids[11], 8100);              // parent present in the map
    const uint256 id = Id(8100);
    f.hm.OnBlockActivated(c, id);                                    // the two-argument form
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, id), 12);
    BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, id) == WorkOf(13), "work derived from the map parent");
    BOOST_CHECK_EQUAL(f.hm.GetBestHeight(), 12);
    Activate(f.hm, MakeHeader(Id(8200), 8101), Id(8101), -1, WorkOf(50));   // an index height of -1 means "no index entry"
    BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, Id(8101)) == WorkOf(1), "no index height: one block's work, as before");
}

namespace {
// Captures std::cout for the length of the scope.
struct CoutCapture {
    std::ostringstream buf;
    std::streambuf* old;
    CoutCapture() : old(std::cout.rdbuf(buf.rdbuf())) {}
    ~CoutCapture() { std::cout.rdbuf(old); }
    int Count(const std::string& needle) const {
        int n = 0;
        const std::string s = buf.str();
        for (size_t p = s.find(needle); p != std::string::npos; p = s.find(needle, p + 1)) ++n;
        return n;
    }
};
const char* kWarn = "WARNING: OnBlockActivated height mismatch";
}

// A-15 case 1: an entry stored at height 1 (absent parent) is corrected in height and chainwork, and moved in the height index.
BOOST_AUTO_TEST_CASE(a15_case1_height_and_work_corrected_and_moved) {
    Fx f(11);
    const CBlockHeader c = MakeHeader(Id(9000), 9001);
    const uint256 id = Id(9001);
    Activate(f.hm, c, id, -1, uint256());
    BOOST_REQUIRE_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, id), 1);
    {
        const auto at1 = f.hm.GetHeadersAtHeight(1);
        BOOST_REQUIRE_MESSAGE(std::find(at1.begin(), at1.end(), id) != at1.end(), "seeded at height 1");
    }
    int warns = 0;
    {
        CoutCapture cap;
        Activate(f.hm, c, id, 12, WorkOf(13));
        warns = cap.Count(kWarn);
    }
    BOOST_CHECK_EQUAL(warns, 1);
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, id), 12);
    BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, id) == WorkOf(13), "work is the index value");
    const auto at1 = f.hm.GetHeadersAtHeight(1);
    BOOST_CHECK_MESSAGE(std::find(at1.begin(), at1.end(), id) == at1.end(), "no longer indexed at height 1");
    const auto at12 = f.hm.GetHeadersAtHeight(12);
    BOOST_CHECK_EQUAL(std::count(at12.begin(), at12.end(), id), 1);
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::IndexMemberships(f.hm, id), 1);
}

// A-15 case 2: parent present, stored height equals the index height, larger index chainwork: work corrected, height untouched, no warning.
BOOST_AUTO_TEST_CASE(a15_case2_work_only) {
    Fx f(11);
    const CBlockHeader c = MakeHeader(f.ids[11], 9100);
    const uint256 id = Id(9100);
    f.hm.OnBlockActivated(c, id);                                    // stored with its parent: height 12, work 13W
    BOOST_REQUIRE_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, id), 12);
    int warns = -1;
    {
        CoutCapture cap;
        Activate(f.hm, c, id, 12, WorkOf(20));
        warns = cap.Count(kWarn);
    }
    BOOST_CHECK_EQUAL(warns, 0);
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, id), 12);
    BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, id) == WorkOf(20), "work raised to the index value");
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::IndexMemberships(f.hm, id), 1);
}

// A-15 case 3: stored chainwork already at least the index chainwork, stored height differs: height corrected and moved, work unchanged, one warning.
BOOST_AUTO_TEST_CASE(a15_case3_height_only) {
    Fx f(11);
    const CBlockHeader c = MakeHeader(Id(9200), 9201);
    const uint256 id = Id(9201);
    Activate(f.hm, c, id, -1, uint256());                            // height 1, one block's work
    HeadersActivationWorkTestAccess::ForceHeight(f.hm, id, 1);
    int warns = 0;
    {
        CoutCapture cap;
        Activate(f.hm, c, id, 5, WorkOf(1));                         // index work equal to the stored value
        warns = cap.Count(kWarn);
    }
    BOOST_CHECK_EQUAL(warns, 1);
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, id), 5);
    BOOST_CHECK_MESSAGE(HeadersActivationWorkTestAccess::StoredWork(f.hm, id) == WorkOf(1), "work unchanged");
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::IndexMemberships(f.hm, id), 1);
    const auto at5 = f.hm.GetHeadersAtHeight(5);
    BOOST_CHECK_EQUAL(std::count(at5.begin(), at5.end(), id), 1);
}

// A-15 case 4: the corrected entry IS the best header: the cached best height and the best-chain cache follow.
// The cache is wrong BEFORE the activation (valid-flagged, holding a foreign hash at two heights), so a correction
// that did not invalidate it would leave the wrong answer visible: the assertions read heights 9 and 11 from the
// cache after the activation and need the rebuilt answer (mutant m23: the invalidation in SetEntryHeight removed).
BOOST_AUTO_TEST_CASE(a15_case4_best_header_refresh) {
    Fx f(11);
    BOOST_REQUIRE_EQUAL(f.hm.GetBestHeight(), 11);
    const uint256 best = f.ids[11];
    BOOST_REQUIRE(f.hm.GetRandomXHashAtHeight(11) == best);          // fills the best-chain cache
    HeadersActivationWorkTestAccess::ForceHeight(f.hm, best, 9);     // the best entry's stored height is now wrong
    HeadersActivationWorkTestAccess::ForceBestHeight(f.hm, 9);       // and so is the cached best height (so the refresh is observable)
    BOOST_REQUIRE_EQUAL(f.hm.GetBestHeight(), 9);
    const uint256 foreign9 = Id(9009), foreign11 = Id(9011);
    HeadersActivationWorkTestAccess::SeedBestChainCache(f.hm, 9, foreign9);
    HeadersActivationWorkTestAccess::SeedBestChainCache(f.hm, 11, foreign11);
    BOOST_REQUIRE_MESSAGE(f.hm.GetRandomXHashAtHeight(9) == foreign9, "before the activation the cache answers with the wrong hash at 9");
    Activate(f.hm, f.hdrs[11], best, 11, WorkOf(12));                // its block activates at index height 11
    BOOST_CHECK_EQUAL(f.hm.GetBestHeight(), 11);
    BOOST_CHECK_MESSAGE(f.hm.GetRandomXHashAtHeight(11) == best, "the lookup at the index height returns the hash");
    BOOST_CHECK_MESSAGE(f.hm.GetRandomXHashAtHeight(9) == f.ids[9], "the cache was rebuilt: the wrong hash at 9 is gone");
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(f.hm, best), 11);
}

// A-15 case 5: a writer site moves the membership. H stored with its parent absent (height 1); the batch {P, H} re-sent
// through ProcessHeaders with P present recomputes H's height from P; the hash appears at exactly one height.
BOOST_AUTO_TEST_CASE(a15_case5_writer_site_moves_membership) {
    dilithion_test::ScopedChainParams params{Dilithion::ChainParams::Regtest()};
    params->checkpoints.clear();
    CHeadersManager hm;
    // P and H are real headers (ProcessHeaders keys the map by the header's own hash).
    CBlockHeader P = MakeHeader(Id(31000), 31001);          // its parent is absent from the map
    const uint256 idP = P.GetHash();
    CBlockHeader H = MakeHeader(idP, 31002);
    const uint256 idH = H.GetHash();
    // H first, parent absent: stored at height 1 with one block's work.
    Activate(hm, H, idH, -1, uint256());
    BOOST_REQUIRE_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(hm, idH), 1);
    // P enters the map as a bulk-loaded chain header at height 5.
    std::vector<ActiveChainHeader> chain;
    chain.push_back(ActiveChainHeader{idP, P, 5});
    hm.BulkLoadHeaders(chain);
    BOOST_REQUIRE_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(hm, idP), 5);
    BOOST_REQUIRE(hm.ProcessHeaders(/*peer=*/0, {P, H}));
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::StoredHeight(hm, idH), 6);
    const auto at1 = hm.GetHeadersAtHeight(1);
    BOOST_CHECK_MESSAGE(std::find(at1.begin(), at1.end(), idH) == at1.end(), "H is no longer indexed at height 1");
    const auto at6 = hm.GetHeadersAtHeight(6);
    BOOST_CHECK_EQUAL(std::count(at6.begin(), at6.end(), idH), 1);
    BOOST_CHECK_EQUAL(HeadersActivationWorkTestAccess::IndexMemberships(hm, idH), 1);
}

BOOST_AUTO_TEST_SUITE_END()
