// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// CHeadersManager::BackfillActivatedAncestors: the header-map back-fill of an activated tip's ancestors.
//
// INVARIANT UNDER TEST. Only the final tip of an ActivateBestChain call reaches OnBlockActivated, so after a
// body-only reorg of depth >= 2 the intermediate blocks are absent from the header map. The tip-update callback
// calls BackfillActivatedAncestors(chainstate, tip) first: the missing ancestors are read from the block index by
// value and stored, oldest first, with the index height and chainwork. A sibling branch forking at one of them is
// then accepted.
//
// Assertion map: A-21 a 2-block body-only reorg (the intermediate block is back-filled, the sibling branch that
// forks at it is accepted and wins); A-22 an ancestor whose index chainwork is null takes the parent-derived
// height and work, the same fallback OnBlockActivated has (AdmitHeader's caller never stores a null work); A-23
// an ancestry whose nBits differs from genesisNBits on a fixed-nBits chain (DilV, regtest) stops the back-fill at
// that ancestor and inserts nothing nearer (the reason the early return and the "first present ancestor" stop are
// sound: see the invariant comment on BackfillActivatedAncestors).
//
// CONTROL ON THE BASE TREE. This file does NOT compile against 3ccee24c (there is no BackfillActivatedAncestors
// there), and that is the point: on the base the back-fill does not exist, so the body-only reorg leaves the
// intermediate block missing and the sibling branch refused. The control is the mutation record
// (docs/mutations/headers_fetch_base_mutations.md): the back-fill call removed (m21) is killed by A-21, the null
// guard removed by A-22. The activation-work file (headers_manager_activation_work_tests.cpp) is the file that
// still compiles on the base and serves as the base-tree inverse control for the activation rows.

#include <boost/test/unit_test.hpp>

#include <consensus/chain.h>
#include <consensus/chain_work.h>
#include <consensus/params.h>
#include <consensus/pow.h>
#include <core/chainparams.h>
#include <net/headers_manager.h>
#include <primitives/block.h>
#include <test/scoped_chain_params.h>
#include <uint256.h>

#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

struct HeadersBackfillTestAccess {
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
    // Whether mapHeightIndex holds the hash at exactly this height.
    static bool InHeightIndexAt(CHeadersManager& m, int height, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        auto it = m.mapHeightIndex.find(height);
        return it != m.mapHeightIndex.end() && it->second.count(h) > 0;
    }
    // How many heights of mapHeightIndex hold the hash.
    static int IndexMemberships(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        int n = 0;
        for (const auto& kv : m.mapHeightIndex) n += static_cast<int>(kv.second.count(h));
        return n;
    }
};

namespace {

uint256 Id(uint32_t n) {
    uint256 h;
    std::memset(h.data, 0x5A, 32);
    h.data[0] = static_cast<uint8_t>(n);
    h.data[1] = static_cast<uint8_t>(n >> 8);
    h.data[2] = 0x7E;
    return h;
}

CBlockHeader MakeHeader(const uint256& prev, uint32_t nonce, uint32_t bits) {
    CBlockHeader b;
    b.nVersion = 1;
    b.hashPrevBlock = prev;
    b.nTime = 1700000000 + nonce;
    b.nBits = bits;
    b.nNonce = nonce;
    return b;
}

uint256 WorkOf(int blocks, uint32_t bits) {
    uint256 w = dilithion::consensus::ComputeChainWork(bits);
    uint256 total;
    for (int i = 0; i < blocks; ++i) total = dilithion::consensus::AddChainWork(total, w);
    return total;
}

// A bulk-loaded common chain 0..top in the header map AND in the block index of a chainstate. ids[i] is the stored
// hash at height i (fabricated, distinct). Further index-only blocks are added with AddIndexOnly.
struct Rig {
    dilithion_test::ScopedChainParams params;
    uint32_t bits;
    CHeadersManager hm;
    CChainState cs;
    std::vector<uint256> ids;
    std::vector<CBlockHeader> hdrs;
    std::vector<CBlockIndex*> idx;
    CBlockIndex* last = nullptr;

    explicit Rig(const Dilithion::ChainParams& p, int top, int map_height_shift = 0)
        : params(p), bits(p.genesisNBits) {
        params->checkpoints.clear();                                  // headers below a far checkpoint skip the PoW grind
        uint256 sentinel;
        std::memset(sentinel.data, 0xEE, 32);
        params->checkpoints.emplace_back(500, sentinel);
        std::vector<ActiveChainHeader> chain;
        uint256 prev;
        for (int i = 0; i <= top; ++i) {
            CBlockHeader b = MakeHeader(prev, 1000 + static_cast<uint32_t>(i), bits);
            const uint256 id = Id(100 + static_cast<uint32_t>(i));
            hdrs.push_back(b);
            ids.push_back(id);
            chain.push_back(ActiveChainHeader{id, b, i + map_height_shift});
            AddIndexOnly(id, b, i, WorkOf(i + 1, bits));
            prev = id;
        }
        hm.BulkLoadHeaders(chain);
    }

    // An entry in the block index only (not in the header map). `work` is stored as given (null allowed).
    void AddIndexOnly(const uint256& id, const CBlockHeader& b, int height, const uint256& work) {
        auto p = std::make_unique<CBlockIndex>(b);
        p->phashBlock = id;
        p->pprev = last;
        p->nHeight = height;
        p->nChainWork = work;
        p->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(cs.AddBlockIndex(id, std::move(p)));
        last = cs.GetBlockIndex(id);
        idx.push_back(last);
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(headers_manager_backfill_tests)

// A-21 (item 8): a 2-block body-only reorg. The block index holds the common chain 0..11 and the new branch
// b1(12), b2(13); only b2 reaches the header map through the tip callback (what the mains do: back-fill first, then
// OnBlockActivated). A sibling branch s2(13), s3(14) that forks at the intermediate block b1 must be accepted by
// ProcessHeaders and become the best header; without the back-fill b1 is missing and the branch is refused.
BOOST_AUTO_TEST_CASE(a21_body_only_reorg_intermediate_block_is_backfilled) {
    Rig f(Dilithion::ChainParams::Regtest(), 11);
    const uint32_t bits = f.bits;
    const CBlockHeader h1 = MakeHeader(f.ids[11], 3001, bits);
    const uint256 b1 = Id(3001);
    const CBlockHeader h2 = MakeHeader(b1, 3002, bits);
    const uint256 b2 = Id(3002);
    f.AddIndexOnly(b1, h1, 12, WorkOf(13, bits));
    f.AddIndexOnly(b2, h2, 13, WorkOf(14, bits));
    f.cs.SetTip(f.idx.back());

    // The tip callback, as the mains run it.
    f.hm.BackfillActivatedAncestors(f.cs, h2);
    f.hm.OnBlockActivated(h2, b2, 13, WorkOf(14, bits));

    BOOST_CHECK_MESSAGE(f.hm.HaveHeader(b1), "the intermediate block entered the header map");
    BOOST_CHECK_EQUAL(HeadersBackfillTestAccess::StoredHeight(f.hm, b1), 12);
    BOOST_CHECK_MESSAGE(HeadersBackfillTestAccess::StoredWork(f.hm, b1) == WorkOf(13, bits), "stored work is the index value");
    BOOST_CHECK_EQUAL(HeadersBackfillTestAccess::IndexMemberships(f.hm, b1), 1);
    BOOST_CHECK_MESSAGE(f.hm.GetBestHeaderHash() == b2, "the activated tip is the best header");

    // A sibling branch forking at b1, one block longer than the active branch.
    const CBlockHeader s2 = MakeHeader(b1, 3101, bits);
    const CBlockHeader s3 = MakeHeader(s2.GetHash(), 3102, bits);
    BOOST_CHECK_MESSAGE(f.hm.ProcessHeaders(/*peer=*/0, std::vector<CBlockHeader>{s2, s3}), "the sibling branch is accepted");
    BOOST_CHECK_MESSAGE(f.hm.GetBestHeaderHash() == s3.GetHash(), "the sibling branch is the best header");
    BOOST_CHECK_EQUAL(f.hm.GetBestHeight(), 14);
}

// A-22 (F-2): an ancestor whose block-index chainwork is null. OnBlockActivated never stores a null index work (its
// haveIndex test falls back to the parent-derived height and work); the back-fill does the same. The shape chosen is
// DERIVE, not skip: skipping would leave a gap below present headers and break the invariant the early return
// relies on. Without the guard the entry would carry a null work (a header that never wins UpdateBestHeader and
// whose descendants' work is derived from a null parent).
BOOST_AUTO_TEST_CASE(a22_null_index_work_ancestor_takes_the_derived_work) {
    Rig f(Dilithion::ChainParams::Regtest(), 11, /*map_height_shift=*/3);
    const uint32_t bits = f.bits;
    const CBlockHeader h1 = MakeHeader(f.ids[11], 3001, bits);
    const uint256 b1 = Id(3001);
    const CBlockHeader h2 = MakeHeader(b1, 3002, bits);
    const uint256 b2 = Id(3002);
    const CBlockHeader h3 = MakeHeader(b2, 3003, bits);
    const uint256 b3 = Id(3003);
    // The index holds no work for b1. The map's heights are shifted by 3 against the index's (the block index forces
    // an entry's height to be its parent's + 1, so the two sources can only differ through the map parent), so the
    // parent-derived height of b1 is 15 while its index height is 12: a value taken from the index would show.
    f.AddIndexOnly(b1, h1, 12, uint256());
    f.AddIndexOnly(b2, h2, 13, WorkOf(14, bits));
    f.AddIndexOnly(b3, h3, 14, WorkOf(15, bits));
    f.cs.SetTip(f.idx.back());

    f.hm.BackfillActivatedAncestors(f.cs, h3);

    BOOST_REQUIRE_MESSAGE(f.hm.HaveHeader(b1), "b1 entered the header map");
    BOOST_REQUIRE_MESSAGE(f.hm.HaveHeader(b2), "b2 entered the header map");
    BOOST_CHECK_MESSAGE(!HeadersBackfillTestAccess::StoredWork(f.hm, b1).IsNull(), "b1 does not carry a null work");
    BOOST_CHECK_MESSAGE(HeadersBackfillTestAccess::StoredWork(f.hm, b1) == WorkOf(13, bits),
                        "b1 carries the work derived from its map parent (height 11 work plus one block)");
    BOOST_CHECK_EQUAL(HeadersBackfillTestAccess::StoredHeight(f.hm, b1), 15);
    BOOST_CHECK_MESSAGE(HeadersBackfillTestAccess::StoredWork(f.hm, b2) == WorkOf(14, bits), "b2 keeps its index work");
    BOOST_CHECK_EQUAL(HeadersBackfillTestAccess::StoredHeight(f.hm, b2), 13);
    BOOST_CHECK_EQUAL(HeadersBackfillTestAccess::IndexMemberships(f.hm, b1), 1);
    BOOST_CHECK_MESSAGE(HeadersBackfillTestAccess::InHeightIndexAt(f.hm, 15, b1), "b1 is height-indexed at the parent-derived height 15");
    BOOST_CHECK_MESSAGE(!HeadersBackfillTestAccess::InHeightIndexAt(f.hm, 12, b1), "b1 is not height-indexed at its index height 12");
}

// A-22c (F-13): the oldest fetched ancestor has a null index work AND its map parent is absent (the run is capped at
// the reorg depth, so no fetched ancestor is in the map). There is nothing to derive the height or work from: the
// back-fill stops there, the same shape as a refusal, and inserts nothing nearer (a gap under a present header is
// what the invariant on the declaration forbids; so is an entry with a made-up height and a parentless work).
BOOST_AUTO_TEST_CASE(a22c_null_work_ancestor_with_no_map_parent_stops_the_backfill) {
    Rig f(Dilithion::ChainParams::Regtest(), 11);
    const uint32_t bits = f.bits;
    const int run = Consensus::MAX_REORG_DEPTH + 2;           // 62 index-only blocks above the map's top (height 11)
    std::vector<uint256> ids;
    std::vector<CBlockHeader> hdrs;
    uint256 prev = f.ids[11];
    for (int i = 0; i < run; ++i) {
        const uint256 id = Id(4000 + static_cast<uint32_t>(i));
        const CBlockHeader h = MakeHeader(prev, 4000 + static_cast<uint32_t>(i), bits);
        // The oldest block inside the 60-block window (run - 60 = index 2) carries a null index work.
        const bool nullWork = (i == run - Consensus::MAX_REORG_DEPTH);
        f.AddIndexOnly(id, h, 12 + i, nullWork ? uint256() : WorkOf(13 + i, bits));
        ids.push_back(id);
        hdrs.push_back(h);
        prev = id;
    }
    f.cs.SetTip(f.idx.back());
    const uint256 bestBefore = f.hm.GetBestHeaderHash();
    const int heightBefore = f.hm.GetBestHeight();

    // The tip's header: the back-fill reads its parent (ids[run-1]) and walks the 60 nearest ancestors.
    const CBlockHeader tip = MakeHeader(ids[run - 1], 4999, bits);
    f.hm.BackfillActivatedAncestors(f.cs, tip);

    const uint256& oldest = ids[run - Consensus::MAX_REORG_DEPTH];
    BOOST_CHECK_MESSAGE(!f.hm.HaveHeader(oldest), "the null-work ancestor with no map parent is not inserted");
    BOOST_CHECK_MESSAGE(!f.hm.HaveHeader(ids[run - 1]), "nothing nearer than the stop is inserted");
    BOOST_CHECK_EQUAL(HeadersBackfillTestAccess::IndexMemberships(f.hm, oldest), 0);
    BOOST_CHECK_EQUAL(HeadersBackfillTestAccess::IndexMemberships(f.hm, ids[run - 1]), 0);
    BOOST_CHECK_MESSAGE(f.hm.GetBestHeaderHash() == bestBefore, "the best header is unchanged");
    BOOST_CHECK_EQUAL(f.hm.GetBestHeight(), heightBefore);
}

// A-23 (F-9): the reason the back-fill's early return and its "first present ancestor" stop are sound. AdmitHeader
// refuses only on the fixed-nBits rule, which consensus requires of every block of a fixed-nBits chain, so an
// ACTIVATED ancestor cannot fail it. This case builds an index that violates that (an ancestor whose nBits differs
// from genesisNBits) to pin what the stop does if it ever fires: the back-fill stops AT that ancestor and inserts
// nothing nearer (inserting nearer ancestors after a refusal would leave a gap under a present header).
static void BackfillStopsAtABadNBitsAncestor(const Dilithion::ChainParams& p) {
    Rig f(p, 11);
    const uint32_t bits = f.bits;
    const uint32_t badBits = bits - 1;                      // differs from genesisNBits
    BOOST_REQUIRE(badBits != bits);
    const CBlockHeader h1 = MakeHeader(f.ids[11], 3001, badBits);   // the oldest missing ancestor is the bad one
    const uint256 b1 = Id(3001);
    const CBlockHeader h2 = MakeHeader(b1, 3002, bits);
    const uint256 b2 = Id(3002);
    const CBlockHeader h3 = MakeHeader(b2, 3003, bits);
    const uint256 b3 = Id(3003);
    f.AddIndexOnly(b1, h1, 12, WorkOf(13, bits));
    f.AddIndexOnly(b2, h2, 13, WorkOf(14, bits));
    f.AddIndexOnly(b3, h3, 14, WorkOf(15, bits));
    f.cs.SetTip(f.idx.back());

    f.hm.BackfillActivatedAncestors(f.cs, h3);

    BOOST_CHECK_MESSAGE(!f.hm.HaveHeader(b1), "the ancestor that fails the nBits rule is refused");
    BOOST_CHECK_MESSAGE(!f.hm.HaveHeader(b2), "nothing nearer than the refused ancestor is inserted (no gap under a present header)");
    BOOST_CHECK_EQUAL(HeadersBackfillTestAccess::IndexMemberships(f.hm, b2), 0);
    BOOST_CHECK_MESSAGE(f.hm.HaveHeader(f.ids[11]), "the headers that were present are untouched");
}

BOOST_AUTO_TEST_CASE(a23_bad_nbits_ancestor_stops_the_backfill_regtest) {
    BackfillStopsAtABadNBitsAncestor(Dilithion::ChainParams::Regtest());
}

BOOST_AUTO_TEST_CASE(a23_bad_nbits_ancestor_stops_the_backfill_dilv) {
    BackfillStopsAtABadNBitsAncestor(Dilithion::ChainParams::DilV());
}

BOOST_AUTO_TEST_SUITE_END()
