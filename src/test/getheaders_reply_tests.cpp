// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// HDRREPLY (v4.6.0): the GETHEADERS reply is computed by CollectGetHeadersReply
// (src/node/getheaders_reply.h) for both node binaries.
//
// OracleReply below holds the reply algorithm exactly as the nodes ran it before the extraction
// (dilithion-node.cpp lines 5124-5162 at 2084c098, byte-identical in dilv-node.cpp), between the
// begin and end markers below, so the function is compared against the code it replaced. The
// contract's C1 gate diffs that span against the base commit and must print nothing.
//
// The oracle is quadratic (one ancestor walk per header): fixed seed, 600 s roster row.
//
// Row ids (A-00 ... A-03) are in the test names.

#include <boost/test/unit_test.hpp>

#include <consensus/params.h>
#include <net/node.h>
#include <net/protocol.h>
#include <node/block_index.h>
#include <node/getheaders_reply.h>
#include <util/logging.h>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <map>
#include <random>
#include <string>
#include <vector>

namespace {

const int kMax = static_cast<int>(Consensus::MAX_HEADERS_RESULTS);

// A hash that is non-null and unique per (branch, height).
uint256 MakeHash(uint32_t branch, uint32_t height)
{
    uint256 h;
    h.data[0] = static_cast<uint8_t>(branch);
    h.data[1] = static_cast<uint8_t>(branch >> 8);
    h.data[2] = static_cast<uint8_t>(height);
    h.data[3] = static_cast<uint8_t>(height >> 8);
    h.data[4] = static_cast<uint8_t>(height >> 16);
    h.data[31] = 0xA5;
    return h;
}

// An active chain of activeLen entries (heights 0..activeLen-1, pskip null) and, optionally, one
// fork branch. The vectors are sized once, so every pointer is stable.
//
// Every entry's phashBlock is set, unique per (branch, height): the default fixture of the
// GetAncestor tests leaves it null, and then no two blocks can be told apart by hash. The header
// carries the identity too: nTime is the branch (0 active, 1 fork) and nNonce the height.
//
//   branch[0].pprev == &active[forkHeight]; branch[j].nHeight == forkHeight + 1 + j.
//   parentless: branch[0].pprev == nullptr instead (a shape the node does not produce).
struct Chain {
    std::vector<CBlockIndex> active;
    std::vector<CBlockIndex> branch;
    int forkHeight = -1;

    static void Fill(CBlockIndex& e, uint32_t branchId, int height)
    {
        e.nHeight = height;
        e.pskip = nullptr;
        e.phashBlock = MakeHash(branchId, static_cast<uint32_t>(height));
        e.header.nTime = branchId;
        e.header.nNonce = static_cast<uint32_t>(height);
        e.header.hashMerkleRoot = e.phashBlock;
    }

    explicit Chain(int activeLen, int forkAt = -1, int branchLen = 0, bool parentless = false)
        : active(static_cast<size_t>(activeLen)), branch(static_cast<size_t>(branchLen)), forkHeight(forkAt)
    {
        for (int i = 0; i < activeLen; ++i) {
            Fill(active[static_cast<size_t>(i)], 0, i);
            active[static_cast<size_t>(i)].pprev = (i == 0) ? nullptr : &active[static_cast<size_t>(i - 1)];
        }
        for (int j = 0; j < branchLen; ++j) {
            CBlockIndex& e = branch[static_cast<size_t>(j)];
            Fill(e, 1, forkAt + 1 + j);
            if (j > 0) {
                e.pprev = &branch[static_cast<size_t>(j - 1)];
            } else {
                e.pprev = parentless ? nullptr : &active[static_cast<size_t>(forkAt)];
            }
        }
    }

    CBlockIndex* Tip() { return &active.back(); }
    CBlockIndex* At(int h) { return &active[static_cast<size_t>(h)]; }
    CBlockIndex* B(int j) { return &branch[static_cast<size_t>(j)]; }
    int TipHeight() const { return static_cast<int>(active.size()) - 1; }
};

bool SameHeader(const CBlockHeader& a, const CBlockHeader& b)
{
    return a.nVersion == b.nVersion && a.hashPrevBlock == b.hashPrevBlock &&
           a.hashMerkleRoot == b.hashMerkleRoot && a.nTime == b.nTime && a.nBits == b.nBits &&
           a.nNonce == b.nNonce;
}

bool SameHeaders(const std::vector<CBlockHeader>& a, const std::vector<CBlockHeader>& b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (!SameHeader(a[i], b[i])) return false;
    }
    return true;
}

// The reply algorithm as the nodes ran it before the extraction.
std::vector<CBlockHeader> OracleReply(CBlockIndex* pTip, CBlockIndex* pindex, const uint256& hashStopIn)
{
    struct { uint256 hashStop; } msg;
    msg.hashStop = hashStopIn;
    std::vector<CBlockHeader> headers;
// ORACLE-BEGIN
                if (pTip) {
                    CBlockIndex* pActiveAtHeight = pTip->GetAncestor(pindex->nHeight);
                    if (pActiveAtHeight && pActiveAtHeight->GetBlockHash() != pindex->GetBlockHash()) {
                        // Common block is on a fork - walk back to find fork point
                        int forkHeight = pindex->nHeight;
                        CBlockIndex* pForkWalk = pindex;
                        while (forkHeight > 0 && pForkWalk && pForkWalk->pprev) {
                            forkHeight--;
                            pForkWalk = pForkWalk->pprev;
                            CBlockIndex* pActiveCheck = pTip->GetAncestor(forkHeight);
                            if (pActiveCheck && pActiveCheck->GetBlockHash() == pForkWalk->GetBlockHash()) {
                                // Found the fork point
                                break;
                            }
                        }
                        if (g_verbose.load(std::memory_order_relaxed))
                            std::cout << "[IBD] Common block at height " << pindex->nHeight
                                      << " is on a fork, fork point at height " << forkHeight << std::endl;
                        // Send headers from active chain starting after fork point
                        for (int h = forkHeight + 1; h <= pTip->nHeight && headers.size() < 2000; h++) {
                            CBlockIndex* pBlock = pTip->GetAncestor(h);
                            if (pBlock) {
                                headers.push_back(pBlock->header);
                            }
                        }
                    } else {
                        // Common block is on active chain - walk forward via active chain
                        for (int h = pindex->nHeight + 1; h <= pTip->nHeight && headers.size() < 2000; h++) {
                            CBlockIndex* pBlock = pTip->GetAncestor(h);
                            if (pBlock) {
                                headers.push_back(pBlock->header);
                            }
                            // Stop if we reach the stop hash
                            if (!msg.hashStop.IsNull() && pBlock && pBlock->GetBlockHash() == msg.hashStop) {
                                break;
                            }
                        }
                    }
                }
// ORACLE-END
    return headers;
}

std::vector<CBlockHeader> Reply(Chain& c, const CBlockIndex* start, const uint256& hashStop)
{
    return CollectGetHeadersReply(c.Tip(), start, hashStop, Consensus::MAX_HEADERS_RESULTS, nullptr);
}

// Function against oracle on one request. Returns the function's headers.
std::vector<CBlockHeader> CompareOne(Chain& c, CBlockIndex* start, const uint256& hashStop, bool* same)
{
    std::vector<CBlockHeader> expected = OracleReply(c.Tip(), start, hashStop);
    std::vector<CBlockHeader> got = Reply(c, start, hashStop);
    *same = SameHeaders(expected, got);
    return got;
}

// Heights of a reply: the headers must be consecutive heights first..last on the stated branch.
void CheckWindow(const std::vector<CBlockHeader>& got, int first, int last, uint32_t branchId = 0)
{
    const int want = (last < first) ? 0 : (last - first + 1);
    BOOST_REQUIRE_EQUAL(static_cast<int>(got.size()), want);
    for (int i = 0; i < want; ++i) {
        BOOST_REQUIRE_EQUAL(got[static_cast<size_t>(i)].nNonce, static_cast<uint32_t>(first + i));
        BOOST_REQUIRE_EQUAL(got[static_cast<size_t>(i)].nTime, branchId);
    }
}

// Core-shaped locator walked from `from` along pprev: ten single steps, then doubling.
std::vector<uint256> CoreLocator(CBlockIndex* from)
{
    std::vector<uint256> loc;
    int step = 1;
    CBlockIndex* p = from;
    while (p) {
        loc.push_back(p->GetBlockHash());
        if (loc.size() >= 10) step *= 2;
        for (int i = 0; i < step && p; ++i) p = p->pprev;
    }
    return loc;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(getheaders_reply_tests)

// A-00: the fixture can tell two blocks apart by hash, and a fork-start window begins with the
// ACTIVE entry after the fork point (compared by hash, which a height-only test cannot do).
BOOST_AUTO_TEST_CASE(fixture_hashes_set)
{
    Chain c(300, 100, 40);
    for (auto& e : c.active) BOOST_CHECK(!e.GetBlockHash().IsNull());
    for (auto& e : c.branch) BOOST_CHECK(!e.GetBlockHash().IsNull());
    for (size_t j = 0; j < c.branch.size(); ++j) {
        const int h = c.branch[j].nHeight;
        BOOST_CHECK(h > c.forkHeight);
        BOOST_CHECK(c.branch[j].GetBlockHash() != c.At(h)->GetBlockHash());
    }
    BOOST_CHECK(c.B(0)->pprev->GetBlockHash() == c.At(c.forkHeight)->GetBlockHash());

    std::vector<CBlockHeader> got = Reply(c, c.B(30), uint256());
    BOOST_REQUIRE(!got.empty());
    BOOST_CHECK(got[0].hashMerkleRoot == c.At(c.forkHeight + 1)->GetBlockHash());
    BOOST_CHECK_EQUAL(got[0].nTime, 0u);
}

// A-01: oracle against function over seeded random chains, forks, locators and hashStops.
BOOST_AUTO_TEST_CASE(equivalence_oracle_random)
{
    std::mt19937 rng(0x4844525Du);
    auto rnd = [&](int lo, int hi) { return lo + static_cast<int>(rng() % static_cast<uint32_t>(hi - lo + 1)); };

    int mismatches = 0;
    int nEmpty = 0, nFull = 0, nFork = 0, nStopHit = 0, nForkAtOrAboveTip = 0, nPartial = 0;

    for (int iter = 0; iter < 2000; ++iter) {
        const int tip = rnd(0, 3000);
        int forkAt = -1, branchLen = 0;
        if (tip >= 1 && rnd(0, 3) != 0) {
            const bool deep = rnd(0, 9) == 0;
            forkAt = deep ? rnd(0, tip) : rnd(std::max(0, tip - 50), tip);
            branchLen = rnd(1, 60);
        }
        Chain c(tip + 1, forkAt, branchLen);

        // Start: an active entry, a branch entry, the tip or genesis; or via a locator.
        CBlockIndex* start = nullptr;
        const int mode = rnd(0, 9);
        auto pickAny = [&]() -> CBlockIndex* {
            if (branchLen > 0 && rnd(0, 1) == 0) return c.B(rnd(0, branchLen - 1));
            return c.At(rnd(0, tip));
        };
        if (mode <= 4) {
            start = pickAny();
        } else if (mode == 5) {
            start = c.Tip();
        } else if (mode == 6) {
            start = c.At(0);
        } else {
            // locator forms; the first known entry wins, none known falls back to genesis
            std::map<uint256, CBlockIndex*> known;
            for (auto& e : c.active) known[e.GetBlockHash()] = &e;
            for (auto& e : c.branch) known[e.GetBlockHash()] = &e;
            std::vector<uint256> loc;
            if (mode == 7) {
                loc = CoreLocator(pickAny());
                const int unknownFront = rnd(0, 3);
                for (int u = 0; u < unknownFront; ++u)
                    loc.insert(loc.begin(), MakeHash(7, static_cast<uint32_t>(rnd(0, 60000))));
            } else if (mode == 8) {
                if (branchLen > 0) {
                    loc.push_back(c.B(branchLen - 1)->GetBlockHash());  // fork-only
                } else {
                    for (int u = 0; u < 5; ++u) loc.push_back(MakeHash(8, static_cast<uint32_t>(u)));  // all unknown
                }
            } else if (rnd(0, 1) == 0) {
                for (int u = 0; u < 5; ++u) loc.push_back(MakeHash(9, static_cast<uint32_t>(u)));  // all unknown
            }  // else empty
            start = c.At(0);
            for (const uint256& h : loc) {
                auto it = known.find(h);
                if (it != known.end()) { start = it->second; break; }
            }
        }

        // hashStop: null, in range, anywhere, on the fork, unknown, just past the window.
        uint256 stop;
        switch (rnd(0, 5)) {
            case 0: break;
            case 1: stop = c.At(rnd(std::min(tip, start->nHeight + 1), tip))->GetBlockHash(); break;
            case 2: stop = c.At(rnd(0, tip))->GetBlockHash(); break;
            case 3: if (branchLen > 0) stop = c.B(rnd(0, branchLen - 1))->GetBlockHash(); break;
            case 4: stop = MakeHash(5, 12345); break;
            default: stop = c.At(std::min(tip, start->nHeight + rnd(1, 2100)))->GetBlockHash(); break;
        }

        bool same = false;
        std::vector<CBlockHeader> got = CompareOne(c, start, stop, &same);
        if (!same) ++mismatches;
        BOOST_CHECK_MESSAGE(same, "case " << iter << " tip=" << tip << " fork=" << forkAt << " len=" << branchLen
                                          << " start=" << start->nHeight << (start->header.nTime ? "f" : "a"));
        if (got.empty()) ++nEmpty;
        if (static_cast<int>(got.size()) == kMax) ++nFull;
        else if (!got.empty()) ++nPartial;
        if (start->header.nTime == 1) ++nFork;
        if (!stop.IsNull() && !got.empty() && got.back().hashMerkleRoot == stop) ++nStopHit;
        if (start->header.nTime == 1 && start->nHeight >= tip) ++nForkAtOrAboveTip;
    }
    BOOST_CHECK_EQUAL(mismatches, 0);
    // The generator must reach each class, or the comparison is vacuous.
    BOOST_CHECK_GT(nEmpty, 20);
    BOOST_CHECK_GT(nFull, 100);
    BOOST_CHECK_GT(nPartial, 100);
    BOOST_CHECK_GT(nFork, 100);
    BOOST_CHECK_GT(nStopHit, 20);
    BOOST_CHECK_GT(nForkAtOrAboveTip, 10);
}

BOOST_AUTO_TEST_CASE(null_stats)
{
    Chain c(2500, 2300, 30);
    for (CBlockIndex* s : {c.At(0), c.At(400), c.B(10), c.At(2499)}) {
        GetHeadersReplyStats stats;
        std::vector<CBlockHeader> withStats =
            CollectGetHeadersReply(c.Tip(), s, uint256(), Consensus::MAX_HEADERS_RESULTS, &stats);
        std::vector<CBlockHeader> without = Reply(c, s, uint256());
        BOOST_CHECK(SameHeaders(withStats, without));
    }
}

BOOST_AUTO_TEST_CASE(null_args)
{
    Chain c(100);
    BOOST_CHECK(Reply(c, nullptr, uint256()).empty());
    BOOST_CHECK(CollectGetHeadersReply(nullptr, c.At(3), uint256(), Consensus::MAX_HEADERS_RESULTS, nullptr).empty());
    BOOST_CHECK(CollectGetHeadersReply(nullptr, nullptr, uint256(), Consensus::MAX_HEADERS_RESULTS, nullptr).empty());
}

// A-02: named shapes, each with explicit expected heights AND the oracle.
BOOST_AUTO_TEST_CASE(equivalence_oracle_named)
{
    bool same = false;

    // start at the tip: empty
    {
        Chain c(5001);
        std::vector<CBlockHeader> got = CompareOne(c, c.Tip(), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 1, 0);
    }
    // above the tip on a fork: empty
    {
        Chain c(5001, 4997, 10);
        std::vector<CBlockHeader> got = CompareOne(c, c.B(9), uint256(), &same);
        BOOST_CHECK(same);
        BOOST_CHECK(c.B(9)->nHeight > c.TipHeight());
        CheckWindow(got, 1, 0);
    }
    // a fork block AT the tip's height: F+1 .. tip
    {
        Chain c(5001, 4997, 3);
        BOOST_REQUIRE_EQUAL(c.B(2)->nHeight, c.TipHeight());
        std::vector<CBlockHeader> got = CompareOne(c, c.B(2), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 4998, 5000);
        BOOST_CHECK(got[0].hashMerkleRoot == c.At(4998)->GetBlockHash());
    }
    // genesis: 1 .. 2000
    {
        Chain c(5001);
        std::vector<CBlockHeader> got = CompareOne(c, c.At(0), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 1, 2000);
    }
    // one below the tip
    {
        Chain c(5001);
        std::vector<CBlockHeader> got = CompareOne(c, c.At(4999), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 5000, 5000);
    }
    // fork with and without hashStop: hashStop is ignored on a fork
    {
        Chain c(5001, 2000, 10);
        std::vector<CBlockHeader> a = CompareOne(c, c.B(5), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(a, 2001, 4000);
        std::vector<CBlockHeader> b = CompareOne(c, c.B(5), c.At(2500)->GetBlockHash(), &same);
        BOOST_CHECK(same);
        CheckWindow(b, 2001, 4000);
        std::vector<CBlockHeader> d = CompareOne(c, c.B(5), c.B(7)->GetBlockHash(), &same);
        BOOST_CHECK(same);
        CheckWindow(d, 2001, 4000);
    }
    // hashStop: at start+1, inside the window, at the window's last entry, beyond it, below the start
    {
        Chain c(5001);
        std::vector<CBlockHeader> got = CompareOne(c, c.At(300), c.At(301)->GetBlockHash(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 301, 301);
        got = CompareOne(c, c.At(300), c.At(310)->GetBlockHash(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 301, 310);
        got = CompareOne(c, c.At(300), c.At(2300)->GetBlockHash(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 301, 2300);
        got = CompareOne(c, c.At(300), c.At(2301)->GetBlockHash(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 301, 2300);
        got = CompareOne(c, c.At(300), c.At(250)->GetBlockHash(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 301, 2300);
    }
    // a chain shorter than 2000
    {
        Chain c(501);
        std::vector<CBlockHeader> got = CompareOne(c, c.At(0), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 1, 500);
    }
    // exactly 2000 above the start, and 2001 above it (gives 2000)
    {
        Chain c(2001);
        std::vector<CBlockHeader> got = CompareOne(c, c.At(0), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 1, 2000);
        Chain d(2002);
        got = CompareOne(d, d.At(0), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 1, 2000);
    }
    // a branch whose lowest entry (height 101) has no parent and a hash unlike the active entry's:
    // the walk ends there and the window is 102 .. min(tip, 101 + 2000), as the oracle gives
    {
        Chain c(5001, 100, 6, /*parentless=*/true);
        BOOST_REQUIRE(c.B(0)->pprev == nullptr);
        BOOST_REQUIRE_EQUAL(c.B(0)->nHeight, 101);
        std::vector<CBlockHeader> got = CompareOne(c, c.B(3), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 102, 2101);
        got = CompareOne(c, c.B(0), uint256(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 102, 2101);
        // the walk did not move, yet this is a fork start: hashStop is still ignored
        got = CompareOne(c, c.B(0), c.At(150)->GetBlockHash(), &same);
        BOOST_CHECK(same);
        CheckWindow(got, 102, 2101);
    }
}


// A-03: cost. Four geometries on a 50,001-entry chain (pskip null). The reply is drawn through
// the counters: no ancestor lookups, and a pprev hop count between the tip-to-fork distance (a
// counter that never counts fails) and two descents plus the window. No wall clock.
//   G1 on-chain, deep (start 1,000)        G2 on-chain, near the tip (start 49,000)
//   G3 fork, F = 1,000, branch 40 deep     G4 fork, F = 49,500, branch 20 deep
namespace {

void CostCheck(Chain& c, CBlockIndex* start, int F)
{
    GetHeadersReplyStats stats;
    std::vector<CBlockHeader> got =
        CollectGetHeadersReply(c.Tip(), start, uint256(), Consensus::MAX_HEADERS_RESULTS, &stats);
    const int tip = c.TipHeight();
    BOOST_CHECK_EQUAL(stats.get_ancestor_calls, 0u);
    BOOST_CHECK_GE(stats.pprev_hops, static_cast<size_t>(tip - F));
    BOOST_CHECK_LE(stats.pprev_hops, static_cast<size_t>(2 * (tip - F) + (start->nHeight - F) + kMax + 4));
    const int count = std::min(tip - F, kMax);
    CheckWindow(got, F + 1, F + count);
}

}  // namespace

BOOST_AUTO_TEST_CASE(cost_bound_g1)
{
    Chain c(50001);
    CostCheck(c, c.At(1000), 1000);
}

BOOST_AUTO_TEST_CASE(cost_bound_g2)
{
    Chain c(50001);
    CostCheck(c, c.At(49000), 49000);
}

BOOST_AUTO_TEST_CASE(cost_bound_g3)
{
    Chain c(50001, 1000, 40);
    CostCheck(c, c.B(39), 1000);
}

BOOST_AUTO_TEST_CASE(cost_bound_g4)
{
    Chain c(50001, 49500, 20);
    CostCheck(c, c.B(19), 49500);
}

// ---------------------------------------------------------------------------------------------
// C4/C5: the brake (A-10 ... A-18). Tip 10,000 unless stated. now is seconds.
// ---------------------------------------------------------------------------------------------
namespace {

const int kTip = 10000;
const int64_t kW = GetHeadersBrake::kWindowSecs;

NetProtocol::CAddress TestAddr()
{
    NetProtocol::CAddress addr;
    addr.services = NetProtocol::NODE_NETWORK;
    addr.SetIPv4(0x7F000001);
    addr.port = 8444;
    return addr;
}

struct SendLog {
    int calls = 0;
    size_t lastSize = 0;
    std::vector<CBlockHeader> last;
    void operator()(const std::vector<CBlockHeader>& h)
    {
        ++calls;
        lastSize = h.size();
        last = h;
    }
};

// One request through ServeGetHeaders; returns its result.
bool Serve(Chain& c, CBlockIndex* start, GetHeadersBrake& brake, int64_t now, SendLog& log,
           GetHeadersReplyStats* stats = nullptr)
{
    return ServeGetHeaders(c.Tip(), start, uint256(), brake, now,
                           [&log](const std::vector<CBlockHeader>& h) { log(h); }, stats);
}

}  // namespace

// A-10: a window top above the highest served is admitted and resets the count.
BOOST_AUTO_TEST_CASE(brake_progress_never_limited)
{
    {
        GetHeadersBrake b;
        for (int i = 0; i < 10; ++i) BOOST_CHECK(b.Admit(i * 100, kTip, 1000));
    }
    {
        GetHeadersBrake b;
        BOOST_CHECK(b.Admit(1000, kTip, 1000));
        BOOST_CHECK(b.Admit(1000, kTip, 1000));
        BOOST_CHECK(b.Admit(2000, kTip, 1000));
        BOOST_CHECK(b.Admit(2000, kTip, 1000));
        BOOST_CHECK(!b.Admit(2000, kTip, 1000));
    }
}

// A-11: a window shorter than a full batch is admitted, uncounted, at any rate.
BOOST_AUTO_TEST_CASE(brake_near_tip_exempt)
{
    GetHeadersBrake b;
    for (int i = 0; i < 50; ++i) BOOST_CHECK(b.Admit(8001, kTip, 1000));
    BOOST_CHECK_EQUAL(b.serves, 0);
    BOOST_CHECK_EQUAL(b.max_top_served, -1);
    BOOST_CHECK(b.Admit(8000, kTip, 1000));
    BOOST_CHECK(b.Admit(8000, kTip, 1000));
    BOOST_CHECK(!b.Admit(8000, kTip, 1000));
    for (int i = 0; i < 5; ++i) BOOST_CHECK(b.Admit(10500, kTip, 1000));
    BOOST_CHECK(b.Admit(8001, kTip, 1000));
}

// A-12: the same base twice per window (the first serve counts), refused on the third, admitted
// again when the window turns.
BOOST_AUTO_TEST_CASE(brake_k_per_window)
{
    GetHeadersBrake b;
    BOOST_CHECK(b.Admit(5000, kTip, 1000));
    BOOST_CHECK(b.Admit(5000, kTip, 1000));
    BOOST_CHECK(!b.Admit(5000, kTip, 1000));
    BOOST_CHECK(!b.Admit(5000, kTip, 1000 + kW - 1));
    BOOST_CHECK(b.Admit(5000, kTip, 1000 + kW));
    BOOST_CHECK(b.Admit(5000, kTip, 1000 + kW));
    BOOST_CHECK(!b.Admit(5000, kTip, 1000 + kW));
}

// A clock that steps back after a window opened starts a new window: the request is admitted and
// counted there (K = 2 serves), instead of staying refused until the clock passes the old window.
BOOST_AUTO_TEST_CASE(brake_clock_step_back_turns_window)
{
    GetHeadersBrake b;
    const int64_t T = 100000;
    BOOST_CHECK(b.Admit(5000, kTip, T));
    BOOST_CHECK(b.Admit(5000, kTip, T));
    BOOST_CHECK(!b.Admit(5000, kTip, T));
    BOOST_CHECK(b.Admit(5000, kTip, T - 3600));
    BOOST_CHECK(b.Admit(5000, kTip, T - 3600));
    BOOST_CHECK(!b.Admit(5000, kTip, T - 3600));
}

// A-13: a step back after progress is a repeat.
BOOST_AUTO_TEST_CASE(brake_reorg_step_back)
{
    GetHeadersBrake b;
    BOOST_CHECK(b.Admit(5000, kTip, 1000));
    BOOST_CHECK(b.Admit(3000, kTip, 1001));
    BOOST_CHECK(!b.Admit(3000, kTip, 1002));
    BOOST_CHECK(b.Admit(3000, kTip, 1000 + kW));
}

// A-14: the state lives in the CNode: a fresh one is open.
BOOST_AUTO_TEST_CASE(brake_fresh_state_is_open)
{
    Chain c(kTip + 1);
    CNode a(1, TestAddr(), false);
    SendLog log;
    BOOST_CHECK(Serve(c, c.At(5000), a.m_getheaders_brake, 1000, log));
    BOOST_CHECK(Serve(c, c.At(5000), a.m_getheaders_brake, 1000, log));
    BOOST_CHECK(!Serve(c, c.At(5000), a.m_getheaders_brake, 1000, log));
    BOOST_CHECK_EQUAL(log.calls, 2);
    CNode b(2, TestAddr(), false);
    BOOST_CHECK(Serve(c, c.At(5000), b.m_getheaders_brake, 1000, log));
    BOOST_CHECK_EQUAL(log.calls, 3);
}

// A-16 (i): a fork-block start within a batch of the tip with a deep fork point draws a full
// window and is counted.
BOOST_AUTO_TEST_CASE(brake_fork_window_exempt)
{
    Chain c(kTip + 1, 1000, 8500);  // branch heights 1001..9500
    CBlockIndex* start = c.B(8499);
    BOOST_REQUIRE_EQUAL(start->nHeight, 9500);
    GetHeadersBrake b;
    SendLog log;
    BOOST_CHECK(Serve(c, start, b, 1000, log));
    CheckWindow(log.last, 1001, 3000);
    BOOST_CHECK(Serve(c, start, b, 1000, log));
    BOOST_CHECK(!Serve(c, start, b, 1000, log));
    BOOST_CHECK_EQUAL(log.calls, 2);
}

// A-16 (ii): the window top rises through a fork start and the on-chain starts after it.
BOOST_AUTO_TEST_CASE(brake_fork_window_progress)
{
    Chain c(kTip + 1, 1000, 3000);  // branch heights 1001..4000
    CBlockIndex* start = c.B(2999);
    BOOST_REQUIRE_EQUAL(start->nHeight, 4000);
    GetHeadersBrake b;
    SendLog log;
    BOOST_CHECK(Serve(c, start, b, 1000, log));
    CheckWindow(log.last, 1001, 3000);
    BOOST_CHECK(Serve(c, c.At(2000), b, 1000, log));
    BOOST_CHECK(Serve(c, c.At(3000), b, 1000, log));
    BOOST_CHECK(Serve(c, c.At(3500), b, 1000, log));
    BOOST_CHECK_EQUAL(log.calls, 4);
}

// A-17: wiring through ServeGetHeaders.
BOOST_AUTO_TEST_CASE(serve_brake_wiring)
{
    Chain c(50001);
    CNode node(1, TestAddr(), false);
    GetHeadersBrake& b = node.m_getheaders_brake;
    SendLog log;
    GetHeadersReplyStats stats;
    BOOST_CHECK(Serve(c, c.At(1000), b, 1000, log, &stats));
    // one Resolve plus one Collect: within the A-03 bound
    const int tip = c.TipHeight();
    BOOST_CHECK_GE(stats.pprev_hops, static_cast<size_t>(tip - 1000));
    BOOST_CHECK_LE(stats.pprev_hops, static_cast<size_t>(2 * (tip - 1000) + 0 + kMax + 4));
    CheckWindow(log.last, 1001, 3000);
    BOOST_CHECK(Serve(c, c.At(1000), b, 1000, log));
    BOOST_CHECK(!Serve(c, c.At(1000), b, 1000, log));
    BOOST_CHECK_EQUAL(log.calls, 2);
    BOOST_CHECK(b.ShouldLogRefusal());
    BOOST_CHECK(!b.ShouldLogRefusal());
    BOOST_CHECK(!Serve(c, c.At(1000), b, 1000 + kW - 1, log));
    BOOST_CHECK(!b.ShouldLogRefusal());
    // the window turns: served again, and one more log line is due after the next refusal
    BOOST_CHECK(Serve(c, c.At(1000), b, 1000 + kW, log));
    BOOST_CHECK(Serve(c, c.At(1000), b, 1000 + kW, log));
    BOOST_CHECK(!Serve(c, c.At(1000), b, 1000 + kW, log));
    BOOST_CHECK_EQUAL(log.calls, 4);
    BOOST_CHECK(b.ShouldLogRefusal());
    // a fresh CNode is admitted
    CNode fresh(2, TestAddr(), false);
    BOOST_CHECK(Serve(c, c.At(1000), fresh.m_getheaders_brake, 1000, log));
    BOOST_CHECK_EQUAL(log.calls, 5);
    // empty by rule: one empty reply each, brake untouched
    GetHeadersBrake clean;
    SendLog empty;
    for (int i = 0; i < 5; ++i) {
        BOOST_CHECK(Serve(c, c.Tip(), clean, 1000, empty));
        BOOST_CHECK_EQUAL(empty.lastSize, 0u);
    }
    BOOST_CHECK_EQUAL(empty.calls, 5);
    BOOST_CHECK_EQUAL(clean.max_top_served, -1);
    BOOST_CHECK_EQUAL(clean.serves, 0);
    BOOST_CHECK_EQUAL(clean.window_start, -1);
    // and where the brake would refuse a deep request, an empty-by-rule one is still answered
    const int calls = log.calls;
    BOOST_CHECK(Serve(c, c.Tip(), b, 1000 + kW, log));
    BOOST_CHECK_EQUAL(log.calls, calls + 1);
    BOOST_CHECK_EQUAL(log.lastSize, 0u);
}

// A-18: the first request on a fresh brake at base 0 counts.
BOOST_AUTO_TEST_CASE(brake_first_request_genesis)
{
    GetHeadersBrake b;
    BOOST_CHECK(b.Admit(0, kTip, 1000));
    BOOST_CHECK_EQUAL(b.max_top_served, kMax);
    BOOST_CHECK(b.Admit(0, kTip, 1000));
    BOOST_CHECK(!b.Admit(0, kTip, 1000));
}


// ---------------------------------------------------------------------------------------------
// HDRREPLY amendment R (D-DIL-2026-11-18-3): a requester that steps back below the high-water mark
// and then re-walks upward without overlap is served and not counted, for at most P passes per L.
// OracleBrake is a frozen copy of Admit as it stood before the amendment (integration head
// e7769880); it is the reference the superset rows (S-01..S-03, X-02) compare against. The text
// between the two markers is a manual copy: it was checked byte-equal to Admit in node.h at e7769880 and at the
// base of this branch (64d56ce0) by diff, once, at review time. No script, guard or CI step in the tree compares
// it, so a later edit to it is not flagged by anything; whoever changes it must say why.
// ---------------------------------------------------------------------------------------------
namespace {

struct OracleBrake {
    static constexpr int kServesPerWindow = 2;
    static constexpr int64_t kWindowSecs = 120;
    static constexpr int kBatch = int(Consensus::MAX_HEADERS_RESULTS);

    int max_top_served = -1;
    int serves = 0;
    int64_t window_start = -1;
    bool refusal_logged = false;

    // BRAKE-ORACLE-BEGIN
    bool Admit(int base, int tip, int64_t now)
    {
        // A reply shorter than a full batch (following the tip) is admitted and not counted.
        if (tip - base < kBatch) return true;
        // Top height of the window this request draws.
        const int top = base + kBatch;
        if (window_start < 0 || now < window_start || now - window_start >= kWindowSecs) {
            window_start = now;
            serves = 0;
            refusal_logged = false;
        }
        if (top > max_top_served) {
            max_top_served = top;
            serves = 1;
            return true;
        }
        if (serves < kServesPerWindow) {
            ++serves;
            return true;
        }
        return false;
    }
    // BRAKE-ORACLE-END
};

const int kTipR = 100000;
const int kK = GetHeadersBrake::kServesPerWindow;
const int64_t kWR = GetHeadersBrake::kWindowSecs;
const int kP = GetHeadersBrake::kPassesPerWindow;
const int64_t kLR = GetHeadersBrake::kPassWindowSecs;

// The first walk: bases 0, kMax, ... lastBase, every one above the high-water mark. Returns a time
// after the short window of the walk has turned.
int64_t DoWalk(GetHeadersBrake& b, int tip, int lastBase, int64_t t)
{
    for (int base = 0; base <= lastBase; base += kMax) BOOST_REQUIRE(b.Admit(base, tip, t));
    return t + kWR + 10;
}

// Time and stall timeouts to refill N headers over one connection that already served those heights.
// The requester's stall timer is 120 s + 1 ms per missing header (CIbdCoordinator::HEADERS_SYNC_TIMEOUT_BASE_SECS,
// private there, so repeated here). Each reply triggers the next request; a refused request gets no reply and
// the requester resends from its best header after the stall timeout. Batch processing time is taken as zero.
// windowFull: the serving window already holds K counted serves (two recovery sends just before).
struct RefillRes { int64_t secs; int stalls; };
RefillRes RefillOverOneConnection(int N, bool windowFull)
{
    const int tip = N + 100000;       // the server is far above: every window is a full batch
    GetHeadersBrake b;
    const int64_t t = 5000;
    for (int base = 0; base < N; base += kMax) BOOST_REQUIRE(b.Admit(base, tip, t));
    int64_t now = t + 1000;           // after the first walk: its window has turned
    if (windowFull) {
        BOOST_REQUIRE(b.Admit(0, tip, now));
        BOOST_REQUIRE(b.Admit(0, tip, now));
    }
    const int64_t start = now;
    int have = 0, stalls = 0;
    while (have < N) {
        while (have < N && b.Admit(have, tip, now)) have += kMax;
        if (have >= N) break;
        now += 120 + (N - have + 999) / 1000;
        ++stalls;
    }
    return RefillRes{now - start, stalls};
}

}  // namespace

// F-01 (M-1). A connection first serves a walk that advances one batch per request. The requester
// then wipes its headers and refills over the SAME connection: each request advances by one batch
// from the top of the previous one. All of them are served, and the first request above the
// high-water mark is ordinary progress.
BOOST_AUTO_TEST_CASE(refill_below_high_water_is_served)
{
    GetHeadersBrake b;
    int64_t t = DoWalk(b, kTipR, 20000, 1000);
    BOOST_CHECK_EQUAL(b.max_top_served, 20000 + kMax);
    int admitted = 0;
    for (int base = 0; base <= 20000; base += kMax) {
        t += 1;
        const bool ok = b.Admit(base, kTipR, t);
        BOOST_CHECK_MESSAGE(ok, "refill request at base " << base << " is served");
        if (ok) ++admitted;
    }
    BOOST_CHECK_EQUAL(admitted, 11);
    t += 1;
    BOOST_CHECK(b.Admit(22000, kTipR, t));
    BOOST_CHECK_EQUAL(b.max_top_served, 24000);
}

// F-02. Time to refill N headers over one connection that already served them: no stall timeout when the
// opening request is admitted, exactly one when the serving window already holds K counted serves.
BOOST_AUTO_TEST_CASE(refill_time_from_one_braking_peer)
{
    for (int N : {20000, 160000}) {
        const RefillRes open = RefillOverOneConnection(N, false);
        const RefillRes full = RefillOverOneConnection(N, true);
        BOOST_TEST_MESSAGE("refill " << N << ": open window " << open.secs << " s, " << open.stalls
                           << " stalls; window full " << full.secs << " s, " << full.stalls << " stalls");
        BOOST_CHECK_EQUAL(open.stalls, 0);
        BOOST_CHECK_EQUAL(open.secs, 0);
        BOOST_CHECK_EQUAL(full.stalls, 1);
        BOOST_CHECK_EQUAL(full.secs, 120 + (N + 999) / 1000);
    }
}

// F-03. A continuation is not counted: step back to b (counted), b + kMax (a continuation), then b + kMax
// again is the second counted serve and a third time is refused.
BOOST_AUTO_TEST_CASE(pass_continuation_not_counted)
{
    GetHeadersBrake b;
    int64_t t = DoWalk(b, kTipR, 20000, 1000);
    BOOST_CHECK(b.Admit(4000, kTipR, t));
    BOOST_CHECK(b.Admit(4000 + kMax, kTipR, t));
    BOOST_CHECK_EQUAL(b.serves, 1);
    BOOST_CHECK(b.Admit(4000 + kMax, kTipR, t));
    BOOST_CHECK_EQUAL(b.serves, 2);
    BOOST_CHECK(!b.Admit(4000 + kMax, kTipR, t));
}

// F-04. A continuation needs no overlap: base equal to the top of the last window served in the pass is a
// continuation; one block lower is counted.
BOOST_AUTO_TEST_CASE(pass_boundary)
{
    {
        GetHeadersBrake b;
        int64_t t = DoWalk(b, kTipR, 20000, 1000);
        BOOST_CHECK(b.Admit(4000, kTipR, t));
        BOOST_CHECK(b.Admit(4000 + kMax, kTipR, t));
        BOOST_CHECK_EQUAL(b.serves, 1);            // not counted
    }
    {
        GetHeadersBrake b;
        int64_t t = DoWalk(b, kTipR, 20000, 1000);
        BOOST_CHECK(b.Admit(4000, kTipR, t));
        BOOST_CHECK(b.Admit(4000 + kMax - 1, kTipR, t));
        BOOST_CHECK_EQUAL(b.serves, 2);            // one block of overlap: counted
        BOOST_CHECK(!b.Admit(4000 + kMax - 1, kTipR, t));
    }
}

// F-05. The budget: nine passes [b, b + kMax], one per window. In passes 1-8 the continuation is not counted
// (a following repeat, tried on a copy so it does not open a pass itself, is admitted); in pass 9 it is
// counted (the following repeat is refused).
BOOST_AUTO_TEST_CASE(pass_budget_p)
{
    GetHeadersBrake b;
    int64_t t = DoWalk(b, kTipR, 20000, 1000);
    for (int pass = 1; pass <= kP + 1; ++pass, t += kWR) {
        BOOST_CHECK(b.Admit(4000, kTipR, t));
        BOOST_CHECK(b.Admit(4000 + kMax, kTipR, t));
        GetHeadersBrake probe = b;
        const bool repeatAdmitted = probe.Admit(4000 + kMax, kTipR, t);
        BOOST_CHECK_MESSAGE(repeatAdmitted == (pass <= kP),
                            "pass " << pass << ": continuation " << (pass <= kP ? "uncounted" : "counted"));
    }
}

// R.1 setup: a walk to 20,000, then a pass opened by a counted request at 4,000 and one continuation at 6,000, so
// the pass top is 8,000 (one counted serve in the window, one pass spent).
static int64_t OpenPassAndContinue(GetHeadersBrake& b)
{
    int64_t t = DoWalk(b, kTipR, 20000, 1000);
    BOOST_REQUIRE(b.Admit(4000, kTipR, t));
    BOOST_REQUIRE(b.Admit(4000 + kMax, kTipR, t));
    BOOST_REQUIRE_EQUAL(b.pass_top, 4000 + 2 * kMax);
    BOOST_REQUIRE_EQUAL(b.passes, 1);
    BOOST_REQUIRE_EQUAL(b.serves, 1);
    return t;
}

// F-09 (R.1). A re-ask of the window just served is counted but is not a new re-walk: at pass_top - kBatch (the same
// window) and at pass_top - kBatch - 1 (one header below its top) the request is admitted, counted, and leaves
// pass_top and passes unchanged; the next request at pass_top is then admitted uncounted.
BOOST_AUTO_TEST_CASE(reask_of_served_window_is_not_a_new_pass)
{
    for (int below : {0, 1}) {
        GetHeadersBrake b;
        const int64_t t = OpenPassAndContinue(b);
        const int top = b.pass_top;
        BOOST_CHECK(b.Admit(top - kMax - below, kTipR, t));
        BOOST_CHECK_MESSAGE(b.serves == 2, "re-ask " << below << " below the window is counted");
        BOOST_CHECK_MESSAGE(b.passes == 1, "re-ask " << below << " below the window spends no pass");
        BOOST_CHECK_EQUAL(b.pass_top, top);
        BOOST_CHECK(b.Admit(top, kTipR, t));
        BOOST_CHECK_MESSAGE(b.serves == 2, "the request at the pass top is uncounted");
        BOOST_CHECK_EQUAL(b.passes, 1);
    }
}

// F-10 (R.1). Eight in-flight re-asks, one per short window, spend no pass: a genuine step back after them opens the
// second pass and its continuation is not counted.
BOOST_AUTO_TEST_CASE(in_flight_reasks_do_not_spend_the_budget)
{
    GetHeadersBrake b;
    int64_t t = OpenPassAndContinue(b);
    for (int i = 0; i < kP; ++i) {
        t += kWR;
        BOOST_CHECK(b.Admit(b.pass_top - kMax, kTipR, t));
        BOOST_CHECK_MESSAGE(b.passes == 1, "re-ask " << i + 1 << " spends no pass");
    }
    t += kWR;
    BOOST_CHECK(b.Admit(2000, kTipR, t));                 // a genuine step back
    BOOST_CHECK_EQUAL(b.passes, 2);
    BOOST_CHECK_EQUAL(b.pass_top, 2000 + kMax);
    BOOST_CHECK(b.Admit(2000 + kMax, kTipR, t));          // its continuation
    BOOST_CHECK_MESSAGE(b.serves == 1, "the continuation is uncounted");
    BOOST_CHECK_EQUAL(b.passes, 2);
}

// F-11 (R.1, boundary). A counted request whose top is pass_top - 2 is below the window by more than one header and
// opens a pass.
BOOST_AUTO_TEST_CASE(request_two_below_the_pass_top_opens_a_pass)
{
    GetHeadersBrake b;
    const int64_t t = OpenPassAndContinue(b);
    const int top = b.pass_top;
    BOOST_CHECK(b.Admit(top - 2 - kMax, kTipR, t));
    BOOST_CHECK_EQUAL(b.serves, 2);
    BOOST_CHECK_EQUAL(b.passes, 2);
    BOOST_CHECK_EQUAL(b.pass_top, top - 2);
}

// F-12 (R.1c). With no re-walk open, a re-ask of the window at the high-water mark, or one header below it, is
// counted but opens nothing: no re-walk is spent. Eight such re-asks, one per short window, leave passes at 0; a
// genuine step back then opens the first re-walk and its continuation is not counted.
BOOST_AUTO_TEST_CASE(reask_at_high_water_mark_spends_no_pass)
{
    GetHeadersBrake b;
    int64_t t = DoWalk(b, kTipR, 20000, 1000);
    const int mark = b.max_top_served;
    BOOST_REQUIRE_EQUAL(mark, 20000 + kMax);
    BOOST_REQUIRE_EQUAL(b.pass_top, -1);
    for (int i = 0; i < kP; ++i, t += kWR) {
        BOOST_CHECK(b.Admit(mark - kMax - (i % 2), kTipR, t));   // top equal to the mark, then one header below it
        BOOST_CHECK_MESSAGE(b.passes == 0, "re-ask " << i + 1 << " at the mark spends no re-walk");
        BOOST_CHECK_MESSAGE(b.pass_top == -1, "re-ask " << i + 1 << " at the mark opens nothing");
        BOOST_CHECK_EQUAL(b.serves, 1);                          // counted
    }
    BOOST_CHECK(b.Admit(4000, kTipR, t));                        // a genuine step back
    BOOST_CHECK_EQUAL(b.passes, 1);
    BOOST_CHECK_EQUAL(b.pass_top, 4000 + kMax);
    BOOST_CHECK(b.Admit(4000 + kMax, kTipR, t));                 // its continuation
    BOOST_CHECK_MESSAGE(b.serves == 1, "the continuation is uncounted");
    BOOST_CHECK_EQUAL(b.passes, 1);
}

// F-06. The long window turns. With the budget spent, a continuation at pass_window_start + L - 1 is counted
// and in a pass opened at + L it is not; a clock step backwards also starts a new long window.
BOOST_AUTO_TEST_CASE(pass_window_turns)
{
    GetHeadersBrake b;
    const int64_t T0 = 1000;
    int64_t t = DoWalk(b, kTipR, 20000, T0);
    BOOST_CHECK_EQUAL(b.pass_window_start, T0);
    for (int pass = 1; pass <= kP + 1; ++pass, t += kWR) {
        BOOST_CHECK(b.Admit(4000, kTipR, t));
        BOOST_CHECK(b.Admit(4000 + kMax, kTipR, t));
    }
    BOOST_CHECK_EQUAL(b.passes, kP + 1);
    {
        GetHeadersBrake c = b;
        BOOST_CHECK(c.Admit(4000, kTipR, T0 + kLR - 1));
        BOOST_CHECK(c.Admit(4000 + kMax, kTipR, T0 + kLR - 1));
        BOOST_CHECK_EQUAL(c.serves, 2);            // counted: the budget is spent
        BOOST_CHECK(!c.Admit(4000 + kMax, kTipR, T0 + kLR - 1));
    }
    {
        GetHeadersBrake c = b;
        BOOST_CHECK(c.Admit(4000, kTipR, T0 + kLR));
        BOOST_CHECK_EQUAL(c.pass_window_start, T0 + kLR);
        BOOST_CHECK_EQUAL(c.passes, 1);            // the turn dropped the open re-walk, so the step back opened one
        BOOST_CHECK(c.Admit(4000 + kMax, kTipR, T0 + kLR));
        BOOST_CHECK_EQUAL(c.serves, 1);            // not counted: a new long window, a new budget
    }
    {
        GetHeadersBrake c = b;
        BOOST_CHECK(c.Admit(4000, kTipR, T0 - 1));  // the clock stepped back before the long window began
        BOOST_CHECK_EQUAL(c.pass_window_start, T0 - 1);
        BOOST_CHECK_EQUAL(c.passes, 1);            // as after a forward turn: one re-walk spent
        BOOST_CHECK(c.Admit(4000 + kMax, kTipR, T0 - 1));
        BOOST_CHECK_EQUAL(c.serves, 1);
    }
}

// F-07. Progress closes the pass: step back to 0 (a pass is open), then a request above the high-water mark,
// then base kMax: counted, not a continuation.
BOOST_AUTO_TEST_CASE(progress_closes_pass)
{
    GetHeadersBrake b;
    int64_t t = DoWalk(b, kTipR, 20000, 1000);
    BOOST_CHECK(b.Admit(0, kTipR, t));
    BOOST_CHECK(b.Admit(22000, kTipR, t));          // above the high-water mark
    BOOST_CHECK(b.Admit(kMax, kTipR, t));
    BOOST_CHECK_EQUAL(b.serves, 2);                 // counted
    BOOST_CHECK(!b.Admit(kMax, kTipR, t));
}

// F-08. A refusal changes nothing: after a refused request inside an open pass, the request at the pass
// top is still a continuation that is not counted.
BOOST_AUTO_TEST_CASE(refusal_leaves_pass)
{
    GetHeadersBrake b;
    int64_t t = DoWalk(b, kTipR, 20000, 1000);
    BOOST_CHECK(b.Admit(0, kTipR, t));              // counted, pass top kMax
    BOOST_CHECK(b.Admit(kMax, kTipR, t));           // continuation, pass top 2 * kMax
    BOOST_CHECK(b.Admit(0, kTipR, t));              // counted (second), pass top kMax
    BOOST_CHECK_EQUAL(b.serves, 2);
    BOOST_CHECK(!b.Admit(1000, kTipR, t));          // refused: base below the pass top, the window is spent
    BOOST_CHECK(b.Admit(kMax, kTipR, t));           // still a continuation
    BOOST_CHECK_EQUAL(b.serves, 2);
}

namespace {

// One random request sequence generator shared by S-01 and S-02. kinds: rising, repeat, overlap, step
// back, near the tip, and a continuation (three weights, so step 5 is reached often).
struct Gen {
    std::mt19937 rng;
    explicit Gen(uint32_t seed) : rng(seed) {}
    int Base(int kind, int lastBase, int lastTop, int maxTop, int tip)
    {
        int base = 0;
        switch (kind) {
        case 0: base = maxTop > 0 ? maxTop : 0; break;
        case 1: base = lastBase < 0 ? 0 : lastBase; break;
        case 2: base = (lastBase < 0 ? 0 : lastBase) + 1 + int(rng() % (kMax - 1)); break;
        case 3: base = int(rng() % (unsigned(std::max(lastBase, 1)) + 1u)); break;
        case 4: base = tip - int(rng() % kMax); break;
        default: base = lastTop < 0 ? 0 : lastTop; break;
        }
        return std::max(base, 0);
    }
};

}  // namespace

// S-01. Nothing admitted before the amendment is refused after it: 2,000 seeded random sequences (rising,
// repeated, overlapping, stepping-back and continuing bases; time steps 0-200 s, one of 7 h and one clock
// step back; near-tip requests; tips that grow). After every request: if the oracle admits, the brake admits;
// max_top_served and window_start are equal; serves is not larger than the oracle's.
namespace {

void RunSuperset(int sequences, long& continuations, long& requests)
{
    Gen g(20261118u);
    continuations = 0;
    requests = 0;
    for (int seq = 0; seq < sequences; ++seq) {
        GetHeadersBrake b;
        OracleBrake o;
        int tip = 60000 + int(g.rng() % 60000);
        int64_t now = 100000 + int64_t(g.rng() % 1000);
        const int steps = 400;
        const int bigJump = int(g.rng() % steps), back = int(g.rng() % steps);
        int lastBase = -1, lastTop = -1;
        for (int i = 0; i < steps; ++i) {
            if (i == bigJump) now += 7 * 3600;
            else if (i == back) now -= 1 + int64_t(g.rng() % 5000);
            else now += int64_t(g.rng() % 201);
            if (g.rng() % 40 == 0) tip += int(g.rng() % 4000);
            const int base = g.Base(int(g.rng() % 8), lastBase, lastTop, b.max_top_served, tip);
            const bool exempt = tip - base < kMax;
            const int top = base + kMax;
            const bool progress = top > b.max_top_served;
            const bool shortTurn = b.window_start < 0 || now < b.window_start || now - b.window_start >= kWR;
            const int servesBefore = shortTurn ? 0 : b.serves;
            const bool want = o.Admit(base, tip, now);
            const bool got = b.Admit(base, tip, now);
            ++requests;
            if (want) BOOST_REQUIRE_MESSAGE(got, "sequence " << seq << " step " << i << ": the oracle admits base " << base << ", the brake refuses");
            BOOST_REQUIRE_EQUAL(b.max_top_served, o.max_top_served);
            BOOST_REQUIRE_EQUAL(b.window_start, o.window_start);
            BOOST_REQUIRE_MESSAGE(b.serves <= o.serves, "sequence " << seq << " step " << i << ": serves " << b.serves << " > oracle " << o.serves);
            if (got && !exempt && !progress && b.serves == servesBefore) ++continuations;
            lastBase = base;
            lastTop = top;
        }
    }
}

}  // namespace

// Row kind: SAFETY, not a guard of the fix. It passes on a revert of the fix by construction (the base rule is a subset
// of the new one); it fails only on a rule that refuses a request the base rule admits.
BOOST_AUTO_TEST_CASE(brake_superset_of_v1_2)
{
    long continuations = 0, requests = 0;
    RunSuperset(2000, continuations, requests);
    BOOST_TEST_MESSAGE("S-01: " << requests << " requests, " << continuations << " served as uncounted continuations");
}

// S-01 generator coverage: the random sequences reach the new step (requests served as uncounted continuations).
BOOST_AUTO_TEST_CASE(brake_superset_generator_reaches_step_5)
{
    long continuations = 0, requests = 0;
    RunSuperset(200, continuations, requests);
    BOOST_CHECK_GT(continuations, 2000);
}

// S-02. Two statements, over the random sequences. (1) Free serves (admitted in an open re-walk without being counted)
// in one long window number at most P * (floor(max_top_served / kBatch) - 1); this holds for every ordering. (2) The
// serves that are neither progress nor exempt number at most K * (ceil(L / W) + 1) + P * ceil(max_top_served / kBatch)
// on these sequences; that is not a bound over every ordering (each progress serve re-arms one counted serve, so
// alternating a repeat with a one-header advance counts one per header), and the random sequences cannot reach it. The
// fixed sequence below carries the exact figure.
// Row kind: SMOKE, not a guard. No mutant of the rule is killed by it: it classifies a free serve with the code's own
// condition, and the worst cases seen (42 free serves, 124 counted) are far below the bounds (at least 8 x 29 and 1,258),
// so a loosened free arm would not reach them on these sequences. The bound is carried by pass_bound_fixed_sequence.
BOOST_AUTO_TEST_CASE(pass_bound)
{
    Gen g(7771118u);
    const long perWindow = long(kK) * ((kLR + kWR - 1) / kWR + 1);
    long worst = 0;
    long worstFree = 0;
    for (int seq = 0; seq < 2000; ++seq) {
        GetHeadersBrake b;
        int tip = 60000 + int(g.rng() % 60000);
        int64_t now = 100000 + int64_t(g.rng() % 1000);
        const int steps = 600;
        const int bigJump = int(g.rng() % steps), back = int(g.rng() % steps);
        int lastBase = -1, lastTop = -1;
        long count = 0;
        long freeCount = 0;
        for (int i = 0; i < steps; ++i) {
            if (i == bigJump) now += 7 * 3600;
            else if (i == back) now -= 1 + int64_t(g.rng() % 5000);
            else now += int64_t(g.rng() % 40);
            const int base = g.Base(int(g.rng() % 8), lastBase, lastTop, b.max_top_served, tip);
            const bool exempt = tip - base < kMax;
            const int top = base + kMax;
            const bool progress = top > b.max_top_served;
            const bool longTurn = b.pass_window_start < 0 || now < b.pass_window_start || now - b.pass_window_start >= kLR;
            if (!exempt && longTurn) { count = 0; freeCount = 0; }
            // A free serve: no turn, not progress, a re-walk is open, the request starts at or above its top, and the
            // budget is not spent (the continuation arm of Admit).
            const bool freeServe = !exempt && !progress && !longTurn && b.pass_top >= 0 && base >= b.pass_top && b.passes <= kP;
            const bool got = b.Admit(base, tip, now);
            if (got && !exempt && !progress) {
                ++count;
                const long bound = perWindow + long(kP) * ((long(b.max_top_served) + kMax - 1) / kMax);
                worst = std::max(worst, count);
                BOOST_REQUIRE_MESSAGE(count <= bound, "sequence " << seq << " step " << i << ": " << count << " > " << bound);
            }
            if (got && freeServe) {
                ++freeCount;
                const long freeBound = long(kP) * std::max(0L, long(b.max_top_served) / kMax - 1);
                worstFree = std::max(worstFree, freeCount);
                BOOST_REQUIRE_MESSAGE(freeCount <= freeBound, "sequence " << seq << " step " << i << ": " << freeCount << " free serves > " << freeBound);
            }
            lastBase = base;
            lastTop = top;
        }
    }
    BOOST_TEST_MESSAGE("S-02: most serves in one long window: " << worst << "; most free serves: " << worstFree);
}

// S-02 (fixed sequence). A deterministic request sequence that uses the whole pass budget, asserted for equality.
// Tip 230,000; a first walk (base 0, 2,000, ... 222,000, all progress) sets the mark to 224,000; then the long window
// has turned. Cycles start every 200 s (a fresh short window each), 1 request per second inside a cycle:
//   R0   base 0                          counted (serves 1), opens a pass (pass_top 2,000)
//   W1   bases 2,000 .. 100,000 (50)     each starts at the pass top: uncounted continuations (pass_top 102,000)
//   A    base 99,998                     top 101,998, two below the pass top: counted (serves 2), opens a pass (pass_top
//                                        101,998; under both the rule before and the rule with R.1 it is a new re-walk)
//   B    base 101,997                    below the pass top, short window spent: refused (a loosened test on the
//                                        request's top would serve it as a continuation)
//   W2   bases 101,998 + 2,000 k, k = 0..60 (61)   each starts at the pass top: uncounted continuations (last top 223,998)
// Admitted in a full cycle: 1 + 50 + 1 + 61 = 113. A full cycle uses 2 passes, so cycles 1-4 are full (P = 8, and a
// continuation is still free when passes == 8). From cycle 5 the budget is spent: R0 is counted (passes saturates at 9),
// base 2,000 is counted (serves 2), every later request in the cycle is refused: 2 admitted per cycle.
// Cycles start at s + 200 c while c * 200 < L = 21,600: c = 0..107, 108 cycles (the last ends at 21,513 s).
// Admitted, not progress, not exempt: 4 * 113 + 104 * 2 = 452 + 208 = 660. The bound is 362 + 8 * 112 = 1,258.
BOOST_AUTO_TEST_CASE(pass_bound_fixed_sequence)
{
    const int tip = 230000;
    GetHeadersBrake b;
    const int64_t T0 = 1000;
    for (int base = 0; base <= 222000; base += kMax) BOOST_REQUIRE(b.Admit(base, tip, T0));
    BOOST_REQUIRE_EQUAL(b.max_top_served, 224000);
    const int64_t s = T0 + kLR;
    long count = 0;
    auto req = [&](int base, int64_t t) {
        const bool exempt = tip - base < kMax;
        const bool progress = base + kMax > b.max_top_served;
        const bool got = b.Admit(base, tip, t);
        if (got && !exempt && !progress) ++count;
        return got;
    };
    for (int c = 0; c < 108; ++c) {
        int64_t t = s + 200 * int64_t(c);
        req(0, t++);
        for (int base = 2000; base <= 100000; base += kMax) req(base, t++);
        req(99998, t++);
        req(101997, t++);
        for (int k = 0; k < 61; ++k) req(101998 + kMax * k, t++);
    }
    BOOST_TEST_MESSAGE("S-02 fixed: admitted counted-or-continued requests in one long window: " << count);
    BOOST_CHECK_EQUAL(count, 660);
    BOOST_CHECK_LE(count, long(kK) * ((kLR + kWR - 1) / kWR + 1) + long(kP) * ((long(b.max_top_served) + kMax - 1) / kMax));
}

// S-03. The short loop stays bounded. After a walk to 60,000, bases b, b + 2,000, b + 4,000 repeated at one
// request per second for 6 h, the long window starting with the first loop request.
// Derivation: each 120 s window opens at the first request of a cycle (120 is a multiple of 3), at base b. In
// each of the first four windows, b is counted and opens a pass, b + 2,000 and b + 4,000 continue it, the next
// b is counted and opens the second pass, its two continuations follow, then the window is spent: 6 serves, and
// 8 passes are used. From the fifth window the budget is spent: b is counted, b + 2,000 is counted (not a
// continuation), b + 4,000 is refused: 2 serves. 180 windows: 4 x 6 + 176 x 2 = 376. The oracle gives 180 x 2 = 360.
BOOST_AUTO_TEST_CASE(brake_short_loop_stays_bounded)
{
    const int tip = 100000;
    const int b0 = 10000;
    GetHeadersBrake nb;
    OracleBrake ob;
    const int64_t T0 = 1000;
    for (int base = 0; base < 60000; base += kMax) {
        BOOST_REQUIRE(nb.Admit(base, tip, T0));
        BOOST_REQUIRE(ob.Admit(base, tip, T0));
    }
    const int64_t start = T0 + kLR;      // the long window has turned
    long served = 0, oracleServed = 0;
    for (int64_t i = 0; i < kLR; ++i) {
        const int base = b0 + int(i % 3) * kMax;
        if (nb.Admit(base, tip, start + i)) ++served;
        if (ob.Admit(base, tip, start + i)) ++oracleServed;
    }
    BOOST_TEST_MESSAGE("S-03: new rule " << served << ", oracle " << oracleServed);
    BOOST_CHECK_EQUAL(served, 376);
    BOOST_CHECK_EQUAL(oracleServed, 360);
}

// X-02. The recorded v4.5.1 loop: common blocks 53,869 / 55,869 / 57,869, tip 224,000, one request per second for 24 h
// after a first walk to the tip. (A) The loop as recorded: serves per long window within S-02's bound. (B) If each
// pass runs to the tip (85 full batches, the last request inside the tip exemption), a pass opened every 120 s: at most
// 8 x 84 uncounted serves per long window.
// Row kind: REPLAY, not a guard. Part (A) serves 376 against a bound of 1,258, so it fails only if the brake is gone
// altogether. Part (B) is the part that can fail on a mutant: it crosses its bound on a long-window turn that keeps the
// open re-walk (748 against 672; 665 on the real rule).
BOOST_AUTO_TEST_CASE(v451_loop_replay)
{
    const int tip = 224000;
    const long bound = long(kK) * ((kLR + kWR - 1) / kWR + 1) + long(kP) * ((long(tip) + kMax - 1) / kMax);
    {
        GetHeadersBrake b;
        const int64_t T0 = 1000;
        for (int base = 0; base + kMax <= tip; base += kMax) BOOST_REQUIRE(b.Admit(base, tip, T0));
        const int bases[3] = {53869, 55869, 57869};
        long inWindow = 0;
        int64_t ownStart = -1;      // the long window, by the first request after it turned
        for (int64_t i = 0; i < 24 * 3600; ++i) {
            const int64_t now = T0 + kLR + i;
            const bool ok = b.Admit(bases[i % 3], tip, now);
            if (ownStart < 0 || now - ownStart >= kLR) { inWindow = 0; ownStart = now; }
            if (ok) ++inWindow;
            BOOST_REQUIRE_LE(inWindow, bound);
        }
    }
    {
        GetHeadersBrake b;
        const int64_t T0 = 1000;
        for (int base = 0; base + kMax <= tip; base += kMax) BOOST_REQUIRE(b.Admit(base, tip, T0));
        long uncounted = 0, full = 0;
        int64_t ownStart = -1;
        int64_t now = T0 + kLR;
        for (int pass = 0; now < T0 + kLR + 24 * 3600; ++pass) {
            const int b0 = 53869 + (pass % 3) * 2000;
            for (int base = b0; ; base += kMax, ++now) {
                const int before = b.serves;
                const bool turned = b.window_start < 0 || now < b.window_start || now - b.window_start >= kWR;
                const bool exempt = tip - base < kMax;
                const bool progress = base + kMax > b.max_top_served;
                const bool ok = b.Admit(base, tip, now);
                if (!exempt && (ownStart < 0 || now - ownStart >= kLR)) { uncounted = 0; ownStart = now; }
                if (exempt) break;
                ++full;
                if (ok && !progress && b.serves == (turned ? 0 : before)) ++uncounted;
            }
            BOOST_REQUIRE_LE(uncounted, long(kP) * 84);
            now += kWR;      // the next pass opens one window later
        }
        BOOST_TEST_MESSAGE("X-02 (B): " << full << " full-length requests offered over 24 h");
    }
}

// ---------------------------------------------------------------------------------------------
// HDR-REFILL (v4.6.0 interaction review, finding M-1): the two-peer models below were written
// against the brake as it was before amendment R. They are re-derived to the amended rule.
// ---------------------------------------------------------------------------------------------

// ---------------------------------------------------------------------------------------------
// HDR-REFILL round 2 (questions Q1-Q3). A discrete-time MODEL of a node refilling wiped headers over
// two upstream connections. The serving side is the REAL GetHeadersBrake (one instance per
// connection, node.h:535). The requesting side is a model of these rules, each cited:
//  - a batch's continuation request goes to the peer that SENT the batch, after the batch is
//    processed (headers_manager.cpp:4493, :4155), not to the headers sync peer;
//  - the sync-peer stall timer is 120 s + 1 ms per missing header, extended by any progress, and on
//    expiry the same (tallest, first) peer is re-asked from the best header, L-3
//    (ibd_coordinator.cpp:3491-3494, 3572, 3735-3763, 3480);
//  - INV-triggered request: each new network block announced by a peer asks that peer, through the
//    per-peer limiter (dilithion-node.cpp:5046, headers_manager.cpp:1555-1561);
//  - P5 stale-tip request: after 3 x blockTime with no tip change, one request per 45 s, rotating
//    through the peers, through the limiter (ibd_coordinator.cpp:553-596, STALE_TIP_REQUEST_INTERVAL_SECS
//    = 45 at ibd_coordinator.h:465);
//  - the per-peer limiter refuses a gated request while an earlier one to that peer is at most
//    120 s old and unanswered (headers_manager.cpp:1438-1456; HEADERS_RESPONSE_TIME_SECS = 120);
//  - a request the serving brake refuses gets no reply (nothing is sent).
// Batch processing time is a parameter: 0 gives the brake-only bound; 74 s per 2,000 headers is
// the figure in the comment at ibd_coordinator.h:410. Network delay is zero. THIS IS A MODEL, not a
// wired run; with only the sync peer it agrees with RefillOverOneConnection above (before
// amendment R it reproduced the first lane's 520 s and 7800 s).
// ---------------------------------------------------------------------------------------------
namespace refill_model {

struct Params {
    int N = 20000;
    int procSecs = 0;          // seconds to process one 2,000-header batch
    bool braked[2] = {true, true};   // peer 0 = the headers sync peer (A), peer 1 = the other connection (B)
    bool useInv = false;
    bool useP5 = false;
    int blockTime = 240;       // mainnet params.blockTime (chainparams.cpp:59)
    int invPhase = 100;        // seconds after the wipe of the first announcement
    int tipIdleAtWipe = 0;     // seconds the chain tip had already been unchanged at the wipe
    int stallBase = 120;
};

struct Result {
    int64_t secs = -1;         // time until N headers are held; -1 = not reached within the limit
    int stalls = 0;
    int batches[2] = {0, 0};
    int passes[2] = {0, 0};    // re-walks the brake of each connection spent (R.1: a re-ask of the window in flight spends none)
};

inline Result Run(const Params& P)
{
    const int tip = P.N + 100000;           // the serving nodes are far above: every request is a full batch
    const int64_t T0 = 100000;
    GetHeadersBrake br[2];
    for (int i = 0; i < 2; ++i)
        if (P.braked[i])
            for (int base = 0; base < P.N; base += kMax) br[i].Admit(base, tip, T0 - 1000);   // served these heights before
    Result R;
    int have = 0;
    int64_t outstanding[2] = {-1, -1};
    std::multimap<int64_t, std::pair<int, int>> done;     // time -> (peer, base)
    auto stallAt = [&](int64_t t) { return t + P.stallBase + (std::max(P.N - have, 0) + 999) / 1000; };
    int64_t syncTimeout = stallAt(T0);
    int64_t lastStale = -1000000;
    int staleCursor = -1;
    const int64_t tipChange = T0 - P.tipIdleAtWipe;
    // A request is pushed to `peer`; `gated` = through the per-peer limiter. Returns whether it was pushed.
    auto push = [&](int peer, int64_t t, bool gated) {
        if (gated && outstanding[peer] >= 0 && t - outstanding[peer] <= 120) return false;
        outstanding[peer] = t;
        if (br[peer].Admit(have, tip, t)) {         // admitted: the reply arrives and clears the entry
            outstanding[peer] = -1;
            ++R.batches[peer];
            done.emplace(t + P.procSecs, std::make_pair(peer, have));
        }
        return true;
    };
    // Processes every batch whose processing has finished by `t`; each finished batch's continuation is pushed
    // to its sender at once (zero delay), which can finish another batch at the same instant.
    auto drain = [&](int64_t t) {
        while (!done.empty() && done.begin()->first <= t) {
            const std::pair<int, int> ev = done.begin()->second;
            done.erase(done.begin());
            const int newHave = ev.second + kMax;
            if (newHave > have && ev.second <= have) {
                have = newHave;
                syncTimeout = stallAt(t);            // progress extends the stall timer
            }
            if (have >= P.N) { R.secs = t - T0; R.passes[0] = br[0].passes; R.passes[1] = br[1].passes; return true; }
            push(ev.first, t, false);                // the continuation goes to the sender
        }
        return false;
    };
    const int64_t limit = T0 + 3000000;
    for (int64_t t = T0; t < limit; ++t) {
        if (t == T0) push(0, t, false);              // the initial request to the sync peer
        if (drain(t)) return R;
        if (P.useInv && t - T0 >= P.invPhase && (t - T0 - P.invPhase) % P.blockTime == 0) {
            push(0, t, true);
            push(1, t, true);
            if (drain(t)) return R;
        }
        if (P.useP5 && t - tipChange >= 3LL * P.blockTime && t - lastStale >= 45) {
            for (int k = 0; k < 2; ++k) {
                const int id = (staleCursor + 1 + k) % 2;
                staleCursor = id;                    // the last peer TRIED, sent or refused
                if (push(id, t, true)) { lastStale = t; break; }
            }
            if (drain(t)) return R;
        }
        if (t >= syncTimeout) {                      // stall: the same peer is re-selected (L-3) and re-asked
            ++R.stalls;
            syncTimeout = stallAt(t);
            push(0, t, false);
            if (drain(t)) return R;
        }
    }
    R.passes[0] = br[0].passes;
    R.passes[1] = br[1].passes;
    return R;
}

inline std::string Fmt(const Result& r)
{
    return std::to_string(r.secs) + " s (" + std::to_string(r.secs / 60.0).substr(0, 6) + " min), stalls " +
           std::to_string(r.stalls) + ", batches A/B " + std::to_string(r.batches[0]) + "/" + std::to_string(r.batches[1]) +
           ", passes A/B " + std::to_string(r.passes[0]) + "/" + std::to_string(r.passes[1]);
}

}  // namespace refill_model

// MODEL CHECK: with only the braking sync peer (no other connection, no INV, no P5) the model agrees with the
// single-connection refill function above. Before amendment R it gave 520 s (20,000 headers) and 7800 s
// (160,000); now the refill is never refused and takes no waiting at all.
BOOST_AUTO_TEST_CASE(refill_model_matches_first_lane)
{
    refill_model::Params p;
    p.braked[1] = false;
    p.N = 20000;
    const refill_model::Result a = refill_model::Run(p);
    p.N = 160000;
    const refill_model::Result b = refill_model::Run(p);
    BOOST_TEST_MESSAGE("A only: 20k " << refill_model::Fmt(a) << "; 160k " << refill_model::Fmt(b));
    BOOST_CHECK_EQUAL(a.secs, RefillOverOneConnection(20000, false).secs);
    BOOST_CHECK_EQUAL(b.secs, RefillOverOneConnection(160000, false).secs);
    BOOST_CHECK_EQUAL(a.secs, 0);
    BOOST_CHECK_EQUAL(b.secs, 0);
    BOOST_CHECK_EQUAL(a.stalls, 0);
    BOOST_CHECK_EQUAL(b.stalls, 0);
}

// Q1. A braked (served these heights before), B fresh. The sync peer is A and stays A (L-3).
// With no poke at B the refill is the one-connection figure: the walk is a re-walk of A's served heights, every
// request continues the last, so nothing is refused and no stall timeout is reached; the time is the processing
// time of the batches (80 batches of `proc` seconds at N = 160,000). The "INV" and "P5" variants are MODEL figures: the
// model has a second pipeline that asks again at the base already in flight, as a periodic announcement or a
// stale-tip request would. A v4.6.0 or v4.5.2 requester negotiates compact blocks and is not sent block INVs, and the
// model's stale-tip variant never sees a block connect, so these variants stand for "some second request at the base
// in flight", not for a path measured on a requester.
BOOST_AUTO_TEST_CASE(refill_two_peers_one_fresh)
{
    using namespace refill_model;
    for (int proc : {0, 30, 74}) {
        for (int N : {20000, 160000}) {
            Params p;
            p.N = N;
            p.procSecs = proc;
            p.braked[0] = true;
            p.braked[1] = false;
            const Result none = Run(p);                       // no INV, no P5: only the sync peer is asked
            p.useInv = true;
            p.invPhase = 0;
            const Result invBest = Run(p);
            p.invPhase = p.blockTime - 1;
            const Result invWorst = Run(p);
            p.useInv = false;
            p.useP5 = true;
            const Result p5 = Run(p);
            BOOST_TEST_MESSAGE("Q1 proc=" << proc << " N=" << N << ": sync peer only " << Fmt(none) << " | INV phase 0 " << Fmt(invBest)
                               << " | INV phase 239 " << Fmt(invWorst) << " | P5 only " << Fmt(p5));
            BOOST_CHECK_EQUAL(none.batches[1], 0);            // the sync peer alone never reaches B
            BOOST_CHECK_EQUAL(none.stalls, 0);
            BOOST_CHECK_EQUAL(none.secs, int64_t(N / kMax) * proc);
            // R.1, model figures: the second pipeline asks again at the base already in flight. That re-ask is counted
            // but spends no pass, so each variant takes the no-re-ask time with 0 stalls and the sync peer spends
            // one pass.
            BOOST_CHECK_EQUAL(none.passes[0], 1);
            for (const Result* r : {&invBest, &invWorst, &p5}) {
                BOOST_CHECK_EQUAL(r->secs, none.secs);
                BOOST_CHECK_EQUAL(r->stalls, 0);
                BOOST_CHECK_EQUAL(r->passes[0], 1);
                // The fresh connection B runs its own pipeline in the model; its re-asks all fall at its high-water
                // mark, so it opens no re-walk and spends none (R.1c).
                BOOST_CHECK_EQUAL(r->passes[1], 0);
            }
        }
    }
}

// Q2. Both connections served these heights before (a long-running node with stable peers).
// Each connection serves a re-walk as one pass: the walk is never refused with no second pipeline. The "INV" and "P5"
// variants are model figures of a second request at the base in flight (see Q1), not measured requester paths.
BOOST_AUTO_TEST_CASE(refill_two_peers_both_braked)
{
    using namespace refill_model;
    for (int proc : {0, 30, 74}) {
        for (int N : {20000, 160000}) {
            Params p;
            p.N = N;
            p.procSecs = proc;
            const Result none = Run(p);
            p.useInv = true;
            const Result inv = Run(p);
            p.useInv = false;
            p.useP5 = true;
            const Result p5 = Run(p);
            p.useInv = true;
            const Result both = Run(p);
            BOOST_TEST_MESSAGE("Q2 proc=" << proc << " N=" << N << ": sync peer only " << Fmt(none) << " | INV " << Fmt(inv)
                               << " | P5 only " << Fmt(p5) << " | INV+P5 " << Fmt(both));
            BOOST_CHECK_EQUAL(none.stalls, 0);
            BOOST_CHECK_EQUAL(none.secs, int64_t(N / kMax) * proc);
            // R.1, model figures (see Q1): each variant takes the no-re-ask time with 0 stalls, and each connection
            // spends at most one pass (the sync peer exactly one).
            BOOST_CHECK_EQUAL(none.passes[0], 1);
            for (const Result* r : {&inv, &p5, &both}) {
                BOOST_CHECK_EQUAL(r->secs, none.secs);
                BOOST_CHECK_EQUAL(r->stalls, 0);
                BOOST_CHECK_EQUAL(r->passes[0], 1);
                BOOST_CHECK_LE(r->passes[1], 1);
            }
        }
    }
}

// Q3. After a restart of the refilling node every connection is new, so each serving CNode has a fresh
// brake (m_getheaders_brake is a CNode member, node.h:535, built with the connection). The walk from
// genesis then advances one batch per request and every request is above the high-water mark: nothing is
// refused, whatever the old connection had served. The amendment does not change this.
// Row kind: DOCUMENTATION, not a guard. Every request on a fresh brake is progress, so no line of the re-walk rule is
// reached; it records that a restart gives the requester unbraked brakes.
BOOST_AUTO_TEST_CASE(refill_after_restart_fresh_brakes_unbraked)
{
    const int N = 160000;
    GetHeadersBrake old;                              // the connection before the restart
    for (int base = 0; base < N; base += kMax) BOOST_REQUIRE(old.Admit(base, N + 100000, 1000));
    GetHeadersBrake fresh;                            // the connection after the restart
    int refused = 0;
    for (int base = 0, t = 5000; base < N; base += kMax, ++t)
        if (!fresh.Admit(base, N + 100000, t)) ++refused;
    BOOST_CHECK_EQUAL(refused, 0);
    refill_model::Params p;
    p.N = N;
    p.braked[0] = false;
    p.braked[1] = false;
    p.procSecs = 0;
    BOOST_CHECK_EQUAL(refill_model::Run(p).secs, 0);          // no waiting at all from the brake
    p.procSecs = 74;
    const refill_model::Result r = refill_model::Run(p);
    BOOST_TEST_MESSAGE("Q3 fresh brakes, proc 74 s: " << refill_model::Fmt(r));
    BOOST_CHECK_EQUAL(r.stalls, 0);
}

BOOST_AUTO_TEST_SUITE_END()
