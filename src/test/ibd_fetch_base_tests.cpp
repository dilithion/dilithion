// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// The block fetch starts at the last common ancestor of the active tip and the best header chain.
//
// INVARIANT UNDER TEST. When the active tip is a losing sibling at height h, CIbdCoordinator::FetchBlocks
// requests the best chain's block at h (and every height above) from the block-sync peer, never only the
// heights above the tip. The base is the tip when the tip is on the best header chain. The stale tracker
// state over (base, tip] is cleared once per change of the base (F6) and never above the tip.
//
// RIG (self-contained, no shared fixture): a local chainstate with an index chain 0..h (each entry with its
// parent link, work and BLOCK_VALID_CHAIN) and the tip set through SetTip; a real headers manager (the common
// chain through BulkLoadHeaders, the winning branch through ProcessHeaders); a real CConnman with each peer's
// socketless node registered through NethAddNode, so that PushMessage succeeds and FetchBlocks keeps its
// tracker rows; a real CNetMessageProcessor, peer manager, block fetcher and block tracker. The friend
// IbdFetchBaseTestAccess drives FetchBlocks directly and reads the coordinator's private state. Requests are
// read from the tracker (heights and hashes) and from the bytes queued on the peer's node; the marker line is
// read from the captured stdout.
//
// ONE FILE, TWO TREES. Members that only exist after the change (m_last_fetch_base, FetchBaseHeight, the
// tracker's DropStale spies) are reached through detection traits that answer -1 on the tree before the
// change, so the rows that must fail there fail on a named check, never by compile error.

#include <boost/test/unit_test.hpp>

#include <consensus/chain.h>
#include <consensus/chain_work.h>
#include <consensus/params.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/connman.h>
#include <net/headers_manager.h>
#include <net/net.h>
#include <net/node.h>
#include <net/orphan_manager.h>
#include <net/peers.h>
#include <net/protocol.h>
#include <node/block_index.h>
#include <node/block_validation_queue.h>
#include <node/fork_manager.h>
#include <node/ibd_coordinator.h>
#include <primitives/block.h>
#include <test/scoped_chain_params.h>
#include <test/slot_clock_violation_fixture.h>
#include <util/logging.h>
#include <uint256.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

// Defined in fdset_guard_tests.cpp (owner of the friend access to CConnman), global namespace.
CNode* NethAddNode(CConnman& c, int id);

struct IbdFetchBaseTestAccess {
    static bool FetchBlocks(CIbdCoordinator& c) { return c.FetchBlocks(); }
    static void Retry(CIbdCoordinator& c) { c.RetryTimeoutsAndStalls(); }
    static int BlocksPeer(const CIbdCoordinator& c) { return c.m_blocks_sync_peer; }
    static int TimedOutPeer(const CIbdCoordinator& c) { return c.m_timed_out_peer; }
    static void SetHeadersPeer(CIbdCoordinator& c, int id) { c.m_headers_sync_peer = id; }
    static void SetCreationTime(CIbdCoordinator& c, std::chrono::steady_clock::time_point t) { c.m_creation_time = t; }

    // Members that exist only after the change: -1 on a tree without them.
    template <class C>
    static auto LastBaseImpl(const C& c, int) -> decltype(static_cast<int>(c.m_last_fetch_base)) { return c.m_last_fetch_base; }
    template <class C>
    static int LastBaseImpl(const C&, long) { return -1; }
    static int LastFetchBase(const CIbdCoordinator& c) { return LastBaseImpl(c, 0); }
    template <class C>
    static auto SetLastBaseImpl(C& c, int v, int) -> decltype(c.m_last_fetch_base = v, void()) { c.m_last_fetch_base = v; }
    template <class C>
    static void SetLastBaseImpl(C&, int, long) {}
    static void SetLastFetchBase(CIbdCoordinator& c, int v) { SetLastBaseImpl(c, v, 0); }
    // Primes the whole clear key (base, chain height, keep vector) so the next call with those values skips the
    // clear; on a tree whose key is the base alone only the base is set.
    template <class C>
    static auto PrimeKeyImpl(C& c, int base, int chain, const std::vector<uint256>& keep, int)
        -> decltype(c.m_last_fetch_keep = keep, c.m_last_fetch_chain_height = chain, c.m_last_fetch_base = base, void()) {
        c.m_last_fetch_base = base;
        c.m_last_fetch_chain_height = chain;
        c.m_last_fetch_keep = keep;
    }
    template <class C>
    static void PrimeKeyImpl(C& c, int base, int, const std::vector<uint256>&, long) { SetLastBaseImpl(c, base, 0); }
    static void PrimeClearKey(CIbdCoordinator& c, int base, int chain, const std::vector<uint256>& keep) { PrimeKeyImpl(c, base, chain, keep, 0); }

    template <class C>
    static auto BaseImpl(C& c, int ch, int hh, int) -> decltype(c.FetchBaseHeight(ch, hh)) { return c.FetchBaseHeight(ch, hh); }
    template <class C>
    static int BaseImpl(C&, int ch, int, long) { return ch; }
    static int FetchBaseHeight(CIbdCoordinator& c, int ch, int hh) { return BaseImpl(c, ch, hh, 0); }
};

namespace {

template <class T>
auto SpyCallsImpl(const T& t, int) -> decltype(static_cast<int>(t.DropStaleCallsForTest())) { return t.DropStaleCallsForTest(); }
template <class T>
int SpyCallsImpl(const T&, long) { return -1; }
int SpyCalls(const CBlockTracker& t) { return SpyCallsImpl(t, 0); }

template <class T>
auto SpyBaseImpl(const T& t, int) -> decltype(static_cast<int>(t.DropStaleLastBaseForTest())) { return t.DropStaleLastBaseForTest(); }
template <class T>
int SpyBaseImpl(const T&, long) { return -1; }
int SpyBase(const CBlockTracker& t) { return SpyBaseImpl(t, 0); }

template <class T>
auto SpySizeImpl(const T& t, int) -> decltype(static_cast<int>(t.DropStaleLastSizeForTest())) { return t.DropStaleLastSizeForTest(); }
template <class T>
int SpySizeImpl(const T&, long) { return -1; }
int SpySize(const CBlockTracker& t) { return SpySizeImpl(t, 0); }

const uint32_t kBits = Dilithion::ChainParams::Regtest().genesisNBits;
constexpr int kBlk = 72;      // the block-sync peer
constexpr int kHdr = 71;      // the headers peer

uint256 Id(uint32_t n) {
    uint256 h;
    std::memset(h.data, 0x6B, 32);
    h.data[0] = static_cast<uint8_t>(n);
    h.data[1] = static_cast<uint8_t>(n >> 8);
    h.data[2] = 0x3C;
    return h;
}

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

std::string Hex16(const uint256& h) { return h.GetHex().substr(0, 16); }

struct CoutCapture {
    std::ostringstream ss;
    std::streambuf* old;
    CoutCapture() : old(std::cout.rdbuf(ss.rdbuf())) {}
    ~CoutCapture() { std::cout.rdbuf(old); }
    std::string Take() { std::cout.flush(); return ss.str(); }
};

int CountOf(const std::string& text, const std::string& needle) {
    int n = 0;
    for (size_t p = text.find(needle); p != std::string::npos; p = text.find(needle, p + needle.size())) ++n;
    return n;
}

// The pairs "<hash16>@<height>" printed by the marker line(s) after "; requesting".
std::vector<std::string> MarkerPairs(const std::string& text) {
    std::vector<std::string> out;
    const std::string key = "; requesting";
    for (size_t p = text.find(key); p != std::string::npos; p = text.find(key, p + key.size())) {
        const size_t eol = text.find('\n', p);
        std::istringstream line(text.substr(p + key.size(), eol == std::string::npos ? std::string::npos : eol - p - key.size()));
        std::string tok;
        while (line >> tok) out.push_back(tok);
    }
    return out;
}

// The four-argument activation when the tree has it, the two-argument form otherwise.
template <class M>
auto ActivateIntoImpl(M& m, const CBlockHeader& hd, const uint256& h, int ih, const uint256& iw, int)
    -> decltype(m.OnBlockActivated(hd, h, ih, iw), void()) { m.OnBlockActivated(hd, h, ih, iw); }
template <class M>
void ActivateIntoImpl(M& m, const CBlockHeader& hd, const uint256& h, int, const uint256&, long) { m.OnBlockActivated(hd, h); }

void ClearForks() {
    ForkManager& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "ibd_fetch_base_tests: reset");
    fm.ClearFailedForkPoint();
}

// Common chain 0..a, a losing branch of d blocks (a+1..a+d, index only, the active tip is its last block), the
// winning branch of d blocks plus z more headers above it (through ProcessHeaders; best header = the last).
struct Rig {
    dilithion_test::ScopedChainParams params{Dilithion::ChainParams::Regtest()};
    CChainState cs;
    NodeContext ctx;
    std::unique_ptr<CBlockTracker> saved;
    std::vector<uint256> ids;            // common chain 0..a
    std::vector<uint256> loser;          // loser[i] at height a+1+i
    std::vector<uint256> winner;         // winner[i] at height a+1+i (i < d) then the z headers above
    std::vector<CBlockIndex*> idx;       // index entry per height for the common chain, then the loser branch
    std::unique_ptr<CNetMessageProcessor> proc;
    std::vector<std::unique_ptr<CNode>> pmNodes;
    std::map<int, CNode*> cmNodes;
    std::unique_ptr<CIbdCoordinator> coord;
    int a, d, z, h;
    std::chrono::steady_clock::time_point started{std::chrono::steady_clock::now()};

    uint256 X() const { return loser.back(); }
    uint256 Y() const { return winner[d - 1]; }                       // the winning block at h
    uint256 Z(int i) const { return winner[d - 1 + i]; }              // i = 1..z at h+i
    CBlockTracker& T() { return *g_node_context.block_tracker; }

    // tipOnBest: the "loser" branch is the best chain itself (the tip is an ancestor of the best header).
    Rig(int a_, int d_, int z_, bool tipOnBest = false) : a(a_), d(d_), z(z_), h(a_ + d_) {
        // A checkpoint far above anything built: headers below it are admitted without a proof-of-work grind.
        params->checkpoints.clear();
        uint256 sentinel;
        std::memset(sentinel.data, 0xEE, 32);
        params->checkpoints.emplace_back(500, sentinel);
        ClearForks();
        saved = std::move(g_node_context.block_tracker);
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
        g_node_context.block_tracker->FreezeClockForTest();

        // Index: common chain, then the tip branch.
        std::vector<ActiveChainHeader> chain;
        uint256 prev;
        CBlockIndex* pprev = nullptr;
        auto addIndex = [&](const uint256& id, const CBlockHeader& b, int height) {
            auto p = std::make_unique<CBlockIndex>(b);
            p->phashBlock = id;
            p->pprev = pprev;
            p->nHeight = height;
            p->nChainWork = WorkOf(height + 1);
            p->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(cs.AddBlockIndex(id, std::move(p)));
            pprev = cs.GetBlockIndex(id);
            idx.push_back(pprev);
        };
        for (int i = 0; i <= a; ++i) {
            CBlockHeader b = MakeHeader(prev, 1000 + static_cast<uint32_t>(i));
            const uint256 id = Id(100 + static_cast<uint32_t>(i));
            ids.push_back(id);
            chain.push_back(ActiveChainHeader{id, b, i});
            addIndex(id, b, i);
            prev = id;
        }
        std::vector<CBlockHeader> winnerHdrs;
        uint256 wprev = ids.back();
        if (tipOnBest) {
            // The tip branch is also loaded into the header map: no sibling anywhere.
            for (int i = 0; i < d; ++i) {
                CBlockHeader b = MakeHeader(prev, 2000 + static_cast<uint32_t>(i));
                const uint256 id = Id(500 + static_cast<uint32_t>(i));
                loser.push_back(id);
                chain.push_back(ActiveChainHeader{id, b, a + 1 + i});
                addIndex(id, b, a + 1 + i);
                prev = id;
            }
            wprev = loser.back();
            for (int i = 0; i < d; ++i) winner.push_back(loser[i]);
        } else {
            for (int i = 0; i < d; ++i) {
                CBlockHeader b = MakeHeader(prev, 2000 + static_cast<uint32_t>(i));
                const uint256 id = Id(500 + static_cast<uint32_t>(i));
                loser.push_back(id);
                addIndex(id, b, a + 1 + i);
                prev = id;
            }
        }
        cs.SetTip(idx.back());
        BOOST_REQUIRE_EQUAL(cs.GetHeight(), h);

        ctx.chainstate = &cs;
        ctx.peer_manager = std::make_unique<CPeerManager>("");
        ctx.headers_manager = std::make_unique<CHeadersManager>();
        ctx.orphan_manager = std::make_unique<COrphanManager>();
        ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
        ctx.connman = std::make_unique<CConnman>();
        proc = std::make_unique<CNetMessageProcessor>(*ctx.peer_manager);
        ctx.message_processor = proc.get();
        ctx.headers_manager->BulkLoadHeaders(chain);

        // The winning branch (and z headers above it) through the real admission path.
        std::vector<CBlockHeader> admit;
        if (!tipOnBest) {
            for (int i = 0; i < d; ++i) {
                CBlockHeader b = MakeHeader(wprev, 5000 + static_cast<uint32_t>(i));
                wprev = b.GetHash();
                winner.push_back(wprev);
                admit.push_back(b);
            }
        }
        for (int i = 0; i < z; ++i) {
            CBlockHeader b = MakeHeader(wprev, 6000 + static_cast<uint32_t>(i));
            wprev = b.GetHash();
            winner.push_back(wprev);
            admit.push_back(b);
        }
        if (!admit.empty()) BOOST_REQUIRE(ctx.headers_manager->ProcessHeaders(/*peer=*/0, admit));
        BOOST_REQUIRE_EQUAL(ctx.headers_manager->GetBestHeight(), h + z);
        BOOST_REQUIRE(ctx.headers_manager->GetRandomXHashAtHeight(h) == Y());

        coord = std::make_unique<CIbdCoordinator>(cs, ctx);
    }

    // The losing branch into the header map, as the node does when the tip block activates: both siblings are then
    // in the map at the tip's height (the observed shape).
    void ActivateLoserHeaders() {
        uint256 prev = ids.back();
        for (int i = 0; i < d; ++i) {
            const CBlockHeader b = MakeHeader(prev, 2000 + static_cast<uint32_t>(i));
            ActivateIntoImpl(*ctx.headers_manager, b, loser[i], a + 1 + i, WorkOf(a + 2 + i), 0);
            prev = loser[i];
        }
    }

    // A connected peer at `height`; `inConnman` registers its socketless node so PushMessage succeeds.
    void AddPeer(int id, int height, bool inConnman = true) {
        NetProtocol::CAddress addr;
        addr.SetIPv4(0x0A010200u + static_cast<uint32_t>(id));
        addr.port = 19444;
        auto n = std::make_unique<CNode>(id, addr, /*inbound=*/true);
        n->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
        BOOST_REQUIRE(ctx.peer_manager->RegisterNode(id, n.get(), addr, /*inbound=*/true));
        auto p = ctx.peer_manager->GetPeer(id);
        BOOST_REQUIRE(p != nullptr);
        p->best_known_height = height;
        pmNodes.push_back(std::move(n));
        if (inConnman) {
            CNode* c = NethAddNode(*ctx.connman, id);
            c->state.store(CNode::STATE_HANDSHAKE_COMPLETE);
            cmNodes[id] = c;
        }
    }

    ~Rig() {
        coord.reset();
        for (auto& n : pmNodes) ctx.peer_manager->RemoveNode(n->id);
        ctx.message_processor = nullptr;
        ctx.connman.reset();
        ClearForks();
        g_node_context.block_tracker = std::move(saved);
    }

    // One FetchBlocks call; stdout captured; the invs queued on the peer's node counted from its send queue.
    struct Out { bool ret; std::string text; int invs; };
    Out Fetch(int peer = kBlk) {
        const size_t before = cmNodes.count(peer) ? cmNodes[peer]->GetSendMemUsage() : 0;
        CoutCapture cap;
        const bool r = IbdFetchBaseTestAccess::FetchBlocks(*coord);
        Out o{r, cap.Take(), 0};
        const size_t after = cmNodes.count(peer) ? cmNodes[peer]->GetSendMemUsage() : 0;
        if (after > before) {
            // getdata = a fixed cost plus 36 bytes per inv (count < 253)
            o.invs = static_cast<int>((after - before - 61) / 36);   // 61 = the message's fixed cost (calibrated: 4 invs = 61 + 144)
        }
        return o;
    }

    bool HoldsAt(int height, const uint256& hash, int peer = kBlk) {
        const auto t = T().GetTrackedHeights();
        auto it = t.find(height);
        return it != t.end() && it->second == peer && T().GetHeightForHash(hash) == height;
    }
    std::set<int> TrackedSet() {
        std::set<int> s;
        for (const auto& kv : T().GetTrackedHeights()) s.insert(kv.first);
        return s;
    }
};

const std::string kMarkerKey = " below chain=";

BOOST_FIXTURE_TEST_SUITE(ibd_fetch_base_tests, SlotClockViolationFixture)

// A-8 (arm 1, RED on base): the SGP shape. Chainstate 0..h with tip X(h); headers: chain 0..h-1 + Y(h) + Z1..Z3 (best Z3).
// One peer at h+3. FetchBlocks driven directly: Y at h is requested before Z1, X never.
BOOST_AUTO_TEST_CASE(a8_direct_request_names_the_sibling) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    BOOST_REQUIRE(r.T().GetTrackedHeights().empty());

    // The loop's input order: ascending from the fetch base, so the sibling at h comes before Z1.
    const int base = IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, h + 3);
    BOOST_CHECK_EQUAL(base, h - 1);

    const auto out = r.Fetch();
    BOOST_CHECK(out.ret);
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "the tracker holds hash(Y) at h for the block peer");
    for (int i = 1; i <= 3; ++i)
        BOOST_CHECK_MESSAGE(r.HoldsAt(h + i, r.Z(i)), "the tracker holds hash(Z" << i << ") at h+" << i);
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.X()), -1);   // no entry names the losing block
    BOOST_CHECK(r.TrackedSet() == (std::set<int>{h, h + 1, h + 2, h + 3}));
    BOOST_CHECK_EQUAL(out.invs, 4);
    BOOST_CHECK(!ForkManager::GetInstance().HasActiveFork());   // the normal path did it: no candidate

    const auto pairs = MarkerPairs(out.text);
    BOOST_CHECK_EQUAL(CountOf(out.text, "below chain=" + std::to_string(h) + "; requesting"), 1);
    BOOST_REQUIRE_EQUAL(pairs.size(), 1u);
    BOOST_CHECK_EQUAL(pairs[0], Hex16(r.Y()) + "@" + std::to_string(h));
    BOOST_CHECK_EQUAL(CountOf(out.text, "FetchBlocks: base=" + std::to_string(h - 1) + " below chain=" + std::to_string(h) + "; requesting"), 1);
}

// A-8 (arm 5): the observed shape with BOTH siblings in the header map at h (the losing block was activated, so the map
// holds it too). The base is still h-1 and Y is requested.
BOOST_AUTO_TEST_CASE(a8_both_siblings_in_the_map) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.ActivateLoserHeaders();
    r.AddPeer(kBlk, h + 3);
    BOOST_REQUIRE(r.ctx.headers_manager->GetRandomXHashAtHeight(h) == r.Y());
    BOOST_REQUIRE_EQUAL(r.ctx.headers_manager->GetHeadersAtHeight(h).size(), 2u);
    BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, h + 3), h - 1);
    const auto out = r.Fetch();
    BOOST_CHECK(out.ret);
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "Y at h requested with both siblings in the map");
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.X()), -1);
}

// A-8 (arm 2): the same shape through Tick() (the headers stage, then DownloadBlocks), inside the 60-s startup grace.
BOOST_AUTO_TEST_CASE(a8_tick_inside_grace) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    {
        CoutCapture cap;
        r.coord->Tick();
        (void)cap.Take();
    }
    BOOST_CHECK_MESSAGE(std::chrono::steady_clock::now() - r.started < std::chrono::seconds(60),
                        "the run completed inside the startup grace");
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "Y at h requested through Tick()");
    for (int i = 1; i <= 3; ++i) BOOST_CHECK(r.HoldsAt(h + i, r.Z(i)));
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.X()), -1);
    BOOST_CHECK(!ForkManager::GetInstance().HasActiveFork());
}

// A-8 (arm 3, AM-3): the same shape through Tick() with m_creation_time 61 s in the past: Layer 1 runs, creates the
// candidate, and the batch still names Y at h.
BOOST_AUTO_TEST_CASE(a8_tick_past_grace) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    IbdFetchBaseTestAccess::SetCreationTime(*r.coord, std::chrono::steady_clock::now() - std::chrono::seconds(61));
    {
        CoutCapture cap;
        r.coord->Tick();
        (void)cap.Take();
    }
    BOOST_CHECK_MESSAGE(ForkManager::GetInstance().HasActiveFork(), "past the grace Layer 1 created the candidate");
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "the batch still names Y at h");
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.X()), -1);
}

// A-8 (AM-11): a failed send prints no marker. The peer is known to the peer manager but not to the connection manager.
BOOST_AUTO_TEST_CASE(a8_failed_send_prints_no_marker) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3, /*inConnman=*/false);
    const auto out = r.Fetch();
    BOOST_CHECK(!out.ret);
    BOOST_CHECK_EQUAL(CountOf(out.text, "; requesting"), 0);
    BOOST_CHECK(r.T().GetTrackedHeights().empty());   // the failed send withdrew the peer's rows
}

// A-9: the common case is unchanged. The tip is an ancestor of the best header: the base is the tip, the request set is
// exactly chain+1..chain+5, no marker. A null lookup at the tip's height keeps the base at the tip (AM-7).
BOOST_AUTO_TEST_CASE(a9_common_case_is_unchanged) {
    const int h = 20;
    {
        Rig r(h - 1, 1, 5, /*tipOnBest=*/true);
        r.AddPeer(kBlk, h + 5);
        BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, h + 5), h);
        const auto out = r.Fetch();
        BOOST_CHECK(out.ret);
        BOOST_CHECK(r.TrackedSet() == (std::set<int>{h + 1, h + 2, h + 3, h + 4, h + 5}));
        BOOST_CHECK_EQUAL(out.invs, 5);
        BOOST_CHECK_EQUAL(CountOf(out.text, kMarkerKey), 0);
        BOOST_CHECK_EQUAL(CountOf(out.text, "; requesting"), 0);
    }
    {
        // Bulk IBD: the best header far above the tip. The base stays at the tip.
        Rig r(h - 1, 1, 60, /*tipOnBest=*/true);
        r.AddPeer(kBlk, h + 60);
        BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, h + 60), h);
    }
    {
        // AM-7: the header map holds nothing at the tip's height (headers behind the tip): the base stays at the tip.
        Rig r(h - 1, 1, 0, /*tipOnBest=*/false);
        BOOST_REQUIRE(r.ctx.headers_manager->GetRandomXHashAtHeight(h) == r.Y());
        // Move the tip one above the header map: an index entry at h+1 whose parent is the loser at h.
        auto p = std::make_unique<CBlockIndex>(MakeHeader(r.X(), 7001));
        p->phashBlock = Id(7001);
        p->pprev = r.cs.GetBlockIndex(r.X());
        p->nHeight = h + 1;
        p->nChainWork = WorkOf(h + 2);
        p->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(r.cs.AddBlockIndex(Id(7001), std::move(p)));
        r.cs.SetTip(r.cs.GetBlockIndex(Id(7001)));
        BOOST_REQUIRE(r.ctx.headers_manager->GetRandomXHashAtHeight(h + 1).IsNull());
        BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h + 1, h + 3), h + 1);
    }
}

// A-10: the cap. A divergence MAX_REORG_DEPTH + 1 below the tip finds no base; exactly MAX_REORG_DEPTH below does.
BOOST_AUTO_TEST_CASE(a10_cap_at_max_reorg_depth) {
    const int M = Consensus::MAX_REORG_DEPTH;
    {
        const int a = 30, d = M + 1, h = a + d;
        Rig r(a, d, 3);
        r.AddPeer(kBlk, h + 3);
        BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, h + 3), h);
        const auto out = r.Fetch();
        for (const auto& kv : r.T().GetTrackedHeights()) BOOST_CHECK_GE(kv.first, h + 1);   // nothing at or below the tip
        BOOST_CHECK_EQUAL(CountOf(out.text, kMarkerKey), 0);
    }
    {
        const int a = 30, d = M, h = a + d;
        Rig r(a, d, 3);
        r.AddPeer(kBlk, h + 3);
        BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, h + 3), a);
        (void)r.Fetch();
        const auto t = r.TrackedSet();
        BOOST_CHECK_MESSAGE(!t.empty() && *t.begin() == a + 1, "requests start at the base + 1");
    }
}

// A-11 (F6): a stale completed mark at h and a genuine in-flight entry at h+1: DropStaleInRange runs once with
// (h-1, [hash(Y)]), the mark at h is gone, the entry at h+1 is untouched, Y is requested; a second tick does not run it.
BOOST_AUTO_TEST_CASE(a11_stale_entries_cleared_once) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    r.T().MarkCompleted(r.Y(), h);                              // as the orphan path leaves it
    BOOST_REQUIRE(r.T().AlreadyHave(r.Y()));
    BOOST_REQUIRE(r.T().AddBlock(h + 1, r.Z(1), kBlk));         // a genuine in-flight entry
    const auto out = r.Fetch();
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 1);
    BOOST_CHECK_EQUAL(SpyBase(r.T()), h - 1);
    BOOST_CHECK_EQUAL(SpySize(r.T()), 1);
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "Y requested");
    BOOST_CHECK_MESSAGE(r.HoldsAt(h + 1, r.Z(1)), "the entry at h+1 untouched");
    (void)out;
    (void)r.Fetch();
    BOOST_CHECK_MESSAGE(SpyCalls(r.T()) == 1, "a second tick with the same base does not run it again");
}

// A-11 (3-deep, AM-5): tip X3(h) three deep on a losing branch; the winner's Y2, Y3 are tracked as the orphan path leaves
// them (live entries kept on purpose, completed marks at h-1 and h).
BOOST_AUTO_TEST_CASE(a11_three_deep) {
    const int a = 17, d = 3, h = a + d;
    Rig r(a, d, 1);
    r.AddPeer(kBlk, h + 1);
    const uint256 Y1 = r.winner[0], Y2 = r.winner[1], Y3 = r.winner[2];
    BOOST_REQUIRE(r.T().AddBlock(h - 1, Y2, kBlk));
    BOOST_REQUIRE(r.T().AddBlock(h, Y3, kBlk));
    r.T().MarkCompleted(Y2, h - 1);
    r.T().MarkCompleted(Y3, h);
    (void)r.Fetch();
    BOOST_CHECK_EQUAL(SpyBase(r.T()), a);
    BOOST_CHECK_EQUAL(SpySize(r.T()), 3);
    BOOST_CHECK_MESSAGE(r.HoldsAt(a + 1, Y1), "Y1 requested");
    BOOST_CHECK_MESSAGE(r.HoldsAt(h - 1, Y2), "Y2 entry kept (hash matches the best chain)");
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, Y3), "Y3 entry kept");
    BOOST_CHECK(!r.T().AlreadyHave(Y2) && !r.T().AlreadyHave(Y3));   // both marks dropped
}

// A-12: fork-bias interplay. With a candidate whose fork point is below the base the lower bound is the fork point; above
// the base the base wins; the marker is collected from the request vector and names Y at h.
BOOST_AUTO_TEST_CASE(a12_fork_bias_interplay) {
    const bool wasVerbose = g_verbose.load();
    g_verbose.store(true);
    struct Restore { bool v; ~Restore() { g_verbose.store(v); } } restore{wasVerbose};
    {
        // fork point below the base (base = a = 10, h = 12): the fork bias lowers the walk's start to the fork point.
        const int a = 10, d = 2, h = a + d;
        Rig r(a, d, 2);
        r.AddPeer(kBlk, h + 2);
        auto f = ForkManager::GetInstance().CreateForkCandidate(r.ctx, r.winner.back(), h, 8, h + 2, {}).fork;
        BOOST_REQUIRE(f != nullptr);
        const auto out = r.Fetch();
        BOOST_CHECK_MESSAGE(out.text.find("FORK-BIAS-ACTIVATED fork_point=8 base_height=10 start_height=9") != std::string::npos,
                            "fork point below the base: the start is the fork point + 1; output: " << out.text);
        BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "Y at h requested");
        BOOST_CHECK_EQUAL(CountOf(out.text, "FetchBlocks: base=" + std::to_string(a) + " below chain=" + std::to_string(h) + "; requesting"), 1);
        const auto pairs = MarkerPairs(out.text);
        BOOST_CHECK(std::find(pairs.begin(), pairs.end(), Hex16(r.Y()) + "@" + std::to_string(h)) != pairs.end());
    }
    {
        // fork point above the base: the base wins, and no height is requested twice.
        const int a = 10, d = 2, h = a + d;
        Rig r(a, d, 2);
        r.AddPeer(kBlk, h + 2);
        auto f = ForkManager::GetInstance().CreateForkCandidate(r.ctx, r.winner.back(), h, a + 1, h + 2, {}).fork;
        BOOST_REQUIRE(f != nullptr);
        const auto out = r.Fetch();
        BOOST_CHECK_MESSAGE(out.text.find("FORK-BIAS-ACTIVATED fork_point=11 base_height=10 start_height=11") != std::string::npos,
                            "fork point above the base: the base wins; output: " << out.text);
        BOOST_CHECK_MESSAGE(r.HoldsAt(a + 1, r.winner[0]), "the first sibling at a+1 is requested");
        BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "Y at h requested");
        BOOST_CHECK_EQUAL(r.T().GetTrackedHeights().size(), 4u);   // heights 11..14, none twice
    }
    {
        // An active candidate whose expected-hash map covers its whole range (fork point 8, tip 14): the request loop
        // resolves every hash from the candidate, and the marker names Y (the candidate's hash at h).
        const int a = 10, d = 2, h = a + d;
        Rig r(a, d, 2);
        r.AddPeer(kBlk, h + 2);
        std::map<int32_t, uint256> expected;
        expected[9] = r.ids[9];
        expected[10] = r.ids[10];
        expected[11] = r.winner[0];
        expected[12] = r.Y();
        expected[13] = r.Z(1);
        expected[14] = r.Z(2);
        auto f = ForkManager::GetInstance().CreateForkCandidate(r.ctx, r.winner.back(), h, 8, h + 2, expected).fork;
        BOOST_REQUIRE(f != nullptr);
        BOOST_REQUIRE_MESSAGE(f->HasExpectedHashes(), "the candidate kept its map (complete over the range)");
        BOOST_REQUIRE(f->GetExpectedHashAtHeight(h) == r.Y());
        const auto out = r.Fetch();
        const auto pairs = MarkerPairs(out.text);
        BOOST_CHECK_EQUAL(CountOf(out.text, "FetchBlocks: base=" + std::to_string(a) + " below chain=" + std::to_string(h) + "; requesting"), 1);
        BOOST_CHECK_MESSAGE(std::find(pairs.begin(), pairs.end(), Hex16(r.Y()) + "@" + std::to_string(h)) != pairs.end(),
                            "the marker names Y@h when the hash came from the candidate; output: " << out.text);
        BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "Y at h requested");
        BOOST_CHECK_MESSAGE(out.text.find("Fork recovery: requesting block " + std::to_string(h) + " hash=" + Hex16(r.Y())) != std::string::npos,
                            "the request loop took Y@h from the candidate (verbose line)");
    }
    {
        // Same, with a hash at h that only the candidate knows: the request and the marker follow the candidate, not the
        // headers manager (the marker is independent of which resolver supplied the hash).
        const int a = 10, d = 2, h = a + d;
        Rig r(a, d, 2);
        r.AddPeer(kBlk, h + 2);
        const uint256 W = Id(9999);
        std::map<int32_t, uint256> expected;
        expected[9] = r.ids[9];
        expected[10] = r.ids[10];
        expected[11] = r.winner[0];
        expected[12] = W;
        expected[13] = r.Z(1);
        expected[14] = r.Z(2);
        auto f = ForkManager::GetInstance().CreateForkCandidate(r.ctx, r.winner.back(), h, 8, h + 2, expected).fork;
        BOOST_REQUIRE(f != nullptr);
        BOOST_REQUIRE(f->GetExpectedHashAtHeight(h) == W);
        const auto out = r.Fetch();
        const auto pairs = MarkerPairs(out.text);
        BOOST_CHECK_MESSAGE(std::find(pairs.begin(), pairs.end(), Hex16(W) + "@" + std::to_string(h)) != pairs.end(),
                            "the marker names the candidate's hash at h; output: " << out.text);
        BOOST_CHECK_MESSAGE(std::find(pairs.begin(), pairs.end(), Hex16(r.Y()) + "@" + std::to_string(h)) == pairs.end(),
                            "the headers manager's hash is not named; output: " << out.text);
        BOOST_CHECK_MESSAGE(r.HoldsAt(h, W), "the candidate's hash is tracked at h");
    }
}

// A-13: the block-sync peer is not the headers peer. P1 (headers peer, h+3), P2 (above the tip, not the headers peer),
// P3 at exactly h: P2 is chosen and Y at h goes to it.
BOOST_AUTO_TEST_CASE(a13_block_peer_is_not_the_headers_peer) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kHdr, h + 3);
    r.AddPeer(kBlk, h + 1);
    r.AddPeer(73, h);
    IbdFetchBaseTestAccess::SetHeadersPeer(*r.coord, kHdr);
    (void)r.Fetch();
    BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::BlocksPeer(*r.coord), kBlk);
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y(), kBlk), "the getdata to P2 names Y at h");
    BOOST_CHECK_MESSAGE(r.HoldsAt(h + 1, r.Z(1), kBlk), "and Z1 at h+1 (P2's height)");
    BOOST_CHECK_EQUAL(r.T().GetTrackedHeights().size(), 2u);
}

// A-14 (F6): two races at the same base. m_last_fetch_base follows the base, the clear runs once per race, Y requested in both.
BOOST_AUTO_TEST_CASE(a14_two_races_same_base) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    // The winner Y becomes an index entry too (its block arrives, the node reorganises to it later).
    auto p = std::make_unique<CBlockIndex>(MakeHeader(r.ids[h - 1], 5000));
    p->phashBlock = r.Y();
    p->pprev = r.cs.GetBlockIndex(r.ids[h - 1]);
    p->nHeight = h;
    p->nChainWork = WorkOf(h + 2);
    p->nStatus = 0;   // a header-only entry until its block connects
    BOOST_REQUIRE(r.cs.AddBlockIndex(r.Y(), std::move(p)));
    CBlockIndex* yIdx = r.cs.GetBlockIndex(r.Y());
    CBlockIndex* xIdx = r.cs.GetBlockIndex(r.X());

    // Race 1.
    r.T().MarkCompleted(r.Y(), h);
    (void)r.Fetch();
    BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::LastFetchBase(*r.coord), h - 1);
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "race 1: Y requested");
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 1);

    // The reorg to Y: its block is received, the tip moves; the base returns to the tip.
    r.T().OnBlockReceived(r.Y(), kBlk);
    yIdx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
    r.cs.SetTip(yIdx);
    (void)r.Fetch();
    BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::LastFetchBase(*r.coord), h);

    // Race 2: the tip is the loser again with a stale completed mark at h; the entry at h+1 is still in flight.
    r.T().MarkCompleted(r.Y(), h);
    yIdx->nStatus = 0;   // (the rig reads the tip's side as the losing branch again)
    r.cs.SetTip(xIdx);
    (void)r.Fetch();
    BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::LastFetchBase(*r.coord), h - 1);
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 2);
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "race 2: Y requested");
    BOOST_CHECK_MESSAGE(r.HoldsAt(h + 1, r.Z(1)), "the entry at h+1 survived both");

    // AM-8: a call through the FetchBlocks gate path (the best header not above the tip) resets the memory to -1.
    CBlockIndex* prevIdx = yIdx;
    for (int i = 1; i <= 3; ++i) {
        auto q = std::make_unique<CBlockIndex>(MakeHeader(prevIdx->GetBlockHash(), 6000 + static_cast<uint32_t>(i - 1)));
        q->phashBlock = r.Z(i);
        q->pprev = prevIdx;
        q->nHeight = h + i;
        q->nChainWork = WorkOf(h + i + 1);
        q->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(r.cs.AddBlockIndex(r.Z(i), std::move(q)));
        prevIdx = r.cs.GetBlockIndex(r.Z(i));
    }
    r.cs.SetTip(prevIdx);
    (void)r.Fetch();
    BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::LastFetchBase(*r.coord), -1);
}

// A-16 (F6): nothing in transit above the tip is requested twice. Z1..Z3 in flight to P, a completed mark at h.
BOOST_AUTO_TEST_CASE(a16_in_transit_above_the_tip_is_not_requested_twice) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    for (int i = 1; i <= 3; ++i) BOOST_REQUIRE(r.T().AddBlock(h + i, r.Z(i), kBlk));
    r.T().MarkCompleted(r.Y(), h);
    const auto out = r.Fetch();
    BOOST_CHECK_EQUAL(out.invs, 1);                          // the getdata names Y and none of Z1..Z3
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "Y requested");
    for (int i = 1; i <= 3; ++i) BOOST_CHECK_MESSAGE(r.HoldsAt(h + i, r.Z(i)), "Z" << i << " still tracked to P");
    const auto again = r.Fetch();
    BOOST_CHECK_EQUAL(again.invs, 0);                        // no hash twice
}

// A-17 (F6): a stale in-flight entry for the losing block does not block the sibling request.
BOOST_AUTO_TEST_CASE(a17_stale_live_entry_for_the_loser) {
    const int h = 20;
    {
        Rig r(h - 1, 1, 3);
        r.AddPeer(kBlk, h + 3);
        BOOST_REQUIRE(r.T().AddBlock(h, r.X(), kBlk));       // leftover of a request issued before the tip landed on X
        const auto out = r.Fetch();
        BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.X()), -1);
        BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "the entry for X is gone, Y is tracked at h");
        BOOST_CHECK(r.T().IsTracked(h));
        BOOST_CHECK_GE(out.invs, 1);
        BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::BlocksPeer(*r.coord), kBlk);
        BOOST_CHECK_EQUAL(IbdFetchBaseTestAccess::TimedOutPeer(*r.coord), -1);
    }
    {
        // The strike control (contract A-17): the SAME stale entry (X at h, the shape of the first arm), once with F6
        // running and once with F6 skipped (m_last_fetch_base pre-set to the base, so the once-per-change rule skips the
        // clear). After the same clock advance and the same retry pass, F6 must not have caused more strikes.
        auto strikes = [&](bool f6Runs) {
            Rig r(h - 1, 1, 3);
            r.AddPeer(kBlk, h + 3);
            BOOST_REQUIRE(r.T().AddBlock(h, r.X(), kBlk));
            if (!f6Runs) IbdFetchBaseTestAccess::PrimeClearKey(*r.coord, h - 1, h, std::vector<uint256>{r.Y()});
            (void)r.Fetch();
            if (!f6Runs) BOOST_CHECK_MESSAGE(r.T().GetHeightForHash(r.X()) == h, "control: F6 did not run, the stale entry is still there");
            r.T().AdvanceClockForTest(std::chrono::seconds(16));
            IbdFetchBaseTestAccess::Retry(*r.coord);
            return r.coord->ConsecutiveTimeoutsForTest();
        };
        const int fix = strikes(true);
        const int control = strikes(false);
        BOOST_CHECK_MESSAGE(fix <= control, "strikes with F6 (" << fix << ") not above the same stale entry without F6 (" << control << ")");
    }
    {
        // Second case: an entry at h for hash(Y) already assigned to P is kept; Y is not requested twice.
        Rig r(h - 1, 1, 3);
        r.AddPeer(kBlk, h + 3);
        BOOST_REQUIRE(r.T().AddBlock(h, r.Y(), kBlk));
        const auto o1 = r.Fetch();
        BOOST_CHECK_EQUAL(o1.invs, 3);                       // Z1..Z3 only
        BOOST_CHECK_EQUAL(CountOf(o1.text, "; requesting"), 0);
        const auto o2 = r.Fetch();
        BOOST_CHECK_EQUAL(o2.invs, 0);
        BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "the Y entry is kept");
    }
}

// A-18 (F6, P-1): the clear keeps exactly the in-flight entries the request loop would ask for. An active fork
// candidate expects hash F at the tip's height h (F differs from the best header's Y there). F is in flight from
// the sync peer. The call keeps that entry and the batch does not name F a second time.
BOOST_AUTO_TEST_CASE(a18_candidate_hash_in_flight_kept_by_the_clear) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    const uint256 F = Id(7700);
    BOOST_REQUIRE(F != r.Y() && F != r.X());
    std::map<int32_t, uint256> expected;
    expected[h] = F;
    for (int i = 1; i <= 3; ++i) expected[h + i] = r.Z(i);
    auto fork = ForkManager::GetInstance().CreateForkCandidate(r.ctx, r.winner.back(), h, h - 1, h + 3, expected).fork;
    BOOST_REQUIRE(fork != nullptr);
    BOOST_REQUIRE(fork->GetExpectedHashAtHeight(h) == F);
    BOOST_REQUIRE(r.T().AddBlock(h, F, kBlk));                // F already in flight

    const auto out = r.Fetch();
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 1);
    BOOST_CHECK_EQUAL(SpyBase(r.T()), h - 1);
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, F), "the entry for the candidate's block survives");
    BOOST_CHECK_EQUAL(out.invs, 3);                           // Z1..Z3 only: F is not requested a second time
}

// A-19 (F6, P-2): completed memos over the range are cleared even where the keep hash is null; a live entry at a
// height whose keep hash is null (no header there) is left alone.
BOOST_AUTO_TEST_CASE(a19_null_keep_hash_clears_marks_and_leaves_live_entries) {
    CBlockTracker t;
    t.FreezeClockForTest();
    const uint256 m11 = Id(8811), w = Id(8812), m13 = Id(8813), y = Id(8814);
    t.MarkCompleted(m11, 11);                                 // null keep-hash height
    BOOST_REQUIRE(t.AddBlock(12, w, kBlk));                   // live entry at a null keep-hash height
    t.MarkCompleted(m13, 13);                                 // height with a keep hash
    const std::vector<uint256> keep{uint256(), uint256(), y}; // heights 11, 12, 13
    BOOST_CHECK_EQUAL(t.DropStaleInRange(10, keep), 2);       // the two marks; no entry withdrawn
    BOOST_CHECK(!t.AlreadyHave(m11));                         // cleared despite the null
    BOOST_CHECK(!t.AlreadyHave(m13));
    BOOST_CHECK_EQUAL(t.GetHeightForHash(w), 12);             // live entry untouched
}

// A-20 (F6, P-3): the clear runs before the peer-capacity return. The sync peer's window is full: five stale
// entries for the losing blocks over (base, tip] and 27 genuine entries above the tip. The same call clears the
// five and asks for the winner's blocks at those heights.
BOOST_AUTO_TEST_CASE(a20_clear_runs_when_the_peer_window_is_full) {
    const int a = 35, d = 5, h = a + d;
    Rig r(a, d, 4);
    r.AddPeer(kBlk, 80);
    for (int i = 0; i < d; ++i) BOOST_REQUIRE(r.T().AddBlock(a + 1 + i, r.loser[i], kBlk));          // stale: losing blocks
    for (int ht = h + 1; ht <= h + 27; ++ht) BOOST_REQUIRE(r.T().AddBlock(ht, Id(9500u + static_cast<uint32_t>(ht)), kBlk));
    BOOST_REQUIRE_EQUAL(r.T().GetPeerInFlightCount(kBlk), 32);

    (void)r.Fetch();
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 1);                    // the clear ran in this call
    BOOST_CHECK_EQUAL(SpyBase(r.T()), a);
    for (int i = 0; i < d; ++i) {
        BOOST_CHECK_MESSAGE(r.HoldsAt(a + 1 + i, r.winner[i]), "the winner's block at " << a + 1 + i << " is requested");
        BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.loser[i]), -1);
    }
}

// A-24 (F-10 a): the best header at a height in (base, tip] changes while the base does not. The old best chain's blocks
// are in flight (kept by the first clear, they matched then). A longer branch from the common ancestor becomes the best
// header; the base is still the common ancestor. The clear runs again (its key holds the keep hashes), withdraws the
// entries for the old best blocks, and the new best chain's block at the first height is requested in the same tick.
BOOST_AUTO_TEST_CASE(a24_best_header_changes_at_an_unchanged_base) {
    const int a = 17, d = 3, h = a + d;
    Rig r(a, d, 2);
    r.AddPeer(kBlk, 60);
    const uint256 Y1 = r.winner[0];
    (void)r.Fetch();
    BOOST_REQUIRE_EQUAL(SpyCalls(r.T()), 1);
    BOOST_REQUIRE_MESSAGE(r.HoldsAt(a + 1, Y1), "tick 1 requested the old best chain's block at a+1");

    // A longer branch from the common ancestor: it takes over as the best header chain.
    std::vector<CBlockHeader> branch;
    std::vector<uint256> N;
    uint256 prev = r.ids.back();
    for (int i = 0; i < d + 3; ++i) {
        CBlockHeader b = MakeHeader(prev, 7000 + static_cast<uint32_t>(i));
        prev = b.GetHash();
        N.push_back(prev);
        branch.push_back(b);
    }
    BOOST_REQUIRE(r.ctx.headers_manager->ProcessHeaders(/*peer=*/0, branch));
    BOOST_REQUIRE(r.ctx.headers_manager->GetRandomXHashAtHeight(a + 1) == N[0]);
    BOOST_REQUIRE_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, r.ctx.headers_manager->GetBestHeight()), a);

    (void)r.Fetch();
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 2);                      // the clear ran again at the same base
    BOOST_CHECK_EQUAL(SpyBase(r.T()), a);
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(Y1), -1);          // the entry for the old best block is withdrawn
    BOOST_CHECK_MESSAGE(r.HoldsAt(a + 1, N[0]), "the new best chain's block at a+1 is requested in the same tick");
    (void)h;
}

// A-25 (F-10 b): the tip grows on the losing branch while the base does not. The new tip height joins the cleared
// range: a stale entry there for a block that is not the best chain's is withdrawn and the best chain's block is requested.
BOOST_AUTO_TEST_CASE(a25_tip_grows_on_the_losing_branch_at_an_unchanged_base) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, 60);
    // The state a first tick leaves: the clear ran at base h-1 with the tip at h and the best chain's Y there.
    IbdFetchBaseTestAccess::PrimeClearKey(*r.coord, h - 1, h, std::vector<uint256>{r.Y()});

    // The losing branch gets one more block; it becomes the tip.
    const CBlockHeader hx = MakeHeader(r.X(), 2999);
    const uint256 X2 = Id(2999);
    {
        auto p = std::make_unique<CBlockIndex>(hx);
        p->phashBlock = X2;
        p->pprev = r.idx.back();
        p->nHeight = h + 1;
        p->nChainWork = WorkOf(h + 2);
        p->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(r.cs.AddBlockIndex(X2, std::move(p)));
        r.cs.SetTip(r.cs.GetBlockIndex(X2));
    }
    BOOST_REQUIRE_EQUAL(r.cs.GetHeight(), h + 1);
    BOOST_REQUIRE_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h + 1, r.ctx.headers_manager->GetBestHeight()), h - 1);
    BOOST_REQUIRE(r.T().AddBlock(h + 1, X2, kBlk));             // a request issued before the tip landed on X2

    (void)r.Fetch();
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 1);                      // the clear ran (once) at the unchanged base
    BOOST_CHECK_EQUAL(SpyBase(r.T()), h - 1);
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(X2), -1);          // the new height is cleared
    BOOST_CHECK_MESSAGE(r.HoldsAt(h + 1, r.Z(1)), "the best chain's block at the new tip height is requested");
}

// A-28 (F-10 c): a tick with no range resets the remembered clear key. A ranged tick stores (base B, chain height C,
// keep K); the tip then disconnects to the base (a tick at chain height B has no range, and the remembered base becomes
// B); the tip returns to C. The next ranged tick has the SAME base B, chain height C and keep K as the first one, yet a
// stale entry may have appeared in between, so it must clear again. Without the reset the remembered (C, K) survive the
// no-range tick and the clear is skipped.
BOOST_AUTO_TEST_CASE(a28_a_no_range_tick_resets_the_key_so_the_same_range_clears_again) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    (void)r.Fetch();                                            // tick 1: ranged, key (h-1, h, {Y})
    BOOST_REQUIRE_EQUAL(SpyCalls(r.T()), 1);
    BOOST_REQUIRE(r.HoldsAt(h, r.Y()));

    // The tip disconnects to the base: chain height h-1, nothing below the best chain, no range.
    r.cs.SetTip(r.idx[h - 1]);
    BOOST_REQUIRE_EQUAL(r.cs.GetHeight(), h - 1);
    BOOST_REQUIRE_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h - 1, r.ctx.headers_manager->GetBestHeight()), h - 1);
    (void)r.Fetch();                                            // tick 2: no range (the key is reset here)
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 1);                      // no clear on a tick with no range

    // The tip returns to X at h; a stale entry for X sits at h (a request issued while the tip was on X).
    r.T().Clear();
    BOOST_REQUIRE(r.T().AddBlock(h, r.X(), kBlk));
    r.cs.SetTip(r.idx.back());
    BOOST_REQUIRE_EQUAL(r.cs.GetHeight(), h);
    BOOST_REQUIRE_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, r.ctx.headers_manager->GetBestHeight()), h - 1);

    (void)r.Fetch();                                            // tick 3: base h-1, chain h, keep {Y} again
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 2);                      // the clear ran again
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.X()), -1);       // the stale entry is withdrawn
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "the best chain's block at h is requested");
}

// A-28b (R3-6): the early-return reset. A tick whose headers are not above the tip (the best header height is at or
// below the chain height) returns before any request and resets the remembered clear key, the same way A-28 pins the
// no-range reset. A ranged tick stores (base B, chain height C, keep K); the tip then moves up to the best header
// height (the early return runs here and resets the key) and comes back to C. The next ranged tick has the SAME base B,
// chain height C and keep K as the first one, yet a stale entry may have appeared in between, so it must clear again.
// Without the three resets on the early-return path the remembered key survives and the clear is skipped.
BOOST_AUTO_TEST_CASE(a28b_an_early_return_tick_resets_the_key_so_the_same_range_clears_again) {
    const int h = 20;
    Rig r(h - 1, 1, 3);
    r.AddPeer(kBlk, h + 3);
    (void)r.Fetch();                                            // tick 1: ranged, key (h-1, h, {Y})
    BOOST_REQUIRE_EQUAL(SpyCalls(r.T()), 1);
    BOOST_REQUIRE(r.HoldsAt(h, r.Y()));

    // The tip moves up the losing branch to the best header height: the headers are not above the tip.
    CBlockIndex* const xTip = r.idx.back();
    const int top = r.ctx.headers_manager->GetBestHeight();
    BOOST_REQUIRE_GT(top, h);
    CBlockIndex* prevIdx = xTip;
    uint256 prevId = r.X();
    for (int ht = h + 1; ht <= top; ++ht) {
        const uint256 id = Id(3000 + static_cast<uint32_t>(ht));
        auto p = std::make_unique<CBlockIndex>(MakeHeader(prevId, 3000 + static_cast<uint32_t>(ht)));
        p->phashBlock = id;
        p->pprev = prevIdx;
        p->nHeight = ht;
        p->nChainWork = WorkOf(ht + 1);
        p->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(r.cs.AddBlockIndex(id, std::move(p)));
        prevIdx = r.cs.GetBlockIndex(id);
        prevId = id;
    }
    r.cs.SetTip(prevIdx);
    BOOST_REQUIRE_EQUAL(r.cs.GetHeight(), top);
    BOOST_REQUIRE_EQUAL(r.cs.GetHeight(), r.ctx.headers_manager->GetBestHeight());
    (void)r.Fetch();                                            // tick 2: headers not above the tip (the key is reset here)
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 1);                      // no clear on the early-return tick

    // The tip returns to X at h; a stale entry for X sits at h (a request issued while the tip was on X).
    r.T().Clear();
    BOOST_REQUIRE(r.T().AddBlock(h, r.X(), kBlk));
    r.cs.SetTip(xTip);
    BOOST_REQUIRE_EQUAL(r.cs.GetHeight(), h);
    BOOST_REQUIRE_EQUAL(IbdFetchBaseTestAccess::FetchBaseHeight(*r.coord, h, r.ctx.headers_manager->GetBestHeight()), h - 1);

    (void)r.Fetch();                                            // tick 3: base h-1, chain h, keep {Y} again
    BOOST_CHECK_EQUAL(SpyCalls(r.T()), 2);                      // the clear ran again
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.X()), -1);       // the stale entry is withdrawn
    BOOST_CHECK_MESSAGE(r.HoldsAt(h, r.Y()), "the best chain's block at h is requested");
}

// A-26 (F-11): the orphan-parent force-request asks for the same hash as the request loop. With an active fork
// candidate that expects hash F at the next height (the best header chain holds Z1 there), the stalled-parent branch
// (an orphan in the pool, nothing requestable, the parent's request older than 30 s) must re-request F, not Z1.
BOOST_AUTO_TEST_CASE(a26_orphan_parent_force_request_asks_for_the_candidate_hash) {
    const int h = 20;
    Rig r(h - 1, 1, 3, /*tipOnBest=*/true);                    // the tip is on the best chain: no clear, base == tip
    r.AddPeer(kBlk, h + 1);                                    // the peer has the next block only: the walk's later heights are skipped
    const uint256 F = Id(7711), junk = Id(7712);
    std::map<int32_t, uint256> expected;
    expected[h] = r.Y();
    expected[h + 1] = F;
    expected[h + 2] = r.Z(2);
    expected[h + 3] = r.Z(3);
    auto fork = ForkManager::GetInstance().CreateForkCandidate(r.ctx, r.winner.back(), h, h - 1, h + 3, expected).fork;
    BOOST_REQUIRE(fork != nullptr);
    BOOST_REQUIRE(F != r.Z(1));
    BOOST_REQUIRE(r.T().AddBlock(h + 1, junk, kBlk));          // the parent's request, issued earlier
    BOOST_REQUIRE(r.T().AdvanceClockForTest(std::chrono::seconds(40)));   // older than the 30 s the branch waits

    struct OrphanPool {
        std::unique_ptr<COrphanManager> saved;
        OrphanPool() : saved(std::move(g_node_context.orphan_manager)) { g_node_context.orphan_manager = std::make_unique<COrphanManager>(); }
        ~OrphanPool() { g_node_context.orphan_manager = std::move(saved); }
    } pool;
    CBlock ob;
    ob.nVersion = 1;
    ob.hashPrevBlock = Id(7713);
    ob.nTime = 1700000999;
    ob.nBits = kBits;
    BOOST_REQUIRE(g_node_context.orphan_manager->AddOrphanBlock(kBlk, ob));
    BOOST_REQUIRE_GT(g_node_context.orphan_manager->GetOrphanCount(), 0u);

    (void)r.Fetch();
    BOOST_CHECK_MESSAGE(r.HoldsAt(h + 1, F), "the force-request names the candidate's expected hash at h+1");
    BOOST_CHECK_EQUAL(r.T().GetHeightForHash(r.Z(1)), -1);
}

// A-27 (F-11): the failed-range recovery clears the failed flag of the block the request loop asked for. With an
// active fork candidate expecting F at h+1 (F's index entry is marked failed, so the loop skipped it and nothing
// was requested), the recovery must look up F, not the header chain's block at h+1.
BOOST_AUTO_TEST_CASE(a27_failed_range_recovery_looks_up_the_candidate_hash) {
    const int h = 20;
    Rig r(h - 1, 1, 12, /*tipOnBest=*/true);                   // headers 12 above the tip: the recovery's "more than 10 behind"
    r.AddPeer(kBlk, h + 1);                                    // the peer has the next block only: no later height is requested
    const uint256 F = Id(7721);
    std::map<int32_t, uint256> expected;
    expected[h] = r.Y();
    expected[h + 1] = F;
    for (int i = 2; i <= 12; ++i) expected[h + i] = r.Z(i);
    auto fork = ForkManager::GetInstance().CreateForkCandidate(r.ctx, r.winner.back(), h, h - 1, h + 12, expected).fork;
    BOOST_REQUIRE(fork != nullptr);
    {
        auto p = std::make_unique<CBlockIndex>(MakeHeader(r.X(), 7722));
        p->phashBlock = F;
        p->pprev = r.idx.back();
        p->nHeight = h + 1;
        p->nChainWork = WorkOf(h + 2);
        p->nStatus = CBlockIndex::BLOCK_FAILED_VALID;
        BOOST_REQUIRE(r.cs.AddBlockIndex(F, std::move(p)));
    }
    BOOST_REQUIRE(r.cs.GetBlockIndex(F)->IsInvalid());

    (void)r.Fetch();
    BOOST_CHECK_MESSAGE(!r.cs.GetBlockIndex(F)->IsInvalid(), "the recovery cleared the failed flag of the candidate's block");
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace
