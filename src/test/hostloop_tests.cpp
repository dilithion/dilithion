// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// HOSTLOOP C1: a block download that cannot progress says why, in plain words, and the reset lines are not hidden.
//
// INVARIANT UNDER TEST. (A-01) FetchBlocks meeting a hole in the best-header chain sets the hang cause HEADER_GAP and
// fills the stall report with the break height and the missing parent. (A-02) FetchBlocks meeting a stamped block
// above the tip sets BLOCK_REJECTED (parent is the tip) or BLOCK_REJECTED_ON_FORK, with the block hash. (A-03) The
// header manager records the break a best-chain walk found, and its line is limited to one per 60 s, not to ten per
// process. (A-04) The header-sync reset lines print without verbose mode, at most one per 60 s per site.
//
// RIG: the same self-contained rig as ibd_fetch_base_tests (a local chainstate, a real header manager, a real
// CConnman with socketless nodes), with the tip on the best header chain and headers above it; a hole is made by
// removing one header from the manager's map through the friend HostLoopTestAccess, which also reads the private
// stall state and moves the log time points (no production code names it, and no test-only function is compiled
// into the node). Log lines are read from captured stdout and stderr.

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
#include <node/parent_walk_log.h>
#include <node/sync_stall_snapshot.h>
#include <node/blockchain_storage.h>
#include <rpc/server.h>
#include <primitives/block.h>
#include <test/scoped_chain_params.h>
#include <test/pollgap_test_access.h>
#include <test/slot_clock_violation_fixture.h>
#include <util/logging.h>
#include <uint256.h>

#include <algorithm>
#include <chrono>
#include <thread>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

// Defined in fdset_guard_tests.cpp (owner of the friend access to CConnman), global namespace.
CNode* NethAddNode(CConnman& c, int id);

// Friend of CIbdCoordinator and CHeadersManager (declared in both headers).
struct HostLoopTestAccess {
    // coordinator
    static bool FetchBlocks(CIbdCoordinator& c) { return c.FetchBlocks(); }
    static int Cause(const CIbdCoordinator& c) { return static_cast<int>(c.m_last_hang_cause); }
    static int CauseHeaderGap() { return static_cast<int>(CIbdCoordinator::HangCause::HEADER_GAP); }
    static int CauseBlockRejected() { return static_cast<int>(CIbdCoordinator::HangCause::BLOCK_REJECTED); }
    static int CauseBlockRejectedOnFork() { return static_cast<int>(CIbdCoordinator::HangCause::BLOCK_REJECTED_ON_FORK); }
    static const SyncStallReport& Report(const CIbdCoordinator& c) { return c.m_last_stall_report; }
    static void AgeRecovery(CIbdCoordinator& c, int seconds) {
        c.m_last_active_recovery_time = std::chrono::steady_clock::now() - std::chrono::seconds(seconds);
    }
    // Moves every site's last print `seconds` into the past.
    static void AgeSiteLogs(CIbdCoordinator& c, int seconds) {
        for (int i = 0; i < CIbdCoordinator::SITE_COUNT; ++i)
            c.m_site_log_time[i] = std::chrono::steady_clock::now() - std::chrono::seconds(seconds);
    }
    // The stale-tip request (P5): stamp the tip, then run the check as the main loop does.
    static void StampTip(CIbdCoordinator& c) { c.StampTipForStaleCheck(); }
    static void StaleCheck(CIbdCoordinator& c, bool idle) { c.MaybeRequestStaleTipHeaders(idle); }
    // HOSTLOOP C4: the governor and the classification.
    static SyncStallReport Classify(CIbdCoordinator& c) { return c.ClassifyStall(); }
    static void Governor(CIbdCoordinator& c) { c.EvaluateStallGovernor(); }
    static long long Interval(const CIbdCoordinator& c) { return c.GovernorIntervalSecs(); }
    static void SetCapacityCause(CIbdCoordinator& c) { c.m_last_hang_cause = CIbdCoordinator::HangCause::PEERS_AT_CAPACITY; }
    static void SetFallbackDone(CIbdCoordinator& c, bool v) { c.m_gap_fallback_done = v; }
    // HDR-REFILL (L-3): the header-stall bookkeeping of the headers sync peer.
    static void SwitchHdrPeer(CIbdCoordinator& c, bool penalize, const char* cause) { c.SwitchHeadersSyncPeer(penalize, cause); }
    static size_t BadHdrPeers(const CIbdCoordinator& c) { return c.m_headers_bad_peers.size(); }
    static int HdrStallCount(const CIbdCoordinator& c) { return c.m_headers_sync_peer_consecutive_stalls; }
    static int HdrSyncPeer(const CIbdCoordinator& c) { return c.m_headers_sync_peer; }
    static void SelectHdrPeer(CIbdCoordinator& c) { c.SelectHeadersSyncPeer(); }
    // HDRSTALL: the headers sync peer, its stall count and the bad-peer set.
    static void SelectHdr(CIbdCoordinator& c) { c.SelectHeadersSyncPeer(); }
    static void SwitchHdr(CIbdCoordinator& c, bool penalize) { c.SwitchHeadersSyncPeer(penalize, "headers stall"); }
    static bool HdrProgress(CIbdCoordinator& c) { return c.CheckHeadersSyncProgress(); }
    static int HdrPeer(const CIbdCoordinator& c) { return c.m_headers_sync_peer; }
    static int HdrStalls(const CIbdCoordinator& c) { return c.m_headers_sync_peer_consecutive_stalls; }
    static bool IsBadHdrPeer(const CIbdCoordinator& c, int id) { return c.m_headers_bad_peers.count(id) != 0; }
    // header manager
    static CHeadersManager::HeaderWithChainWork Take(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        auto it = m.mapHeaders.find(h);
        CHeadersManager::HeaderWithChainWork out = it->second;
        m.mapHeaders.erase(it);
        m.m_bestChainCacheDirty = true;
        m.m_bestChainCache.clear();
        return out;
    }
    static void Put(CHeadersManager& m, const uint256& h, const CHeadersManager::HeaderWithChainWork& e) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.mapHeaders[h] = e;
        m.m_bestChainCacheDirty = true;
        m.m_bestChainCache.clear();
    }
    // Removes the header from the hash map AND the height index (HOSTLOOP C2: the hole the contract names, absent from both).
    static CHeadersManager::HeaderWithChainWork TakeBoth(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        auto it = m.mapHeaders.find(h);
        CHeadersManager::HeaderWithChainWork out = it->second;
        const int height = it->second.height;
        m.mapHeaders.erase(it);
        auto hi = m.mapHeightIndex.find(height);
        if (hi != m.mapHeightIndex.end()) {
            hi->second.erase(h);
            if (hi->second.empty()) m.mapHeightIndex.erase(hi);
        }
        m.m_bestChainCacheDirty = true;
        m.m_bestChainCache.clear();
        return out;
    }
    static void InsertRejected(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.m_rejectedHashes.insert(h);
    }
    static bool HasRejected(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        return m.m_rejectedHashes.count(h) != 0;
    }
    static void SetLastRequestHash(CHeadersManager& m, const uint256& h) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.m_last_request_hash = h;
    }
    static uint256 LastRequestHash(CHeadersManager& m) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        return m.m_last_request_hash;
    }
    static void AgeBreakLog(CHeadersManager& m, int seconds) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.m_chainBreakLogTime = std::chrono::steady_clock::now() - std::chrono::seconds(seconds);
    }
    static void AgeClearPendingLog(CHeadersManager& m, int seconds) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.m_clearPendingLogTime = std::chrono::steady_clock::now() - std::chrono::seconds(seconds);
    }
    // HDRSTALL: headers stored on a competing branch raise this count without raising the best height.
    static void BumpProcessed(CHeadersManager& m) { m.m_headers_processed_count.fetch_add(1); }
    static void SetPending(CHeadersManager& m) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        uint256 h;
        h.data[0] = 0xaa;
        m.m_last_request_hash = h;
    }
};

namespace {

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
void ClearForks() {
    ForkManager& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "hostloop_tests: reset");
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
        const bool r = HostLoopTestAccess::FetchBlocks(*coord);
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

struct CerrCapture {
    std::ostringstream ss;
    std::streambuf* old;
    CerrCapture() : old(std::cerr.rdbuf(ss.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(old); }
    std::string Take() { std::cerr.flush(); return ss.str(); }
};

constexpr int kTipA = 14;       // common chain 0..14, the tip is the block at h = 15 (on the best header chain)
constexpr int kHeight = 15;

// Tip on the best header chain at h = 15, headers h+1..h+z above it, a block-sync peer registered.
struct HoleRig : Rig {
    explicit HoleRig(int z) : Rig(kTipA, 1, z, /*tipOnBest=*/true) { AddPeer(kBlk, kHeight + z); }
    CHeadersManager& HM() { return *ctx.headers_manager; }
    // Removes the header at h+i from the manager's map (a hole in the best-header chain); returns the entry.
    auto Punch(int i) { return HostLoopTestAccess::Take(HM(), Z(i)); }
    // One FetchBlocks call with both streams captured.
    struct Out { bool ret; std::string cout_text; std::string cerr_text; };
    Out Fetch() {
        CoutCapture oc;
        CerrCapture ec;
        const bool r = HostLoopTestAccess::FetchBlocks(*coord);
        return Out{r, oc.Take(), ec.Take()};
    }
    // Adds an index entry for the header at h+i with the given parent and a stored failure stamp.
    CBlockIndex* AddStamped(int i, CBlockIndex* parent) {
        auto p = std::make_unique<CBlockIndex>(MakeHeader(parent->GetBlockHash(), 9000 + static_cast<uint32_t>(i)));
        p->phashBlock = Z(i);
        p->pprev = parent;
        p->nHeight = parent->nHeight + 1;
        p->nChainWork = WorkOf(p->nHeight + 1);
        p->nStatus = CBlockIndex::BLOCK_FAILED_VALID | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(cs.AddBlockIndex(Z(i), std::move(p)));
        return cs.GetBlockIndex(Z(i));
    }
};

BOOST_FIXTURE_TEST_SUITE(hostloop_tests, SlotClockViolationFixture)

// A-01 (RED on the stub): a hole at h+3 with headers up to h+5. FetchBlocks asks for h+1, the best-chain walk
// breaks at h+3, the null-hash branch runs: the cause is HEADER_GAP and the report names the break.
BOOST_AUTO_TEST_CASE(hang_cause_is_header_gap) {
    HoleRig r(5);
    const uint256 missing = r.Z(3);
    r.Punch(3);
    BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());   // precondition: the walk breaks

    const auto out = r.Fetch();
    BOOST_CHECK(!out.ret);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::Cause(*r.coord), HostLoopTestAccess::CauseHeaderGap());
    const SyncStallReport& rep = HostLoopTestAccess::Report(*r.coord);
    BOOST_CHECK(rep.reason == SyncStallReason::HEADER_GAP);
    BOOST_CHECK_EQUAL(rep.break_height, kHeight + 3);
    BOOST_CHECK(rep.missing_parent == missing);
    BOOST_CHECK_EQUAL(rep.chain_height, kHeight);

    // The words the hang line prints: the break height and the missing parent, never the capacity label.
    const std::string words = DescribeSyncStall(rep);
    BOOST_CHECK_MESSAGE(words.find(std::to_string(kHeight + 3)) != std::string::npos, "describe names the break height: [" << words << "]");
    BOOST_CHECK_MESSAGE(words.find(Hex16(missing)) != std::string::npos, "describe names the missing parent: [" << words << "]");
    BOOST_CHECK(words.find("capacity") == std::string::npos);
}

// A-02 (RED on the stub): the block at h+1 carries a stored failure stamp and its parent is the active tip.
BOOST_AUTO_TEST_CASE(hang_cause_is_block_rejected) {
    HoleRig r(1);
    r.AddStamped(1, r.idx.back());   // the tip is the last index entry
    BOOST_REQUIRE(r.cs.GetBlockIndex(r.Z(1))->pprev == r.cs.GetTip());

    const auto out = r.Fetch();
    BOOST_CHECK(!out.ret);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::Cause(*r.coord), HostLoopTestAccess::CauseBlockRejected());
    const SyncStallReport& rep = HostLoopTestAccess::Report(*r.coord);
    BOOST_CHECK(rep.reason == SyncStallReason::BLOCK_REJECTED);
    BOOST_CHECK(rep.block_hash == r.Z(1));
    BOOST_CHECK(DescribeSyncStall(rep).find(Hex16(r.Z(1))) != std::string::npos);
}

// A-02 (RED on the stub): the same stamp, but the stamped block's parent is not the tip.
BOOST_AUTO_TEST_CASE(hang_cause_is_block_rejected_on_fork) {
    HoleRig r(1);
    r.AddStamped(1, r.idx[kTipA]);   // a sibling of the tip: the common chain's last entry
    BOOST_REQUIRE(r.cs.GetBlockIndex(r.Z(1))->pprev != r.cs.GetTip());

    const auto out = r.Fetch();
    BOOST_CHECK(!out.ret);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::Cause(*r.coord), HostLoopTestAccess::CauseBlockRejectedOnFork());
    const SyncStallReport& rep = HostLoopTestAccess::Report(*r.coord);
    BOOST_CHECK(rep.reason == SyncStallReason::BLOCK_REJECTED_ON_FORK);
    BOOST_CHECK(rep.block_hash == r.Z(1));
}

// A-03 (RED on the stub): a null return records the break; a second, different break replaces it.
BOOST_AUTO_TEST_CASE(chain_break_recorded) {
    HoleRig r(5);
    int bh = -1;
    uint256 bp;
    BOOST_CHECK(!r.HM().GetChainBreak(bh, bp));   // nothing recorded before any null return

    CerrCapture ec;
    const auto e3 = r.Punch(3);
    BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());
    BOOST_REQUIRE(r.HM().GetChainBreak(bh, bp));
    BOOST_CHECK_EQUAL(bh, kHeight + 3);
    BOOST_CHECK(bp == r.Z(3));

    // Heal that hole and open a lower one: the record follows the new break.
    HostLoopTestAccess::Put(r.HM(), r.Z(3), e3);
    r.Punch(2);
    BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());
    BOOST_REQUIRE(r.HM().GetChainBreak(bh, bp));
    BOOST_CHECK_EQUAL(bh, kHeight + 2);
    BOOST_CHECK(bp == r.Z(2));
}

// A-03 (RED on the stub): the break line prints once while the limit holds, and again after 60 s; there is no cap
// of ten for the whole process.
BOOST_AUTO_TEST_CASE(chain_break_rate_limited) {
    HoleRig r(5);
    r.Punch(3);
    const std::string key = "header chain break: height=";
    {
        CerrCapture ec;
        for (int i = 0; i < 5; ++i) BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());
        const std::string text = ec.Take();
        BOOST_CHECK_EQUAL(CountOf(text, key), 1);
        BOOST_CHECK(text.find(Hex16(r.Z(3))) != std::string::npos);   // the line carries the missing parent
    }
    {
        CerrCapture ec;
        for (int i = 0; i < 12; ++i) {
            HostLoopTestAccess::AgeBreakLog(r.HM(), 61);
            BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());
        }
        BOOST_CHECK_EQUAL(CountOf(ec.Take(), key), 12);   // each one 61 s after the last: more than ten in one process
    }
}

// A-04 (RED on the stub): ClearPendingSync prints a line without verbose mode, once per 60 s; the recovery firing
// in FetchBlocks prints one line with the reason, once per 60 s.
BOOST_AUTO_TEST_CASE(reset_lines_rate_limited) {
    HoleRig r(5);
    const std::string key = "pending header request cleared";
    // The checks run after the capture ends: Boost writes its own log to stdout.
    std::string text;
    {
        CoutCapture oc;
        r.HM().ClearPendingSync("test reset");   // F6: nothing was pending, so nothing is printed
        text = oc.Take();
    }
    BOOST_CHECK_EQUAL(CountOf(text, key), 0);
    HostLoopTestAccess::SetPending(r.HM());
    {
        CoutCapture oc;
        r.HM().ClearPendingSync("test reset");
        r.HM().ClearPendingSync("test reset");
        text = oc.Take();
    }
    BOOST_CHECK_EQUAL(CountOf(text, key), 1);
    BOOST_CHECK(text.find("test reset") != std::string::npos);
    HostLoopTestAccess::AgeClearPendingLog(r.HM(), 61);
    HostLoopTestAccess::SetPending(r.HM());
    {
        CoutCapture oc;
        r.HM().ClearPendingSync("test reset");
        text = oc.Take();
    }
    BOOST_CHECK_EQUAL(CountOf(text, key), 1);

    r.Punch(3);
    BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());
    const std::string fire = "triggering active header recovery";
    const auto first = r.Fetch();
    BOOST_CHECK_EQUAL(CountOf(first.cout_text, fire), 1);
    BOOST_CHECK(first.cout_text.find("header_gap") != std::string::npos);
    HostLoopTestAccess::AgeRecovery(*r.coord, 31);   // the 30 s throttle passes, the 60 s line limit does not
    const auto second = r.Fetch();
    BOOST_CHECK_EQUAL(CountOf(second.cout_text, fire), 0);
    HostLoopTestAccess::AgeRecovery(*r.coord, 31);
    HostLoopTestAccess::AgeSiteLogs(*r.coord, 61);
    const auto third = r.Fetch();
    BOOST_CHECK_EQUAL(CountOf(third.cout_text, fire), 1);
}

// A-06 (RED at C2): headers 1..H are connected, H+3..B are stored, H+1 and H+2 are absent from the hash map and the height
// index. The recovery firing in FetchBlocks sends one GETHEADERS to the headers peer: its first locator entry is the
// hash at H (the connected prefix), not the best header above the hole, which a peer holding the whole chain would
// answer with nothing.
BOOST_AUTO_TEST_CASE(recovery_locator_below_hole) {
    HoleRig r(5);
    r.AddPeer(kHdr, kHeight + 5);
    PollGapTestAccess::SetHeadersSyncPeer(*r.coord, kHdr);
    HostLoopTestAccess::TakeBoth(r.HM(), r.Z(1));
    HostLoopTestAccess::TakeBoth(r.HM(), r.Z(2));
    BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());   // precondition: the walk breaks above the tip
    const uint256 tip = r.cs.GetTip()->GetBlockHash();
    BOOST_REQUIRE(tip != r.Z(5));

    GetHeadersRecorder rec;
    HostLoopTestAccess::AgeRecovery(*r.coord, 31);
    const auto out = r.Fetch();
    BOOST_CHECK(!out.ret);
    BOOST_REQUIRE_EQUAL(rec.CountTo(kHdr), 1u);
    uint256 first;
    {
        std::lock_guard<std::mutex> l(rec.m);
        first = rec.sent.front().second;
    }
    BOOST_CHECK_MESSAGE(first == tip, "the locator starts at the chain tip " << Hex16(tip) << ", not at " << Hex16(first));
    BOOST_CHECK_MESSAGE(first != r.Z(5), "the locator does not start at the best header above the hole");
}

// HOSTLOOP C3: the rig of the heal cases. Headers 1..H connected, H+1 and H+2 absent from both maps (the entries are kept
// so the missing batch can be sent back), H+3..B stored; a headers peer (kHdr) and a block-sync peer (kBlk).
struct GapRig : HoleRig {
    using Entry = decltype(HostLoopTestAccess::TakeBoth(std::declval<CHeadersManager&>(), std::declval<const uint256&>()));
    Entry e1, e2;
    GapRig() : HoleRig(5) {
        AddPeer(kHdr, kHeight + 5);
        PollGapTestAccess::SetHeadersSyncPeer(*coord, kHdr);
        e1 = HostLoopTestAccess::TakeBoth(HM(), Z(1));
        e2 = HostLoopTestAccess::TakeBoth(HM(), Z(2));
        BOOST_REQUIRE(HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());
    }
    uint256 Tip() { return cs.GetTip()->GetBlockHash(); }
    // One recovery firing: the 30 s throttle has passed.
    Out Fire() {
        HostLoopTestAccess::AgeRecovery(*coord, 31);
        return Fetch();
    }
    // The reply carrying the two missing headers, from `peer` (a connecting HEADERS message).
    bool Reply(int peer) {
        HeadersMessageFacts facts;
        return QueueForTest(HM(), peer, {e1.header, e2.header}, &facts, true);
    }
    // A connecting reply that stores nothing: headers 2 and 3 of the common chain, shared history. Its fast path then
    // asks for more headers (an entry for the peer); the peer's answer to that is modelled by clearing the entry.
    bool SharedHistoryReply(int peer) {
        HeadersMessageFacts facts;
        const bool ok = QueueForTest(HM(), peer, {MakeHeader(ids[1], 1002), MakeHeader(ids[2], 1003)}, &facts, true);
        PollGapTestAccess::ClearEntry(HM(), peer);
        return ok;
    }
    // Arms the stale-tip request: both peers handshaken, the tip stamped, a frozen clock moved past three block times.
    void ArmStaleTip() {
        PeerDownloadClockTestMode::Enable();
        ctx.download_clock->FreezeForTest();
        ctx.peer_manager->OnPeerHandshakeComplete(kHdr, kHeight + 5, false);
        ctx.peer_manager->OnPeerHandshakeComplete(kBlk, kHeight + 5, false);
        HostLoopTestAccess::StampTip(*coord);
        AdvanceClock(3LL * Dilithion::g_chainParams->blockTime + 1);
    }
    void AdvanceClock(long long secs) {
        BOOST_REQUIRE(ctx.download_clock->AdvanceForTest(std::chrono::seconds(secs)));
    }
};

struct ValidationThread {
    CHeadersManager& m;
    explicit ValidationThread(CHeadersManager& hm) : m(hm) { BOOST_REQUIRE(m.StartValidationThread()); }
    ~ValidationThread() { m.StopValidationThread(); }
};

// A-07 (C3): with the stale-tip request armed, the first recovery firing asks the headers peer from the chain tip; the
// stale-tip request skips that peer and asks the other; once the missing batch arrives, FetchBlocks asks for the first
// missing height, within two sends to the recovery peer.
BOOST_AUTO_TEST_CASE(hole_healed_then_fetch_resumes) {
    GapRig r;
    ValidationThread vt(r.HM());
    GetHeadersRecorder rec;
    r.ArmStaleTip();

    r.Fire();
    BOOST_REQUIRE_EQUAL(rec.CountTo(kHdr), 1u);
    BOOST_CHECK_MESSAGE(rec.sent.front().second == r.Tip(), "the recovery send starts at the chain tip");

    HostLoopTestAccess::StaleCheck(*r.coord, true);
    BOOST_CHECK_EQUAL(rec.CountTo(kHdr), 1u);   // the stale-tip request leaves the recovery peer alone
    BOOST_REQUIRE_EQUAL(rec.CountTo(kBlk), 1u); // and is live on the other
    BOOST_CHECK_MESSAGE(rec.sent.back().second != r.Tip(), "the stale-tip request keeps its own start");

    BOOST_REQUIRE(r.Reply(kHdr));
    BOOST_REQUIRE_MESSAGE(!r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull(), "the missing batch closes the hole");
    BOOST_CHECK_LE(rec.CountTo(kHdr), 2u);
    const auto out = r.Fetch();
    BOOST_CHECK(out.ret);
    BOOST_CHECK_MESSAGE(r.TrackedSet().count(kHeight + 1) == 1, "the first missing height is requested");
}

// A-07 (C3): a firing the limiter refuses prints `recovery deferred`, sends nothing, leaves the pending-request state
// as it was, and rotates no peer.
BOOST_AUTO_TEST_CASE(recovery_limiter_refused) {
    GapRig r;
    GetHeadersRecorder rec;
    r.Fire();
    BOOST_REQUIRE_EQUAL(rec.CountTo(kHdr), 1u);
    HostLoopTestAccess::SetLastRequestHash(r.HM(), r.Z(5));   // pending state a refused firing must not clear

    const auto out = r.Fire();
    BOOST_CHECK_EQUAL(rec.CountTo(kHdr), 1u);
    BOOST_CHECK_EQUAL(CountOf(out.cout_text, "recovery deferred: request outstanding"), 1);
    BOOST_CHECK_EQUAL(CountOf(out.cout_text, "pending header request cleared"), 0);
    BOOST_CHECK(HostLoopTestAccess::LastRequestHash(r.HM()) == r.Z(5));
    BOOST_CHECK_EQUAL(r.coord->GetHeadersSyncPeer(), kHdr);
}

// A-07 (C3): the recovery peer never answers. P5 skips it for the first two refused firings and is released on the third.
BOOST_AUTO_TEST_CASE(recovery_peer_silent_releases_p5) {
    GapRig r;
    GetHeadersRecorder rec;
    r.ArmStaleTip();
    r.Fire();                                   // the one send; the peer stays silent
    BOOST_REQUIRE_EQUAL(rec.CountTo(kHdr), 1u);
    HostLoopTestAccess::StaleCheck(*r.coord, true);   // P5 asks the other peer (and skipped the recovery peer)
    BOOST_REQUIRE_EQUAL(rec.CountTo(kBlk), 1u);

    r.Fire();
    r.Fire();                                   // two refused firings
    BOOST_REQUIRE_EQUAL(rec.CountTo(kHdr), 1u);
    PollGapTestAccess::AgeRequests(r.HM(), 130);      // the entries are old enough for the limiter to admit anything
    r.AdvanceClock(46);
    HostLoopTestAccess::StaleCheck(*r.coord, true);
    BOOST_CHECK_MESSAGE(rec.CountTo(kHdr) == 1u, "P5 still skips the recovery peer after two refused firings");

    PollGapTestAccess::SeedOutstandingRequest(r.HM(), kHdr, 10);   // the peer is still holding the slot
    r.Fire();                                   // the third refused firing
    BOOST_REQUIRE_EQUAL(rec.CountTo(kHdr), 1u);
    PollGapTestAccess::AgeRequests(r.HM(), 130);
    r.AdvanceClock(46);
    HostLoopTestAccess::StaleCheck(*r.coord, true);
    BOOST_CHECK_MESSAGE(rec.CountTo(kHdr) == 2u, "P5 is released after three refused firings");
}

// A-07 (C3): the missing parent is in the rejected-header memo. The recovery send erases it and says so, and the
// batch that carries it is then accepted.
BOOST_AUTO_TEST_CASE(recovery_clears_memo) {
    GapRig r;
    ValidationThread vt(r.HM());
    GetHeadersRecorder rec;
    HostLoopTestAccess::InsertRejected(r.HM(), r.Z(2));   // the break record names the header at H+2
    const auto out = r.Fire();
    BOOST_REQUIRE_EQUAL(rec.CountTo(kHdr), 1u);
    BOOST_CHECK(!HostLoopTestAccess::HasRejected(r.HM(), r.Z(2)));
    BOOST_CHECK_EQUAL(CountOf(out.cout_text, "was in the rejected-header memo"), 1);
    BOOST_CHECK(out.cout_text.find(Hex16(r.Z(2))) != std::string::npos);
    BOOST_REQUIRE(r.Reply(kHdr));
    BOOST_CHECK_MESSAGE(!r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull(), "the once-rejected header re-enters");
}

// A-07 (C3): three recovery sends are answered by connecting replies that store nothing (shared history); the hole is
// still there. The fourth firing clears the stored headers above the chain tip, says which heights, and asks again.
BOOST_AUTO_TEST_CASE(hole_fast_path_fallback) {
    GapRig r;
    ValidationThread vt(r.HM());
    GetHeadersRecorder rec;
    for (int i = 0; i < 3; ++i) {
        const auto out = r.Fire();
        BOOST_CHECK_EQUAL(CountOf(out.cout_text, "clearing stored headers above height"), 0);
        BOOST_REQUIRE(r.SharedHistoryReply(kHdr));
        BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());   // the reply healed nothing
    }
    BOOST_CHECK_EQUAL(r.HM().GapRecoveryConnectedReplies(), 3);
    BOOST_REQUIRE(r.HM().HaveHeader(r.Z(5)));
    const size_t before = rec.CountTo(kHdr);

    const auto out = r.Fire();
    BOOST_CHECK_EQUAL(CountOf(out.cout_text, "clearing stored headers above height " + std::to_string(kHeight)), 1);
    BOOST_CHECK(out.cout_text.find("removing heights " + std::to_string(kHeight + 1) + "-" + std::to_string(kHeight + 5)) != std::string::npos);
    BOOST_CHECK(!r.HM().HaveHeader(r.Z(5)));
    BOOST_CHECK_EQUAL(rec.CountTo(kHdr), before + 1);
}

// A-07 (C3): two answered sends, then the hole moves (the header at H+2 returns, the one at H+1 is still missing). The
// count starts over, so a third answered send in all does not reach the fallback.
BOOST_AUTO_TEST_CASE(fallback_not_on_moved_break) {
    GapRig r;
    ValidationThread vt(r.HM());
    GetHeadersRecorder rec;
    std::string all;
    for (int i = 0; i < 2; ++i) {
        all += r.Fire().cout_text;
        BOOST_REQUIRE(r.SharedHistoryReply(kHdr));
    }
    HostLoopTestAccess::Put(r.HM(), r.Z(2), r.e2);    // the break moves down to H+1
    BOOST_REQUIRE(r.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());
    int bh = -1;
    uint256 bp;
    BOOST_REQUIRE(r.HM().GetChainBreak(bh, bp));
    BOOST_REQUIRE(bp == r.Z(1));
    all += r.Fire().cout_text;                        // a send on the new hole: answered sends in all would be three
    BOOST_REQUIRE(r.SharedHistoryReply(kHdr));
    all += r.Fire().cout_text;
    BOOST_CHECK_EQUAL(CountOf(all, "clearing stored headers above height"), 0);
    BOOST_CHECK(r.HM().HaveHeader(r.Z(5)));
}

// HDR-REFILL round 2, Q4 / L-1. The fallback clears the stored headers BEFORE it asks the per-peer
// limiter for its own refill request (SendGapRecovery: ClearAboveHeight, then RecoverHeaderGap). The
// third answered reply's own continuation request leaves an entry for the peer, so the firing after
// it clears the headers and the refill request is DEFERRED: nothing is sent.
// CURRENT: the headers are gone, no request goes out, and the log prints "recovery deferred".
// WANTED: the clear happens only once the refill request has been admitted, or the request is not
// refused by the entry its own episode left.
// Row kind: PIN of current requester-side behaviour, not a guard of the HDRREPLY fix: it does not depend on node.h and
// cannot fail on any mutant of GetHeadersBrake. It fails when the requester-side behaviour it pins changes.
BOOST_AUTO_TEST_CASE(fallback_wipes_before_its_refill_request_CURRENT) {
    GapRig r;
    ValidationThread vt(r.HM());
    GetHeadersRecorder rec;
    for (int i = 0; i < 3; ++i) {
        r.Fire();
        BOOST_REQUIRE(r.SharedHistoryReply(kHdr));
    }
    BOOST_REQUIRE_EQUAL(r.HM().GapRecoveryConnectedReplies(), 3);
    // The peer is slow or braked on the continuation the third reply caused: its entry is still there.
    PollGapTestAccess::SeedOutstandingRequest(r.HM(), kHdr, 10);
    BOOST_REQUIRE(r.HM().HaveHeader(r.Z(5)));
    const size_t before = rec.CountTo(kHdr);

    const auto out = r.Fire();
    BOOST_CHECK_EQUAL(CountOf(out.cout_text, "clearing stored headers above height " + std::to_string(kHeight)), 1);
    BOOST_CHECK(!r.HM().HaveHeader(r.Z(5)));                  // the headers are cleared ...
    BOOST_CHECK_EQUAL(rec.CountTo(kHdr), before);             // ... and no refill request was sent
    BOOST_CHECK_EQUAL(CountOf(out.cout_text, "recovery deferred: request outstanding"), 1);

    // A later firing in the same episode does not clear again (fallback done) and is deferred too while the entry stands.
    const auto out2 = r.Fire();
    BOOST_CHECK_EQUAL(CountOf(out2.cout_text, "clearing stored headers above height"), 0);
    BOOST_CHECK_EQUAL(rec.CountTo(kHdr), before);
}

// HDR-REFILL round 2, Q4 / L-2. Any CONNECTING headers message from the recovery peer while a
// recovery request is awaiting counts as its reply (NoteConnectingReplyLocked looks at the peer id and
// the awaiting flag only). Here each recovery send is "answered" by a one-header connecting message
// that is a block announcement, not an answer to the recovery request; the recovery request itself is
// never answered. CURRENT: after three such sends the fourth firing clears the stored headers, with
// no real reply ever received. WANTED: the reply is tied to the request (for example, it must carry
// the recovery request's locator range), so an announcement does not count.
// Row kind: PIN of current requester-side behaviour, not a guard of the HDRREPLY fix: it does not depend on node.h and
// cannot fail on any mutant of GetHeadersBrake. It fails when the requester-side behaviour it pins changes.
BOOST_AUTO_TEST_CASE(announcement_counts_as_recovery_reply_CURRENT) {
    GapRig r;
    ValidationThread vt(r.HM());
    GetHeadersRecorder rec;
    for (int i = 0; i < 3; ++i) {
        r.Fire();                                              // a recovery send; the peer does not answer it
        BOOST_CHECK_EQUAL(r.HM().GapRecoveryConnectedReplies(), i);
        HeadersMessageFacts facts;                             // one header that connects: a block announcement
        BOOST_REQUIRE(QueueForTest(r.HM(), kHdr, {MakeHeader(r.ids[1], 1002)}, &facts, true));
        PollGapTestAccess::ClearEntry(r.HM(), kHdr);           // the continuation it caused is answered
        BOOST_CHECK_EQUAL(r.HM().GapRecoveryConnectedReplies(), i + 1);   // counted as the reply
    }
    BOOST_REQUIRE(r.HM().HaveHeader(r.Z(5)));
    const auto out = r.Fire();
    BOOST_CHECK_EQUAL(CountOf(out.cout_text, "clearing stored headers above height " + std::to_string(kHeight)), 1);
    BOOST_CHECK(!r.HM().HaveHeader(r.Z(5)));
}


// ---------------------------------------------------------------------------------------------------------------------
// HOSTLOOP C4: the stall governor (A-08..A-11) and the gap recovery's reading of ClassifyStall().
// ---------------------------------------------------------------------------------------------------------------------

// Governor rig: the download clock frozen, the tip stamped on it, and an empty snapshot in the store.
void PrepGovernor(Rig& r) {
    PeerDownloadClockTestMode::Enable();
    r.ctx.download_clock->FreezeForTest();
    HostLoopTestAccess::StampTip(*r.coord);
    GlobalSyncStallStore().Publish(SyncStallSnapshot{});
}
void AdvanceGov(Rig& r, long long secs) {
    BOOST_REQUIRE(r.ctx.download_clock->AdvanceForTest(std::chrono::seconds(secs)));
}
struct GovOut { std::string out; std::string err; };
GovOut RunGovernor(Rig& r) {
    CoutCapture oc;
    CerrCapture ec;
    HostLoopTestAccess::Governor(*r.coord);
    return GovOut{oc.Take(), ec.Take()};
}
// The tip moves to the previous entry of the common chain, as a connected block would move it.
void MoveTip(Rig& r) {
    r.cs.SetTip(r.idx[kTipA]);
    HostLoopTestAccess::StampTip(*r.coord);
}
struct InfoLevel {
    LogLevel saved{CLoggingConfig::GetInstance().GetLogLevel()};
    InfoLevel() { CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_INFO); }
    ~InfoLevel() { CLoggingConfig::GetInstance().SetLogLevel(saved); }
};

// A server that serves getblockchaininfo from an empty temporary database; the stall field is read from the store.
struct RpcRig {
    std::string db_path;
    CBlockchainDB db;
    CChainState cs;
    CRPCServer srv{0};   // port 0: never starts a listener; dispatch only
    RpcRig() {
        db_path = (std::filesystem::temp_directory_path() /
                   ("hostloop_c4_rpc_" + std::to_string(static_cast<long long>(
                        std::chrono::steady_clock::now().time_since_epoch().count())))).string();
        std::error_code ec;
        std::filesystem::remove_all(db_path, ec);
        BOOST_REQUIRE(db.Open(db_path, true));
        uint256 best;
        std::memset(best.data, 0, 32);
        best.data[0] = 0x42;
        BOOST_REQUIRE(db.WriteBestBlock(best));
        srv.RegisterBlockchain(&db);
        srv.RegisterChainState(&cs);
    }
    ~RpcRig() {
        db.Close();
        std::error_code ec;
        std::filesystem::remove_all(db_path, ec);
    }
};

constexpr const char* kStalledLine = "sync stalled:";

// A-08 (RED at C4 step b): the governor fires at elapsed >= interval, never before, and only after two evaluations with
// headers ahead at least 30 s apart; it never fires when no header is ahead.
BOOST_AUTO_TEST_CASE(governor_threshold) {
    InfoLevel lvl;
    HoleRig r(5);
    PrepGovernor(r);
    const long long I = HostLoopTestAccess::Interval(*r.coord);
    BOOST_REQUIRE_GE(I, 600);

    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, kStalledLine), 0);   // the first evaluation of the run
    AdvanceGov(r, I - 1);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, kStalledLine), 0);   // one second short of the interval
    BOOST_CHECK(!GlobalSyncStallStore().Read().stalled);
    AdvanceGov(r, 1);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, kStalledLine), 1);   // exactly the interval
    BOOST_CHECK(GlobalSyncStallStore().Read().stalled);

    // The tip has been still for longer than the interval, but headers were first seen ahead only now: wait 30 s.
    HoleRig r2(5);
    PrepGovernor(r2);
    AdvanceGov(r2, I + 100);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r2).err, kStalledLine), 0);  // the first evaluation of the run
    AdvanceGov(r2, 29);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r2).err, kStalledLine), 0);
    AdvanceGov(r2, 1);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r2).err, kStalledLine), 1);

    // No header above the tip: nothing to fetch, nothing stalled, however long the tip is still.
    HoleRig r3(0);
    PrepGovernor(r3);
    RunGovernor(r3);
    AdvanceGov(r3, 3 * I);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r3).err, kStalledLine), 0);
    AdvanceGov(r3, 60);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r3).err, kStalledLine), 0);
    BOOST_CHECK(!GlobalSyncStallStore().Read().stalled);
}

// A-09 (RED at C4 step b): at most one line per interval while nothing changes; one `sync resumed` line when the tip
// moves, and the report clears.
BOOST_AUTO_TEST_CASE(governor_rate_and_resume) {
    InfoLevel lvl;
    HoleRig r(5);
    PrepGovernor(r);
    const long long I = HostLoopTestAccess::Interval(*r.coord);
    RunGovernor(r);
    AdvanceGov(r, I);
    BOOST_REQUIRE_EQUAL(CountOf(RunGovernor(r).err, kStalledLine), 1);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, kStalledLine), 0);   // the same instant: no second line
    AdvanceGov(r, I - 1);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, kStalledLine), 0);
    AdvanceGov(r, 1);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, kStalledLine), 1);   // a full interval later: the next line
    BOOST_CHECK(GlobalSyncStallStore().Read().stalled);

    MoveTip(r);
    const GovOut moved = RunGovernor(r);
    BOOST_CHECK_EQUAL(CountOf(moved.out, "sync resumed"), 1);
    BOOST_CHECK_EQUAL(CountOf(moved.err, kStalledLine), 0);
    BOOST_CHECK(!GlobalSyncStallStore().Read().stalled);
    BOOST_CHECK_EQUAL(GlobalSyncStallStore().Read().reason, "NONE");
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).out, "sync resumed"), 0); // once
}

// A-09 tail (C4, carry-over from C3): the fallback has fired and the header gap still holds two governor intervals
// later: one CRITICAL `header gap not healing`, once; a gap that heals in the meantime prints nothing.
BOOST_AUTO_TEST_CASE(gap_not_healing_critical) {
    InfoLevel lvl;
    GapRig r;
    PrepGovernor(r);
    const long long I = HostLoopTestAccess::Interval(*r.coord);
    HostLoopTestAccess::SetFallbackDone(*r.coord, true);   // the fallback fired (hole_fast_path_fallback drives it)
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, "header gap not healing"), 0);
    AdvanceGov(r, 2 * I - 1);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, "header gap not healing"), 0);
    AdvanceGov(r, 1);
    const GovOut at = RunGovernor(r);
    BOOST_CHECK_EQUAL(CountOf(at.err, "header gap not healing"), 1);
    BOOST_CHECK(at.err.find("CRITICAL") != std::string::npos);
    BOOST_CHECK(at.err.find(Hex16(r.Z(2))) != std::string::npos);      // the break record: the missing parent
    AdvanceGov(r, 2 * I);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(r).err, "header gap not healing"), 0);   // once

    GapRig h;
    PrepGovernor(h);
    HostLoopTestAccess::SetFallbackDone(*h.coord, true);
    RunGovernor(h);
    HostLoopTestAccess::Put(h.HM(), h.Z(1), h.e1);
    HostLoopTestAccess::Put(h.HM(), h.Z(2), h.e2);
    BOOST_REQUIRE(!h.HM().GetRandomXHashAtHeight(kHeight + 1).IsNull());
    AdvanceGov(h, 2 * I);
    BOOST_CHECK_EQUAL(CountOf(RunGovernor(h).err, "header gap not healing"), 0);
}

// A-10 (RED at C4 step b): the reasons. A hole is HEADER_GAP; a stamped first missing block is BLOCK_REJECTED when its
// parent is the tip (the governor's line carries the restart hint) and BLOCK_REJECTED_ON_FORK otherwise; no peer while
// headers are ahead is NO_PEER; a block-sync peer at capacity is PEER_AT_CAPACITY; nothing wrong is NONE.
BOOST_AUTO_TEST_CASE(governor_reasons) {
    InfoLevel lvl;
    {
        GapRig r;
        const SyncStallReport rep = HostLoopTestAccess::Classify(*r.coord);
        BOOST_CHECK(rep.reason == SyncStallReason::HEADER_GAP);
        BOOST_CHECK_EQUAL(rep.chain_height, kHeight);
        BOOST_CHECK_EQUAL(rep.header_height, kHeight + 5);
        BOOST_CHECK(rep.missing_parent == r.Z(2));   // the walk from the best header meets the hole at the header at H+2
        BOOST_CHECK_GT(rep.break_height, 0);
    }
    {
        HoleRig r(1);
        r.AddStamped(1, r.idx.back());
        const SyncStallReport rep = HostLoopTestAccess::Classify(*r.coord);
        BOOST_CHECK(rep.reason == SyncStallReason::BLOCK_REJECTED);
        BOOST_CHECK(rep.block_hash == r.Z(1));
        PrepGovernor(r);
        const long long I = HostLoopTestAccess::Interval(*r.coord);
        RunGovernor(r);
        AdvanceGov(r, I);
        const GovOut g = RunGovernor(r);
        BOOST_CHECK_EQUAL(CountOf(g.err, kStalledLine), 1);
        BOOST_CHECK(g.err.find("a restart re-judges this block once under the current rules") != std::string::npos);
        BOOST_CHECK_EQUAL(GlobalSyncStallStore().Read().reason, "BLOCK_REJECTED");
    }
    {
        HoleRig r(1);
        r.AddStamped(1, r.idx[kTipA]);
        const SyncStallReport rep = HostLoopTestAccess::Classify(*r.coord);
        BOOST_CHECK(rep.reason == SyncStallReason::BLOCK_REJECTED_ON_FORK);
        BOOST_CHECK(rep.block_hash == r.Z(1));
    }
    {
        HoleRig r(5);
        BOOST_CHECK(HostLoopTestAccess::Classify(*r.coord).reason == SyncStallReason::NONE);
        HostLoopTestAccess::SetCapacityCause(*r.coord);
        BOOST_CHECK(HostLoopTestAccess::Classify(*r.coord).reason == SyncStallReason::PEER_AT_CAPACITY);
        r.ctx.peer_manager->RemoveNode(kBlk);
        BOOST_CHECK(HostLoopTestAccess::Classify(*r.coord).reason == SyncStallReason::NO_PEER);
    }
    {
        HoleRig r(0);   // no header above the tip: nothing to classify, whatever the last hang cause was
        HostLoopTestAccess::SetCapacityCause(*r.coord);
        BOOST_CHECK(HostLoopTestAccess::Classify(*r.coord).reason == SyncStallReason::NONE);
    }
}

// The gap recovery reads the same classification the governor reports (contract sec 2.2): the recovery owns the slot of
// its peer only while ClassifyStall() reports HEADER_GAP. Here the hole is closed without a FetchBlocks pass, so the
// coordinator's own episode record still says "recovering": the classification decides, and P5 is released at once.
BOOST_AUTO_TEST_CASE(gap_ownership_follows_classification) {
    GapRig r;
    GetHeadersRecorder rec;
    r.ArmStaleTip();
    r.Fire();
    BOOST_REQUIRE_EQUAL(rec.CountTo(kHdr), 1u);
    HostLoopTestAccess::StaleCheck(*r.coord, true);
    BOOST_CHECK_EQUAL(rec.CountTo(kHdr), 1u);   // owned while the gap is classified
    BOOST_REQUIRE_EQUAL(rec.CountTo(kBlk), 1u);

    HostLoopTestAccess::Put(r.HM(), r.Z(1), r.e1);
    HostLoopTestAccess::Put(r.HM(), r.Z(2), r.e2);
    BOOST_REQUIRE(HostLoopTestAccess::Classify(*r.coord).reason != SyncStallReason::HEADER_GAP);
    PollGapTestAccess::AgeRequests(r.HM(), 130);
    r.AdvanceClock(46);
    HostLoopTestAccess::StaleCheck(*r.coord, true);
    BOOST_CHECK_MESSAGE(rec.CountTo(kHdr) == 2u, "no HEADER_GAP: P5 asks the former recovery peer again");
}

// A-11 (RED at C4 step b): getblockchaininfo.sync_stall. Healthy: stalled false, reason NONE. Stalled (frozen clock past
// the interval, headers ahead): stalled true with the reason, the height it began at and the seconds.
BOOST_AUTO_TEST_CASE(sync_stall_rpc_healthy) {
    GlobalSyncStallStore().Publish(SyncStallSnapshot{});
    RpcRig rpc;
    const std::string json = rpc.srv.InvokeRPCForTest("getblockchaininfo", "[]");
    BOOST_CHECK(json.find("\"sync_stall\":{\"stalled\":false,\"since_height\":-1,\"seconds\":0,\"reason\":\"NONE\"") != std::string::npos);
    BOOST_CHECK(json.find("\"activation_halt_reason\":\"\",\"sync_stall\"") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(sync_stall_rpc_stalled) {
    InfoLevel lvl;
    GapRig r;
    PrepGovernor(r);
    const long long I = HostLoopTestAccess::Interval(*r.coord);
    RunGovernor(r);
    AdvanceGov(r, I + 30);
    RunGovernor(r);
    RpcRig rpc;
    const std::string json = rpc.srv.InvokeRPCForTest("getblockchaininfo", "[]");
    BOOST_CHECK(json.find("\"stalled\":true") != std::string::npos);
    BOOST_CHECK(json.find("\"since_height\":" + std::to_string(kHeight) + ",\"seconds\":" + std::to_string(I + 30) + ",\"reason\":\"HEADER_GAP\"") != std::string::npos);
    BOOST_CHECK(json.find("\"detail\":\"") != std::string::npos);
    GlobalSyncStallStore().Publish(SyncStallSnapshot{});
}

// The governor is wired into Tick: Ticks on a stalled rig publish the report.
BOOST_AUTO_TEST_CASE(governor_runs_in_tick) {
    InfoLevel lvl;
    HoleRig r(5);
    PrepGovernor(r);
    const long long I = HostLoopTestAccess::Interval(*r.coord);
    {
        CoutCapture oc;
        CerrCapture ec;
        r.coord->Tick();
        AdvanceGov(r, I + 30);
        r.coord->Tick();
        r.coord->Tick();
    }
    BOOST_CHECK(GlobalSyncStallStore().Read().stalled);
    GlobalSyncStallStore().Publish(SyncStallSnapshot{});
}


// A-18 (HOSTLOOP C6): each of the three parent-walk places prints one rate-limited line when a known parent height is
// more than MAX_REORG_DEPTH above the chain, one line with the word "not known" when the height is unknown, and none at
// exactly the bound. The limit is one per 60 s per place, and the places do not share it. The printing is the only
// effect: the function returns whether it printed and touches nothing else.
BOOST_AUTO_TEST_CASE(parent_walk_line_per_site) {
    using Clock = std::chrono::steady_clock;
    const int bound = Consensus::MAX_REORG_DEPTH;
    const int chain = 1000;
    uint256 parent;
    parent.data[0] = 0xab;
    const Clock::time_point t0 = Clock::now();
    const ParentWalkSite sites[3] = {ParentWalkSite::ORPHAN_NOT_IN_CHAINSTATE, ParentWalkSite::ORPHAN_PARENT_IN_HEADERS,
                                     ParentWalkSite::FETCH_PARENT_BY_HASH};
    ParentWalkLog log;
    std::string text;
    {
        CoutCapture oc;
        // At exactly the bound: nothing, at any place.
        for (const ParentWalkSite s : sites) BOOST_CHECK(!log.Note(s, chain + bound, parent, chain, t0));
        // One above the bound: each place prints one line naming itself and the two heights.
        for (const ParentWalkSite s : sites) BOOST_CHECK(log.Note(s, chain + bound + 1, parent, chain, t0));
        text = oc.Take();
    }
    for (const ParentWalkSite s : sites) {
        BOOST_CHECK_EQUAL(CountOf(text, std::string("(") + ParentWalkSiteName(s) + ")"), 1);
    }
    BOOST_CHECK_MESSAGE(text.find("parent height " + std::to_string(chain + bound + 1)) != std::string::npos, text);
    BOOST_CHECK_MESSAGE(text.find("chain height " + std::to_string(chain)) != std::string::npos, text);

    // Within 60 s: nothing more from the same place. After 60 s: one again.
    {
        CoutCapture oc;
        BOOST_CHECK(!log.Note(sites[0], chain + 500, parent, chain, t0 + std::chrono::seconds(59)));
        text = oc.Take();
    }
    BOOST_CHECK_EQUAL(CountOf(text, "asking a peer for a parent block"), 0);
    {
        CoutCapture oc;
        BOOST_CHECK(log.Note(sites[0], chain + 500, parent, chain, t0 + std::chrono::seconds(60)));
        BOOST_CHECK(!log.Note(sites[0], chain + 500, parent, chain, t0 + std::chrono::seconds(61)));
        text = oc.Take();
    }
    BOOST_CHECK_EQUAL(CountOf(text, "asking a peer for a parent block"), 1);

    // An unknown parent height prints one line per place, with its own wording, and is limited the same way.
    ParentWalkLog log2;
    {
        CoutCapture oc;
        for (const ParentWalkSite s : sites) {
            BOOST_CHECK(log2.Note(s, -1, parent, chain, t0));
            BOOST_CHECK(!log2.Note(s, 0, parent, chain, t0 + std::chrono::seconds(10)));
        }
        text = oc.Take();
    }
    BOOST_CHECK_EQUAL(CountOf(text, "parent height not known"), 3);
    BOOST_CHECK_MESSAGE(text.find("chain height " + std::to_string(chain)) != std::string::npos, text);
}


// HDR-REFILL (L-3): the two "_CURRENT" pins of the old requester-side behaviour (a stalling header peer
// was never marked bad, because the reselect zeroed its stall count) were removed when PR 14
// (fix/ibd stalling headers peer, 365532f4 and 0caabcbd) changed that behaviour in the v4.6.0 candidate.
// Each pin said it "fails when the requester-side behaviour it pins changes", and the one-peer pin did.
// The two-peer pin still passed, but only because the pool-exhausted valve clears the set after both
// peers are marked, so it no longer tested anything. The WANTED behaviour is covered by PR 14's tests:
//   header_stall_counter_second_peer_takes_over_after_three_stalls (two peers: marked bad at 3, the other is used)
//   header_stall_counter_one_peer_node_keeps_its_only_peer          (one peer: counts 1, 2, valve, keeps the peer)
// plus the progress, fork-progress, unpenalized-rotation and catch-up cases below.

// HDRREPLY amendment R, H-01. One whole episode with the amended GetHeadersBrake as the serving connection: the real
// rig runs the recovery sends and the fallback clear (the send hook records each request; the brake decides whether the
// request is answered; an answered send is answered with a connecting reply that stores nothing, as in
// hole_fast_path_fallback; a refused send leaves its outstanding entry, which the limiter lets go after 120 s). After the
// clear, the refill of 160,000 headers is modelled over the same connection with the requester's stall timer (120 s plus
// 1 ms per missing header; each reply triggers the next request from the last header). The connection had served those
// heights before. The rig's header map is small, so the continuation walk of the refill is the model, not the rig.
// Every request recorded for the headers peer is charged to the brake, before and after the clear (the sync-state update
// and a full Tick run after it); the passes spent are recorded. Expected: 0 stall timeouts after the clear, passes == 1 on this rig (R.1).
BOOST_AUTO_TEST_CASE(refill_episode_with_amended_brake) {
    constexpr int kB = static_cast<int>(Consensus::MAX_HEADERS_RESULTS);
    const int N = 160000;
    const int sTip = N + 100000;
    GapRig r;
    ValidationThread vt(r.HM());
    GetHeadersRecorder rec;
    GetHeadersBrake brake;
    int64_t t = 100000;
    for (int base = 0; base < N; base += kB) BOOST_REQUIRE(brake.Admit(base, sTip, t));
    t += 1000;

    // Every request the requester side records for the headers peer is charged to the brake, at the height of the
    // first locator entry (the common block it starts after; kHeight when the rig's index does not know the hash).
    size_t seen = 0;
    int64_t lastSend = -1;
    int servedBefore = 0, refusedBefore = 0, firings = 0, charged = 0, unresolved = 0;
    bool cleared = false, refillAdmitted = false;
    auto charge = [&](bool& anyAdmitted) {
        std::vector<uint256> fresh;
        {
            std::lock_guard<std::mutex> l(rec.m);
            for (size_t i = seen; i < rec.sent.size(); ++i)
                if (rec.sent[i].first == kHdr) fresh.push_back(rec.sent[i].second);
            seen = rec.sent.size();
        }
        anyAdmitted = false;
        for (const uint256& h : fresh) {
            const CBlockIndex* bi = r.cs.GetBlockIndex(h);
            if (!bi) ++unresolved;
            ++charged;
            if (brake.Admit(bi ? bi->nHeight : kHeight, sTip, t)) anyAdmitted = true;
        }
        return !fresh.empty();
    };
    while (!cleared && firings < 40) {
        ++firings;
        t += 31;
        if (lastSend >= 0 && t - lastSend >= 120) PollGapTestAccess::AgeRequests(r.HM(), 130);
        const auto out = r.Fire();
        cleared = CountOf(out.cout_text, "clearing stored headers above height") != 0;
        bool admitted = false;
        const bool sent = charge(admitted);
        if (sent) lastSend = t;
        if (cleared) {
            refillAdmitted = admitted;
        } else if (admitted) {
            ++servedBefore;
            BOOST_REQUIRE(r.SharedHistoryReply(kHdr));
        } else if (sent) {
            ++refusedBefore;
        }
    }
    BOOST_REQUIRE_MESSAGE(cleared, "the fallback ran within " << firings << " firings");
    BOOST_CHECK(!r.HM().HaveHeader(r.Z(5)));

    // After the clear the rig runs what it can: the sync-state update and a full Tick (the catch-up), then, for each
    // request the brake serves, the connecting reply whose fast path asks again. Every send is charged.
    int postRounds = 0;
    for (int round = 0; round < 4; ++round) {
        t += 31;
        {
            CoutCapture oc;
            CerrCapture ec;
            PollGapTestAccess::UpdateState(*r.coord);
            r.coord->Tick();
        }
        bool admitted = false;
        const bool sent = charge(admitted);
        ++postRounds;
        if (admitted) {
            refillAdmitted = true;
            r.SharedHistoryReply(kHdr);
            bool echoAdmitted = false;
            charge(echoAdmitted);
        }
    }

    int have = refillAdmitted ? kB : 0;
    bool progress = refillAdmitted;
    int stalls = 0;
    int64_t waited = 0;
    while (have < N && stalls < 100) {
        if (!progress) {
            const int64_t w = 120 + (N - have + 999) / 1000;
            t += w;
            waited += w;
            ++stalls;
        }
        progress = false;
        while (have < N && brake.Admit(kHeight + have, sTip, t)) {
            have += kB;
            progress = true;
        }
    }
    BOOST_TEST_MESSAGE("H-01: recovery sends served " << servedBefore << ", refused " << refusedBefore << " (" << firings
                       << " firings to the clear); refill opening request " << (refillAdmitted ? "served" : "refused")
                       << "; stall timeouts " << stalls << ", " << waited << " s waited; requests charged " << charged
                       << " (" << unresolved << " locators not in the index, charged at " << kHeight << "); passes spent "
                       << brake.passes << "; post-clear rounds " << postRounds);
    BOOST_CHECK_GE(have, N);
    BOOST_CHECK_LE(stalls, 0);
    // The rig's measured value, not a worst case: its header map holds 20 headers, so every recovery send lands on the
    // window just served and spends no re-walk beyond the refill's own. A real episode (each answered recovery send
    // starts a shared-history walk) is modelled at four of the eight re-walks; that figure is not measured here.
    BOOST_CHECK_EQUAL(brake.passes, 1);
}

// ---------------------------------------------------------------------------------------------------------------------
// HDRSTALL: a headers peer that keeps timing out reaches the bad-peer set (three consecutive stalls), and a peer that
// makes progress between stalls never does. Before the fix SelectHeadersSyncPeer zeroed the count each time the same
// peer was picked again, so the threshold of three was unreachable.
// ---------------------------------------------------------------------------------------------------------------------
namespace {
constexpr int kPeerA = 81;
constexpr int kPeerB = 82;
constexpr int kPeerHeight = 40;   // above every header the rig holds (best header = 20), so "already synced" is false

// A rig with no peers (the tip is on the best header chain, five headers above it).
struct StallRig : Rig {
    StallRig() : Rig(kTipA, 1, 5, /*tipOnBest=*/true) {}
    CHeadersManager& HM() { return *ctx.headers_manager; }
    // One penalized stall switch, stdout captured.
    std::string Stall() {
        CoutCapture oc;
        HostLoopTestAccess::SwitchHdr(*coord, true);
        return oc.Take();
    }
};
}  // namespace

// Two peers of equal height, three penalized switches: the one that kept stalling is marked bad and the other one is
// selected. At the base the count read 0 after every switch, nothing was ever marked and the same peer stayed.
BOOST_AUTO_TEST_CASE(header_stall_counter_second_peer_takes_over_after_three_stalls) {
    StallRig r;
    r.AddPeer(kPeerA, kPeerHeight);
    r.AddPeer(kPeerB, kPeerHeight);
    HostLoopTestAccess::SelectHdr(*r.coord);
    const int first = HostLoopTestAccess::HdrPeer(*r.coord);
    BOOST_REQUIRE(first == kPeerA || first == kPeerB);
    const int other = first == kPeerA ? kPeerB : kPeerA;

    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 1);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), first);
    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 2);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), first);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::BadHdrPeers(*r.coord), 0u);

    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::BadHdrPeers(*r.coord), 1u);
    BOOST_CHECK(HostLoopTestAccess::IsBadHdrPeer(*r.coord, first));
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), other);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 0);   // the new peer starts clean
}

// A peer that makes progress between stalls is never marked bad: only CONSECUTIVE stalls count.
BOOST_AUTO_TEST_CASE(header_stall_counter_progress_between_stalls_resets_the_count) {
    StallRig r;
    r.AddPeer(kPeerA, kPeerHeight);
    r.AddPeer(kPeerB, kPeerHeight);
    HostLoopTestAccess::SelectHdr(*r.coord);
    const int first = HostLoopTestAccess::HdrPeer(*r.coord);

    // best height rises: the next progress check sees it
    uint256 prev = r.Z(5);
    for (int round = 0; round < 4; ++round) {
        r.Stall();
        r.Stall();
        BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 2);
        const int before = r.HM().GetBestHeight();
        const CBlockHeader b = MakeHeader(prev, 7000 + static_cast<uint32_t>(round));
        prev = b.GetHash();
        BOOST_REQUIRE(r.HM().ProcessHeaders(/*peer=*/0, std::vector<CBlockHeader>{b}));
        BOOST_REQUIRE_EQUAL(r.HM().GetBestHeight(), before + 1);
        BOOST_CHECK(HostLoopTestAccess::HdrProgress(*r.coord));
        BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 0);
    }
    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 1);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::BadHdrPeers(*r.coord), 0u);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), first);
}

// The second progress branch: headers stored on a competing branch raise the processed count but not the best height.
BOOST_AUTO_TEST_CASE(header_stall_counter_fork_progress_resets_the_count) {
    StallRig r;
    r.AddPeer(kPeerA, kPeerHeight);
    HostLoopTestAccess::SelectHdr(*r.coord);
    r.Stall();
    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 2);

    const int best_before = r.HM().GetBestHeight();
    const uint64_t processed_before = r.HM().GetProcessedCount();
    HostLoopTestAccess::BumpProcessed(r.HM());
    BOOST_REQUIRE_EQUAL(r.HM().GetBestHeight(), best_before);
    BOOST_REQUIRE(r.HM().GetProcessedCount() > processed_before);
    BOOST_CHECK(HostLoopTestAccess::HdrProgress(*r.coord));
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 0);
}

// A node with one peer keeps syncing from it: at the third stall the peer is marked bad, the pool-exhausted valve
// clears the set at once and the same peer is selected again.
BOOST_AUTO_TEST_CASE(header_stall_counter_one_peer_node_keeps_its_only_peer) {
    StallRig r;
    r.AddPeer(kPeerA, kPeerHeight);
    HostLoopTestAccess::SelectHdr(*r.coord);
    BOOST_REQUIRE_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerA);

    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 1);
    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 2);
    const std::string text = r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerA);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::BadHdrPeers(*r.coord), 0u);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 0);
    BOOST_CHECK_EQUAL(CountOf(text, "pool exhausted"), 1);
    // and it goes on: the next round counts from one again
    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerA);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 1);
}

// A rotation that is not a stall (penalize=false) neither adds a strike nor erases the ones already held.
BOOST_AUTO_TEST_CASE(header_stall_counter_unpenalized_rotation_keeps_strikes) {
    StallRig r;
    r.AddPeer(kPeerA, kPeerHeight);
    HostLoopTestAccess::SelectHdr(*r.coord);
    r.Stall();
    r.Stall();
    {
        CoutCapture oc;
        HostLoopTestAccess::SwitchHdr(*r.coord, false);
    }
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 2);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerA);
}

namespace {
// A rig whose best header is the chain tip (no headers ahead), so Tick() takes the catch-up branch.
struct CatchUpRig : Rig {
    CatchUpRig() : Rig(kTipA, 1, 0, /*tipOnBest=*/true) {}
    std::string Stall() {
        CoutCapture oc;
        HostLoopTestAccess::SwitchHdr(*coord, true);
        return oc.Take();
    }
    // The catch-up request is limited to one per two seconds by a function-local static: wait it out, then tick once.
    // The stall switches above asked the old peer for headers, which leaves a request outstanding and blocks the
    // catch-up branch; the reply having arrived is modelled by clearing the requested height.
    void TickPastLimiter() {
        ctx.headers_manager->SetRequestedHeight(0);
        std::this_thread::sleep_for(std::chrono::milliseconds(2100));
        CoutCapture oc;
        CerrCapture ec;
        coord->Tick();
    }
};
}  // namespace

// The catch-up branch of Tick() swaps in a taller peer: the new peer starts with no strikes, so it needs the full
// three stalls before it is marked bad. Without the reset it inherited the old peer's two strikes.
BOOST_AUTO_TEST_CASE(header_stall_counter_catchup_peer_starts_clean) {
    CatchUpRig r;
    r.AddPeer(kPeerA, kPeerHeight);
    HostLoopTestAccess::SelectHdr(*r.coord);
    BOOST_REQUIRE_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerA);
    r.Stall();
    r.Stall();
    BOOST_REQUIRE_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 2);

    r.AddPeer(kPeerB, kPeerHeight + 20);   // taller than the current headers peer
    r.TickPastLimiter();
    BOOST_REQUIRE_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerB);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 0);

    r.Stall();
    r.Stall();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::BadHdrPeers(*r.coord), 0u);
    BOOST_CHECK(!HostLoopTestAccess::IsBadHdrPeer(*r.coord, kPeerB));
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerB);
    r.Stall();
    BOOST_CHECK(HostLoopTestAccess::IsBadHdrPeer(*r.coord, kPeerB));
}

// The catch-up branch picking the peer that is already the headers peer leaves its strikes alone.
BOOST_AUTO_TEST_CASE(header_stall_counter_catchup_same_peer_keeps_strikes) {
    CatchUpRig r;
    r.AddPeer(kPeerA, kPeerHeight);
    HostLoopTestAccess::SelectHdr(*r.coord);
    BOOST_REQUIRE_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerA);
    r.Stall();
    r.Stall();
    r.TickPastLimiter();
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrPeer(*r.coord), kPeerA);
    BOOST_CHECK_EQUAL(HostLoopTestAccess::HdrStalls(*r.coord), 2);
}
BOOST_AUTO_TEST_SUITE_END()

}  // namespace
