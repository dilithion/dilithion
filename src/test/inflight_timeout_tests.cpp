// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// v4.6.0 lane D5: in-flight block timeout -> disconnect (port of Bitcoin Core v28
// net_processing.cpp SendMessages 6252-6262, with the per-peer download clock of
// 1310-1380 and 1795-1800), on the route-C slot table (peer_download_clock.h).
//
// WHAT IS UNDER TEST. CIbdCoordinator::CheckInFlightTimeouts disconnects a peer
// whose judged front slot (the least-seq announced live fetch slot, owed row or live
// compact-block mark) has been outstanding for longer than T = base * (1 + 0.5 * nOther),
// where nOther is the number of OTHER peers with a judged front. An unannounced slot is
// never judged, so every request in this suite is ANNOUNCED (Rig::Req) before a cut is
// expected. The cut is behind the enforcement gate (kD5EnforceCut, false in production);
// the Rig turns it on per coordinator with SetEnforceCutForTest(true).
//
// HOW. Every case runs on the clock's frozen time, so "exactly T" and "T + 1 ns" are
// exact. Peers are real CNodes on a real (unstarted) CConnman, connected to loopback
// listeners, so "disconnected" is the production CNode::fDisconnect set by the production
// CConnman::DisconnectNode, not a counter. Every case runs under SlotClockViolationFixture:
// a clock contract violation that the case did not declare fails the case.
//
// Mutation arms (the lane D5 implementation record): each is RED on exactly the cases named here.
//   M-A drop the 0.5 * nOther term            -> T03_*
//   M-C `>=` at the boundary                  -> T01_strict_boundary
//   M-D count tombstones as live              -> T03_tombstone_and_refusals, T08_*
//   M-E DisconnectNode replaced by erase-only -> T01_strict_boundary, T06_*
//   M-F hard-code 240 instead of blockTime    -> T02_*
//   M-G remove the 120 s floor                -> T02_*
//   M-R dead ids counted in nOther            -> R1_dead_id_not_counted
//   M-S cut reported without a connman        -> R1_no_connman_reports_no_cut
//   M-T watchdog back to the uint64_t* cast   -> UBSan only (R1_watchdog_* is the round-trip arm)
//   M-R5-3 drop the test-mode gate            -> R5_test_seams_are_inert_with_test_mode_off
//   M-R5-4 attach without the set-once flag   -> R2_attach_download_clock_is_init_only
// The clock-level arms (the front, the anchor, relief, the end routes) live in peer_download_clock_tests.

#include <boost/test/unit_test.hpp>

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <node/block_index.h>
#include <node/block_processing.h>
#include <node/blockchain_storage.h>
#include <node/genesis.h>
#include <node/fork_manager.h>
#include <node/ibd_coordinator.h>
#include <node/validation_watchdog.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <amount.h>
#include <util/logging.h>
#include <test/dilv_params_fixture.h>
#include <test/scoped_chain_params.h>
#include <test/slot_clock_violation_fixture.h>

// Complete types for the NodeContext unique_ptr members.
#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/blockencodings.h>
#include <net/connman.h>
#include <net/headers_manager.h>
#include <net/net.h>
#include <net/orphan_manager.h>
#include <net/peers.h>
#include <net/protocol.h>
#include <net/sock.h>
#include <node/block_validation_queue.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <new>
#include <mutex>
#include <random>
#include <set>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <net/serialize.h>

// Defined in fdset_guard_tests.cpp (owner of CConnmanFdSetTestAccess): the production ExtractMessages on a node whose receive
// buffer a test filled.
void NethExtractMessages(CConnman& c, CNode* n);

extern CChainState g_chainstate;

// D5 test seam (friend of CIbdCoordinator): reads the private cooldown peer so A-06
// can prove the timeout path leaves it untouched.
struct IbdInFlightTimeoutTestAccess {
    static int TimedOutPeer(const CIbdCoordinator& c) { return c.m_timed_out_peer; }
};

namespace {

using Clk = std::chrono::steady_clock;
using ns = std::chrono::nanoseconds;
using sec = std::chrono::seconds;

uint256 Hx(uint32_t tag) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = static_cast<uint8_t>(tag & 0xFF);
    h.data[1] = static_cast<uint8_t>((tag >> 8) & 0xFF);
    h.data[2] = 0xD5;
    h.data[31] = 0x3C;
    return h;
}

// A TCP listener on 127.0.0.1:<ephemeral>: CConnman::ConnectNode() needs a real
// peer. Nothing accepts; the kernel completes the handshake.
struct LoopbackListener {
    socket_t fd;
    uint16_t port = 0;
#ifdef _WIN32
    bool wsa = false;
#endif
    LoopbackListener() {
#ifdef _WIN32
        WSADATA wsa_data;
        wsa = (WSAStartup(MAKEWORD(2, 2), &wsa_data) == 0);
#endif
        fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (!CSock::IsValid(fd)) return;
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(fd, 8) != 0) {
            CSock::Close(fd);
            return;
        }
        socklen_t len = sizeof(a);
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
            CSock::Close(fd);
            return;
        }
        port = ntohs(a.sin_port);
    }
    ~LoopbackListener() {
        if (CSock::IsValid(fd)) CSock::Close(fd);
#ifdef _WIN32
        if (wsa) WSACleanup();
#endif
    }
    bool ok() const { return CSock::IsValid(fd) && port != 0; }
};

// Saves and restores every g_node_context member the rig replaces, so the
// aggregate binary's other suites see the context they left.
struct GlobalCtxGuard {
    std::unique_ptr<CBlockTracker> block_tracker;
    std::unique_ptr<CConnman> connman;
    std::unique_ptr<CPeerManager> peer_manager;
    std::unique_ptr<CBlockFetcher> block_fetcher;
    std::unique_ptr<CHeadersManager> headers_manager;
    std::unique_ptr<COrphanManager> orphan_manager;
    std::unique_ptr<CBlockValidationQueue> validation_queue;
    std::shared_ptr<CPeerDownloadClock> download_clock;
    CChainState* chainstate;
    CBlockchainDB* blockchain_db;
    CNetMessageProcessor* message_processor;
    CIbdCoordinator* ibd_coordinator;
    GlobalCtxGuard() {
        NodeContext& g = g_node_context;
        block_tracker = std::move(g.block_tracker);
        download_clock = std::move(g.download_clock);
        g.download_clock = std::make_shared<CPeerDownloadClock>();
        connman = std::move(g.connman);
        peer_manager = std::move(g.peer_manager);
        block_fetcher = std::move(g.block_fetcher);
        headers_manager = std::move(g.headers_manager);
        orphan_manager = std::move(g.orphan_manager);
        validation_queue = std::move(g.validation_queue);
        chainstate = g.chainstate;
        blockchain_db = g.blockchain_db;
        message_processor = g.message_processor;
        ibd_coordinator = g.ibd_coordinator;
        g.message_processor = nullptr;
        g.ibd_coordinator = nullptr;
        ClearCmpct();
    }
    ~GlobalCtxGuard() {
        NodeContext& g = g_node_context;
        ClearCmpct();
        g.validation_queue = std::move(validation_queue);
        g.orphan_manager = std::move(orphan_manager);
        g.headers_manager = std::move(headers_manager);
        g.block_fetcher = std::move(block_fetcher);
        g.peer_manager = std::move(peer_manager);
        g.connman = std::move(connman);
        g.block_tracker = std::move(block_tracker);
        g.download_clock = std::move(download_clock);
        g.chainstate = chainstate;
        g.blockchain_db = blockchain_db;
        g.message_processor = message_processor;
        g.ibd_coordinator = ibd_coordinator;
    }
    static void ClearCmpct() {
        std::lock_guard<std::mutex> lock(g_node_context.cs_cmpct_in_flight);
        g_node_context.cmpct_in_flight.clear();
    }
};

// The light rig: g_node_context with a frozen-clock tracker, a never-started
// CConnman holding real CNodes, a peer manager and a coordinator with the enforcement gate on.
struct Rig {
    GlobalCtxGuard guard;
    dilithion_test::ScopedChainParams params;
    std::vector<std::unique_ptr<LoopbackListener>> listeners;
    std::unique_ptr<CIbdCoordinator> coord;
    NodeContext& ctx = g_node_context;

    explicit Rig(const Dilithion::ChainParams& p) : params(p) {
        ctx.block_tracker = std::make_unique<CBlockTracker>();
        NodeContext* c = &ctx;
        ctx.block_tracker->AttachCmpctSide(ctx.cs_cmpct_in_flight,
            [c](const std::vector<CPeerDownloadClock::Delta>& d) { c->ApplyCmpctDeltasLocked(d); });
        ctx.block_tracker->AttachDownloadClock(ctx.download_clock);   // ONE clock for both structures
        ctx.block_tracker->FreezeClockForTest();
        ctx.InstallProjectionCheckerForTest();   // every Txn close compares the owners' projections with the clock
        ctx.peer_manager = std::make_unique<CPeerManager>("");
        ctx.block_fetcher = std::make_unique<CBlockFetcher>(ctx.peer_manager.get());
        ctx.connman = std::make_unique<CConnman>();
        ctx.chainstate = &g_chainstate;
        coord = std::make_unique<CIbdCoordinator>(g_chainstate, ctx);
        coord->SetEnforceCutForTest(true);   // every case here expects the cut (the production gate stays false)
    }
    ~Rig() {
        coord.reset();
        ctx.connman.reset();
    }

    CBlockTracker& tr() { return *ctx.block_tracker; }
    std::map<int, CPeerDownloadClock::PeerSnap> Snap() { return ctx.download_clock->Snapshot(); }
    Clk::time_point Now() { return tr().Now(); }
    void Adv(ns d) { BOOST_REQUIRE(tr().AdvanceClockForTest(d)); }
    void AdvS(long long s) { Adv(std::chrono::duration_cast<ns>(sec(s))); }
    static ns T(size_t n_other) {
        return std::chrono::duration_cast<ns>(CIbdCoordinator::InFlightTimeout(n_other));
    }

    // A real CNode on the real CConnman, registered in the peer manager.
    int Node() {
        auto l = std::make_unique<LoopbackListener>();
        BOOST_REQUIRE_MESSAGE(l->ok(), "loopback listener");
        NetProtocol::CAddress addr;
        addr.services = NetProtocol::NODE_NETWORK;
        addr.SetIPv4(0x7F000001);
        addr.port = l->port;
        auto n = ctx.connman->ConnectNode(addr);
        BOOST_REQUIRE_MESSAGE(static_cast<bool>(n), "ConnectNode to the loopback listener");
        listeners.push_back(std::move(l));
        BOOST_REQUIRE(ctx.peer_manager->AddPeerWithId(n->id) != nullptr);
        return n->id;
    }
    bool Down(int id) {
        auto n = ctx.connman->GetNode(id);
        return static_cast<bool>(n) && n->fDisconnect.load();
    }

    // The peer announced `h` (an inv / cmpctblock record): an unannounced slot of the peer for h is promoted to
    // the judged state and re-sequenced at the current instant. A slot that is not announced is never judged.
    void Announce(int peer, const uint256& h) {
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::Txn txn(*ctx.download_clock,
                                    CPeerDownloadClock::Held::TRACKER | CPeerDownloadClock::Held::CMPCT, CPeerDownloadClock::WriterKey::ForTest());
        txn.RecordAnnouncement(peer, h, true, d);   // the ENTRY_RESEQ delta is not applied: the tracker's clock_seq is informational
    }
    // A fetch request for `height`, announced by the peer at the same instant (born judged).
    bool Req(int peer, int height) {
        if (!tr().AddBlock(height, Hx(height), peer)) return false;
        Announce(peer, Hx(height));
        return true;
    }
    // A mark is born announced (D5e).
    NodeContext::MarkResult Mark(int peer, uint32_t tag) {
        return ctx.MarkCmpctInFlight(Hx(0x1000 + tag), peer, std::nullopt, nullptr, false);
    }
    // A REJECTED tombstone for `peer`: an announced fetch request whose frame completed and was rejected.
    // Returns the hash. The peer holds nothing else on it.
    uint256 Tomb(int peer, uint32_t tag) {
        const int height = 5000 + static_cast<int>(tag);
        BOOST_REQUIRE(Req(peer, height));
        ctx.MarkCmpctRejected(Hx(height), peer);
        BOOST_REQUIRE_EQUAL(ctx.CmpctInFlightState(Hx(height), peer), static_cast<int>(NodeContext::CmpctInFlight::State::REJECTED));
        return Hx(height);
    }
    size_t Live(int peer) {
        const auto s = Snap();
        auto it = s.find(peer);
        return it == s.end() ? 0 : it->second.live;
    }
    // Peers the pass counts as downloading (a judged front).
    size_t Downloaders() {
        size_t n = 0;
        for (const auto& kv : Snap()) if (kv.second.has_front) ++n;
        return n;
    }
    std::vector<int> Check() { return coord->CheckInFlightTimeouts(); }
    static std::string Fmt(std::vector<int> v) {
        std::sort(v.begin(), v.end());
        std::ostringstream o;
        o << "{";
        for (size_t i = 0; i < v.size(); ++i) o << (i ? "," : "") << v[i];
        o << "}";
        return o.str();
    }
};

// One case = one chain. The expected base is derived HERE from blockTime (not from
// the code under test) and the DESIGN table is asserted as literals beside it.
struct ChainCase {
    const char* name;
    Dilithion::ChainParams params;
    long long expected_t0_seconds;  // DESIGN s.5 table, T(nOther = 0)
};

void RunPerChain(const ChainCase& c) {
    Rig r(c.params);
    const long long block_time = Dilithion::g_chainParams->blockTime;
    const long long base = std::max<long long>(block_time, CBlockTracker::TIMEOUT_SECONDS);
    BOOST_CHECK_MESSAGE(base == c.expected_t0_seconds,
                        c.name << ": blockTime " << block_time << " -> base " << base << ", DESIGN table says " << c.expected_t0_seconds);
    BOOST_CHECK_EQUAL(CIbdCoordinator::InFlightTimeoutBase().count(), c.expected_t0_seconds);
    BOOST_CHECK_EQUAL(CIbdCoordinator::InFlightTimeout(0).count(), c.expected_t0_seconds * 1000);
    BOOST_CHECK_EQUAL(CIbdCoordinator::InFlightTimeout(1).count(), c.expected_t0_seconds * 1500);
    BOOST_CHECK_EQUAL(CIbdCoordinator::InFlightTimeout(2).count(), c.expected_t0_seconds * 2000);

    const int p = r.Node();
    BOOST_REQUIRE(r.Req(p, 1));
    r.Adv(std::chrono::duration_cast<ns>(sec(base)));
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(p), c.name << ": not disconnected at exactly T = " << base << " s");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == "{" + std::to_string(p) + "}" && r.Down(p),
                        c.name << ": disconnected at T + 1 ns");
}

}  // namespace

namespace {
// A DilV-parameter case that also runs under the clock violation fixture.
struct DilVSlotFixture : dilithion_test::DilVParamsFixture, SlotClockViolationFixture {};
}  // namespace

BOOST_FIXTURE_TEST_SUITE(inflight_timeout_tests, SlotClockViolationFixture)

// ---------------------------------------------------------------------------
// A-01: strict '>' at T (Core :6259). Also proves the disconnect is the production
// CConnman::DisconnectNode (fDisconnect on the real CNode). Kills M-C, M-E.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(T01_strict_boundary) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int p = r.Node(), other = r.Node();
    BOOST_REQUIRE(r.Req(p, 1));
    r.Adv(Rig::T(0) - ns(1));
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(p), "T - 1 ns: not disconnected");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(p), "exactly T: NOT disconnected (strict >)");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == "{" + std::to_string(p) + "}", "T + 1 ns: the peer is cut");
    BOOST_CHECK_MESSAGE(r.Down(p), "the real CNode carries fDisconnect (CConnman::DisconnectNode ran)");
    BOOST_CHECK_MESSAGE(!r.Down(other), "a peer with nothing in flight is untouched");
}

// ---------------------------------------------------------------------------
// A-02: the base is the chain's blockTime floored at 120 s (D-1 / D5a), one case per
// chain. Kills M-F (240 hard-coded) and M-G (floor removed).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(T02_per_chain_DIL_mainnet_240) {
    RunPerChain({"DIL mainnet", Dilithion::ChainParams::Mainnet(), 240});
}
BOOST_AUTO_TEST_CASE(T02_per_chain_DIL_testnet_floored_to_120) {
    RunPerChain({"DIL testnet", Dilithion::ChainParams::Testnet(), 120});
}
BOOST_FIXTURE_TEST_CASE(T02_per_chain_DilV_floored_to_120, DilVSlotFixture) {
    RunPerChain({"DilV", *Dilithion::g_chainParams, 120});
}
BOOST_AUTO_TEST_CASE(T02_per_chain_regtest_floored_to_120) {
    RunPerChain({"regtest", Dilithion::ChainParams::Regtest(), 120});
}

// ---------------------------------------------------------------------------
// A-03: nOther = (peers with a judged front across BOTH structures) - 1.
// Kills M-A (the 0.5 * nOther term dropped).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(T03_nother_three_tracker_peers) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node(), b = r.Node(), c = r.Node();
    BOOST_REQUIRE(r.Req(a, 1) && r.Req(b, 2) && r.Req(c, 3));
    r.Adv(Rig::T(0) + ns(1));   // past the nOther = 0 value
    BOOST_CHECK_MESSAGE(r.Check().empty(), "3 peers downloading: T is base * 2, so base + 1 ns cuts nobody");
    r.Adv(Rig::T(1) - Rig::T(0));   // now == T(1) + 1 ns (past the nOther = 1 value)
    BOOST_CHECK_MESSAGE(r.Check().empty(), "still inside T(nOther = 2)");
    r.Adv(Rig::T(2) - Rig::T(1) - ns(1));   // now == T(2) exactly
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly T(nOther = 2): nobody");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a, b, c}), "T(nOther = 2) + 1 ns: all three, each past its own anchor");
}

BOOST_AUTO_TEST_CASE(T03_nother_union_of_tracker_and_cmpct) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node(), b = r.Node(), c = r.Node();
    BOOST_REQUIRE(r.Req(a, 1));
    BOOST_REQUIRE(r.Mark(b, 1) == NodeContext::MarkResult::MARKED);
    BOOST_REQUIRE(r.Mark(c, 2) == NodeContext::MarkResult::MARKED);
    r.Adv(Rig::T(0) + ns(1));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "1 tracker peer + 2 cmpct announcers = 3 downloading: T = base * 2");
    r.Adv(Rig::T(2) - Rig::T(0));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a, b, c}), "past T(nOther = 2): all three");
}

BOOST_AUTO_TEST_CASE(T03_one_peer_in_both_structures_counts_once) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(r.Req(a, 1) && r.Req(a, 2));
    BOOST_REQUIRE(r.Mark(a, 1) == NodeContext::MarkResult::MARKED);
    r.Adv(Rig::T(0) + ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}), "one peer holding both kinds is ONE downloader (nOther = 0)");
}

BOOST_AUTO_TEST_CASE(T03_tombstone_and_refusals_do_not_raise_n) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node(), b = r.Node(), c = r.Node(), d = r.Node();
    BOOST_REQUIRE(r.Req(a, 1));
    // b: a REJECTED tombstone only. It is not in flight.
    (void)r.Tomb(b, 9);
    BOOST_CHECK_EQUAL(r.Live(b), 0u);
    // c, d: three live announcers on one hash fill the block's slots; the 4th is refused.
    const int x1 = r.Node(), x2 = r.Node(), x3 = r.Node();
    BOOST_REQUIRE(r.Mark(x1, 7) == NodeContext::MarkResult::MARKED);
    BOOST_REQUIRE(r.Mark(x2, 7) == NodeContext::MarkResult::MARKED);
    BOOST_REQUIRE(r.Mark(x3, 7) == NodeContext::MarkResult::MARKED);
    BOOST_CHECK_MESSAGE(r.Mark(c, 7) == NodeContext::MarkResult::PER_BLOCK_FULL, "4th announcer on one hash: PER_BLOCK_FULL");
    BOOST_CHECK_EQUAL(r.Live(c), 0u);
    // d: fills its own per-peer cap with 16 live marks, the 17th is refused.
    for (uint32_t i = 0; i < NodeContext::MAX_CMPCT_IN_FLIGHT_PER_PEER; ++i) {
        BOOST_REQUIRE(r.Mark(d, 100 + i) == NodeContext::MarkResult::MARKED);
    }
    BOOST_CHECK_MESSAGE(r.Mark(d, 500) == NodeContext::MarkResult::PER_PEER_FULL, "17th mark: PER_PEER_FULL");
    // Downloaders: a, x1, x2, x3, d = 5 (b a tombstone, c refused, d counted once) -> nOther = 4.
    BOOST_CHECK_EQUAL(r.Downloaders(), 5u);
    r.Adv(Rig::T(3) + ns(1));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "5 downloaders: T(nOther = 4) is far off; a tombstone / refusal added nothing but "
                                           "T(nOther = 3) must already have passed with nobody cut");
    r.Adv(Rig::T(4) - Rig::T(3) - ns(1));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly T(nOther = 4): nobody (a tombstone counted as live would cut earlier)");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a, x1, x2, x3, d}), "past T(nOther = 4): the five live downloaders");
    BOOST_CHECK_MESSAGE(!r.Down(b) && !r.Down(c), "tombstone holder / refused announcer never disconnected");
}

// ---------------------------------------------------------------------------
// A-06: the timeout is a plain disconnect. No Misbehaving, no ban, no cooldown
// exclusion, and the peer can reconnect at once.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(T06_disconnect_only_no_penalty) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int p = r.Node();
    BOOST_REQUIRE(r.Req(p, 1));
    BOOST_REQUIRE_EQUAL(r.ctx.peer_manager->GetMisbehaviorScore(p), 0);
    BOOST_REQUIRE_EQUAL(IbdInFlightTimeoutTestAccess::TimedOutPeer(*r.coord), -1);
    r.Adv(Rig::T(0) + ns(1));
    BOOST_REQUIRE_EQUAL(r.Fmt(r.Check()), r.Fmt({p}));
    BOOST_CHECK_MESSAGE(r.Down(p), "disconnected");
    BOOST_CHECK_EQUAL(r.ctx.peer_manager->GetMisbehaviorScore(p), 0);
    BOOST_CHECK_MESSAGE(!r.ctx.peer_manager->IsBanned("127.0.0.1"), "no ban entry");
    BOOST_CHECK_EQUAL(IbdInFlightTimeoutTestAccess::TimedOutPeer(*r.coord), -1);   // no 1-hour exclusion
    // The peer may reconnect immediately: a fresh outbound to the same ip:port is accepted.
    NetProtocol::CAddress addr;
    addr.services = NetProtocol::NODE_NETWORK;
    addr.SetIPv4(0x7F000001);
    addr.port = r.listeners.back()->port;
    auto again = r.ctx.connman->ConnectNode(addr);
    BOOST_CHECK_MESSAGE(static_cast<bool>(again) && again->id != p && !again->fDisconnect.load(), "reconnect accepted at once");
}

// ---------------------------------------------------------------------------
// A-07: after the disconnect the production fan-out clears both structures and the
// heights are fetchable from another peer.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(T07_fanout_clears_both_structures_and_heights_refetch) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int p = r.Node(), q = r.Node();
    BOOST_REQUIRE(r.Req(p, 1) && r.Req(p, 2) && r.Req(p, 3));
    BOOST_REQUIRE(r.Mark(p, 1) == NodeContext::MarkResult::MARKED);
    r.Adv(Rig::T(0) + ns(1));
    BOOST_REQUIRE_EQUAL(r.Fmt(r.Check()), r.Fmt({p}));
    r.ctx.peer_manager->OnPeerDisconnected(p);   // what DisconnectNodes dispatches on the reap
    BOOST_CHECK_EQUAL(r.tr().GetPeerInFlightCount(p), 0);
    BOOST_CHECK_EQUAL(r.ctx.CmpctInFlightState(Hx(0x1000 + 1), p), -1);
    BOOST_CHECK_EQUAL(r.Snap().count(p), 0u);
    BOOST_CHECK_MESSAGE(r.tr().AddBlock(1, Hx(1), q) && r.tr().AddBlock(2, Hx(2), q) && r.tr().AddBlock(3, Hx(3), q),
                        "the heights are requestable from another peer");
}

// ---------------------------------------------------------------------------
// A-08: tombstones expire by age (the clock decides: strictly past the ttl) and never
// disconnect. Kills M-D.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(T08_tombstone_expires_and_never_disconnects) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int p = r.Node();
    const uint256 h = r.Tomb(p, 1);   // the bad-peer tombstone (seed IPs are ban-exempt)
    BOOST_CHECK_EQUAL(r.ctx.CmpctInFlightState(h, p), static_cast<int>(NodeContext::CmpctInFlight::State::REJECTED));
    BOOST_CHECK_EQUAL(r.Downloaders(), 0u);
    r.AdvS(CPeerDownloadClock::TOMBSTONE_TTL_SECONDS);   // exactly the ttl
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(p), "a peer holding only a tombstone is NEVER disconnected");
    BOOST_CHECK_EQUAL(r.ctx.ExpireCmpctInFlight(), 0u);   // age == ttl: not yet (strict)
    r.Adv(ns(1));
    BOOST_CHECK_EQUAL(r.ctx.ExpireCmpctInFlight(), 1u);
    BOOST_CHECK_EQUAL(r.ctx.CmpctInFlightState(h, p), -1);
    r.AdvS(10000);
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(p), "still never disconnected once the tombstone is gone");
}

BOOST_AUTO_TEST_CASE(T08_live_entry_beside_a_tombstone_is_cut_for_the_live_one_only) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int p = r.Node();
    (void)r.Tomb(p, 1);
    r.AdvS(100);
    BOOST_REQUIRE(r.Mark(p, 2) == NodeContext::MarkResult::MARKED);   // live, announced by construction: judged from HERE
    r.Adv(Rig::T(0));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "judged from the live mark, not from the tombstone");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({p}), "cut T + 1 ns after the live mark");
}

// ---------------------------------------------------------------------------
// A-13 (part): Tick runs the check first, in every sync state.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(T10_tick_runs_the_check_when_there_is_no_headers_manager) {
    Rig r(Dilithion::ChainParams::Regtest());   // headers_manager null -> UpdateState: IDLE
    const int p = r.Node();
    BOOST_REQUIRE(r.Req(p, 1));
    r.Adv(Rig::T(0) + ns(1));
    r.coord->Tick();
    BOOST_CHECK_MESSAGE(r.Down(p), "Tick() disconnects (IDLE state)");
}

// ---------------------------------------------------------------------------
// The enforcement gate (IMPL_R6_PLAN 3.0), P1 default OFF. These run with NO override (the production default).
// Each has a twin with the override forced on, where the cut lands.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(gate_off_tick_path_runs_pass_without_disconnect) {
    Rig r(Dilithion::ChainParams::Regtest());
    r.coord->SetEnforceCutForTest(std::nullopt);          // the production default: kD5EnforceCut
    BOOST_REQUIRE_MESSAGE(!CIbdCoordinator::kD5EnforceCut, "premise: the shipped gate is off");
    const int p = r.Node();
    BOOST_REQUIRE(r.Req(p, 1));
    r.Adv(Rig::T(0) + ns(1));
    BOOST_REQUIRE_MESSAGE(r.Fmt(r.coord->OverdueInFlightPeers()) == r.Fmt({p}), "premise: the decision names the due peer");
    BOOST_REQUIRE(!r.coord->DueLoggedForTest(p));
    r.coord->Tick();                                       // Tick runs CheckInFlightTimeouts first
    BOOST_CHECK_MESSAGE(r.coord->DueLoggedForTest(p), "the pass ran: the due peer was logged");
    BOOST_CHECK_MESSAGE(!r.Down(p), "gate off: nobody is disconnected");
    BOOST_CHECK_MESSAGE(r.coord->CheckInFlightTimeouts().empty(), "gate off: the pass reports no cut");
}
BOOST_AUTO_TEST_CASE(gate_off_tick_path_forced_on_twin_cuts) {
    Rig r(Dilithion::ChainParams::Regtest());
    r.coord->SetEnforceCutForTest(true);
    const int p = r.Node();
    BOOST_REQUIRE(r.Req(p, 1));
    r.Adv(Rig::T(0) + ns(1));
    r.coord->Tick();
    BOOST_CHECK_MESSAGE(r.Down(p), "forced on: the same Tick cuts the due peer");
}

// The clock-level control: a slot driven to the fallback state (S11) by Txn::Fallback directly on the clock.
// This is NOT the real E10 path (P2 scope). Judged state S11, past T, Tick: logged, not cut.
namespace {
void DriveMarkToS11(Rig& r, int peer, uint32_t tag) {
    BOOST_REQUIRE(r.Mark(peer, tag) == NodeContext::MarkResult::MARKED);
    const uint256 h = Hx(0x1000 + tag);
    CPeerDownloadClock::FrameObs o;
    o.kind = CPeerDownloadClock::Kind::BLOCKTXN; o.prefix_now_visible = true; o.hash = h; o.grew = true; o.complete = true;
    const auto st = r.ctx.download_clock->OnFrame(peer, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
    BOOST_REQUIRE(st.matched);
    {
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::AdmissionToken tok;
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::CMPCT, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.Fallback(peer, h, st, d, &tok));
        BOOST_REQUIRE(txn.RequestSent(peer, h, tok, d));   // F6-R8 (4): judged from the publication of its GETDATA
    }   // the Txn holds the clock mutex: read the state only after it closes
    BOOST_REQUIRE(r.ctx.download_clock->PreRead(peer, h).state == CPeerDownloadClock::State::S11);
}
}  // namespace

BOOST_AUTO_TEST_CASE(gate_off_clock_level_fallback_due_not_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    r.coord->SetEnforceCutForTest(std::nullopt);
    const int p = r.Node();
    DriveMarkToS11(r, p, 1);
    r.Adv(Rig::T(0) + ns(1));
    BOOST_REQUIRE_MESSAGE(r.Fmt(r.coord->OverdueInFlightPeers()) == r.Fmt({p}), "premise: the S11 slot is judged and due");
    r.coord->Tick();
    BOOST_CHECK_MESSAGE(r.coord->DueLoggedForTest(p), "logged");
    BOOST_CHECK_MESSAGE(!r.Down(p), "gate off: the fallback-state peer is not cut");
}
BOOST_AUTO_TEST_CASE(gate_off_clock_level_fallback_forced_on_twin_cuts) {
    Rig r(Dilithion::ChainParams::Regtest());
    r.coord->SetEnforceCutForTest(true);
    const int p = r.Node();
    DriveMarkToS11(r, p, 1);
    r.Adv(Rig::T(0) + ns(1));
    r.coord->Tick();
    BOOST_CHECK_MESSAGE(r.Down(p), "forced on: the same fallback-state peer is cut");
}

// ===========================================================================
// The pass: re-confirm, dead ids, no connman
// ===========================================================================

// Item 5 (TOCTOU), A: the peer delivers its oldest entry in the window between the
// decision snapshot and the cut. Kills M-L.
//
// reconfirm_stale_state: the window between the pass's decision snapshot and its re-confirm snapshot is driven by
// CIbdCoordinator::SetPassSnapshotHookForTest (call 1 = decision, call 2.. = re-confirm). Mutant reconfirm_stale_state
// (the re-confirm judges the FIRST snapshot's front, not the fresh one) is killed here and by reconfirm_fresh_N_progress.
BOOST_AUTO_TEST_CASE(R1_toctou_oldest_delivered_in_window_not_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int p = r.Node();
    BOOST_REQUIRE(r.Req(p, 1) && r.Req(p, 2));
    r.Adv(Rig::T(0) + ns(1));
    int calls = 0;
    r.coord->SetPassSnapshotHookForTest([&] {
        if (++calls == 1) BOOST_REQUIRE(r.tr().OnBlockReceivedByHeight(1, Hx(1)));   // lands after snapshot #1
    });
    const auto cut = r.Check();
    r.coord->SetPassSnapshotHookForTest(nullptr);
    BOOST_CHECK_MESSAGE(cut.empty() && !r.Down(p), "the delivery in the window moved the front: the peer is not cut");
}

// Item 5, B: other peers start downloading in the window, so the fresh T is longer.
// Kills M-L and M-M.
// (reconfirm_fresh_N_grows) same seam as above.
BOOST_AUTO_TEST_CASE(R1_toctou_n_grows_in_window_not_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node(), b = r.Node(), c = r.Node();
    BOOST_REQUIRE(r.Req(a, 1));
    r.Adv(Rig::T(0) + ns(1));   // past T(nOther = 0) but inside T(nOther = 2)
    int calls = 0;
    r.coord->SetPassSnapshotHookForTest([&] {
        if (++calls == 1) { BOOST_REQUIRE(r.Req(b, 2)); BOOST_REQUIRE(r.Req(c, 3)); }
    });
    const auto cut = r.Check();
    r.coord->SetPassSnapshotHookForTest(nullptr);
    BOOST_CHECK_MESSAGE(cut.empty() && !r.Down(a), "N grew in the window: the fresh deadline T(2) governs, nobody is cut");
}

// ... and the pass re-samples the time before EACH re-confirm. peer a is re-confirmed first; its fresh snapshot's hook
// adds a third downloader (N 2 -> 3, so b's re-confirm uses T(2)) and moves the clock past T(2).
// (R5_pass_resamples_before_each_reconfirm) same seam as above (hook call 2 = a's re-confirm snapshot).
BOOST_AUTO_TEST_CASE(R5_pass_resamples_before_each_reconfirm) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const int b = r.Node();
    const int c = r.Node();
    BOOST_REQUIRE(a < b && b < c);
    BOOST_REQUIRE(r.Req(a, 1));
    BOOST_REQUIRE(r.Req(b, 2));
    r.Adv(Rig::T(1) + ns(1));                           // both are past T(1)
    auto* clk = r.ctx.download_clock.get();
    int calls = 0;
    r.coord->SetPassSnapshotHookForTest([&]() {
        if (++calls != 2) return;                       // call 1: the decision snapshot; call 2: a's re-confirm
        (void)clk->AdvanceForTest(Rig::T(2) - Rig::T(1));
        (void)r.Req(c, 3);                              // N grows to 3 for b's re-confirm
    });
    const auto got = r.coord->OverdueInFlightPeers();
    r.coord->SetPassSnapshotHookForTest(nullptr);
    BOOST_CHECK_MESSAGE(r.Fmt(got) == r.Fmt({a, b}),
                        "b is judged at the time of ITS re-confirm (T(2) elapsed), not at the earlier loop sample");
}

// reconfirm_fresh_N_shrinks: two of three downloaders deliver in the window; the fresh N is 1, T(0) < T(2): the peer
// that was due under T(2) is still due under the shorter deadline and is cut. (The re-confirm is a FRESH judgement
// both ways; a re-confirm that gave up whenever N changed would miss this cut.)
BOOST_AUTO_TEST_CASE(reconfirm_fresh_N_shrinks_still_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node(), b = r.Node(), c = r.Node();
    BOOST_REQUIRE(r.Req(a, 1) && r.Req(b, 2) && r.Req(c, 3));
    r.Adv(Rig::T(2) + ns(1));                           // past T(2) (N = 3), so a is due at the decision
    int calls = 0;
    r.coord->SetPassSnapshotHookForTest([&] {
        if (++calls == 1) { BOOST_REQUIRE(r.tr().OnBlockReceivedByHeight(2, Hx(2))); BOOST_REQUIRE(r.tr().OnBlockReceivedByHeight(3, Hx(3))); }
    });
    const auto got = r.coord->OverdueInFlightPeers();
    r.coord->SetPassSnapshotHookForTest(nullptr);
    BOOST_CHECK_MESSAGE(r.Fmt(got) == r.Fmt({a}), "a stays due under the fresh (smaller) N; b and c delivered and are not named");
}

// reconfirm_fresh_N_progress: the peer sends a frame credit (lm) in the window: it is no longer due at the re-confirm.
BOOST_AUTO_TEST_CASE(reconfirm_fresh_N_progress_credit_in_window_not_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(r.Req(a, 1));
    r.Adv(Rig::T(0) + ns(1));
    int calls = 0;
    r.coord->SetPassSnapshotHookForTest([&] {
        if (++calls != 1) return;
        CPeerDownloadClock::FrameObs o;
        o.kind = CPeerDownloadClock::Kind::BLOCK; o.prefix_now_visible = false; o.grew = true;   // hash-free progress credit
        (void)r.ctx.download_clock->OnFrame(a, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
    });
    const auto cut = r.Check();
    r.coord->SetPassSnapshotHookForTest(nullptr);
    BOOST_CHECK_MESSAGE(cut.empty() && !r.Down(a), "the credit in the window moved lm: the peer is not cut");
}

// gate_off_due_log_once_per_peer_per_period: with the shipped gate (off), N passes inside one timeout period write the
// "due" line once; the next period writes it again. DueLoggedAtForTest is the instant of the last line.
BOOST_AUTO_TEST_CASE(gate_off_due_log_once_per_peer_per_period) {
    Rig r(Dilithion::ChainParams::Regtest());
    r.coord->SetEnforceCutForTest(std::nullopt);
    const int p = r.Node();
    BOOST_REQUIRE(r.Req(p, 1));
    r.Adv(Rig::T(0) + ns(1));
    r.coord->Tick();
    BOOST_REQUIRE(r.coord->DueLoggedForTest(p));
    const auto first = r.coord->DueLoggedAtForTest(p);
    for (int i = 0; i < 5; ++i) { r.AdvS(1); r.coord->Tick(); }              // 5 more passes inside the period
    BOOST_CHECK_MESSAGE(r.coord->DueLoggedAtForTest(p) == first, "N passes inside one period: the line is written once");
    r.Adv(Rig::T(0));                                                          // now a full period past the first line
    r.coord->Tick();
    BOOST_CHECK_MESSAGE(r.coord->DueLoggedAtForTest(p) != first, "the next period writes the line again");
    BOOST_CHECK_MESSAGE(!r.Down(p), "gate off throughout: nobody is disconnected");
}

// ===========================================================================
// x_split_slot_end, one arm per cell: the owner's Delta apply happens INSIDE the Txn, so at every Txn close the
// tracker's by-height map and the compact-block set agree with the clock (the Rig registers the release-boundary
// projection checker). A cell whose Txn closes before the owner's apply is reported by the checker as a violation,
// which the suite fixture turns into a failure. E10 has no owner in P1 (its Delta changes no checked projection;
// the real caller is P2).
// ===========================================================================
BOOST_AUTO_TEST_CASE(projection_checker_fires_on_a_disagreement_control) {
    Rig r(Dilithion::ChainParams::Regtest());
    r.ctx.download_clock->ExpectViolationsForTest(1);
    const uint64_t tok = r.ctx.download_clock->BeginWalk(3).best_known_token;
    {
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.AdmitFetch(3, Hx(1), 1, false, tok, d) == CPeerDownloadClock::Admission::ADMITTED);
        // the owner does NOT apply the Delta: the Txn closes with the by-height map behind the clock
    }
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 1u);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->LastViolationForTest().find("tracker by-height") != std::string::npos,
                        "the checker names the disagreement: " << r.ctx.download_clock->LastViolationForTest());
}
BOOST_AUTO_TEST_CASE(x_split_slot_end_cell_e1_admission) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(r.Req(a, 1) && r.Req(a, 2));
    BOOST_CHECK_EQUAL(r.ctx.download_clock->CheckInvariants(), std::string());
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}
BOOST_AUTO_TEST_CASE(x_split_slot_end_cell_e9_accept_end_relieves_across_projections) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node(), b = r.Node();
    BOOST_REQUIRE(r.Req(a, 7));                                               // a holds the fetch slot
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(Hx(7), b, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);   // b holds a mark on the same hash
    r.ctx.ReleaseCmpctInFlight(Hx(7), b);                                     // b delivers: its mark ends, a's fetch holder is relieved
    BOOST_CHECK_EQUAL(r.ctx.download_clock->CheckInvariants(), std::string());
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
    BOOST_CHECK_EQUAL(r.ctx.CountCmpctInFlight(Hx(7)), 0u);
    BOOST_CHECK(!r.tr().IsTracked(7));
}
BOOST_AUTO_TEST_CASE(x_split_slot_end_cell_e11_reject_tombstones) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    (void)r.Tomb(a, 1);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->CheckInvariants(), std::string());
}
BOOST_AUTO_TEST_CASE(x_split_slot_end_cell_e17_clear_above) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node(), b = r.Node();
    BOOST_REQUIRE(r.Req(a, 5) && r.Req(a, 6) && r.Req(b, 2));
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(Hx(6), b, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    BOOST_CHECK_GE(r.tr().ClearAboveHeight(3), 1);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->CheckInvariants(), std::string());
    BOOST_CHECK(r.tr().IsTracked(2) && !r.tr().IsTracked(5) && !r.tr().IsTracked(6));
}
BOOST_AUTO_TEST_CASE(x_split_slot_end_cell_e18_disconnect) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(r.Req(a, 1) && r.Req(a, 2));
    BOOST_REQUIRE(r.Mark(a, 1) == NodeContext::MarkResult::MARKED);
    (void)r.Tomb(a, 2);
    const auto heights = r.ctx.OnPeerDisconnectedAll(a);
    BOOST_CHECK_EQUAL(heights.size(), 2u);   // the two live fetch entries; the mark and the tombstone are not heights
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->CheckInvariants(), std::string());
    BOOST_CHECK_EQUAL(r.Live(a), 0u);
}

// txn_e18_no_pass_observes_half_disconnected_peer (forced interleaving). The disconnect cell runs with a hook that
// holds the Txn open after the clock write and before the owners' Delta apply; a pass starts meanwhile and blocks on
// the clock. When the Txn closes the pass must see the peer wholly disconnected (no fetch entry AND no mark): it names
// nobody. Mutant x_e18_two_txn (tracker half and mark half in two Txns) lets the pass in between and it names the peer.
BOOST_AUTO_TEST_CASE(txn_e18_no_pass_observes_half_disconnected_peer) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(r.Req(a, 1));
    BOOST_REQUIRE(r.Mark(a, 1) == NodeContext::MarkResult::MARKED);
    r.Adv(Rig::T(0) + ns(1));                                                  // both obligations are past T
    BOOST_REQUIRE_MESSAGE(r.Fmt(r.coord->OverdueInFlightPeers()) == r.Fmt({a}), "premise: the peer is due before the disconnect");
    std::atomic<bool> in_cell{false}, pass_started{false};
    std::vector<int> seen;
    r.ctx.download_clock->SetTxnHookForTest([&] {
        if (in_cell.exchange(true)) return;                                    // only the first Txn of the cell is held
        for (int i = 0; i < 500 && !pass_started; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        std::this_thread::sleep_for(std::chrono::milliseconds(30));            // the pass is now blocked on the clock mutex
    });
    std::thread pass([&] {
        while (!in_cell) std::this_thread::yield();
        pass_started = true;
        seen = r.coord->OverdueInFlightPeers();
    });
    (void)r.ctx.OnPeerDisconnectedAll(a);
    pass.join();
    r.ctx.download_clock->SetTxnHookForTest(nullptr);
    BOOST_CHECK_MESSAGE(seen.empty(), "the pass saw a half-disconnected peer: " << r.Fmt(seen));
    BOOST_CHECK_EQUAL(r.Live(a), 0u);
}

// txn_never_held_across_send: see block_release_hash_match_tests (the coordinator send path needs that harness).

// Item 8 / C-3: an id with no live connection does not count toward nOther. Kills M-R.
BOOST_AUTO_TEST_CASE(R1_dead_id_not_counted) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const int ghost = 987654;   // never a connection
    BOOST_REQUIRE(r.Req(a, 1) && r.Req(ghost, 2));
    r.Adv(Rig::T(0) + ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}), "T(nOther = 0): the ghost neither raises N nor is cut");
}

// Item 8: no connman -> nothing is disconnected, so nothing is reported cut. The decision
// API still reports who WOULD be cut. Kills M-S.
BOOST_AUTO_TEST_CASE(R1_no_connman_reports_no_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    BOOST_REQUIRE(r.Req(7, 1));
    r.Adv(Rig::T(0) + ns(1));
    r.ctx.connman.reset();
    BOOST_CHECK_MESSAGE(r.coord->CheckInFlightTimeouts().empty(), "no connman: no disconnect, no reported cut");
    BOOST_CHECK_MESSAGE(r.Fmt(r.coord->OverdueInFlightPeers()) == r.Fmt({7}), "the decision API still names the overdue peer");
}

// Two-thread TSan arm (rewritten on the slot table): two threads drive the two structures through the
// owners' real routes (tracker AddBlock / delivery / E18 on one, cmpct mark / release / unmark / E18 on the
// other) while a third snapshots. Under TSan this exercises the innermost clock lock from both outer locks; here it
// also checks the end state. Run under WSL TSan: --run_test=inflight_timeout_tests/R1_clock_two_thread_*.
BOOST_AUTO_TEST_CASE(R1_clock_two_thread_tracker_and_cmpct) {
    NodeContext ctx;
    ctx.block_tracker = std::make_unique<CBlockTracker>();
    NodeContext* cp = &ctx;
    ctx.block_tracker->AttachCmpctSide(ctx.cs_cmpct_in_flight,
        [cp](const std::vector<CPeerDownloadClock::Delta>& d) { cp->ApplyCmpctDeltasLocked(d); });
    ctx.block_tracker->AttachDownloadClock(ctx.download_clock);
    constexpr int N = 4000;
    std::atomic<bool> go{false}, done{false};
    std::thread tracker_side([&] {
        while (!go.load()) std::this_thread::yield();
        for (int i = 0; i < N; ++i) {
            const int peer = 1 + (i % 3);
            if (ctx.block_tracker->AddBlock(i, Hx(i), peer)) {
                if (i % 2) (void)ctx.block_tracker->OnBlockReceivedByHeight(i, Hx(i));
                else (void)ctx.block_tracker->OnPeerDisconnected(peer);
            }
        }
    });
    std::thread cmpct_side([&] {
        while (!go.load()) std::this_thread::yield();
        for (int i = 0; i < N; ++i) {
            const int peer = 1 + (i % 3);
            (void)ctx.MarkCmpctInFlight(Hx(0x10000 + i), peer, std::nullopt, nullptr, false);
            if (i % 2) ctx.ReleaseCmpctInFlight(Hx(0x10000 + i), peer);
            else ctx.UnmarkCmpctInFlight(Hx(0x10000 + i), peer);
            if (i % 50 == 0) (void)ctx.OnPeerDisconnectedAll(peer);
        }
    });
    std::thread reader([&] {
        while (!go.load()) std::this_thread::yield();
        while (!done.load()) (void)ctx.download_clock->Snapshot();
    });
    go.store(true);
    tracker_side.join();
    cmpct_side.join();
    done.store(true);
    reader.join();
    // Drain what the two sides left, then the table must be empty: no leaked slot, mark or entry.
    for (int p = 1; p <= 3; ++p) (void)ctx.OnPeerDisconnectedAll(p);
    BOOST_CHECK_MESSAGE(ctx.download_clock->Snapshot().empty(), "no slot survives once both structures are drained");
    BOOST_CHECK_MESSAGE(ctx.block_tracker->GetTotalInFlight() == 0, "no tracker entry survives the drain");
    std::lock_guard<std::mutex> lk(ctx.cs_cmpct_in_flight);
    BOOST_CHECK_MESSAGE(ctx.cmpct_in_flight.empty(), "no compact-block entry survives the drain");
}

// Item 9: the validation watchdog stores a hash as two words and rebuilds it. The old
// uint64_t* cast was a misaligned load for a uint256 at an odd address (UBSan); the
// round-trip must give the same bytes for any alignment. (CI UBSan is the sanitizer verdict.)
BOOST_AUTO_TEST_CASE(R1_watchdog_hash_roundtrip_any_alignment) {
    alignas(8) unsigned char buf[64];
    std::memset(buf, 0, sizeof buf);
    for (size_t off : {size_t(0), size_t(1), size_t(3), size_t(7)}) {
        uint256* h = new (buf + off) uint256();
        for (int i = 0; i < 32; ++i) h->data[i] = static_cast<uint8_t>(0xA0 + i);
        CValidationWatchdog w;
        w.ReportValidationStart(*h, 42);
        uint256 back;
        int height = 0;
        int64_t start = 0;
        BOOST_REQUIRE(w.GetCurrentValidation(back, height, start));
        BOOST_CHECK_EQUAL(height, 42);
        BOOST_CHECK_MESSAGE(std::memcmp(back.data, h->data, 16) == 0, "first 16 bytes round-trip at offset " << off);
        for (int i = 16; i < 32; ++i) BOOST_CHECK_EQUAL(back.data[i], 0);
    }
}

// The AttachDownloadClock set-once rule is init-only AND once-only. Kills M-R5-4.
// (Old assertion after t.Clear(): a second attach is refused. Clear() now installs a fresh clock and re-opens the
// flag, so the emptiness step is done by the E18 route, which keeps the attached clock and the flag.)
BOOST_AUTO_TEST_CASE(R2_attach_download_clock_is_init_only) {
    CBlockTracker t;
    auto c1 = std::make_shared<CPeerDownloadClock>();
    auto c2 = std::make_shared<CPeerDownloadClock>();
    BOOST_CHECK(t.AttachDownloadClock(c1));
    BOOST_CHECK(t.DownloadClock() == c1);
    BOOST_CHECK_MESSAGE(!t.AttachDownloadClock(nullptr), "a null clock is refused");
    BOOST_REQUIRE(t.AddBlock(1, Hx(1), 4));
    BOOST_CHECK_MESSAGE(!t.AttachDownloadClock(c2), "with a live entry the swap is refused");
    BOOST_CHECK(t.DownloadClock() == c1);
    BOOST_CHECK_EQUAL(c1->Snapshot().size(), 1u);
    BOOST_CHECK_EQUAL(t.OnPeerDisconnected(4).size(), 1u);   // empties the tracker, keeps the clock and the flag
    BOOST_CHECK_EQUAL(t.GetTotalInFlight(), 0);
    BOOST_CHECK_MESSAGE(!t.AttachDownloadClock(c2), "a second attach is refused even on an empty tracker");
    BOOST_CHECK(t.DownloadClock() == c1);
}

// Two threads, both directions, an admission in the window before the delivery lands: the survivor is judged from its
// OWN admission instant, whatever the other structure's slot did.
// dir == 0: front = TRACKER X, survivor = CMPCT Y admitted in the window at B + 100 s.
// dir == 1: front = CMPCT X, survivor = TRACKER Y admitted in the window at B + 100 s.
namespace {
void RunTwoThreadEnd(int dir) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int p = r.Node();
    const auto B = r.Now();
    const uint256 cx = Hx(0x7000), cy = Hx(0x7001);
    if (dir == 0) BOOST_REQUIRE(r.Req(p, 1));
    else BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(cx, p, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    std::atomic<bool> inserted{false}, go{false};
    std::thread receiver([&] {
        while (!go.load()) std::this_thread::yield();
        while (!inserted.load()) std::this_thread::yield();   // lands AFTER the other structure's admission
        if (dir == 0) (void)r.tr().OnBlockReceivedByHeight(1, Hx(1));
        else r.ctx.ReleaseCmpctInFlight(cx, p);
    });
    std::thread inserter([&] {
        while (!go.load()) std::this_thread::yield();
        (void)r.tr().AdvanceClockForTest(std::chrono::duration_cast<ns>(sec(100)));   // frozen clock -> B + 100 s
        if (dir == 0) (void)r.ctx.MarkCmpctInFlight(cy, p, std::nullopt, nullptr, false);
        else (void)r.Req(p, 2);
        inserted.store(true);
    });
    go.store(true);
    receiver.join();
    inserter.join();
    auto snap = r.Snap();
    auto it = snap.find(p);
    BOOST_REQUIRE_MESSAGE(it != snap.end() && it->second.live == 1 && it->second.has_front, "dir " << dir << ": the survivor is live and judged");
    BOOST_CHECK_MESSAGE(it->second.front_anchor == B + sec(100), "dir " << dir << ": the front anchor is the survivor's admission (B + 100 s)");
    r.AdvS(21);                                       // t = 121
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(p), "dir " << dir << ": t = 121 s, survivor 21 s old: not cut");
    r.AdvS(99);                                       // t = 220 = 100 + T
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(p), "dir " << dir << ": exactly survivor.admit + T: not cut");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({p}) && r.Down(p), "dir " << dir << ": cut one ns after survivor.admit + T");
}
}  // namespace

BOOST_AUTO_TEST_CASE(R3_two_thread_receipt_tracker_front_cmpct_survivor) { RunTwoThreadEnd(0); }
BOOST_AUTO_TEST_CASE(R3_two_thread_receipt_cmpct_front_tracker_survivor) { RunTwoThreadEnd(1); }

// ===========================================================================
// R5: the decision API takes no time; the test-mode gate; tracker-side removals are tolerated by the fetcher's tokens.
// ===========================================================================

// A fresh mark is never cut by any number of passes, however the pass is invoked: there is no
// time argument a caller could inflate (the signature itself is pinned by a source guard).
BOOST_AUTO_TEST_CASE(R5_fresh_mark_is_never_cut_by_a_pass) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int p = r.Node();
    BOOST_REQUIRE(r.Req(p, 1));
    for (int i = 0; i < 5; ++i) {
        BOOST_CHECK_MESSAGE(r.coord->OverdueInFlightPeers().empty() && r.Check().empty() && !r.Down(p),
                            "a fresh mark at age 0 is not overdue and not cut (pass " << i << ")");
    }
    r.Adv(Rig::T(0));
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(p), "exactly T: not cut (strict >)");
}

// The mutating seams are inert unless test mode is on: with it off they refuse (and log) and
// change nothing. Kills M-R5-3 (the gate skipped). Observed through effects, never by throwing.
BOOST_AUTO_TEST_CASE(R5_test_seams_are_inert_with_test_mode_off) {
    BOOST_REQUIRE_MESSAGE(PeerDownloadClockTestMode::IsEnabled(), "premise: the test main enabled test mode");
    struct Restore { ~Restore() { PeerDownloadClockTestMode::Enable(); } } restore;
    {   // Freeze refused: the clock stays on the real source and keeps moving.
        PeerDownloadClockTestMode::DisableForTest();
        CPeerDownloadClock c;
        c.FreezeForTest();
        PeerDownloadClockTestMode::Enable();
        const auto t1 = c.Now();
        std::this_thread::sleep_for(std::chrono::milliseconds(3));
        BOOST_CHECK_MESSAGE(c.Now() > t1, "Freeze with test mode off had no effect (the clock still moves)");
    }
    {   // Advance refused on a clock frozen while test mode was on.
        CPeerDownloadClock c;
        c.FreezeForTest();
        const auto t = c.Now();
        PeerDownloadClockTestMode::DisableForTest();
        BOOST_CHECK_MESSAGE(!c.AdvanceForTest(sec(10)), "Advance refused with test mode off");
        PeerDownloadClockTestMode::Enable();
        BOOST_CHECK_MESSAGE(c.Now() == t, "the frozen instant did not move");
    }
    {   // Both hook setters refused: a hook that would record a run never runs.
        CPeerDownloadClock c;
        c.FreezeForTest();
        bool hook_ran = false, checker_ran = false;
        PeerDownloadClockTestMode::DisableForTest();
        c.SetTxnHookForTest([&]() { hook_ran = true; });
        c.SetProjectionCheckerForTest([&](const CPeerDownloadClock&) { checker_ran = true; return std::string(); });
        PeerDownloadClockTestMode::Enable();
        {
            std::vector<CPeerDownloadClock::Delta> d;
            CPeerDownloadClock::Txn txn(c, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
            (void)txn.AdmitFetch(1, Hx(1), 1, false, 0, d);
            txn.OnPeerDisconnected(1, d);   // fires the Txn hook point; the release runs the projection checker
        }
        BOOST_CHECK_MESSAGE(!hook_ran, "the Txn hook setter was refused");
        BOOST_CHECK_MESSAGE(!checker_ran, "the projection-checker setter was refused");
    }
}

// Item 4 (B LOW): CBlockFetcher's stall tokens are (height, generation). A tracker-side removal
// it did not initiate (the coordinator's stale sweep, or its own synced sweep) leaves the
// token unmatched: WithdrawIfGeneration is a no-op for an absent entry, and for a re-added entry
// (new generation) it must not remove the new request.
BOOST_AUTO_TEST_CASE(R5_fetcher_stall_token_tolerates_tracker_side_removal) {
    Rig r(Dilithion::ChainParams::Regtest());
    BOOST_REQUIRE(r.Req(7, 1));
    r.AdvS(CBlockTracker::STALE_REQUEST_SECONDS + 1);
    const auto stalled = r.tr().CheckTimeoutsWithGeneration(60);   // the fetcher's stall pass uses 15 and 60 s
    BOOST_REQUIRE_EQUAL(stalled.size(), 1u);
    const uint64_t old_gen = stalled[0].generation;
    BOOST_REQUIRE_EQUAL(r.tr().WithdrawStale(CBlockTracker::STALE_REQUEST_SECONDS).size(), 1u);   // not the fetcher
    BOOST_CHECK_MESSAGE(!r.tr().WithdrawIfGeneration(1, old_gen), "absent entry: the token's withdrawal is a no-op");
    BOOST_REQUIRE(r.Req(8, 1));                                                                  // re-requested
    BOOST_CHECK_MESSAGE(!r.tr().WithdrawIfGeneration(1, old_gen), "re-added entry (new generation) is not withdrawn by the old token");
    BOOST_CHECK_MESSAGE(r.tr().GetHeightForHash(Hx(1)) == 1, "the new request survives");
}

// ---- D5 Phase 3 segment 2: the cut through the FETCHER (the admission path production uses) ----------------------
// Every request below is made by CBlockFetcher::RequestBlock (no headers manager in this rig, so the ancestry bit is
// false: a slot is born unannounced, S1) and announced afterwards by an inv record (E3), the way production does it.
namespace {
bool FReq(Rig& r, int peer, int height) {
    return r.ctx.block_fetcher->RequestBlock(std::vector<NodeId>{peer}, height, Hx(height)) == CPeerDownloadClock::Admission::ADMITTED;
}
}  // namespace

// Q3: the judged clock starts when the evidence arrives, not when the request was made.
BOOST_AUTO_TEST_CASE(late_announcement_cut_at_announce_plus_T) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(FReq(r, a, 1));
    r.Adv(Rig::T(0) * 3);                                        // far past request + T: an unannounced slot is never judged
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(a), "unannounced: never cut");
    r.Announce(a, Hx(1));                                        // the late inv
    r.Adv(Rig::T(0));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly announce + T: not cut");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}) && r.Down(a), "announce + T + 1 ns: cut");
}

BOOST_AUTO_TEST_CASE(withdraw_then_late_inv_cut_at_announce_plus_T) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(FReq(r, a, 1));
    r.tr().WithdrawHeight(1);                                    // reselection: an owed row, still unannounced
    r.Adv(Rig::T(0) * 3);
    BOOST_CHECK_MESSAGE(r.Check().empty(), "an unannounced row is not judged");
    r.Announce(a, Hx(1));                                        // the late inv promotes the row to the judged state
    r.Adv(Rig::T(0));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly announce + T: not cut");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}), "announce + T + 1 ns: the owed row is cut");
}

// Reading 1: a front that is overdue but whose peer keeps sending (a frame of ANOTHER block, a hash-free credit) is
// cut only after the credit stops: due iff now > max(anchor, lm) + T.
BOOST_AUTO_TEST_CASE(reading1_delivering_other_block_cut_only_after_it_stops) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(FReq(r, a, 1) && FReq(r, a, 2));
    r.Announce(a, Hx(1));
    r.Announce(a, Hx(2));
    r.Adv(Rig::T(0) - std::chrono::duration_cast<ns>(sec(10)));
    CPeerDownloadClock::FrameObs o;
    o.kind = CPeerDownloadClock::Kind::BLOCK; o.prefix_now_visible = false; o.grew = true;   // bytes of block 2 arrive
    (void)r.ctx.download_clock->OnFrame(a, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
    r.Adv(std::chrono::duration_cast<ns>(sec(20)));              // front 1 is now 10 s past anchor + T
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(a), "overdue by the anchor but still receiving: not cut");
    r.Adv(Rig::T(0) - std::chrono::duration_cast<ns>(sec(20)));  // exactly lm + T
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly lm + T: not cut");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}) && r.Down(a), "silent for T since the last credit: cut");
}

// D5e: a compact-block mark is born announced; a peer that never answers is cut at T.
BOOST_AUTO_TEST_CASE(cmpct_never_answers_is_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(r.Mark(a, 1) == NodeContext::MarkResult::MARKED);
    r.Adv(Rig::T(0));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly T: not cut");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}) && r.Down(a), "T + 1 ns: cut");
}

// A-03 (M-K, rows_count_in_N): nOther counts LIVE entries and marks only, never owed rows. Three peers, one only
// owes (its request was withdrawn), so the two live holders are judged at T(nOther = 1) = base * 1.5.
BOOST_AUTO_TEST_CASE(a03_owed_row_beside_live_holders_T_is_base_x1_5_through_the_fetcher) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node(), b = r.Node(), c = r.Node();
    BOOST_REQUIRE(FReq(r, a, 1) && FReq(r, b, 2) && FReq(r, c, 3));
    r.Announce(a, Hx(1)); r.Announce(b, Hx(2)); r.Announce(c, Hx(3));
    r.tr().WithdrawHeight(3);                                    // c now only owes
    BOOST_REQUIRE_EQUAL(r.Live(c), 0u);
    BOOST_REQUIRE_EQUAL(r.Live(a), 1u);
    r.Adv(Rig::T(1));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly T(1): nobody");
    r.Adv(ns(1));
    const auto cut = r.Check();
    BOOST_CHECK_MESSAGE(std::find(cut.begin(), cut.end(), a) != cut.end() && std::find(cut.begin(), cut.end(), b) != cut.end(),
                        "T(1) + 1 ns: both live holders are cut (the owed row is not in N)");
}

// ---- inv ring (E3) through the fetcher: a request is announced iff its hash is in the peer's ring ----------------------
namespace {
// An inv record for (peer, h) with an explicit `known` (in our tree) flag, the way ProcessInvMessage records it.
void RecordInv(Rig& r, int peer, const uint256& h, bool known) {
    std::vector<CPeerDownloadClock::Delta> d;
    CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER | CPeerDownloadClock::Held::CMPCT, CPeerDownloadClock::WriterKey::ForTest());
    txn.RecordAnnouncement(peer, h, known, d);
}
}  // namespace

// A known-hash record survives 128 later unknown records (the ring evicts the oldest UNKNOWN first, never the incoming),
// so the request for it is born announced and is cut at T. Kills: inv_ring_fifo (evicts the oldest regardless).
BOOST_AUTO_TEST_CASE(inv_then_128_unknown_invs_then_request_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    RecordInv(r, a, Hx(1), true);
    for (uint32_t i = 0; i < CPeerDownloadClock::RING_CAPACITY; ++i) RecordInv(r, a, Hx(0x2000 + i), false);
    BOOST_REQUIRE_EQUAL(r.ctx.download_clock->RingSize(a), CPeerDownloadClock::RING_CAPACITY);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->RingHas(a, Hx(1)), "the known record is still in the ring");
    BOOST_REQUIRE(FReq(r, a, 1));
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->PreRead(a, Hx(1)).state == CPeerDownloadClock::State::S3, "born announced");
    r.Adv(Rig::T(0));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly T: not cut");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}) && r.Down(a), "T + 1 ns: cut");
}

// A later inv does not overwrite an earlier one: both hashes stay announced. Kills: inv_single_slot.
BOOST_AUTO_TEST_CASE(inv_overwrite_evidence_kept) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    RecordInv(r, a, Hx(1), true);
    RecordInv(r, a, Hx(2), true);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->RingSize(a), 2u);
    BOOST_REQUIRE(FReq(r, a, 1) && FReq(r, a, 2));
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->PreRead(a, Hx(1)).state == CPeerDownloadClock::State::S3, "the first inv's hash stays announced");
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->PreRead(a, Hx(2)).state == CPeerDownloadClock::State::S3, "the second inv's hash is announced");
    r.Adv(Rig::T(0) + ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}), "T + 1 ns: cut");
}

// D5e: a compact-block mark whose BLOCKTXN frame starts (credit) and then stalls is cut at last-credit + T,
// neither at mark + T while bytes still arrive, nor never.
BOOST_AUTO_TEST_CASE(cmpct_partial_then_silent) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    BOOST_REQUIRE(r.Mark(a, 1) == NodeContext::MarkResult::MARKED);
    r.Adv(Rig::T(0) - std::chrono::duration_cast<ns>(sec(10)));
    CPeerDownloadClock::FrameObs o;
    o.kind = CPeerDownloadClock::Kind::BLOCKTXN; o.prefix_now_visible = true; o.hash = Hx(0x1000 + 1); o.grew = true;   // the frame starts: partial
    (void)r.ctx.download_clock->OnFrame(a, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
    r.Adv(std::chrono::duration_cast<ns>(sec(20)));              // 10 s past mark + T, 20 s after the last bytes
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(a), "overdue by the mark but bytes arrived 20 s ago: not cut");
    r.Adv(Rig::T(0) - std::chrono::duration_cast<ns>(sec(20)));  // exactly last credit + T
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly lm + T: not cut");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}) && r.Down(a), "silent for T since the partial frame: cut");
}

// ---- F6-R5: an inline (compact-block) admission is provisional until a request to that peer is outstanding ---------------
// A provisional mark counts in live but is never the judged front: our own validation latency is not the peer's silence.
// Kills x_inline_mark_judged (AdmitMark ignoring the flag, or Snapshot not skipping it).
BOOST_AUTO_TEST_CASE(f6r5_provisional_inline_mark_in_live_not_in_front_never_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(Hx(0x1000 + 1), a, std::nullopt, &tok, /*provisional=*/true) == NodeContext::MarkResult::MARKED);
    const auto snap = r.ctx.download_clock->Snapshot();
    BOOST_REQUIRE(snap.count(a) == 1u);
    BOOST_CHECK_EQUAL(snap.at(a).live, 1u);
    BOOST_CHECK_MESSAGE(!snap.at(a).has_front, "a provisional mark is not a front candidate");
    r.Adv(Rig::T(0) * 3);
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(a), "far past T with nothing requested: not cut");
}

// E2.b: the full-block GETDATA is the request. The mark is judged from then, its clock starting AT the request (not at the
// admission). A token-blind or flag-keeping finalise is killed by the cut instant. Kills x_request_clock_from_admit and
// x_fallback_keeps_prov.
BOOST_AUTO_TEST_CASE(f6r5_e2b_request_clears_provisional_clock_starts_at_request) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x1000 + 2);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    r.Adv(Rig::T(0) * 2);                                          // our latency: nobody is cut
    BOOST_REQUIRE(r.Check().empty());
    BOOST_REQUIRE(r.ctx.FallbackAdmittedMark(h, a, &tok));         // the second acquisition: still provisional
    BOOST_CHECK_MESSAGE(!r.ctx.download_clock->Snapshot().at(a).has_front, "finalised but not yet published: not judged");
    r.Adv(Rig::T(0) * 2);
    BOOST_REQUIRE(r.Check().empty());
    BOOST_REQUIRE(r.ctx.PublishCmpctRequest(h, a, tok, [] { return true; }) == NodeContext::PublishResult::PUBLISHED);   // the GETDATA is published now
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->Snapshot().at(a).has_front, "now judged");
    r.Adv(Rig::T(0));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly request + T: not cut (the clock did not start at the admission)");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}) && r.Down(a), "request + T + 1 ns: cut");
}

// E2.a: the GETBLOCKTXN is the request; the mark leaves the provisional state with its clock starting at the request.
// Kills x_e2a_stays_provisional (never judged) and x_e2a_clock_from_admit (cut too early).
BOOST_AUTO_TEST_CASE(f6r5_e2a_request_sent_clears_provisional_clock_starts_at_request) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x1000 + 3);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    r.Adv(Rig::T(0) - std::chrono::duration_cast<ns>(sec(10)));
    BOOST_REQUIRE(r.ctx.PublishCmpctRequest(h, a, tok, [] { return true; }) == NodeContext::PublishResult::PUBLISHED);
    r.Adv(Rig::T(0) - std::chrono::duration_cast<ns>(sec(10)));   // past admission + T, short of request + T
    BOOST_CHECK_MESSAGE(r.Check().empty() && !r.Down(a), "the clock started at the request");
    r.Adv(std::chrono::duration_cast<ns>(sec(10)));
    BOOST_CHECK_MESSAGE(r.Check().empty(), "exactly request + T: not cut");
    r.Adv(ns(1));
    BOOST_CHECK_MESSAGE(r.Fmt(r.Check()) == r.Fmt({a}) && r.Down(a), "request + T + 1 ns: cut");
}

// The conversion is token-checked: a stale token (another incarnation) clears nothing.
BOOST_AUTO_TEST_CASE(f6r5_request_sent_with_stale_token_changes_nothing) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x1000 + 4);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    CPeerDownloadClock::AdmissionToken stale = tok;
    ++stale.epoch;
    int sent = 0;
    BOOST_CHECK(r.ctx.PublishCmpctRequest(h, a, stale, [&] { ++sent; return true; }) == NodeContext::PublishResult::STALE);
    BOOST_CHECK_EQUAL(sent, 0);
    BOOST_CHECK_MESSAGE(!r.ctx.download_clock->Snapshot().at(a).has_front, "still provisional");
}

// ===== F6-R8 (D5 fold 7): PUBLICATION is one token-checked step that gates the enqueue, takes a fresh seq, is one-shot =====
namespace {
using F7Result = NodeContext::PublishResult;
//! A judged fetch of `peer` (height h) born in the unpublished window; returns its slot view.
CPeerDownloadClock::SlotView F7FetchInWindow(Rig& r, int peer, int height) {
    BOOST_REQUIRE(r.Req(peer, height));
    return r.ctx.download_clock->PreRead(peer, Hx(height));
}
//! The two-obligation check: the published mark takes a seq GREATER than the fetch's, and the peer's front is the fetch
//! (the least seq among judged slots, with its own earlier anchor), so the earliest deadline is not masked (I27).
void F7CheckFrontIsTheFetch(Rig& r, int peer, const uint256& h, const CPeerDownloadClock::SlotView& fetch) {
    const auto pub = r.ctx.download_clock->PreRead(peer, h);
    BOOST_CHECK_MESSAGE(!pub.prov, "published: no longer provisional");
    BOOST_CHECK_MESSAGE(pub.seq > fetch.seq, "the publication takes a FRESH seq (greater than the fetch's)");
    BOOST_CHECK_MESSAGE(pub.anchor > fetch.anchor, "its anchor is the publication instant, later than the fetch's");
    const auto snap = r.Snap().at(peer);
    BOOST_CHECK_MESSAGE(snap.has_front && snap.front_seq == fetch.seq && snap.front_anchor == fetch.anchor,
                        "the front is the earlier obligation with its own anchor (not masked by the publication)");
}
}  // namespace

// E2.a route: admission (provisional), a judged fetch of the same peer in the unpublished window, then the publication.
// Kills x_pub_no_fresh_seq (the publication keeps the admission's seq, so the unpublished window's fetch is masked).
BOOST_AUTO_TEST_CASE(f7_publication_fresh_seq_front_anchor_e2a_route) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2001);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    r.AdvS(5);
    const auto fetch = F7FetchInWindow(r, a, 77);
    r.AdvS(5);
    int sent = 0;
    BOOST_REQUIRE(r.ctx.PublishCmpctRequest(h, a, tok, [&] { ++sent; return true; }) == F7Result::PUBLISHED);
    BOOST_CHECK_EQUAL(sent, 1);
    F7CheckFrontIsTheFetch(r, a, h, fetch);
}

// E2.b route: admit, FINALISE (still provisional: it writes neither seq nor anchor), a judged fetch of the same peer, publish.
// Kills x_pub_no_fresh_seq and x_fallback_writes_seq_anchor (the finalisation taking a seq / anchor again).
BOOST_AUTO_TEST_CASE(f7_publication_fresh_seq_front_anchor_e2b_route) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2002);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    const auto admitted = r.ctx.download_clock->PreRead(a, h);
    r.AdvS(5);
    BOOST_REQUIRE(r.ctx.FallbackAdmittedMark(h, a, &tok));
    const auto fin = r.ctx.download_clock->PreRead(a, h);
    BOOST_CHECK_MESSAGE(fin.prov && fin.seq == admitted.seq && fin.anchor == admitted.anchor,
                        "the finalisation stays provisional and writes neither a seq nor an anchor");
    const auto fetch = F7FetchInWindow(r, a, 78);
    r.AdvS(5);
    int sent = 0;
    BOOST_REQUIRE(r.ctx.PublishCmpctRequest(h, a, tok, [&] { ++sent; return true; }) == F7Result::PUBLISHED);
    BOOST_CHECK_EQUAL(sent, 1);
    F7CheckFrontIsTheFetch(r, a, h, fetch);
}

// E10 route: a published S9 mark, the blocktxn fallback re-phases it to S11 gen 2 PROVISIONAL (no seq / anchor written), a
// judged fetch of the same peer, then the publication with the token the fallback handed back. Kills x_e10_activated_at_fallback.
BOOST_AUTO_TEST_CASE(f7_publication_fresh_seq_front_anchor_e10_route) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2003);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, false) == NodeContext::MarkResult::MARKED);
    const auto s9 = r.ctx.download_clock->PreRead(a, h);
    BOOST_REQUIRE(!s9.prov);
    r.AdvS(5);
    CPeerDownloadClock::AdmissionToken ftok;
    BOOST_REQUIRE(r.ctx.FallbackMarkOnBlockTxn(h, a, &ftok));
    const auto fb = r.ctx.download_clock->PreRead(a, h);
    BOOST_CHECK_MESSAGE(fb.prov && fb.seq == s9.seq && fb.anchor == s9.anchor && fb.epoch != s9.epoch,
                        "E10 leaves the mark provisional with a fresh epoch; no seq and no anchor written");
    BOOST_CHECK_MESSAGE(!r.Snap().at(a).has_front, "an unpublished fallback mark is not judged");
    const auto fetch = F7FetchInWindow(r, a, 79);
    r.AdvS(5);
    int sent = 0;
    BOOST_REQUIRE(r.ctx.PublishCmpctRequest(h, a, ftok, [&] { ++sent; return true; }) == F7Result::PUBLISHED);
    BOOST_CHECK_EQUAL(sent, 1);
    F7CheckFrontIsTheFetch(r, a, h, fetch);
}

// ONE-SHOT: the activation requires the mark to be provisional; a second publication is a no-op (no enqueue, no anchor, seq
// or key change). Kills x_pub_not_one_shot (RequestSent without the provisional test renews the deadline).
BOOST_AUTO_TEST_CASE(f7_publication_is_one_shot) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2004);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    int sent = 0;
    BOOST_REQUIRE(r.ctx.PublishCmpctRequest(h, a, tok, [&] { ++sent; return true; }) == F7Result::PUBLISHED);
    const auto once = r.ctx.download_clock->PreRead(a, h);
    r.AdvS(7);
    BOOST_CHECK(r.ctx.PublishCmpctRequest(h, a, tok, [&] { ++sent; return true; }) == F7Result::STALE);
    BOOST_CHECK_EQUAL(sent, 1);
    const auto twice = r.ctx.download_clock->PreRead(a, h);
    BOOST_CHECK_MESSAGE(twice.seq == once.seq && twice.anchor == once.anchor && twice.epoch == once.epoch && twice.gen == once.gen && !twice.prov,
                        "a second publication changes no anchor, seq or key");
}

// STALE: the check fails -> NOTHING is enqueued (the callable is never invoked), and a newer incarnation of the same key is
// untouched (still provisional, anchor unchanged). Kills x_pub_enqueue_before_check and x_pub_token_blind.
BOOST_AUTO_TEST_CASE(f7_stale_publication_enqueues_nothing_and_leaves_a_newer_incarnation) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2005);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    r.ctx.UnmarkCmpctInFlight(h, a, &tok);                           // an E17 / E18 / replacement landed
    int sent = 0;
    BOOST_CHECK(r.ctx.PublishCmpctRequest(h, a, tok, [&] { ++sent; return true; }) == F7Result::STALE);
    BOOST_CHECK_MESSAGE(sent == 0, "the absent own mark: nothing enqueued");
    CPeerDownloadClock::AdmissionToken newer;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &newer, true) == NodeContext::MarkResult::MARKED);
    const auto before = r.ctx.download_clock->PreRead(a, h);
    BOOST_REQUIRE(newer.epoch != tok.epoch);
    BOOST_CHECK(r.ctx.PublishCmpctRequest(h, a, tok, [&] { ++sent; return true; }) == F7Result::STALE);
    BOOST_CHECK_MESSAGE(sent == 0, "a newer incarnation at the key: nothing enqueued");
    const auto after = r.ctx.download_clock->PreRead(a, h);
    BOOST_CHECK_MESSAGE(after.prov && after.seq == before.seq && after.anchor == before.anchor && after.epoch == before.epoch,
                        "the newer incarnation is not activated");
}

// The node's compact-block mirror follows the publication's fresh seq (the MARK_RESEQ delta is applied under the same lock):
// kills x_reseq_not_applied.
BOOST_AUTO_TEST_CASE(f7_publication_reseq_reaches_the_node_mirror) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2008);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    const uint64_t admit_seq = r.ctx.download_clock->PreRead(a, h).seq;
    BOOST_REQUIRE(r.ctx.PublishCmpctRequest(h, a, tok, [] { return true; }) == F7Result::PUBLISHED);
    const uint64_t pub_seq = r.ctx.download_clock->PreRead(a, h).seq;
    BOOST_REQUIRE(pub_seq > admit_seq);
    std::lock_guard<std::mutex> lock(r.ctx.cs_cmpct_in_flight);
    const auto it = r.ctx.cmpct_in_flight.find(h.GetHex());
    BOOST_REQUIRE(it != r.ctx.cmpct_in_flight.end());
    uint64_t mirror = 0;
    for (const auto& e : it->second) if (e.peer_id == a) mirror = e.clock_seq;
    BOOST_CHECK_MESSAGE(mirror == pub_seq, "the node mirror carries the publication's seq (" << mirror << " vs " << pub_seq << ")");
}

// A refused enqueue withdraws the token-checked mark (the belt), in the same critical section.
BOOST_AUTO_TEST_CASE(f7_failed_enqueue_withdraws_the_own_mark_only) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2006);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    BOOST_CHECK(r.ctx.PublishCmpctRequest(h, a, tok, [] { return false; }) == F7Result::SEND_FAILED);
    BOOST_CHECK_EQUAL(r.ctx.CmpctInFlightState(h, a), -1);
}

// C4 (outside round 8): an enqueue that THROWS (a failed allocation while queueing) after the mark was activated must leave
// no live mark with no request sent: the token-checked rollback runs, the exception still reaches the caller, and the
// clock raised no violation. Kills x_c4_no_rollback_on_throw (the catch arm removed).
BOOST_AUTO_TEST_CASE(c4_throwing_enqueue_withdraws_the_own_mark_and_rethrows) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2008);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    BOOST_CHECK_THROW(r.ctx.PublishCmpctRequest(h, a, tok, []() -> bool { throw std::bad_alloc(); }), std::bad_alloc);
    BOOST_CHECK_EQUAL(r.ctx.CmpctInFlightState(h, a), -1);
    BOOST_CHECK(r.ctx.download_clock->PreRead(a, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->Count(a, CPeerDownloadClock::Origin::MARK), 0u);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
    // the key is free again: the same peer and hash can be admitted afresh
    CPeerDownloadClock::AdmissionToken tok2;
    BOOST_CHECK(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok2, true) == NodeContext::MarkResult::MARKED);
}

// The lock graph (LOCK_GRAPH_F7): the enqueue runs UNDER cs_cmpct_in_flight, against a REAL CConnman node's send queue;
// the clock mutex is not held; and concurrent users of cs_vNodes / the node send lock and of cs_cmpct_in_flight make progress.
BOOST_AUTO_TEST_CASE(f7_enqueue_runs_under_the_leaf_lock_with_a_real_send_queue_no_deadlock) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2007);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    bool leaf_free_elsewhere = true, clock_readable = false;
    const auto res = r.ctx.PublishCmpctRequest(h, a, tok, [&]() -> bool {
        std::thread t([&] {
            if (r.ctx.cs_cmpct_in_flight.try_lock()) { leaf_free_elsewhere = true; r.ctx.cs_cmpct_in_flight.unlock(); }
            else leaf_free_elsewhere = false;
        });
        t.join();
        (void)r.ctx.download_clock->PreRead(a, h);   // takes the clock mutex: must not deadlock
        clock_readable = true;
        return r.ctx.connman->PushMessage(a, CSerializedNetMsg("getdata", std::vector<uint8_t>{1, 2, 3}));
    });
    BOOST_CHECK(res == F7Result::PUBLISHED);
    BOOST_CHECK_MESSAGE(!leaf_free_elsewhere, "the enqueue ran with cs_cmpct_in_flight held");
    BOOST_CHECK_MESSAGE(clock_readable, "the clock mutex is not held across the enqueue (it stays a leaf)");
    auto n = r.ctx.connman->GetNode(a);
    BOOST_REQUIRE(static_cast<bool>(n));
    BOOST_CHECK_MESSAGE(n->HasSendMsgs(), "the request is in the real node's send queue");
    // concurrent pressure: publishers (enqueue under the leaf lock) vs cs_vNodes / send-lock users vs cs_cmpct_in_flight users
    std::atomic<bool> stop{false};
    std::atomic<size_t> published{0}, pushes{0}, leafs{0};
    // The pressure starts only once t_pub has published at least once, and it never takes the queue to the hard cap.
    // Nothing drains this queue, so an unbounded pusher reaches the cap (the peer is then marked for disconnect and every
    // later push is refused) before t_pub is scheduled, and "publications happened" below becomes a scheduling race
    // (v4.6.0 rehearsal r1, Windows DIL, run 48951512524). The cap itself is covered by send_buffer_backpressure_tests.
    // A two-way handshake keeps the pressure meaningful: t_pub's first publication releases t_push, and t_pub then waits
    // (bounded) until t_push has run once, so the remaining publications run while the pressure runs and are counted.
    // Without it, all 300 publications can finish inside one of t_push's polling sleeps (about 1-15.6 ms on Windows),
    // and every check below would still pass with no publication under pressure.
    std::atomic<bool> first_publication{false}, pressure_never_started{false}, pressure_started{false}, pub_done{false};
    std::atomic<size_t> published_under_pressure{0};
    const size_t push_ceiling = NetBackpressure::SendHardCapBytes() / 2;
    std::thread t_push([&] {
        const auto give_up = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (!first_publication.load() && !stop.load()) {
            if (std::chrono::steady_clock::now() > give_up) {
                pressure_never_started.store(true);   // reported by the test thread (Boost.Test is not thread-safe)
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        while (!stop.load()) {
            // Keep the cs_vNodes / send-lock traffic going while the queue is below the ceiling; above it the
            // push is skipped but the lock traffic (GetNodeCount, the node lookup) continues.
            if (n->GetSendMemUsage() < push_ceiling)
                (void)r.ctx.connman->PushMessage(a, CSerializedNetMsg("ping", std::vector<uint8_t>{9}));
            (void)r.ctx.connman->GetNodeCount();
            ++pushes;
            pressure_started.store(true);
        }
    });
    std::thread t_leaf([&] {
        while (!stop.load()) { (void)r.ctx.CountCmpctInFlight(h); (void)r.ctx.ExpireCmpctInFlight(); ++leafs; }
    });
    std::thread t_pub([&] {
        for (uint32_t i = 0; i < 300; ++i) {
            const uint256 hh = Hx(0x4000 + i);
            CPeerDownloadClock::AdmissionToken t2;
            if (r.ctx.MarkCmpctInFlight(hh, a, std::nullopt, &t2, true) != NodeContext::MarkResult::MARKED) continue;
            const bool pub_ok = r.ctx.PublishCmpctRequest(hh, a, t2, [&] {
                    return r.ctx.connman->PushMessage(a, CSerializedNetMsg("getdata", std::vector<uint8_t>{7})); }) == F7Result::PUBLISHED;
            if (pub_ok) { ++published; if (pressure_started.load()) ++published_under_pressure; }
            r.ctx.UnmarkCmpctInFlight(hh, a, &t2);
            if (pub_ok && !first_publication.exchange(true)) {
                const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                while (!pressure_started.load() && std::chrono::steady_clock::now() < until)
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
        pub_done.store(true);
    });
    for (int i = 0; i < 600 && !pub_done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const bool done = pub_done.load();
    stop.store(true);
    if (!done) { BOOST_ERROR("the publishers did not finish in 60 s (deadlock between cs_cmpct_in_flight and the connman locks)"); std::_Exit(2); }
    t_pub.join(); t_push.join(); t_leaf.join();
    BOOST_CHECK_MESSAGE(!pressure_never_started.load(), "t_pub made no publication within 30 s: the pressure never started");
    BOOST_CHECK_MESSAGE(published.load() > 0u, "publications happened");
    BOOST_CHECK_MESSAGE(published_under_pressure.load() > 0u, "publications happened while the pressure ran");
    BOOST_CHECK_MESSAGE(pushes.load() > 0u && leafs.load() > 0u, "the concurrent users made progress");
}

// ===== F6-R9 (D5 fold 8): publication activates BEFORE it enqueues; an unpublished mark is invisible to frames =====
namespace {
//! One whole `blocktxn` wire frame of `peer` for `h`, through the real receive path (ExtractMessages -> ObserveFrameLocked ->
//! OnFrame). Returns the stamp the frame carries to the message thread.
CPeerDownloadClock::Stamp F9WireBlockTxn(Rig& r, int peer, const uint256& h) {
    auto n = r.ctx.connman->GetNode(peer);
    BOOST_REQUIRE(static_cast<bool>(n));
    const uint32_t payload_size = 64;
    std::vector<uint8_t> payload(payload_size, 0xAB);
    std::memcpy(payload.data(), h.data, 32);
    std::vector<uint8_t> f(24, 0);
    const uint32_t magic = NetProtocol::g_network_magic;
    const uint32_t ck = CDataStream::CalculateChecksum(payload);
    std::memcpy(f.data(), &magic, 4);
    std::memcpy(f.data() + 4, "blocktxn", 8);
    std::memcpy(f.data() + 16, &payload_size, 4);
    std::memcpy(f.data() + 20, &ck, 4);
    f.insert(f.end(), payload.begin(), payload.end());
    n->AppendRecvBytes(f.data(), f.size());
    NethExtractMessages(*r.ctx.connman, &*n);
    CProcessedMsg m;
    BOOST_REQUIRE(n->PopProcessMsg(m));
    return m.stamp;
}
}  // namespace

// The publication ACTIVATES the mark (prov := false, anchor := now) inside the same cs_cmpct_in_flight section BEFORE the
// enqueue runs, so a frame that lands inside the enqueue (the reply, or anything else) meets a judged mark and is credited;
// a frame before the publication meets an unpublished mark and moves nothing.
BOOST_AUTO_TEST_CASE(publish_cmpct_request_activates_before_the_enqueue) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2010);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    const auto pre = r.ctx.download_clock->PreRead(a, h);
    r.AdvS(2);
    BOOST_CHECK_MESSAGE(!F9WireBlockTxn(r, a, h).matched, "an unsolicited blocktxn before the publication is not stamped");
    {
        const auto v = r.ctx.download_clock->PreRead(a, h);
        BOOST_CHECK_MESSAGE(v.state == CPeerDownloadClock::State::S9 && v.prov && v.epoch == pre.epoch, "and moves nothing");
    }
    const auto t_pub = r.ctx.download_clock->Now();
    bool prov_in_enqueue = true, anchor_is_now = false, front_in_enqueue = false;
    CPeerDownloadClock::Stamp window;
    int sent = 0;
    const auto res = r.ctx.PublishCmpctRequest(h, a, tok, [&]() -> bool {
        ++sent;
        const auto v = r.ctx.download_clock->PreRead(a, h);
        prov_in_enqueue = v.prov;
        anchor_is_now = (v.anchor == t_pub);
        front_in_enqueue = r.Snap().at(a).has_front;
        r.AdvS(3);
        window = F9WireBlockTxn(r, a, h);   // the socket thread's frame lands inside the enqueue
        return true;
    });
    BOOST_CHECK(res == NodeContext::PublishResult::PUBLISHED);
    BOOST_CHECK_EQUAL(sent, 1);
    BOOST_CHECK_MESSAGE(!prov_in_enqueue, "inside the enqueue the mark is already activated");
    BOOST_CHECK_MESSAGE(anchor_is_now, "anchored at the publication instant");
    BOOST_CHECK_MESSAGE(front_in_enqueue, "and already the judged front");
    BOOST_CHECK_MESSAGE(window.matched, "a frame inside the enqueue is matched through the real receive path");
    const auto post = r.ctx.download_clock->PreRead(a, h);
    BOOST_CHECK(post.state == CPeerDownloadClock::State::S10 && !post.prov && post.seq > pre.seq && post.anchor == t_pub);
}

// A failed enqueue rolls the activated mark back (the own incarnation only). A frame matched inside the enqueue later ends by
// its stamp as the not-own end: the slot is gone, nothing is owed, no Violation.
BOOST_AUTO_TEST_CASE(publish_cmpct_request_rolls_back_on_send_failure) {
    Rig r(Dilithion::ChainParams::Regtest());
    const int a = r.Node();
    const uint256 h = Hx(0x2011);
    CPeerDownloadClock::AdmissionToken tok;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok, true) == NodeContext::MarkResult::MARKED);
    CPeerDownloadClock::Stamp late;
    BOOST_CHECK_MESSAGE(!F9WireBlockTxn(r, a, h).matched, "an unsolicited blocktxn before the publication is not stamped");
    const auto res = r.ctx.PublishCmpctRequest(h, a, tok, [&]() -> bool {
        late = F9WireBlockTxn(r, a, h);
        return false;
    });
    BOOST_CHECK(res == NodeContext::PublishResult::SEND_FAILED);
    BOOST_CHECK_MESSAGE(late.matched, "the activated mark was matched inside the enqueue");
    BOOST_CHECK_EQUAL(r.ctx.CmpctInFlightState(h, a), -1);
    BOOST_CHECK(r.ctx.download_clock->PreRead(a, h).state == CPeerDownloadClock::State::S0);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->Count(a, CPeerDownloadClock::Origin::MARK), 0u);
    {
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER | CPeerDownloadClock::Held::CMPCT, CPeerDownloadClock::WriterKey::ForTest());
        const auto e = txn.EndAndRelieve(a, h, &late, CPeerDownloadClock::Outcome::IGNORED, d);
        BOOST_CHECK_MESSAGE(!e.own && e.noop, "the frame's handler ends as the not-own end");
    }
    // the same rollback leaves a later, newer incarnation of the key alone
    CPeerDownloadClock::AdmissionToken tok2;
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, a, std::nullopt, &tok2, true) == NodeContext::MarkResult::MARKED);
    BOOST_CHECK(r.ctx.PublishCmpctRequest(h, a, tok, [] { return false; }) == NodeContext::PublishResult::STALE);
    BOOST_CHECK_MESSAGE(r.ctx.download_clock->PreRead(a, h).epoch == tok2.epoch, "a stale token touches nothing");
}

// ===== Fork-cancel regression tests (v4.6.0 D5, outside round 8: C3 / B4 / B3 / P4). Our fork cancel is
// CBlockFetcher::ClearByHashes (the call at fork_manager.cpp:1687 -> block_fetcher.cpp -> CBlockTracker::WithdrawByHashes). It
// withdraws LIVE tracker entries only: a sent request becomes an OWED row (S3 -> S7), an unsent one an S5 row, both keeping seq
// and anchor; compact-block marks (S9-S12) are untouched. These cases assert the outcomes measured by the round-8 probes:
//  (1) an honest reply after our cancel closes the mark or the row (S0) and nothing is cut at any later time;
//  (2) a non-reply is cut at T+1 ns exactly as with no cancel (same states), or not cut where the state owes nothing
//      (S10, S12, and the unsent S5);
//  (3) with the cut OFF (the shipped default) nothing is cut, and the undelivered state stays until E17 / E18.
// The cut is forced on with SetEnforceCutForTest(true) unless the case says OFF. T = CIbdCoordinator::InFlightTimeout(0).
namespace {
//! kind 0 = compact mark at `stage` (9..12); 1 = announced fetch request (S3); 2 = unannounced fetch request (S1);
//! 3 = announced request made an OWED row first by a reselect (WithdrawHeight: S7).
struct FcArm {
    int p = -1;
    uint256 h;
    int kind = 0, stage = 0;
    int StateBefore() const { return kind == 0 ? stage : kind == 1 ? 3 : kind == 2 ? 1 : 7; }
    int StateAfterCancel() const { return kind == 0 ? stage : kind == 1 ? 7 : kind == 2 ? 5 : 7; }
    int Withdrew() const { return (kind == 1 || kind == 2) ? 1 : 0; }
    //! measured cut at T+1 ns, cut ON: S9 yes, S10 no, S11 yes, S12 no; S3 and S7 (OWED) yes; S1 and S5 (unsent) no
    bool CutExpected() const { return kind == 0 ? (stage == 9 || stage == 11) : (kind == 1 || kind == 3); }
    std::string Tag() const { return "kind" + std::to_string(kind) + "/stage" + std::to_string(stage); }
};

void FcDriveMark(Rig& r, int peer, const uint256& h, int stage) {
    BOOST_REQUIRE(r.ctx.MarkCmpctInFlight(h, peer, 5, nullptr, false) == NodeContext::MarkResult::MARKED);
    if (stage >= 10) {
        CPeerDownloadClock::FrameObs o;
        o.kind = CPeerDownloadClock::Kind::BLOCKTXN; o.prefix_now_visible = true; o.hash = h; o.grew = true; o.complete = true;
        const auto st = r.ctx.download_clock->OnFrame(peer, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(st.matched);
    }
    if (stage >= 11) {
        const auto cur = r.ctx.download_clock->PreRead(peer, h);
        CPeerDownloadClock::Stamp st;
        st.matched = true; st.hash = h; st.kind = CPeerDownloadClock::Kind::BLOCKTXN; st.gen = cur.gen; st.epoch = cur.epoch;
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::AdmissionToken tok;
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::CMPCT, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.Fallback(peer, h, st, d, &tok));
        BOOST_REQUIRE(txn.RequestSent(peer, h, tok, d));
    }
    if (stage >= 12) {
        CPeerDownloadClock::FrameObs o;
        o.kind = CPeerDownloadClock::Kind::BLOCK; o.prefix_now_visible = true; o.hash = h; o.grew = true; o.complete = true;
        const auto st = r.ctx.download_clock->OnFrame(peer, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(st.matched);
    }
    BOOST_REQUIRE_EQUAL(static_cast<int>(r.ctx.download_clock->PreRead(peer, h).state), stage);
}

FcArm FcMake(Rig& r, int kind, int stage) {
    FcArm a;
    a.kind = kind; a.stage = stage;
    a.p = r.Node();
    a.h = kind == 0 ? Hx(0x2000 + stage) : Hx(5);
    if (kind == 0) { FcDriveMark(r, a.p, a.h, stage); }
    else if (kind == 2) { BOOST_REQUIRE(FReq(r, a.p, 5)); }
    else { BOOST_REQUIRE(r.Req(a.p, 5)); }
    if (kind == 3) { BOOST_REQUIRE_EQUAL(r.tr().WithdrawHeight(5), a.p); }
    BOOST_REQUIRE_EQUAL(static_cast<int>(r.ctx.download_clock->PreRead(a.p, a.h).state), a.StateBefore());
    return a;
}
int FcState(Rig& r, const FcArm& a) { return static_cast<int>(r.ctx.download_clock->PreRead(a.p, a.h).state); }
bool FcPresent(Rig& r, const FcArm& a) {
    return r.ctx.download_clock->Count(a.p, CPeerDownloadClock::Origin::MARK) + r.ctx.download_clock->Count(a.p, CPeerDownloadClock::Origin::FETCH) > 0u;
}
//! route 0 = tracker OnBlockReceived; 1 = NodeContext::ReleaseCmpctInFlight (the compact-mark end route); 2 = fetcher
//! MarkBlockReceived + ReleaseCmpctInFlight (the production pair at the block handler)
void FcReply(Rig& r, const FcArm& a, int route) {
    if (route == 0) { (void)r.tr().OnBlockReceived(a.h, a.p); }
    else if (route == 1) { r.ctx.ReleaseCmpctInFlight(a.h, a.p, nullptr, nullptr, CPeerDownloadClock::Outcome::ACCEPTED); }
    else { (void)r.ctx.block_fetcher->MarkBlockReceived(a.p, a.h); r.ctx.ReleaseCmpctInFlight(a.h, a.p, nullptr, nullptr, CPeerDownloadClock::Outcome::ACCEPTED); }
}
std::vector<FcArm> FcAllArms() {
    std::vector<FcArm> v;
    for (int s = 9; s <= 12; ++s) { FcArm a; a.kind = 0; a.stage = s; v.push_back(a); }
    for (int k = 1; k <= 3; ++k) { FcArm a; a.kind = k; v.push_back(a); }
    return v;
}
}  // namespace

// (1) an honest reply after our cancel (and, as the control, with no cancel) leaves S0, nothing in flight, no cut at any time
BOOST_AUTO_TEST_CASE(fork_cancel_regression_honest_reply_after_cancel_closes_mark_or_row_no_cut) {
    for (const FcArm& proto : FcAllArms()) {
        for (const bool cancel : {true, false}) {
            for (const int route : {0, 1, 2}) {
                if (route == 1 && proto.kind != 0) continue;   // ReleaseCmpctInFlight is the compact-mark end route
                Rig r(Dilithion::ChainParams::Regtest());
                r.coord->SetEnforceCutForTest(true);
                const FcArm a = FcMake(r, proto.kind, proto.stage);
                const std::string tag = a.Tag() + (cancel ? "/cancel" : "/nocancel") + "/route" + std::to_string(route);
                if (cancel) {
                    BOOST_CHECK_MESSAGE(r.ctx.block_fetcher->ClearByHashes({a.h}) == a.Withdrew(), tag << ": cancel withdrew");
                    BOOST_CHECK_MESSAGE(FcState(r, a) == a.StateAfterCancel(), tag << ": state after cancel is S" << FcState(r, a));
                }
                FcReply(r, a, route);
                BOOST_CHECK_MESSAGE(FcState(r, a) == 0 && !FcPresent(r, a), tag << ": the reply closes it (S" << FcState(r, a) << ")");
                r.Adv(Rig::T(0) + ns(1));
                r.coord->Tick();
                BOOST_CHECK_MESSAGE(!r.Down(a.p), tag << ": not cut at T+1ns");
                r.AdvS(600);
                r.coord->Tick();
                BOOST_CHECK_MESSAGE(!r.Down(a.p) && FcState(r, a) == 0, tag << ": not cut and still S0 after +600s");
                BOOST_CHECK_MESSAGE(r.ctx.download_clock->ContractViolationsForTest() == 0u, tag << ": no clock violation");
            }
        }
    }
}

// (2) a non-reply, cut ON: cut at T+1 ns exactly as the no-cancel control, the state stays until E17 / E18
BOOST_AUTO_TEST_CASE(fork_cancel_regression_non_reply_cut_on_cut_at_t_plus_1_same_as_no_cancel) {
    for (const FcArm& proto : FcAllArms()) {
        bool cut_with[2] = {false, false};
        for (const bool cancel : {false, true}) {
            Rig r(Dilithion::ChainParams::Regtest());
            r.coord->SetEnforceCutForTest(true);
            const FcArm a = FcMake(r, proto.kind, proto.stage);
            const std::string tag = a.Tag() + (cancel ? "/cancel" : "/nocancel");
            if (cancel) {
                BOOST_CHECK_MESSAGE(r.ctx.block_fetcher->ClearByHashes({a.h}) == a.Withdrew(), tag << ": cancel withdrew");
                BOOST_CHECK_MESSAGE(FcState(r, a) == a.StateAfterCancel(), tag << ": state after cancel is S" << FcState(r, a));
            }
            r.Adv(Rig::T(0));
            r.coord->Tick();
            BOOST_CHECK_MESSAGE(!r.Down(a.p), tag << ": not cut at exactly T");
            r.Adv(ns(1));
            r.coord->Tick();
            cut_with[cancel ? 1 : 0] = r.Down(a.p);
            BOOST_CHECK_MESSAGE(r.Down(a.p) == a.CutExpected(), tag << ": cut at T+1ns is " << r.Down(a.p) << ", expected " << a.CutExpected());
            r.AdvS(600);
            r.coord->Tick();
            BOOST_CHECK_MESSAGE(FcState(r, a) == (cancel ? a.StateAfterCancel() : a.StateBefore()) && FcPresent(r, a),
                                tag << ": still present after +600s (S" << FcState(r, a) << ")");
            (void)r.tr().ClearAboveHeight(4);
            (void)r.ctx.OnPeerDisconnectedAll(a.p);
            BOOST_CHECK_MESSAGE(FcState(r, a) == 0 && !FcPresent(r, a), tag << ": E17 / E18 clear it");
        }
        BOOST_CHECK_MESSAGE(cut_with[0] == cut_with[1], proto.Tag() << ": the cancel changes nobody's cut");
    }
}

// (3) cut OFF (the shipped default): never cut, the undelivered state stays for the peer's lifetime and E17 / E18 clear it
BOOST_AUTO_TEST_CASE(fork_cancel_regression_cut_off_never_cut_stays_until_e17) {
    for (const FcArm& proto : FcAllArms()) {
        Rig r(Dilithion::ChainParams::Regtest());
        r.coord->SetEnforceCutForTest(false);
        const FcArm a = FcMake(r, proto.kind, proto.stage);
        (void)r.ctx.block_fetcher->ClearByHashes({a.h});
        r.Adv(Rig::T(0) + ns(1));
        r.coord->Tick();
        BOOST_CHECK_MESSAGE(!r.Down(a.p), a.Tag() << ": not cut at T+1ns with the cut OFF");
        r.AdvS(600);
        r.coord->Tick();
        BOOST_CHECK_MESSAGE(!r.Down(a.p) && FcState(r, a) == a.StateAfterCancel(), a.Tag() << ": not cut and still S" << a.StateAfterCancel() << " after +600s");
        (void)r.tr().ClearAboveHeight(4);
        BOOST_CHECK_MESSAGE(FcState(r, a) == 0, a.Tag() << ": E17 clears it");
    }
}

// (4) S5: an UNSENT request withdrawn by our cancel is an unannounced OWED row: never cut at any time, and neither a
// tick nor the stale sweep clears it; only E17 or E18 does (each alone)
BOOST_AUTO_TEST_CASE(fork_cancel_regression_unsent_request_s5_never_cut_cleared_only_by_e17_or_e18) {
    for (const bool via_e17 : {true, false}) {
        Rig r(Dilithion::ChainParams::Regtest());
        r.coord->SetEnforceCutForTest(true);
        const FcArm a = FcMake(r, 2, 0);
        BOOST_REQUIRE_EQUAL(r.ctx.block_fetcher->ClearByHashes({a.h}), 1);
        BOOST_REQUIRE_EQUAL(FcState(r, a), 5);
        for (int i = 0; i < 3; ++i) {
            r.AdvS(600);
            r.coord->Tick();
            BOOST_CHECK_MESSAGE(!r.Down(a.p) && FcState(r, a) == 5, "S5 stays and is never cut (pass " << i << ")");
        }
        if (via_e17) { (void)r.tr().ClearAboveHeight(4); } else { (void)r.ctx.OnPeerDisconnectedAll(a.p); }
        BOOST_CHECK_MESSAGE(FcState(r, a) == 0, "cleared by " << (via_e17 ? "E17" : "E18"));
    }
}

// (5) B3: a withdraw of an already-OWED row. The same (peer, hash) cannot hold a second tracker entry, so the shape is not
// reachable from the node's callers; the clock refuses to withdraw a row and the tracker reports 0. The SYNTHETIC shape (a clock
// row beside a kept tracker entry, built by dropping a delta) is bounded: the entry goes, the row stays OWED and is cut at T+1ns.
BOOST_AUTO_TEST_CASE(fork_cancel_regression_withdraw_of_owed_row_is_refused_and_unreachable) {
    Rig r(Dilithion::ChainParams::Regtest());
    r.coord->SetEnforceCutForTest(true);
    const int p = r.Node();
    const uint256 h = Hx(5);
    BOOST_REQUIRE(r.Req(p, 5));
    BOOST_CHECK(r.tr().AdmitBlock(6, h, p) == CPeerDownloadClock::Admission::SLOT_EXISTS);          // live: a second height is refused
    BOOST_REQUIRE_EQUAL(r.tr().WithdrawHeight(5), p);                                               // now an OWED row (S7)
    BOOST_CHECK(r.tr().AdmitBlock(7, h, p) == CPeerDownloadClock::Admission::SLOT_EXISTS);          // onto the OWED row's key: refused
    {
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(!txn.Withdraw(p, h, d));
        BOOST_CHECK_EQUAL(d.size(), 0u);
    }
    BOOST_CHECK_EQUAL(r.tr().WithdrawByHashes({h}), 0);
    BOOST_CHECK_EQUAL(static_cast<int>(r.ctx.download_clock->PreRead(p, h).state), 7);
    BOOST_CHECK_EQUAL(r.ctx.download_clock->ContractViolationsForTest(), 0u);
}

BOOST_AUTO_TEST_CASE(fork_cancel_regression_synthetic_entry_beside_owed_row_row_stays_and_is_cut) {
    Rig r(Dilithion::ChainParams::Regtest());
    r.coord->SetEnforceCutForTest(true);
    r.ctx.download_clock->ExpectViolationsForTest(4);   // the synthetic shape trips the projection checker, by construction
    const int p = r.Node();
    const uint256 h = Hx(5);
    BOOST_REQUIRE(r.Req(p, 5));
    {
        std::vector<CPeerDownloadClock::Delta> d;   // discarded: the tracker keeps its entry
        CPeerDownloadClock::Txn txn(*r.ctx.download_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.Withdraw(p, h, d));
    }
    BOOST_REQUIRE(r.tr().IsTracked(5));
    BOOST_CHECK_EQUAL(r.tr().WithdrawByHashes({h}), 1);
    BOOST_CHECK(!r.tr().IsTracked(5));                                                              // the projection goes
    BOOST_CHECK_EQUAL(static_cast<int>(r.ctx.download_clock->PreRead(p, h).state), 7);              // the OWED row stays
    r.Adv(Rig::T(0) + ns(1));
    r.coord->Tick();
    BOOST_CHECK_MESSAGE(r.Down(p), "the row is cut at T+1ns");
    r.AdvS(600);
    r.coord->Tick();
    BOOST_CHECK_EQUAL(static_cast<int>(r.ctx.download_clock->PreRead(p, h).state), 7);
    (void)r.tr().ClearAboveHeight(4);
    BOOST_CHECK_EQUAL(static_cast<int>(r.ctx.download_clock->PreRead(p, h).state), 0);
}

BOOST_AUTO_TEST_SUITE_END()

// ---- D5 R6 P1 helpers for the gate test in vdf_connect_tests.cpp (that TU may not include connman.h: FDSET seam fence) ----
namespace {
std::unique_ptr<LoopbackListener> g_gate_listener;
}
// (declared inside the vdf_connect_tests suite namespace, hence defined there)
namespace vdf_connect_tests {
int D5GateInstallLiveNode(NodeContext& ctx) {
    g_gate_listener = std::make_unique<LoopbackListener>();
    BOOST_REQUIRE_MESSAGE(g_gate_listener->ok(), "loopback listener");
    ctx.connman = std::make_unique<CConnman>();
    NetProtocol::CAddress addr;
    addr.services = NetProtocol::NODE_NETWORK;
    addr.SetIPv4(0x7F000001);
    addr.port = g_gate_listener->port;
    auto n = ctx.connman->ConnectNode(addr);
    BOOST_REQUIRE_MESSAGE(static_cast<bool>(n), "ConnectNode to the loopback listener");
    return n->id;
}
bool D5GateNodeDown(NodeContext& ctx, int id) {
    auto n = ctx.connman ? ctx.connman->GetNode(id) : CNodeRef();
    return n && n->fDisconnect.load();
}
void D5GateRemoveConnman(NodeContext& ctx) {
    ctx.connman.reset();
    g_gate_listener.reset();
}
}  // namespace vdf_connect_tests
