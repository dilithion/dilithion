// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// TXRELAY (v4.6.0): the transaction-relay request marks expire, one peer cannot hold more than
// MAX_PEER_TX_ANNOUNCEMENTS of them, and every map in CTxRelayManager that peer input can grow has
// a count or a time bound.
//
// Every arm runs on a FROZEN clock (CTxRelayManager takes a clock; nothing sleeps) and, where the
// behaviour lives in the message handler, drives the REAL CNetMessageProcessor::ProcessMessage with
// a real CNode in a real CConnman and reads the getdata that was actually pushed. The sweep and the
// disconnect arms go through the production entry points (PeriodicRateLimitCleanup and
// CPeerManager::OnPeerDisconnected) against g_tx_relay_manager. The hostile announcer is modelled
// as a peer that sends inv and never answers the getdata: that is all a non-delivering peer does.
//
// Row ids (A-01 ... A-18) are in the test names.

#include <boost/test/unit_test.hpp>

#include <consensus/chain.h>
#include <core/node_context.h>
#include <net/connman.h>
#include <net/net.h>
#include <net/node.h>
#include <net/peers.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <net/tx_relay.h>
#include <node/block_index.h>
#include <node/mempool.h>
#include <primitives/transaction.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// Defined in fdset_guard_tests.cpp (owner of CConnmanFdSetTestAccess).
CNode* NethAddNode(CConnman& c, int id);
void NethReapNodes(CConnman& c);

// The process-wide chain state (defined with the node).
extern CChainState g_chainstate;

BOOST_AUTO_TEST_SUITE(tx_relay_bounds_tests)

namespace {

using Tp = CTxRelayManager::TimePoint;
constexpr size_t kCap = CTxRelayManager::MAX_PEER_TX_ANNOUNCEMENTS;

// The test moves time; nothing sleeps.
struct FrozenClock {
    Tp t = Tp(std::chrono::hours(10));
    CTxRelayManager::Clock Fn() { return [this] { return t; }; }
    void Advance(int seconds) { t += std::chrono::seconds(seconds); }
};

// A distinct hash per (lane, n).
uint256 H(uint32_t lane, uint32_t n)
{
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = static_cast<uint8_t>(n);
    h.data[1] = static_cast<uint8_t>(n >> 8);
    h.data[2] = static_cast<uint8_t>(n >> 16);
    h.data[3] = static_cast<uint8_t>(n >> 24);
    h.data[4] = static_cast<uint8_t>(lane);
    h.data[5] = static_cast<uint8_t>(lane >> 8);
    h.data[31] = 0x5c;
    return h;
}

std::vector<uint256> Hashes(uint32_t lane, uint32_t first, size_t count)
{
    std::vector<uint256> v;
    v.reserve(count);
    for (size_t i = 0; i < count; ++i) v.push_back(H(lane, first + static_cast<uint32_t>(i)));
    return v;
}

// The relay manager, a mempool, a processor, a connman with one CNode per peer, installed as the
// process globals the inv handler reads, and restored on destruction.
struct RelayRig {
    FrozenClock clock;
    CTxRelayManager relay{clock.Fn()};
    CTxMemPool mempool;
    CPeerManager pm{""};
    CNetMessageProcessor proc{pm};
    std::unique_ptr<CConnman> saved_connman;
    CTxRelayManager* saved_relay = nullptr;
    CTxMemPool* saved_pool = nullptr;
    std::vector<int> peers;

    RelayRig()
    {
        saved_connman = std::move(g_node_context.connman);
        g_node_context.connman = std::make_unique<CConnman>();
        saved_relay = g_tx_relay_manager.exchange(&relay);
        saved_pool = g_mempool.exchange(&mempool);
        proc.SetInvHandler([](int, const std::vector<NetProtocol::CInv>&) {});
    }
    ~RelayRig()
    {
        for (int id : peers) CleanupPeerRateLimitState(id);
        g_mempool.store(saved_pool);
        g_tx_relay_manager.store(saved_relay);
        g_node_context.connman = std::move(saved_connman);
    }

    int AddPeer()
    {
        NetProtocol::CAddress addr;
        addr.SetIPv4(0xCB007100u + static_cast<uint32_t>(peers.size()) + 1u);   // 203.0.113.x, not a seed
        addr.port = 8444;
        auto peer = pm.AddPeer(addr);
        BOOST_REQUIRE(peer != nullptr);
        BOOST_REQUIRE(NethAddNode(*g_node_context.connman, peer->id) != nullptr);
        peers.push_back(peer->id);
        return peer->id;
    }

    // An inv of MSG_TX_INV items, built by the production serializer, handled by the real processor.
    bool SendInv(int peer, const std::vector<uint256>& hashes, uint32_t type = NetProtocol::MSG_TX_INV)
    {
        std::vector<NetProtocol::CInv> inv;
        inv.reserve(hashes.size());
        for (const uint256& h : hashes) inv.emplace_back(type, h);
        return proc.ProcessMessage(peer, proc.CreateInvMessage(inv));
    }

    // Every message queued to the peer, in order; removes them.
    std::vector<CSerializedNetMsg> Drain(int peer)
    {
        std::vector<CSerializedNetMsg> out;
        auto node = g_node_context.connman->GetNode(peer);
        if (!node) return out;
        while (const CSerializedNetMsg* m = node->GetSendMsg()) {
            // CSerializedNetMsg is move-only: copy the two fields, then release the message.
            const size_t remaining = m->data.size() - node->GetSendOffset();
            out.emplace_back(m->command, m->data);
            node->MarkBytesSent(remaining);
        }
        return out;
    }

    // The getdata messages queued to the peer, each as its list of tx hashes, in order.
    // Anything that is not a getdata fails the test.
    std::vector<std::vector<uint256>> DrainGetData(int peer)
    {
        std::vector<std::vector<uint256>> out;
        for (const CSerializedNetMsg& m : Drain(peer)) {
            BOOST_REQUIRE_EQUAL(m.command, "getdata");
            BOOST_REQUIRE(m.data.size() > 24);
            const uint8_t* p = m.data.data() + 24;   // 24-byte wire header
            const uint8_t* end = m.data.data() + m.data.size();
            uint64_t n = 0;
            if (*p < 253) { n = *p; p += 1; }
            else if (*p == 253) { n = p[1] | (static_cast<uint64_t>(p[2]) << 8); p += 3; }
            else { BOOST_FAIL("getdata count too large for this test"); }
            BOOST_REQUIRE_EQUAL(static_cast<size_t>(end - p), static_cast<size_t>(n) * 36u);
            std::vector<uint256> hashes;
            for (uint64_t i = 0; i < n; ++i) {
                uint32_t type = p[0] | (p[1] << 8) | (p[2] << 16) | (static_cast<uint32_t>(p[3]) << 24);
                BOOST_CHECK_EQUAL(type, static_cast<uint32_t>(NetProtocol::MSG_TX_INV));
                uint256 h;
                std::memcpy(h.data, p + 4, 32);
                hashes.push_back(h);
                p += 36;
            }
            out.push_back(std::move(hashes));
        }
        return out;
    }

    static size_t Total(const std::vector<std::vector<uint256>>& v)
    {
        size_t n = 0;
        for (const auto& g : v) n += g.size();
        return n;
    }

    struct Stats { size_t announced, in_flight, recent, per_peer_total, rejected; };
    Stats GetStats() const
    {
        Stats s{};
        relay.GetStats(s.announced, s.in_flight, s.recent, s.per_peer_total, s.rejected);
        return s;
    }
};

// Redirects std::cout into a string for its lifetime and puts the original buffer back on
// destruction, so a failed BOOST_REQUIRE (an exception) cannot leave cout pointing at a dead stream.
struct CoutCapture {
    std::ostringstream captured;
    std::streambuf* old;
    CoutCapture() : old(std::cout.rdbuf(captured.rdbuf())) {}
    ~CoutCapture() { std::cout.rdbuf(old); }
    CoutCapture(const CoutCapture&) = delete;
    CoutCapture& operator=(const CoutCapture&) = delete;
    // Stop capturing now and return what was written.
    std::string Release()
    {
        std::cout.rdbuf(old);
        return captured.str();
    }
};

// The counts the bound tests read, in one call.
struct Snap {
    size_t announced = 0, in_flight = 0, recent = 0, per_peer_total = 0, rejected = 0;
    size_t sets = 0;               // per-peer announced sets
    uint64_t evictions = 0;        // sets erased to make room at MAX_ANNOUNCED_PEER_SETS
    size_t counter_keys = 0;       // peers with an entry in the per-peer in-flight counter
};
Snap Snapshot(const CTxRelayManager& relay)
{
    Snap s;
    relay.GetStats(s.announced, s.in_flight, s.recent, s.per_peer_total, s.rejected, s.sets, s.evictions,
                   s.counter_keys);
    return s;
}

// Disconnect `id`, then MAX_RECENTLY_DISCONNECTED other ids (none of them an id a case uses), so the
// record of disconnected ids has pushed `id` out: the id is forgotten and state can be created for it.
void ForgetPeer(CTxRelayManager& relay, int64_t id)
{
    relay.PeerDisconnected(id);
    for (int64_t k = 1; k <= static_cast<int64_t>(CTxRelayManager::MAX_RECENTLY_DISCONNECTED); ++k) {
        relay.PeerDisconnected(900000000 + k);
    }
}

size_t CountLines(const std::string& s)
{
    size_t n = 0;
    for (char ch : s) n += (ch == '\n');
    return n;
}

// The tx message handler returns before it touches the relay manager while the node has no chain
// tip, and runs the validator when one is installed. This gives it a one-block chain (height 0) and
// no validator or UTXO set, so a "tx" message reaches the line that clears the request mark and then
// takes the "subsystems missing" exit.
//
// The globals are put back by a MEMBER (Saved), declared first, so it is fully constructed before
// anything below it can throw and is destroyed last. A BOOST_REQUIRE that throws out of this
// constructor therefore still restores them (member destructors run; this struct's own destructor
// would not), and the later cases see the validator, the UTXO set and the chain as they were.
struct TxHandlerEnv {
    struct Saved {
        CTransactionValidator* validator;
        CUTXOSet* utxo;
        Saved() : validator(g_tx_validator.exchange(nullptr)), utxo(g_utxo_set.exchange(nullptr))
        {
            g_chainstate.Cleanup();
        }
        ~Saved()
        {
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
            g_utxo_set.store(utxo);
            g_tx_validator.store(validator);
        }
        Saved(const Saved&) = delete;
        Saved& operator=(const Saved&) = delete;
    } saved;
    TxHandlerEnv()
    {
        uint256 hh;
        std::memset(hh.data, 0, 32);
        hh.data[0] = 0x5C;
        hh.data[2] = 0x5A;
        auto idx = std::make_unique<CBlockIndex>();
        idx->pprev = nullptr;
        idx->nHeight = 0;
        idx->phashBlock = hh;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
        CBlockIndex* tip = g_chainstate.GetBlockIndex(hh);
        BOOST_REQUIRE(tip != nullptr);
        g_chainstate.SetTip(tip);
        BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), 0);
    }
    TxHandlerEnv(const TxHandlerEnv&) = delete;
    TxHandlerEnv& operator=(const TxHandlerEnv&) = delete;
};

} // namespace

// ---------------------------------------------------------------------------------------------
// A-01  A request mark that was never answered stops blocking at exactly TX_REQUEST_TIMEOUT.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a01_unanswered_mark_expires_and_another_peer_is_asked)
{
    RelayRig r;
    const int P = r.AddPeer(), Q = r.AddPeer();
    const auto hashes = Hashes(1, 0, 100);

    // P announces 100 unknown hashes and never delivers. Control: the getdata goes to P.
    BOOST_REQUIRE(r.SendInv(P, hashes));
    BOOST_CHECK_EQUAL(RelayRig::Total(r.DrainGetData(P)), 100u);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 100u);

    // t+59 s: still marked, and Q's announcement of the same hashes is not requested.
    r.clock.Advance(59);
    for (const uint256& h : hashes) BOOST_REQUIRE(r.relay.AlreadyHave(h, r.mempool));
    BOOST_REQUIRE(r.SendInv(Q, hashes));
    BOOST_CHECK(r.DrainGetData(Q).empty());
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 100u);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(Q), 0u);

    // t+60 s: the mark is absent, erased on read, and Q is asked for all 100.
    r.clock.Advance(1);
    BOOST_CHECK(!r.relay.AlreadyHave(hashes[0], r.mempool));
    BOOST_REQUIRE(r.SendInv(Q, hashes));
    const auto to_q = r.DrainGetData(Q);
    BOOST_REQUIRE_EQUAL(to_q.size(), 1u);
    BOOST_CHECK(to_q[0] == hashes);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);   // P's count followed the erase-on-read
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(Q), 100u);
}

// ---------------------------------------------------------------------------------------------
// A-02  The sweep is wired: PeriodicRateLimitCleanup() (the 60 s socket-thread entry point)
//       expires the three TTL'd maps, and keeps what is younger than each TTL.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a02_periodic_sweep_expires_each_map_at_its_ttl)
{
    RelayRig r;
    const int P = r.AddPeer();
    const uint256 rej_old = H(2, 0), rej_young = H(2, 1);
    const uint256 req_old = H(2, 2), req_young = H(2, 3);
    const uint256 ann_old = H(2, 4), ann_young = H(2, 5);

    // The sweep runs at S. Stamps: rejects S-900 / S-899, requests S-60 / S-59, announcements S-15 / S-14.
    r.clock.Advance(1000);
    r.relay.MarkRejected(rej_old);        r.clock.Advance(1);
    r.relay.MarkRejected(rej_young);      r.clock.Advance(899 - 60);
    BOOST_REQUIRE(r.relay.MarkRequested(req_old, P));    r.clock.Advance(1);
    BOOST_REQUIRE(r.relay.MarkRequested(req_young, P));  r.clock.Advance(59 - 15);
    r.relay.MarkAnnounced(P, ann_old);    r.clock.Advance(1);
    r.relay.MarkAnnounced(P, ann_young);  r.clock.Advance(14);

    auto s = r.GetStats();
    BOOST_CHECK_EQUAL(s.in_flight, 2u);
    BOOST_CHECK_EQUAL(s.recent, 2u);
    BOOST_CHECK_EQUAL(s.rejected, 2u);

    PeriodicRateLimitCleanup();           // the production entry point, g_tx_relay_manager

    s = r.GetStats();
    BOOST_CHECK_EQUAL(s.in_flight, 1u);   // req_old gone, req_young kept
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 1u);
    BOOST_CHECK_EQUAL(s.recent, 1u);      // ann_old gone, ann_young kept
    BOOST_CHECK_EQUAL(s.rejected, 1u);    // rej_old gone, rej_young kept
    BOOST_CHECK(!r.relay.AlreadyHave(rej_old, r.mempool));
    BOOST_CHECK(r.relay.AlreadyHave(rej_young, r.mempool));
    BOOST_CHECK(r.relay.AlreadyHave(req_young, r.mempool));
    BOOST_CHECK(!r.relay.AlreadyHave(req_old, r.mempool));

    // And with nothing younger than the TTLs, one more sweep one minute on empties the in-flight map.
    r.clock.Advance(60);
    PeriodicRateLimitCleanup();
    s = r.GetStats();
    BOOST_CHECK_EQUAL(s.in_flight, 0u);
    BOOST_CHECK_EQUAL(s.per_peer_total, 0u);
    BOOST_CHECK_EQUAL(s.recent, 0u);
}

// ---------------------------------------------------------------------------------------------
// A-03  The disconnect is wired: CPeerManager::OnPeerDisconnected releases the peer's marks and
//       its announced set, and nobody else's.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a03_peer_disconnect_releases_that_peers_relay_state)
{
    RelayRig r;
    const int P = r.AddPeer(), Q = r.AddPeer();
    const auto hp = Hashes(3, 0, 10), hq = Hashes(3, 100, 7);
    BOOST_REQUIRE(r.SendInv(P, hp));
    BOOST_REQUIRE(r.SendInv(Q, hq));
    r.DrainGetData(P);
    r.DrainGetData(Q);
    r.relay.MarkAnnounced(P, hp[0]);
    r.relay.MarkAnnounced(Q, hq[0]);
    BOOST_CHECK(!r.relay.ShouldAnnounce(P, hp[0]));
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 10u);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(Q), 7u);

    r.pm.OnPeerDisconnected(P);           // the production fan-out

    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(Q), 7u);
    BOOST_CHECK(!r.relay.AlreadyHave(hp[0], r.mempool));
    BOOST_CHECK(r.relay.AlreadyHave(hq[0], r.mempool));
    BOOST_CHECK(r.relay.ShouldAnnounce(P, hp[0]));     // P's announced set is gone
    BOOST_CHECK(!r.relay.ShouldAnnounce(Q, hq[0]));    // Q's is not
    const auto s = r.GetStats();
    BOOST_CHECK_EQUAL(s.in_flight, 7u);
    BOOST_CHECK_EQUAL(s.per_peer_total, 7u);
}

// ---------------------------------------------------------------------------------------------
// A-04  The per-peer bound, at its exact boundary, through the real inv handler.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a04_per_peer_cap_boundary)
{
    RelayRig r;
    const int P = r.AddPeer(), Q = r.AddPeer();
    const auto first = Hashes(4, 0, kCap - 1);                // 4999
    BOOST_REQUIRE(r.SendInv(P, first));
    BOOST_CHECK_EQUAL(RelayRig::Total(r.DrainGetData(P)), kCap - 1);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), kCap - 1);

    // With 4999 marks the 5000th unknown hash is marked and requested.
    const uint256 fifth_thousandth = H(4, static_cast<uint32_t>(kCap - 1));
    BOOST_REQUIRE(r.SendInv(P, {fifth_thousandth}));
    const auto g5000 = r.DrainGetData(P);
    BOOST_REQUIRE_EQUAL(g5000.size(), 1u);
    BOOST_CHECK(g5000[0] == std::vector<uint256>{fifth_thousandth});
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), kCap);

    // With 5000 the 5001st is neither marked nor requested, and is not remembered.
    const uint256 overflow = H(4, static_cast<uint32_t>(kCap));
    BOOST_REQUIRE(r.SendInv(P, {overflow}));
    BOOST_CHECK(r.DrainGetData(P).empty());
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), kCap);
    BOOST_CHECK(!r.relay.AlreadyHave(overflow, r.mempool));

    // A later announcement of it by Q is requested; Q's marks are unaffected by P's count.
    BOOST_REQUIRE(r.SendInv(Q, {overflow}));
    const auto gq = r.DrainGetData(Q);
    BOOST_REQUIRE_EQUAL(gq.size(), 1u);
    BOOST_CHECK(gq[0] == std::vector<uint256>{overflow});
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(Q), 1u);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), kCap);

    // A mixed inv at the cap: only items that were accepted are asked for. P is full, so none.
    BOOST_REQUIRE(r.SendInv(P, Hashes(4, 9000, 20)));
    BOOST_CHECK(r.DrainGetData(P).empty());

    // The budget returns once the marks have expired and been swept (the sweep runs every 60 s).
    r.clock.Advance(60);
    r.relay.CleanupExpired();
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);
    BOOST_REQUIRE(r.SendInv(P, {overflow}));
    const auto again = r.DrainGetData(P);
    BOOST_REQUIRE_EQUAL(again.size(), 1u);
    BOOST_CHECK(again[0] == std::vector<uint256>{overflow});
}

// ---------------------------------------------------------------------------------------------
// A-05  The per-peer counter is derived state: it always equals the recount, here against a model
//       of tx_in_flight, over a scripted and a seeded-random sequence of every mutating call.
// ---------------------------------------------------------------------------------------------
namespace {
struct Model {
    struct E { int64_t peer; Tp when; };
    std::map<uint256, E> m;
    std::set<int64_t> dead;   // peers that were disconnected: the relay refuses to mark for them (T1)
    static bool Expired(Tp now, Tp when) { return now - when >= std::chrono::seconds(60); }
    bool Mark(const uint256& h, int64_t p, Tp now)
    {
        if (dead.count(p)) return false;
        auto it = m.find(h);
        if (it != m.end()) {
            if (!Expired(now, it->second.when)) return false;
            m.erase(it);
        }
        size_t n = 0;
        for (const auto& e : m) n += (e.second.peer == p);
        if (n >= kCap) return false;
        m[h] = E{p, now};
        return true;
    }
    bool Have(const uint256& h, Tp now)
    {
        auto it = m.find(h);
        if (it == m.end()) return false;
        if (Expired(now, it->second.when)) { m.erase(it); return false; }
        return true;
    }
    void Remove(const uint256& h) { m.erase(h); }
    void Sweep(Tp now)
    {
        for (auto it = m.begin(); it != m.end();) it = Expired(now, it->second.when) ? m.erase(it) : std::next(it);
    }
    void Disconnect(int64_t p)
    {
        dead.insert(p);
        for (auto it = m.begin(); it != m.end();) it = (it->second.peer == p) ? m.erase(it) : std::next(it);
    }
    size_t Count(int64_t p) const
    {
        size_t n = 0;
        for (const auto& e : m) n += (e.second.peer == p);
        return n;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(a05_counter_equals_recount_after_every_operation)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    CTxMemPool mempool;
    Model model;
    std::mt19937 rng(0x7e57c0de);
    constexpr int kPeers = 8;
    // The ids the checks look at. A disconnected id is never used again (node ids are not reused, and the
    // relay refuses to mark for it), so the random phase gives a slot a fresh id after each disconnect.
    std::array<int64_t, kPeers + 1> live{};
    for (int p = 1; p <= kPeers; ++p) live[p] = p;

    auto check = [&](const char* what, int step) {
        size_t sum = 0;
        for (int p = 1; p <= kPeers; ++p) {
            BOOST_REQUIRE_MESSAGE(relay.CountInFlight(live[p]) == model.Count(live[p]),
                                  what << " step " << step << " peer " << live[p] << ": counter "
                                       << relay.CountInFlight(live[p]) << " model " << model.Count(live[p]));
            sum += model.Count(live[p]);
        }
        size_t announced, in_flight, recent, per_peer_total, rejected;
        relay.GetStats(announced, in_flight, recent, per_peer_total, rejected);
        BOOST_REQUIRE_MESSAGE(in_flight == sum && per_peer_total == sum,
                              what << " step " << step << ": in_flight " << in_flight << " counters " << per_peer_total
                                   << " model " << sum);
    };

    // Scripted: every operation once, in an order that exercises each decrement path.
    const uint256 a = H(5, 1), b = H(5, 2), c = H(5, 3), d = H(5, 4);
    BOOST_REQUIRE(relay.MarkRequested(a, 1)); BOOST_REQUIRE(model.Mark(a, 1, clock.t)); check("mark", 0);
    BOOST_REQUIRE(relay.MarkRequested(b, 1)); BOOST_REQUIRE(model.Mark(b, 1, clock.t));
    BOOST_REQUIRE(relay.MarkRequested(c, 2)); BOOST_REQUIRE(model.Mark(c, 2, clock.t)); check("mark", 1);
    BOOST_CHECK(!relay.MarkRequested(a, 2)); check("duplicate refused", 2);
    relay.RemoveInFlight(a); model.Remove(a); check("remove", 3);
    relay.RemoveInFlight(a); check("remove again", 4);
    relay.PeerDisconnected(1); model.Disconnect(1); check("disconnect", 5);
    BOOST_CHECK(!relay.MarkRequested(b, 1)); BOOST_CHECK(!model.Mark(b, 1, clock.t)); check("dead peer refused", 5);
    clock.Advance(60); relay.CleanupExpired(); model.Sweep(clock.t); check("sweep", 6);
    BOOST_REQUIRE(relay.MarkRequested(d, 3)); BOOST_REQUIRE(model.Mark(d, 3, clock.t));
    clock.Advance(60);
    BOOST_CHECK(!relay.AlreadyHave(d, mempool)); BOOST_CHECK(!model.Have(d, clock.t)); check("erase on read", 7);

    // Seeded random: 8 slots over a small hash universe so that duplicates, expiries and
    // disconnects of peers that own many marks all happen. Each disconnect retires the slot's id
    // and gives the slot a fresh one; some operations then probe an id that has gone, which both
    // the relay and the model must refuse. Only the last 512 gone ids are probed: the relay
    // remembers 1024, so none of them has been forgotten.
    int64_t next_id = 100;
    for (int p = 1; p <= kPeers; ++p) live[p] = next_id++;
    std::vector<int64_t> gone;
    for (int step = 0; step < 20000; ++step) {
        const int op = static_cast<int>(rng() % 100);
        const uint256 h = H(6, rng() % 200);
        const int p = 1 + static_cast<int>(rng() % kPeers);
        if (op < 45) {
            BOOST_REQUIRE_EQUAL(relay.MarkRequested(h, live[p]), model.Mark(h, live[p], clock.t));
        } else if (op < 60) {
            relay.RemoveInFlight(h); model.Remove(h);
        } else if (op < 75) {
            BOOST_REQUIRE_EQUAL(relay.AlreadyHave(h, mempool), model.Have(h, clock.t));
        } else if (op < 85) {
            relay.CleanupExpired(); model.Sweep(clock.t);
        } else if (op < 88) {
            relay.PeerDisconnected(live[p]); model.Disconnect(live[p]);
            gone.push_back(live[p]);
            live[p] = next_id++;
        } else if (op < 92) {
            if (!gone.empty()) {
                const size_t window = std::min<size_t>(gone.size(), 512);
                const int64_t g = gone[gone.size() - 1 - (rng() % window)];
                BOOST_REQUIRE_EQUAL(relay.MarkRequested(h, g), model.Mark(h, g, clock.t));
                BOOST_REQUIRE(!model.Mark(h, g, clock.t));
                relay.MarkAnnounced(g, h);
            }
        } else {
            clock.Advance(static_cast<int>(rng() % 31));
        }
        if (step % 25 == 0) check("random", step);
    }
    check("random end", -1);
    size_t announced_total, in_flight_total, recent_total, per_peer_total, rejected_total;
    relay.GetStats(announced_total, in_flight_total, recent_total, per_peer_total, rejected_total);
    BOOST_CHECK_MESSAGE(gone.size() < CTxRelayManager::MAX_RECENTLY_DISCONNECTED,
                        "the run must stay inside the relay's record of gone peers: " << gone.size());
}

// ---------------------------------------------------------------------------------------------
// A-06  The getdata is sent in messages of at most MAX_GETDATA_SZ, in announcement order.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a06_getdata_is_split_at_1000_items)
{
    RelayRig r;
    const int P = r.AddPeer(), Q = r.AddPeer();
    const auto hashes = Hashes(7, 0, 2500);
    BOOST_REQUIRE(r.SendInv(P, hashes));
    const auto msgs = r.DrainGetData(P);
    BOOST_REQUIRE_EQUAL(msgs.size(), 3u);
    BOOST_CHECK_EQUAL(msgs[0].size(), 1000u);
    BOOST_CHECK_EQUAL(msgs[1].size(), 1000u);
    BOOST_CHECK_EQUAL(msgs[2].size(), 500u);
    std::vector<uint256> joined;
    for (const auto& g : msgs) joined.insert(joined.end(), g.begin(), g.end());
    BOOST_CHECK(joined == hashes);                          // announcement order, nothing dropped

    const auto exactly = Hashes(8, 0, 1000);
    BOOST_REQUIRE(r.SendInv(Q, exactly));
    const auto one = r.DrainGetData(Q);
    BOOST_REQUIRE_EQUAL(one.size(), 1u);
    BOOST_CHECK_EQUAL(one[0].size(), 1000u);
}

// ---------------------------------------------------------------------------------------------
// A-07  recently_rejected is bounded at MAX_RECENT_REJECTS, oldest first.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a07_recently_rejected_is_bounded_oldest_first)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    CTxMemPool mempool;
    const size_t cap = CTxRelayManager::MAX_RECENT_REJECTS;
    BOOST_REQUIRE_EQUAL(cap, 120000u);

    for (size_t i = 0; i <= cap; ++i) relay.MarkRejected(H(9, static_cast<uint32_t>(i)));   // cap + 1 calls
    size_t a, f, rc, pp, rej;
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(rej, cap);
    BOOST_CHECK(!relay.AlreadyHave(H(9, 0), mempool));                               // the first-inserted is gone
    BOOST_CHECK(relay.AlreadyHave(H(9, 1), mempool));                                // the second is kept
    BOOST_CHECK(relay.AlreadyHave(H(9, static_cast<uint32_t>(cap)), mempool));       // the last is present

    // Rejecting a hash again refreshes its position: it survives the next eviction.
    relay.MarkRejected(H(9, 1));
    relay.MarkRejected(H(9, static_cast<uint32_t>(cap + 1)));
    BOOST_CHECK(relay.AlreadyHave(H(9, 1), mempool));
    BOOST_CHECK(!relay.AlreadyHave(H(9, 2), mempool));
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(rej, cap);

    // The tip-change clear still empties it.
    relay.ClearRecentlyRejected();
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(rej, 0u);
    BOOST_CHECK(!relay.AlreadyHave(H(9, static_cast<uint32_t>(cap)), mempool));
    relay.MarkRejected(H(9, 5));                                                     // usable after a clear
    BOOST_CHECK(relay.AlreadyHave(H(9, 5), mempool));
}

// ---------------------------------------------------------------------------------------------
// A-08  tx_inv_sent[peer] is bounded at MAX_KNOWN_INV_PER_PEER; other peers are untouched. The set is
//       DROPPED when it reaches the cap (not trimmed oldest first): after that every older hash is
//       announceable to the peer again, the newest one is still remembered, and the set holds 1 entry.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a08_known_inventory_per_peer_is_bounded)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    const size_t cap = CTxRelayManager::MAX_KNOWN_INV_PER_PEER;
    BOOST_REQUIRE_EQUAL(cap, 50000u);
    const int P = 1, Q = 2;
    const uint256 q_hash = H(10, 999999);
    relay.MarkAnnounced(Q, q_hash);

    size_t a, f, rc, pp, rej;
    for (size_t i = 0; i < cap; ++i) relay.MarkAnnounced(P, H(10, static_cast<uint32_t>(i)));
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(a, cap + 1);                          // P at the cap, Q's one entry
    BOOST_CHECK(!relay.ShouldAnnounce(P, H(10, 0)));        // before the cap is hit, the oldest is remembered
    relay.MarkAnnounced(P, H(10, static_cast<uint32_t>(cap)));   // the 50,001st: the set is dropped first
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(a, 2u);                               // P holds 1 (the newest), Q holds its 1
    BOOST_CHECK(relay.ShouldAnnounce(P, H(10, 0)));         // the OLDEST hash is announceable again ...
    BOOST_CHECK(relay.ShouldAnnounce(P, H(10, static_cast<uint32_t>(cap / 2))));   // ... and so is a middle one
    BOOST_CHECK(relay.ShouldAnnounce(P, H(10, static_cast<uint32_t>(cap - 1))));   // ... and the last before the cap
    BOOST_CHECK(relay.ShouldAnnounce(P, H(10, 123456789)));   // a fresh hash is announceable
    BOOST_CHECK(!relay.ShouldAnnounce(P, H(10, static_cast<uint32_t>(cap))));   // the newest is remembered
    BOOST_CHECK(!relay.ShouldAnnounce(Q, q_hash));          // Q untouched
}

// ---------------------------------------------------------------------------------------------
// A-09  Control: the honest path is unchanged.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a09_honest_relay_behaviour_is_unchanged)
{
    RelayRig r;
    const int P = r.AddPeer();

    // inv -> getdata for an unknown tx, all to the announcing peer.
    const uint256 tx_hash = H(11, 1);
    BOOST_REQUIRE(r.SendInv(P, {tx_hash}));
    const auto g = r.DrainGetData(P);
    BOOST_REQUIRE_EQUAL(g.size(), 1u);
    BOOST_CHECK(g[0] == std::vector<uint256>{tx_hash});

    // The tx arriving clears the mark. The manager-level effect of RemoveInFlight is checked here by
    // calling it; that the production handler really calls it is A-15 (through ProcessMessage), and
    // end to end with a validator and a real tip it is the mesh arm M-0.
    r.relay.RemoveInFlight(tx_hash);
    BOOST_CHECK(!r.relay.AlreadyHave(tx_hash, r.mempool));
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);

    // A tx in the mempool is "already have", and is not requested.
    CTransaction tx;
    tx.nVersion = 1;
    uint256 prev;
    for (int i = 0; i < 32; i++) prev.begin()[i] = static_cast<uint8_t>(i + 1);
    tx.vin.push_back(CTxIn(COutPoint(prev, 0)));
    tx.vout.push_back(CTxOut(50 * COIN, std::vector<uint8_t>{0x76, 0xa9, 0x14, 0x00, 0x00, 0x00}));
    CTransactionRef ref = MakeTransactionRef(std::move(tx));
    std::string err;
    BOOST_REQUIRE_MESSAGE(r.mempool.AddTx(ref, 1000, 1000000, 100, &err, /*bypass_fee_check=*/true), err);
    BOOST_CHECK(r.relay.AlreadyHave(ref->GetHash(), r.mempool));
    BOOST_REQUIRE(r.SendInv(P, {ref->GetHash()}));
    BOOST_CHECK(r.DrainGetData(P).empty());

    // A hash rejected inside its TTL is not requested; after the TTL and a sweep it is.
    const uint256 rejected = H(11, 2);
    r.relay.MarkRejected(rejected);
    r.clock.Advance(899);
    BOOST_REQUIRE(r.SendInv(P, {rejected}));
    BOOST_CHECK(r.DrainGetData(P).empty());
    r.clock.Advance(1);
    r.relay.CleanupExpired();
    BOOST_REQUIRE(r.SendInv(P, {rejected}));
    BOOST_CHECK_EQUAL(RelayRig::Total(r.DrainGetData(P)), 1u);

    // The R4-2 rule is unchanged: a missing-inputs refusal is not remembered, every other class is.
    BOOST_CHECK(!CTxRelayManager::ShouldMarkRejected(TxRejectClass::MISSING_INPUTS));
    BOOST_CHECK(CTxRelayManager::ShouldMarkRejected(TxRejectClass::CONSENSUS));
    BOOST_CHECK(CTxRelayManager::ShouldMarkRejected(TxRejectClass::POLICY_ONLY));
    BOOST_CHECK(CTxRelayManager::ShouldMarkRejected(TxRejectClass::PREMATURE_SPEND));

    // A block-type inv item still produces no getdata from this handler.
    BOOST_REQUIRE(r.SendInv(P, {H(11, 3)}, NetProtocol::MSG_BLOCK_INV));
    BOOST_CHECK(r.DrainGetData(P).empty());
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 1u);   // only the `rejected` request from above
}

// ---------------------------------------------------------------------------------------------
// A-10  Concurrent use of every entry point is race- and deadlock-free (TSan arm runs this), and
//       the counter invariant holds after it. This is TSan COVERAGE: GetStats takes the manager's
//       mutex, so a snapshot can never be torn while the mutex works, and the `torn` count below
//       cannot fire in a plain build. Its value is that it keeps the readers running against the
//       writers so that TSan sees every pair, and that the end state is checked. Peers move to
//       fresh ids every kEpoch iterations, because a disconnected id is never marked for again.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a10_concurrent_entry_points_keep_the_invariant)
{
    CTxRelayManager relay;        // the real clock: threads race on it
    CTxMemPool mempool;
    std::atomic<bool> go{false};
    std::atomic<int> torn{0};     // GetStats snapshots where the counters disagreed with the map (see above)
    constexpr int kEpoch = 150;   // iterations per id generation
    constexpr int kIters = 3000;
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t] {
            while (!go.load()) std::this_thread::yield();
            std::mt19937 rng(1000 + t);
            for (int i = 0; i < kIters; ++i) {
                const uint256 h = H(12, rng() % 300);
                const int p = 1 + 6 * (i / kEpoch) + static_cast<int>(rng() % 6);
                switch (rng() % 8) {
                    case 0: case 1: case 2: relay.MarkRequested(h, p); break;
                    case 3: relay.AlreadyHave(h, mempool); break;
                    case 4: relay.RemoveInFlight(h); break;
                    case 5: relay.CleanupExpired(); break;
                    case 6: relay.PeerDisconnected(p); break;
                    default: {
                        size_t a, f, rc, pp, rej;
                        relay.GetStats(a, f, rc, pp, rej);
                        if (f != pp) torn.fetch_add(1);
                    }
                }
                relay.MarkAnnounced(p, h);
            }
        });
    }
    go.store(true);
    for (auto& th : threads) th.join();
    BOOST_CHECK_EQUAL(torn.load(), 0);
    size_t a, f, rc, pp, rej;
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(f, pp);
    size_t sum = 0;
    for (int p = 1; p <= 6 * (kIters / kEpoch); ++p) sum += relay.CountInFlight(p);
    BOOST_CHECK_EQUAL(sum, f);
}

// ---------------------------------------------------------------------------------------------
// A-11  The memory bound: 125 peers (MAX_CONNECTIONS) at the cap hold at most 625,000 marks, and
//       every one of them is gone 60 s after its request.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a11_all_peers_at_the_cap_expire_within_60s)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    CTxMemPool mempool;
    constexpr int kPeers = 125;
    for (int p = 1; p <= kPeers; ++p) {
        for (size_t i = 0; i < kCap; ++i) {
            BOOST_REQUIRE(relay.MarkRequested(H(static_cast<uint32_t>(100 + p), static_cast<uint32_t>(i)), p));
        }
        BOOST_REQUIRE(!relay.MarkRequested(H(static_cast<uint32_t>(100 + p), static_cast<uint32_t>(kCap)), p));   // 5001st
    }
    size_t a, f, rc, pp, rej;
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(f, static_cast<size_t>(kPeers) * kCap);          // 625,000 and no more
    BOOST_CHECK_EQUAL(pp, f);

    clock.Advance(59);
    relay.CleanupExpired();
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(f, static_cast<size_t>(kPeers) * kCap);          // nothing early

    clock.Advance(1);
    relay.CleanupExpired();
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(f, 0u);
    BOOST_CHECK_EQUAL(pp, 0u);
    for (int p = 1; p <= kPeers; ++p) BOOST_REQUIRE_EQUAL(relay.CountInFlight(p), 0u);
    // and every peer's budget is back
    BOOST_CHECK(relay.MarkRequested(H(500, 0), 1));
}

// ---------------------------------------------------------------------------------------------
// A-12  A sweep that expires thousands of marks prints one line, not one per mark.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a12_sweep_logs_one_line)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    for (size_t i = 0; i < kCap; ++i) BOOST_REQUIRE(relay.MarkRequested(H(13, static_cast<uint32_t>(i)), 1));
    clock.Advance(60);

    std::string out;
    {
        CoutCapture cap;          // restores std::cout on scope exit, also if the sweep throws
        relay.CleanupExpired();
        out = cap.Release();
    }

    const size_t lines = CountLines(out);
    BOOST_CHECK_EQUAL(lines, 1u);
    BOOST_CHECK(out.find("5000") != std::string::npos);
    BOOST_CHECK_EQUAL(relay.CountInFlight(1), 0u);
}

// ---------------------------------------------------------------------------------------------
// A-13  ShouldAnnounce reads no clock: on a frozen clock its answers do not change as time passes,
//       past every TTL, or when the sweep that ages the global recently_announced map runs.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a13_should_announce_does_not_depend_on_time)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    const int P = 1, Q = 2;
    const uint256 sent = H(14, 1), fresh = H(14, 2);

    relay.MarkAnnounced(P, sent);
    BOOST_CHECK(!relay.ShouldAnnounce(P, sent));    // already sent to P
    BOOST_CHECK(relay.ShouldAnnounce(P, fresh));    // not sent to P
    BOOST_CHECK(relay.ShouldAnnounce(Q, sent));     // sent to P, not to Q: the global map does not block

    // Across the three TTLs (15 s announce, 60 s request, 900 s reject) and far past them, with the sweep
    // run each time: recently_announced empties, and neither answer moves.
    for (int dt : {1, 13, 1, 1, 44, 1, 838, 1, 99999}) {
        clock.Advance(dt);
        relay.CleanupExpired();
        BOOST_REQUIRE(!relay.ShouldAnnounce(P, sent));
        BOOST_REQUIRE(relay.ShouldAnnounce(P, fresh));
        BOOST_REQUIRE(relay.ShouldAnnounce(Q, sent));
    }
    size_t a, f, rc, pp, rej;
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(rc, 0u);     // the sweep did age recently_announced out ...
    BOOST_CHECK_EQUAL(a, 1u);      // ... and P's announced set is untouched by it
    BOOST_CHECK(!relay.ShouldAnnounce(P, sent));
}

// ---------------------------------------------------------------------------------------------
// A-14  State is not recreated for a peer that has been disconnected (T1). PeerDisconnected(P)
//       runs FIRST (the disconnect fan-out ran while a handler was still inside its pass for P);
//       then the stale pass calls MarkRequested and MarkAnnounced for P. Neither creates anything,
//       and another peer can fetch the same hash at once through the real inv handler.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a14_state_is_not_recreated_for_a_disconnected_peer)
{
    RelayRig r;
    const int P = r.AddPeer(), Q = r.AddPeer(), R = r.AddPeer();
    const uint256 h = H(15, 1), h2 = H(15, 2), hr = H(15, 3);

    // Control: a connected peer R has a mark, a request and an announcement, and they stand.
    BOOST_REQUIRE(r.SendInv(R, {hr}));
    BOOST_REQUIRE_EQUAL(RelayRig::Total(r.DrainGetData(R)), 1u);
    r.relay.MarkAnnounced(R, hr);

    r.relay.PeerDisconnected(P);                       // the disconnect lands first ...
    BOOST_CHECK(!r.relay.MarkRequested(h, P));         // ... then the stale pass for P runs on
    r.relay.MarkAnnounced(P, h);

    // Nothing exists for P: no mark, no counter, no announced set (a recreated set would hold h and
    // add one to `announced`), and h is not blocked for anyone. Only R's state is in the maps.
    auto s = r.GetStats();
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);
    BOOST_CHECK_EQUAL(s.in_flight, 1u);                // R's mark for hr
    BOOST_CHECK_EQUAL(s.per_peer_total, 1u);
    BOOST_CHECK_EQUAL(s.announced, 1u);                // R's one entry, none for P
    BOOST_CHECK_EQUAL(s.recent, 1u);                   // hr only: the refused announcement stamped nothing
    BOOST_CHECK(!r.relay.AlreadyHave(h, r.mempool));
    BOOST_CHECK(r.relay.ShouldAnnounce(P, h));         // no set for P to say otherwise

    // Q announces h and is asked for it at once (not after TX_REQUEST_TIMEOUT).
    BOOST_REQUIRE(r.SendInv(Q, {h}));
    const auto gq = r.DrainGetData(Q);
    BOOST_REQUIRE_EQUAL(gq.size(), 1u);
    BOOST_CHECK(gq[0] == std::vector<uint256>{h});
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(Q), 1u);

    // The real inv handler running for the gone peer behaves the same way: no mark, no getdata.
    BOOST_REQUIRE(r.SendInv(P, {h2}));
    BOOST_CHECK(r.DrainGetData(P).empty());
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);
    BOOST_CHECK(!r.relay.AlreadyHave(h2, r.mempool));
    s = r.GetStats();
    BOOST_CHECK_EQUAL(s.in_flight, 2u);                // R's and Q's, nothing for P
    BOOST_CHECK_EQUAL(s.per_peer_total, 2u);
    BOOST_CHECK_EQUAL(s.announced, 1u);

    // The production fan-out (CPeerManager::OnPeerDisconnected) records the id the same way.
    const uint256 h3 = H(15, 4);
    r.pm.OnPeerDisconnected(Q);
    BOOST_CHECK(!r.relay.MarkRequested(h3, Q));
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(Q), 0u);
    BOOST_CHECK_EQUAL(r.GetStats().in_flight, 1u);     // R's only
}

// ---------------------------------------------------------------------------------------------
// A-14b The record of disconnected ids is bounded at MAX_RECENTLY_DISCONNECTED, oldest out first,
//       and a repeated disconnect of a recorded id does not use a second slot.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a14b_record_of_disconnected_peers_is_bounded_oldest_first)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    const int64_t cap = static_cast<int64_t>(CTxRelayManager::MAX_RECENTLY_DISCONNECTED);
    BOOST_REQUIRE_EQUAL(cap, 1024);

    for (int64_t id = 1; id <= cap; ++id) relay.PeerDisconnected(id);
    BOOST_CHECK(!relay.MarkRequested(H(16, 1), 1));          // the oldest is recorded
    BOOST_CHECK(!relay.MarkRequested(H(16, 2), cap));        // so is the newest

    relay.PeerDisconnected(1);                               // already recorded: it keeps its place, no extra slot
    relay.PeerDisconnected(cap + 1);                         // one more id: exactly the oldest (1) is dropped
    BOOST_CHECK(relay.MarkRequested(H(16, 3), 1));           // 1 is forgotten
    BOOST_CHECK(!relay.MarkRequested(H(16, 4), 2));          // 2 is still recorded
    BOOST_CHECK(!relay.MarkRequested(H(16, 5), cap + 1));    // the newest is recorded

    const int64_t last = 11 * cap;
    for (int64_t id = cap + 2; id <= last; ++id) relay.PeerDisconnected(id);
    BOOST_CHECK(!relay.MarkRequested(H(16, 6), last));                // newest
    BOOST_CHECK(!relay.MarkRequested(H(16, 7), last - cap + 1));      // oldest still in the record: exactly cap ids
    BOOST_CHECK(relay.MarkRequested(H(16, 8), last - cap));           // the one before it has been forgotten
    BOOST_CHECK(relay.MarkRequested(H(16, 9), cap + 1));              // long forgotten
}

// ---------------------------------------------------------------------------------------------
// A-15  The arrival of the transaction clears its request mark through the PRODUCTION handler
//       (ProcessTxMessage -> RemoveInFlight), not by a hand call: P announces h and is asked, Q's
//       announcement is held back by P's mark, then the tx arrives from P and the mark is gone.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a15_arrival_of_the_tx_clears_the_mark_through_the_production_handler)
{
    RelayRig r;
    TxHandlerEnv env;
    const int P = r.AddPeer(), Q = r.AddPeer();
    int delivered = 0;
    r.proc.SetTxHandler([&delivered](int, const CTransaction&) { ++delivered; });

    CTransaction tx;
    tx.nVersion = 1;
    uint256 prev;
    for (int i = 0; i < 32; i++) prev.begin()[i] = static_cast<uint8_t>(i + 41);
    tx.vin.push_back(CTxIn(COutPoint(prev, 0)));
    tx.vout.push_back(CTxOut(50 * COIN, std::vector<uint8_t>{0x76, 0xa9, 0x14, 0x00, 0x00, 0x00}));
    CTransactionRef ref = MakeTransactionRef(std::move(tx));
    const uint256 h = ref->GetHash();

    BOOST_REQUIRE(r.SendInv(P, {h}));
    BOOST_REQUIRE_EQUAL(RelayRig::Total(r.DrainGetData(P)), 1u);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 1u);
    BOOST_REQUIRE(r.SendInv(Q, {h}));                  // control: while P's mark stands Q is not asked
    BOOST_CHECK(r.DrainGetData(Q).empty());
    BOOST_CHECK(r.relay.AlreadyHave(h, r.mempool));

    // The tx arrives from P. The handler must run to its end (delivered) and have cleared the mark.
    BOOST_REQUIRE(r.proc.ProcessMessage(P, CNetMessage("tx", ref->Serialize())));
    BOOST_CHECK_EQUAL(delivered, 1);
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);
    const auto s = r.GetStats();
    BOOST_CHECK_EQUAL(s.in_flight, 0u);
    BOOST_CHECK_EQUAL(s.per_peer_total, 0u);
    BOOST_CHECK(!r.relay.AlreadyHave(h, r.mempool));   // the mark no longer blocks the hash
}

// ---------------------------------------------------------------------------------------------
// A-16  PeerDisconnected logs ONE line, after both erasures, with both counts, and none when it
//       released nothing; every in-flight erase goes through EraseInFlightLocked, so the other
//       peers' counters are untouched and the totals stay in step.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a16_disconnect_logs_one_line_with_both_counts)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    auto disconnect = [&relay](int64_t id) {
        CoutCapture cap;
        relay.PeerDisconnected(id);
        return cap.Release();
    };

    for (uint32_t i = 0; i < 3; ++i) relay.MarkAnnounced(7, H(17, i));
    for (uint32_t i = 0; i < 2; ++i) BOOST_REQUIRE(relay.MarkRequested(H(17, 10 + i), 7));
    BOOST_REQUIRE(relay.MarkRequested(H(17, 20), 8));                   // another peer's mark must survive
    for (uint32_t i = 0; i < 2; ++i) relay.MarkAnnounced(10, H(17, 30 + i));
    BOOST_REQUIRE(relay.MarkRequested(H(17, 40), 9));

    std::string out = disconnect(7);
    BOOST_CHECK_EQUAL(CountLines(out), 1u);
    BOOST_CHECK_MESSAGE(out.find("[TX-RELAY] Peer 7 disconnected, removed 3 announcement entries and 2 in-flight request(s)")
                            != std::string::npos, out);
    BOOST_CHECK_EQUAL(relay.CountInFlight(7), 0u);
    BOOST_CHECK_EQUAL(relay.CountInFlight(8), 1u);
    size_t a, f, rc, pp, rej;
    relay.GetStats(a, f, rc, pp, rej);
    BOOST_CHECK_EQUAL(f, 2u);                                           // peers 8 and 9
    BOOST_CHECK_EQUAL(pp, 2u);                                          // the counters followed the erase
    BOOST_CHECK_EQUAL(a, 2u);                                           // peer 10's two entries

    out = disconnect(9);                                                // marks only
    BOOST_CHECK_EQUAL(CountLines(out), 1u);
    BOOST_CHECK(out.find("Peer 9 disconnected, removed 0 announcement entries and 1 in-flight request(s)") != std::string::npos);
    out = disconnect(10);                                               // announcements only
    BOOST_CHECK_EQUAL(CountLines(out), 1u);
    BOOST_CHECK(out.find("Peer 10 disconnected, removed 2 announcement entries and 0 in-flight request(s)") != std::string::npos);
    BOOST_CHECK_EQUAL(CountLines(disconnect(11)), 0u);                  // nothing held: no line
    BOOST_CHECK_EQUAL(CountLines(disconnect(7)), 0u);                   // a repeat finds nothing: no line
    BOOST_CHECK_EQUAL(relay.CountInFlight(8), 1u);
}

// ---------------------------------------------------------------------------------------------
// A-17  The number of per-peer announced sets is bounded at MAX_ANNOUNCED_PEER_SETS even when the
//       record of disconnected ids has forgotten the id (T8). PeerDisconnected(P), then 1024 more
//       disconnects: P is forgotten, so a stale MarkAnnounced(P) creates a set that nothing removes.
//       The live peers fill the table to the cap, each touched after P. The next new live peer's
//       set erases P's set and no other (every live peer touched after P keeps its set), the set
//       count never passes the cap, and the eviction counter reads 1. P's id is larger than every
//       live id, so the first set in the map is a live peer's: erasing the first set is a different
//       set from the least recently touched one. Further new peers then go in touch order.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a17_announced_set_count_is_capped_and_the_least_recently_touched_set_is_erased)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    constexpr size_t cap = CTxRelayManager::MAX_ANNOUNCED_PEER_SETS;
    const int64_t P = 100000;                          // larger than every live id below
    const uint256 hp = H(18, 0);

    ForgetPeer(relay, P);
    relay.MarkAnnounced(P, hp);                        // the stale pass for a forgotten id
    BOOST_REQUIRE_EQUAL(Snapshot(relay).sets, 1u);     // a set was created: the record no longer stops it
    BOOST_REQUIRE(!relay.ShouldAnnounce(P, hp));

    // The live peers: ids 1 ... cap-1, each announced one hash after P was.
    auto live_hash = [](int64_t id) { return H(18, static_cast<uint32_t>(id)); };
    for (int64_t id = 1; id <= static_cast<int64_t>(cap) - 1; ++id) {
        relay.MarkAnnounced(id, live_hash(id));
        BOOST_REQUIRE_LE(Snapshot(relay).sets, cap);
    }
    Snap s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.sets, cap);                    // P plus cap-1 live peers: full, nothing erased yet
    BOOST_CHECK_EQUAL(s.evictions, 0u);
    BOOST_CHECK_EQUAL(s.announced, cap);               // one hash in each set

    // One more live peer: P's set (touched first) is the one that goes.
    const int64_t N1 = 2000;
    relay.MarkAnnounced(N1, live_hash(N1));
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.sets, cap);
    BOOST_CHECK_EQUAL(s.evictions, 1u);
    BOOST_CHECK(relay.ShouldAnnounce(P, hp));          // P's set is gone: its hash may be offered again
    for (int64_t id = 1; id <= static_cast<int64_t>(cap) - 1; ++id) {
        BOOST_REQUIRE_MESSAGE(!relay.ShouldAnnounce(id, live_hash(id)), "live peer " << id << " lost its set");
    }
    BOOST_CHECK(!relay.ShouldAnnounce(N1, live_hash(N1)));

    // Further new peers erase the next least recently touched: ids 1, 2, 3 in turn (the first
    // ones announced), never the newer ones, and the count stays at the cap.
    for (int64_t k = 0; k < 3; ++k) {
        const int64_t id = 3000 + k;
        relay.MarkAnnounced(id, live_hash(id));
        s = Snapshot(relay);
        BOOST_REQUIRE_EQUAL(s.sets, cap);
        BOOST_REQUIRE_EQUAL(s.evictions, static_cast<uint64_t>(2 + k));
        for (int64_t gone = 1; gone <= k + 1; ++gone) {
            BOOST_REQUIRE_MESSAGE(relay.ShouldAnnounce(gone, live_hash(gone)), "peer " << gone << " should have been erased");
        }
        BOOST_REQUIRE_MESSAGE(!relay.ShouldAnnounce(k + 2, live_hash(k + 2)), "peer " << (k + 2) << " should have kept its set");
    }

    // Past the cap by a wide margin the count never moves and every new peer pays one eviction.
    for (int64_t id = 5000; id < 5000 + 400; ++id) {
        relay.MarkAnnounced(id, live_hash(id));
        BOOST_REQUIRE_LE(Snapshot(relay).sets, cap);
    }
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.sets, cap);
    BOOST_CHECK_EQUAL(s.evictions, static_cast<uint64_t>(1 + 3 + 400));
}

// ---------------------------------------------------------------------------------------------
// A-17b The touch sequence is updated by EVERY MarkAnnounced, not only the one that creates the
//       set: the table is full of live peers, the first one announced is announced to again, and
//       the next new peer erases the second one instead. Erasing the first set in the map, or the
//       set that was created first, would take the peer that was just touched.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a17b_touching_a_set_again_protects_it_from_eviction)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    constexpr size_t cap = CTxRelayManager::MAX_ANNOUNCED_PEER_SETS;
    auto hash_of = [](int64_t id, uint32_t n) { return H(19, static_cast<uint32_t>(id) * 8u + n); };

    for (int64_t id = 1; id <= static_cast<int64_t>(cap); ++id) relay.MarkAnnounced(id, hash_of(id, 0));
    BOOST_REQUIRE_EQUAL(Snapshot(relay).sets, cap);
    BOOST_REQUIRE_EQUAL(Snapshot(relay).evictions, 0u);

    relay.MarkAnnounced(1, hash_of(1, 1));             // peer 1 again: no new set, so no eviction
    Snap s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.sets, cap);
    BOOST_CHECK_EQUAL(s.evictions, 0u);

    relay.MarkAnnounced(7000, hash_of(7000, 0));       // a new peer: the oldest touch is now peer 2's
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.sets, cap);
    BOOST_CHECK_EQUAL(s.evictions, 1u);
    BOOST_CHECK(!relay.ShouldAnnounce(1, hash_of(1, 0)));   // peer 1 kept its set (both hashes)
    BOOST_CHECK(!relay.ShouldAnnounce(1, hash_of(1, 1)));
    BOOST_CHECK(relay.ShouldAnnounce(2, hash_of(2, 0)));    // peer 2's set was erased
    for (int64_t id = 3; id <= static_cast<int64_t>(cap); ++id) {
        BOOST_REQUIRE_MESSAGE(!relay.ShouldAnnounce(id, hash_of(id, 0)), "peer " << id << " lost its set");
    }
}

// ---------------------------------------------------------------------------------------------
// A-17c The cap does not tell a connected peer from a forgotten id: it erases the set with the
//       smallest touch. Peer C is connected for the whole case (never disconnected) and is announced
//       to first; 249 forgotten ids (each disconnected, then pushed out of the record, so a late pass
//       can create a set for it) are each announced to after C, which brings the count to the cap.
//       Connected peers alone cannot do that (at most 125 sets), so this takes sets for ids that
//       are no longer connected. The next new set erases C's set and no other: C's hash may be
//       offered again, every forgotten id keeps its set, the count stays at the cap and the
//       eviction counter reads 1. C's id is larger than every forgotten id, so the first set in
//       the map is a forgotten id's: erasing the first set is a different set from the one with the
//       smallest touch. C's next announcement creates its set again, at the cap, and the count
//       stays there. Frozen clock, no threads.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a17c_a_connected_peers_set_is_erased_when_it_has_the_smallest_touch)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    constexpr size_t cap = CTxRelayManager::MAX_ANNOUNCED_PEER_SETS;
    const int64_t C = 100000;                          // connected throughout; larger than every forgotten id
    auto hash_of = [](int64_t id, uint32_t n) { return H(22, static_cast<uint32_t>(id) * 4u + n); };
    const uint256 hc = hash_of(C, 0);
    const uint256 hc2 = hash_of(C, 1);

    relay.MarkAnnounced(C, hc);                        // touched first
    BOOST_REQUIRE_EQUAL(Snapshot(relay).sets, 1u);
    BOOST_REQUIRE(!relay.ShouldAnnounce(C, hc));

    // cap-1 forgotten ids, each touched after C: ids 1 ... cap-1.
    for (int64_t id = 1; id <= static_cast<int64_t>(cap) - 1; ++id) {
        ForgetPeer(relay, id);
        relay.MarkAnnounced(id, hash_of(id, 0));       // a delayed pass for an id that is no longer connected
        BOOST_REQUIRE_EQUAL(Snapshot(relay).sets, static_cast<size_t>(id) + 1u);   // the record did not stop it
    }
    Snap s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.sets, cap);                    // C plus cap-1 forgotten ids: full, nothing erased yet
    BOOST_CHECK_EQUAL(s.evictions, 0u);
    BOOST_CHECK(!relay.ShouldAnnounce(C, hc));

    // One more new set (another forgotten id): the smallest touch is C's, so C's set is the one that goes.
    const int64_t N = static_cast<int64_t>(cap);
    ForgetPeer(relay, N);
    relay.MarkAnnounced(N, hash_of(N, 0));
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.sets, cap);
    BOOST_CHECK_EQUAL(s.evictions, 1u);
    BOOST_CHECK(relay.ShouldAnnounce(C, hc));          // C's set is gone: its hash may be offered again
    for (int64_t id = 1; id <= N; ++id) {
        BOOST_REQUIRE_MESSAGE(!relay.ShouldAnnounce(id, hash_of(id, 0)), "forgotten id " << id << " lost its set");
    }
    BOOST_CHECK_EQUAL(s.announced, cap);               // the recount of hashes: one in each of the cap sets

    // C is announced to again: no set exists for it, so one is created at the cap, and the count stays.
    relay.MarkAnnounced(C, hc2);
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.sets, cap);
    BOOST_CHECK_EQUAL(s.evictions, 2u);                // the new set erased the next smallest touch (id 1)
    BOOST_CHECK(!relay.ShouldAnnounce(C, hc2));        // C has a set again, holding the new hash only
    BOOST_CHECK(relay.ShouldAnnounce(C, hc));
    BOOST_CHECK(relay.ShouldAnnounce(1, hash_of(1, 0)));
    BOOST_CHECK(!relay.ShouldAnnounce(2, hash_of(2, 0)));
}

// ---------------------------------------------------------------------------------------------
// A-18  A request mark for a forgotten id is bounded by expiry (T8): after the id has been pushed
//       out of the record, MarkRequested creates a mark for it. After TX_REQUEST_TIMEOUT on the
//       frozen clock the sweep erases the mark and leaves no entry in the per-peer counter, however
//       many forgotten ids marked, so these marks cannot accumulate.
// ---------------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a18_a_mark_for_a_forgotten_id_expires_and_leaves_no_counter_entry)
{
    FrozenClock clock;
    CTxRelayManager relay(clock.Fn());
    CTxMemPool mempool;
    const int64_t P = 100000;
    const uint256 h = H(20, 0);

    ForgetPeer(relay, P);
    BOOST_REQUIRE(relay.MarkRequested(h, P));          // forgotten id: the mark is made
    BOOST_CHECK_EQUAL(relay.CountInFlight(P), 1u);
    Snap s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.in_flight, 1u);
    BOOST_CHECK_EQUAL(s.per_peer_total, 1u);
    BOOST_CHECK_EQUAL(s.counter_keys, 1u);
    BOOST_CHECK(relay.AlreadyHave(h, mempool));        // it blocks the hash until it expires

    // Nothing but the sweep removes it. One second early: still there.
    clock.Advance(CTxRelayManager::TX_REQUEST_TIMEOUT - 1);
    relay.CleanupExpired();
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.in_flight, 1u);
    BOOST_CHECK_EQUAL(s.counter_keys, 1u);

    clock.Advance(1);                                  // exactly TX_REQUEST_TIMEOUT
    relay.CleanupExpired();
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.in_flight, 0u);
    BOOST_CHECK_EQUAL(s.per_peer_total, 0u);
    BOOST_CHECK_EQUAL(s.counter_keys, 0u);             // no key for P in the per-peer counter
    BOOST_CHECK_EQUAL(relay.CountInFlight(P), 0u);
    BOOST_CHECK(!relay.AlreadyHave(h, mempool));

    // Many forgotten ids, several marks each: all of it is gone one TTL after the last mark.
    const int64_t kIds = 300;
    for (int64_t k = 0; k < kIds; ++k) {
        const int64_t id = 200000 + k;
        ForgetPeer(relay, id);
        for (uint32_t j = 0; j < 3; ++j) {
            BOOST_REQUIRE(relay.MarkRequested(H(21, static_cast<uint32_t>(k) * 3u + j), id));
        }
    }
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.in_flight, static_cast<size_t>(kIds) * 3u);
    BOOST_CHECK_EQUAL(s.per_peer_total, static_cast<size_t>(kIds) * 3u);
    BOOST_CHECK_EQUAL(s.counter_keys, static_cast<size_t>(kIds));             // one counter key per id
    clock.Advance(CTxRelayManager::TX_REQUEST_TIMEOUT);
    relay.CleanupExpired();
    s = Snapshot(relay);
    BOOST_CHECK_EQUAL(s.in_flight, 0u);
    BOOST_CHECK_EQUAL(s.per_peer_total, 0u);
    BOOST_CHECK_EQUAL(s.counter_keys, 0u);
}

// ---------------------------------------------------------------------------------------------
// C-01 / C-02  (combined-r4) The getdata push in ProcessInvMessage can be refused. When the peer's send
//       queue is at the hard cap, PushMessage returns false and marks the peer for disconnect.
//       ProcessInvMessage does not look at the result, so the request marks it made for those
//       hashes stay. C-01: until the peer is reaped, they block a request from any other peer for no
//       longer than TX_REQUEST_TIMEOUT: the mark stops blocking on read at that age, and the sweep
//       erases it with its per-peer counter entry. C-02: the production reaper (DisconnectNodes)
//       dispatches the disconnect, CPeerManager::OnPeerDisconnected runs the relay's PeerDisconnected,
//       and the marks are released at once; another peer is then asked for the same hashes.
// ---------------------------------------------------------------------------------------------
namespace {

// Restores the process-wide send and receive bounds.
struct SendLimitsRestore {
    size_t send = NetBackpressure::SendBufferMaxBytes();
    size_t recv = NetBackpressure::ReceiveFloodBytes();
    ~SendLimitsRestore() { NetBackpressure::SetLimitsBytes(send, recv); }
};

// Queues one message charged exactly the hard cap on `node`, so any further push to it is refused.
// The caller sets small bounds first, which keeps the hard cap at about 12.7 MB.
void FillToHardCap(CNode* node)
{
    const size_t cap = NetBackpressure::SendHardCapBytes();
    const size_t fixed = CNode::SendMsgMemUsage(CSerializedNetMsg("x", {}));
    CSerializedNetMsg filler("x", std::vector<uint8_t>(cap - fixed, 0));
    BOOST_REQUIRE(node->PushSendMsg(std::move(filler)));
    BOOST_REQUIRE_EQUAL(node->GetSendMemUsage(), cap);
}

size_t CountCommand(const std::vector<CSerializedNetMsg>& v, const std::string& cmd)
{
    size_t n = 0;
    for (const CSerializedNetMsg& m : v) n += (m.command == cmd);
    return n;
}

}  // namespace

BOOST_AUTO_TEST_CASE(c01_a_getdata_refused_at_the_hard_cap_leaves_marks_that_expire_at_the_request_timeout)
{
    RelayRig r;
    SendLimitsRestore limits;
    NetBackpressure::SetLimitsBytes(1000, 1000);
    const int P = r.AddPeer(), Q = r.AddPeer();
    auto node = g_node_context.connman->GetNode(P);
    BOOST_REQUIRE(static_cast<bool>(node));
    FillToHardCap(&*node);
    const auto hashes = Hashes(40, 0, 5);

    // Control: the same announcement from a peer with room is requested.
    BOOST_REQUIRE(r.SendInv(Q, Hashes(41, 0, 2)));
    BOOST_REQUIRE_EQUAL(RelayRig::Total(r.DrainGetData(Q)), 2u);

    BOOST_REQUIRE(r.SendInv(P, hashes));
    BOOST_CHECK_MESSAGE(node->fDisconnect.load(), "the getdata push past the hard cap was attempted and refused");
    BOOST_CHECK_MESSAGE(CountCommand(r.Drain(P), "getdata") == 0u, "no getdata reached the peer");

    // The marks stay: they block the hashes for every other peer.
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), hashes.size());
    for (const uint256& h : hashes) BOOST_CHECK(r.relay.AlreadyHave(h, r.mempool));
    BOOST_REQUIRE(r.SendInv(Q, hashes));
    BOOST_CHECK_MESSAGE(RelayRig::Total(r.DrainGetData(Q)) == 0u, "while the marks stand, another peer is not asked for these hashes");

    // One second before the timeout the marks still stand; at the timeout the sweep erases them and their counter entry.
    r.clock.Advance(CTxRelayManager::TX_REQUEST_TIMEOUT - 1);
    r.relay.CleanupExpired();
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), hashes.size());
    BOOST_CHECK(r.relay.AlreadyHave(hashes[0], r.mempool));
    r.clock.Advance(1);
    r.relay.CleanupExpired();
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);
    BOOST_CHECK_EQUAL(Snapshot(r.relay).in_flight, 0u);
    BOOST_CHECK_EQUAL(Snapshot(r.relay).counter_keys, 0u);
    for (const uint256& h : hashes) BOOST_CHECK(!r.relay.AlreadyHave(h, r.mempool));
    BOOST_REQUIRE(r.SendInv(Q, hashes));
    BOOST_CHECK_MESSAGE(RelayRig::Total(r.DrainGetData(Q)) == hashes.size(), "after the timeout another peer is asked for them");
}

BOOST_AUTO_TEST_CASE(c02_the_reap_of_a_peer_refused_at_the_hard_cap_releases_its_marks)
{
    RelayRig r;
    SendLimitsRestore limits;
    NetBackpressure::SetLimitsBytes(1000, 1000);
    g_node_context.connman->SetTestPeerManager(r.pm);   // DisconnectNodes -> OnPeerDisconnected, as in production
    const int P = r.AddPeer(), Q = r.AddPeer();
    auto node = g_node_context.connman->GetNode(P);
    BOOST_REQUIRE(static_cast<bool>(node));
    FillToHardCap(&*node);
    const auto hashes = Hashes(42, 0, 5);

    BOOST_REQUIRE(r.SendInv(P, hashes));
    BOOST_REQUIRE_MESSAGE(node->fDisconnect.load(), "setup: the getdata push past the hard cap was refused");
    BOOST_REQUIRE_MESSAGE(r.relay.CountInFlight(P) == hashes.size(), "setup: the marks stand before the reap");

    NethReapNodes(*g_node_context.connman);   // the production reaper, on the test thread
    BOOST_CHECK_MESSAGE(!g_node_context.connman->GetNode(P), "the peer was reaped");
    BOOST_CHECK_MESSAGE(r.relay.CountInFlight(P) == 0u, "the reap released the marks with no time passing");
    BOOST_CHECK_EQUAL(Snapshot(r.relay).in_flight, 0u);
    BOOST_CHECK_EQUAL(Snapshot(r.relay).counter_keys, 0u);
    for (const uint256& h : hashes) BOOST_CHECK(!r.relay.AlreadyHave(h, r.mempool));
    BOOST_REQUIRE(r.SendInv(Q, hashes));
    BOOST_CHECK_MESSAGE(RelayRig::Total(r.DrainGetData(Q)) == hashes.size(), "after the reap another peer is asked for them at once");

    // A late handler for the reaped peer creates no mark.
    BOOST_REQUIRE(r.SendInv(P, Hashes(43, 0, 3)));
    BOOST_CHECK_EQUAL(r.relay.CountInFlight(P), 0u);
}

BOOST_AUTO_TEST_SUITE_END()
