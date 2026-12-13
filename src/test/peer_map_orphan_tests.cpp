// PML (v4.6.0) -- CPeerManager::peers must never hold an entry that has no live CNode.
//
// Before this change two message handlers (the VERSION handler's AddPeerWithId fallback
// and OnPeerHandshakeComplete's create-if-missing) re-created a peers[] entry AFTER the
// reaper (RemoveNode) had erased it, with no node_refs entry, and nothing ever erased it.
// The fix is Bitcoin Core parity (a message for a peer that is not in the map is dropped
// at the ProcessMessage entry; handlers never create) plus an orphan sweep in
// PeriodicMaintenance. These tests drive the production objects: CPeerManager,
// CNetMessageProcessor::ProcessMessage on real wire messages, RegisterNode/RemoveNode
// (the production create/erase pair) and PeriodicMaintenance.
//
// Standalone, assert-based (own CHECK macro so NDEBUG cannot silence it).
//
// Mutation contract (each makes the named case RED; see the PML mutation record):
//   M1 delete the ProcessMessage entry guard            -> T1
//   M2 restore AddPeerWithId fallback in VERSION handler-> T8 (alone; T1 only with M1: F-1 shadows F-2)
//   M9 revert the on_version skip (peer null)           -> T8
//   M3 restore create-if-missing in OnPeerHandshakeComplete -> T2, T3
//   M4 sweep ignores node_refs                          -> T5
//   M5 sweep ignores age                                -> T6
//   M6 sweep skips the scorer reset                     -> T6
//   M8 guard returns false instead of true              -> T1

#include <net/peers.h>
#include <net/net.h>
#include <net/node.h>
#include <net/protocol.h>
#include <core/chainparams.h>
#include <util/time.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#define CHECK(cond, msg) do { if (!(cond)) { \
    std::fprintf(stderr, "CHECK FAILED %s:%d: %s -- %s\n", __FILE__, __LINE__, #cond, msg); \
    std::abort(); } } while (0)

namespace {

constexpr int64_t kGrace = 60;  // PeriodicMaintenance ORPHAN_GRACE_SECONDS

NetProtocol::CAddress Addr(uint32_t ipv4, uint16_t port = 8444) {
    NetProtocol::CAddress a;
    a.SetIPv4(ipv4);
    a.port = port;
    return a;
}

struct Rig {
    CPeerManager pm{""};
    CNetMessageProcessor proc{pm};
    std::atomic<int> version_calls{0};
    std::atomic<int> verack_calls{0};
    std::atomic<int> ping_calls{0};
    CNetMessage version_msg;
    CNetMessage verack_msg;
    CNetMessage ping_msg;

    Rig() {
        proc.SetVersionHandler([this](int, const NetProtocol::CVersionMessage&) { version_calls++; });
        proc.SetVerackHandler([this](int) { verack_calls++; });
        proc.SetPingHandler([this](int, uint64_t) { ping_calls++; });
        version_msg = proc.CreateVersionMessage(Addr(0x0A000001), Addr(0x0A000002));
        verack_msg = proc.CreateVerackMessage();
        CDataStream s;
        s.WriteUint64(0x1122334455667788ULL);
        ping_msg = CNetMessage("ping", s.GetData());
    }

    // Production-shaped connect: stub CNode registered through RegisterNode (the only
    // production creator of a peers[] entry), valid fake socket so the CNode counts as live.
    std::unique_ptr<CNode> Connect(int id, const NetProtocol::CAddress& a, bool inbound) {
        auto n = std::make_unique<CNode>(id, a, inbound);
        n->SetSocket(1000000 + id);
        CHECK(pm.RegisterNode(id, n.get(), a, inbound), "RegisterNode refused");
        return n;
    }
    // Production reap: RemoveNode is what DisconnectNodes calls.
    void Reap(int id) { pm.RemoveNode(id); }
    size_t MapSize() { return pm.GetAllPeers().size(); }
};

void Detach(std::unique_ptr<CNode>& n) { if (n) n->SetSocket(-1); }

// T1 (A-1): a VERSION for a reaped id creates nothing and reaches no handler.
void T1_PostReapVersionDropped() {
    Rig r;
    auto live = r.Connect(1, Addr(0x0A010101), true);
    auto gone = r.Connect(2, Addr(0x0A010102), true);
    r.Reap(2);
    const size_t before = r.MapSize();
    CHECK(before == 1, "setup: one live entry expected");

    CHECK(r.proc.ProcessMessage(2, r.version_msg), "ProcessMessage must return true (ignored, not a failure)");
    CHECK(r.pm.GetPeer(2) == nullptr, "VERSION re-created a reaped peer");
    CHECK(r.MapSize() == before, "map size changed after post-reap VERSION");
    CHECK(r.version_calls == 0, "VERSION handler ran for a reaped peer");
    CHECK(r.proc.ProcessMessage(2, r.ping_msg), "ping for reaped peer must return true");
    CHECK(r.ping_calls == 0, "ping handler ran for a reaped peer");
    CHECK(r.pm.GetMisbehaviorScore(2) == 0, "reaped peer accrued a misbehaviour score");
    Detach(live); Detach(gone);
    std::cout << "  T1 ok: post-reap VERSION/ping dropped, nothing created, true returned" << std::endl;
}

// T2 (A-2): VERACK for a reaped id, and OnPeerHandshakeComplete called directly.
void T2_PostReapVerackAndHandshakeComplete() {
    Rig r;
    auto gone = r.Connect(3, Addr(0x0A010103), true);
    r.Reap(3);
    CHECK(r.MapSize() == 0, "setup: map should be empty");
    CHECK(r.proc.ProcessMessage(3, r.verack_msg), "VERACK for reaped peer must return true");
    CHECK(r.pm.GetPeer(3) == nullptr, "VERACK re-created a reaped peer");
    CHECK(r.verack_calls == 0, "VERACK handler ran for a reaped peer");
    CHECK(!r.pm.OnPeerHandshakeComplete(3, 100, true), "OnPeerHandshakeComplete must refuse an unknown id");
    CHECK(r.MapSize() == 0, "OnPeerHandshakeComplete created an entry");
    Detach(gone);
    std::cout << "  T2 ok: post-reap VERACK and direct OnPeerHandshakeComplete create nothing" << std::endl;
}

// T3 (A-3): churn. K live peers held throughout; N rounds of connect -> (maybe VERSION)
// -> reap -> post-reap VERSION+VERACK; size is exactly K after every round.
void T3_Churn(bool threaded) {
    Rig r;
    constexpr int K = 10;
    std::vector<std::unique_ptr<CNode>> live;
    for (int i = 0; i < K; i++) {
        live.push_back(r.Connect(100 + i, Addr(0x0A020000 + i), true));
        r.pm.GetPeer(100 + i)->state = CPeer::STATE_HANDSHAKE_COMPLETE;
        r.pm.GetPeer(100 + i)->connect_time = GetTime() - 10 * kGrace;  // old but live
    }
    CHECK(r.MapSize() == K, "setup K");

    if (!threaded) {
        constexpr int N = 5000;
        for (int i = 0; i < N; i++) {
            const int id = 1000 + i;
            auto n = r.Connect(id, Addr(0x0B000000 + i), (i & 1) == 0);
            if (i % 3 == 0) CHECK(r.proc.ProcessMessage(id, r.version_msg), "live VERSION");
            r.Reap(id);
            CHECK(r.proc.ProcessMessage(id, r.version_msg), "post-reap VERSION");
            CHECK(r.proc.ProcessMessage(id, r.verack_msg), "post-reap VERACK");
            CHECK(r.MapSize() == K, "map size != K after a churn round");
            Detach(n);
        }
        // Sweep with every live peer backdated far past the grace: still K.
        r.pm.PeriodicMaintenance();
        CHECK(r.MapSize() == K, "sweep changed the live set");
        std::cout << "  T3 ok: 5000 churn rounds, map size == " << K << " after every round" << std::endl;
        for (auto& n : live) Detach(n);
        return;
    }

    // Adverse arm: register/reap vs post-reap VERSION/VERACK vs PeriodicMaintenance, 2 s.
    std::atomic<bool> stop{false};
    std::atomic<int> reaped_ring[256];
    for (auto& x : reaped_ring) x = -1;
    std::atomic<size_t> max_seen{0};
    std::atomic<int> next_id{50000};

    std::thread churner([&] {
        int slot = 0;
        while (!stop) {
            const int id = next_id++;
            auto n = r.Connect(id, Addr(0x0C000000 + (id & 0xFFFF)), true);
            r.Reap(id);
            reaped_ring[slot++ & 255] = id;
            Detach(n);
        }
    });
    std::thread messenger([&] {
        int slot = 0;
        while (!stop) {
            const int id = reaped_ring[slot++ & 255].load();
            if (id < 0) continue;
            r.proc.ProcessMessage(id, r.version_msg);
            r.proc.ProcessMessage(id, r.verack_msg);
            r.pm.OnPeerHandshakeComplete(id, 1, true);
        }
    });
    std::thread maint([&] { while (!stop) r.pm.PeriodicMaintenance(); });
    std::thread sampler([&] {
        while (!stop) {
            const size_t s = r.MapSize();
            size_t m = max_seen.load();
            while (s > m && !max_seen.compare_exchange_weak(m, s)) {}
        }
    });
    std::this_thread::sleep_for(std::chrono::seconds(2));
    stop = true;
    churner.join(); messenger.join(); maint.join(); sampler.join();
    // The churner has at most one connect in flight; the messenger's reaped ids must never
    // add entries. So the map never exceeds K + 1 and ends at exactly K.
    CHECK(max_seen.load() <= static_cast<size_t>(K + 1), "map exceeded K+1 during the adverse arm");
    CHECK(r.MapSize() == K, "map != K after the adverse arm");
    std::cout << "  T3 adverse arm ok: max map size " << max_seen.load() << " (K=" << K << "), final " << K << std::endl;
    for (auto& n : live) Detach(n);
}

// T4 (A-4 + COORD R-COORD-1): the guard does not drop live traffic, and an inbound (and an
// outbound) connection that reaches VERSION has a non-null GetPeer with its REAL address
// (BUG #125) and, after VERACK, appears in GetValidPeersForDownload (BUG #124).
void T4_LivePathAndBug124() {
    for (int inbound = 0; inbound < 2; inbound++) {
        Rig r;
        const int id = 7 + inbound;
        const auto a = Addr(0x5DB8D822 + inbound, 18444);
        auto n = r.Connect(id, a, inbound == 1);

        auto p0 = r.pm.GetPeer(id);
        CHECK(p0 != nullptr, "RegisterNode must create the map entry before any message");
        CHECK(p0->addr.ToStringIP() == a.ToStringIP() && p0->addr.port == a.port,
              "registered peer lacks the real connection address");

        CHECK(r.proc.ProcessMessage(id, r.version_msg), "live VERSION");
        CHECK(r.version_calls == 1, "live VERSION did not reach the handler");
        auto p = r.pm.GetPeer(id);
        CHECK(p != nullptr, "GetPeer null after VERSION");
        CHECK(p->addr.ToStringIP() == a.ToStringIP() && p->addr.port == a.port,
              "peer address is not the real connection address after VERSION");
        CHECK(p->state == CPeer::STATE_VERSION_SENT, "VERSION did not advance state to VERSION_SENT");

        CHECK(r.proc.ProcessMessage(id, r.verack_msg), "live VERACK");
        CHECK(r.verack_calls == 1, "live VERACK did not reach the handler");
        CHECK(p->state == CPeer::STATE_HANDSHAKE_COMPLETE, "VERACK did not complete the handshake");
        const auto valid = r.pm.GetValidPeersForDownload();
        bool found = false;
        for (int v : valid) found = found || (v == id);
        CHECK(found, "handshaken connection absent from GetValidPeersForDownload (BUG #124)");
        CHECK(r.MapSize() == 1, "unexpected extra map entries");
        Detach(n);
    }
    std::cout << "  T4 ok: inbound+outbound registered, real addr, VERSION/VERACK live, in GetValidPeersForDownload" << std::endl;
}

// T5 (A-5): a live registered peer is never swept, in every state, however old.
void T5_LivePeerNeverSwept() {
    Rig r;
    const CPeer::State states[] = {CPeer::STATE_CONNECTED, CPeer::STATE_VERSION_SENT,
                                   CPeer::STATE_HANDSHAKE_COMPLETE};
    std::vector<std::unique_ptr<CNode>> nodes;
    for (int i = 0; i < 3; i++) {
        nodes.push_back(r.Connect(200 + i, Addr(0x0A030000 + i), true));
        auto p = r.pm.GetPeer(200 + i);
        p->state = states[i];
        p->connect_time = GetTime() - 10 * kGrace;
    }
    for (int round = 0; round < 3; round++) r.pm.PeriodicMaintenance();
    for (int i = 0; i < 3; i++)
        CHECK(r.pm.GetPeer(200 + i) != nullptr, "sweep erased a peer that has a live CNode");
    for (auto& n : nodes) Detach(n);
    std::cout << "  T5 ok: aged live peers survive 3x PeriodicMaintenance in all 3 states" << std::endl;
}

// T6 (A-6): an injected orphan (entry with no node_refs) survives while young and is erased
// once past the grace period, whatever its state; its scorer slot is reset.
void T6_OrphanSweep() {
    Rig r;
    const CPeer::State states[] = {CPeer::STATE_DISCONNECTED, CPeer::STATE_CONNECTED,
                                   CPeer::STATE_HANDSHAKE_COMPLETE};
    int ids[3];
    for (int i = 0; i < 3; i++) {
        auto p = r.pm.AddPeer(Addr(0x0A040000 + i));
        CHECK(p != nullptr, "AddPeer");
        ids[i] = p->id;
        p->state = states[i];
        r.pm.Misbehaving(ids[i], 10);
        CHECK(r.pm.GetMisbehaviorScore(ids[i]) == 10, "setup: scorer slot not populated");
    }
    r.pm.PeriodicMaintenance();
    for (int i = 0; i < 3; i++)
        CHECK(r.pm.GetPeer(ids[i]) != nullptr, "young orphan erased before the grace period");

    for (int i = 0; i < 3; i++) r.pm.GetPeer(ids[i])->connect_time = GetTime() - 10 * kGrace;
    r.pm.PeriodicMaintenance();
    for (int i = 0; i < 3; i++) {
        CHECK(r.pm.GetPeer(ids[i]) == nullptr, "aged orphan survived the sweep");
        CHECK(r.pm.GetMisbehaviorScore(ids[i]) == 0, "scorer slot not reset by the sweep");
    }
    CHECK(r.MapSize() == 0, "map not empty after the sweep");
    std::cout << "  T6 ok: young orphans kept, aged orphans erased in 3 states, scorer reset" << std::endl;
}

// T7 (A-7): AddPeerWithId keeps its (test-only) create semantics.
void T7_AddPeerWithIdStillCreates() {
    Rig r;
    auto p = r.pm.AddPeerWithId(900);
    CHECK(p != nullptr, "AddPeerWithId must still create (test-only creator)");
    std::cout << "  T7 ok: AddPeerWithId semantics preserved" << std::endl;
}

// T8 (F-2 isolation): drive the VERSION handler PAST the ProcessMessage entry guard for an
// id with no peers entry (the reap-between-guard-and-handler window). It must create no
// entry and must not invoke the VERSION callback (Core parity).
void T8_VersionHandlerPastGuardCreatesNothing() {
    Rig r;
    auto live = r.Connect(1, Addr(0x0A010101), true);
    auto gone = r.Connect(2, Addr(0x0A010102), true);
    r.Reap(2);
    const size_t before = r.MapSize();
    CHECK(before == 1, "setup: one live entry expected");

    CDataStream s(r.version_msg.payload);
    CHECK(r.proc.ProcessVersionMessageForTest(2, s), "VERSION handler must return true for a reaped id");
    CHECK(r.pm.GetPeer(2) == nullptr, "VERSION handler (past the guard) re-created a reaped peer");
    CHECK(r.MapSize() == before, "map size changed after handler-level VERSION for a reaped id");
    CHECK(r.version_calls == 0, "on_version ran for a reaped id (handler level)");
    Detach(live); Detach(gone);
    std::cout << "  T8 ok: VERSION handler past the guard creates nothing, on_version not invoked" << std::endl;
}

}  // namespace

int main() {
    // VERSION construction/handling needs a genesis hash; the Testnet params compute it
    // with SHA3 (VDF-from-genesis), so no RandomX key is needed here.
    static Dilithion::ChainParams params = Dilithion::ChainParams::Testnet();
    Dilithion::g_chainParams = &params;

    std::cout << "========================================" << std::endl;
    std::cout << "PML peer-map orphan tests" << std::endl;
    std::cout << "========================================" << std::endl;
    T1_PostReapVersionDropped();
    T2_PostReapVerackAndHandshakeComplete();
    T3_Churn(false);
    T3_Churn(true);
    T4_LivePathAndBug124();
    T5_LivePeerNeverSwept();
    T6_OrphanSweep();
    T7_AddPeerWithIdStillCreates();
    T8_VersionHandlerPastGuardCreatesNothing();
    std::cout << "\nAll PML peer-map orphan tests PASSED" << std::endl;
    return 0;
}
