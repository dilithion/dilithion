// C-28 regression test — the peer-eviction gate must count CONNECTED peers,
// not raw map size.
//
// EvictPeersIfNeeded() had ZERO test coverage anywhere in src/test/ before this
// file, which is how BUG #105 came to be fixed at three sibling gates
// (peers.cpp:194, :243, CanAcceptConnection at :350) and missed at the fourth.
//
// The bug: the gate read `peers.size()`. That map retains orphaned CPeer records
// with no live CNode, and NOTHING erases them — `peers.erase` lives only in
// RemovePeer/RemoveNode, and RemoveNode is reached only from
// CConnman::DisconnectNodes, which iterates m_nodes. So the map only grows.
//
// Why the direction is the harmful one: the accept path caps m_nodes at the same
// 125 using a phantom-free count, so with P orphans eviction began at
// real_connections >= 125 - P — while the node still had free slots. And the
// candidate loop skips !IsConnected(), so the orphans that TRIP the gate can
// never be evicted BY it: the victim is always a genuine, healthy peer, once per
// 30s tick, forever. Eviction must gate on the live connection count, not on
// the size of the peer map.
//
// Mutation: restore `peers.size() < MAX_TOTAL_CONNECTIONS` at peers.cpp -> RED.

#include <net/peers.h>
#include <net/net.h>
#include <net/orphan_manager.h>   // P2P-12
#include <core/node_context.h>   // P2P-12: g_node_context.orphan_manager swap
#include <primitives/block.h>    // P2P-12: synthetic orphan blocks
#include <cassert>
#include <iostream>
#include <memory>

// Mirrors CPeerManager::MAX_TOTAL_CONNECTIONS (peers.h:277).
static const int kMaxTotal = 125;

// A map stuffed well past the cap, but almost entirely with DISCONNECTED
// entries, is exactly the production shape: >=125 map entries, ~35-42 live.
static void TestGateIgnoresDisconnectedMapEntries() {
    CPeerManager pm;

    const int kTotal     = kMaxTotal + 5;  // 130 map entries -> old gate fires
    const int kConnected = 10;             // far below the cap -> must NOT fire

    // Interleave add-then-strand. AddPeerWithId itself refuses once 125 peers
    // are CONNECTED (peers.cpp:243, the BUG #105 fix applied at that site), so
    // the only way to grow the map past the cap is the way production does it:
    // entries that stop being connected while never being erased.
    for (int i = 0; i < kTotal; i++) {
        auto peer = pm.AddPeerWithId(i);
        assert(peer && "AddPeerWithId returned null");
        if (i >= kConnected) {
            peer->Disconnect();  // orphaned: still in the map, no longer connected
        }
    }

    const size_t connected = pm.GetConnectionCount();
    std::cout << "  map entries=" << kTotal << "  connected=" << connected
              << "  cap=" << kMaxTotal << std::endl;
    assert(connected == static_cast<size_t>(kConnected) &&
           "test setup wrong: connected count is not what we staged");

    // THE ASSERTION. Map size (130) is over the cap; connected (10) is far under
    // it. The gate must follow the connected count.
    const bool evicted = pm.EvictPeersIfNeeded();
    assert(!evicted &&
           "eviction fired with only 10 real connections against a cap of 125 - "
           "the gate is counting raw map size again (C-28 / BUG #105), so the "
           "node will evict a healthy peer every 30s while it still has free slots");

    std::cout << "  ✓ gate did NOT fire: 130 map entries, 10 connected" << std::endl;
}

// Control arm: the gate must still fire when the connections are REAL. Without
// this, the test above could pass simply by breaking eviction entirely.
static void TestGateStillFiresOnGenuineSaturation() {
    CPeerManager pm;

    // Exactly the cap, all genuinely connected. AddPeerWithId refuses beyond
    // this, which is itself the correct behaviour.
    const int kTotal = kMaxTotal;
    for (int i = 0; i < kTotal; i++) {
        auto peer = pm.AddPeerWithId(i);
        assert(peer && "AddPeerWithId returned null below the cap");
    }
    // Leave every entry connected this time.
    const size_t connected = pm.GetConnectionCount();
    std::cout << "  map entries=" << kTotal << "  connected=" << connected << std::endl;
    assert(connected >= static_cast<size_t>(kMaxTotal) &&
           "test setup wrong: expected a genuinely saturated peer set");

    const bool evicted = pm.EvictPeersIfNeeded();
    assert(evicted &&
           "eviction did NOT fire at the genuine connection cap - a "
           "gate that never fires - the fix has disabled eviction rather than corrected its count");

    std::cout << "  ✓ gate DID fire on genuine saturation" << std::endl;
}

// ---------------------------------------------------------------------------
// Residual-leak check — every peer-scoped map in CNetMessageProcessor
// must be released at disconnect, not just the eight `g_peer_*` maps
// CleanupPeerRateLimitState already covered.
//
// Before this fix: peer_inv_timestamps, peer_addr_timestamps, the six
// peer_dna_*_timestamps maps, and dna_pending_nonces_ (net.h ~161-183) had NO
// disconnect-time erase anywhere. peer_id is monotonic
// (CPeerManager::next_peer_id), so on a churning seed all nine maps grow
// without bound for the lifetime of the process.
//
// This drives 500 synthetic connect/disconnect cycles through the REAL
// disconnect chokepoint (CPeerManager::OnPeerDisconnected, reached here via
// the same "no live CNode" path CPeerManager::EvictPeersIfNeeded's orphan
// fallback uses: DispatchPeerDisconnected-equivalent + RemovePeer) and checks
// every map is back to its pre-test (empty) size afterward.
//
// P2P-12/P2P-13 EXTENSION (sibling leaks found during A-13's own enumeration,
// fixed on this branch): also drives a genuine COrphanManager through the same
// chokepoint (swapped into g_node_context.orphan_manager, mirroring the
// g_message_processor swap below) and feeds each synthetic peer one real
// orphan block first, so the by-peer map is non-trivially populated before the
// disconnect erases it — a check that never populates the thing it claims to
// test is vacuous. Also covers CNetMessageProcessor::last_mempool_response
// (P2P-13), which SeedPeerStateForTest now seeds as its 10th map.
static void TestPeerScopedMapsReleasedOnDisconnect() {
    CPeerManager pm;
    CNetMessageProcessor mp(pm);

    // OnPeerDisconnected reaches CNetMessageProcessor::CleanupPeerState via the
    // process-global g_message_processor (the same pointer dilithion-node.cpp /
    // dilv-node.cpp install at startup) — wire it for this test process.
    CNetMessageProcessor* prev = g_message_processor.load();
    g_message_processor.store(&mp);

    // P2P-12: CPeerManager::OnPeerDisconnected reaches the orphan manager via
    // the global g_node_context, not via `pm`/`mp` — swap in a fresh instance
    // for the duration of the test and restore the real one after, exactly
    // like the g_message_processor swap above.
    std::unique_ptr<COrphanManager> prev_orphan_mgr = std::move(g_node_context.orphan_manager);
    g_node_context.orphan_manager = std::make_unique<COrphanManager>();
    COrphanManager* orphan_mgr = g_node_context.orphan_manager.get();

    const auto baseline = mp.GetPeerStateMapSizesForTest();
    assert(baseline.inv_timestamps == 0 && baseline.addr_timestamps == 0 &&
           baseline.dna_ping_timestamps == 0 && baseline.dna_tsync_timestamps == 0 &&
           baseline.dna_bwtest_timestamps == 0 && baseline.dna_ident_timestamps == 0 &&
           baseline.dna_verify_timestamps == 0 && baseline.dna_attest_timestamps == 0 &&
           baseline.dna_pending_nonces == 0 &&
           baseline.mempool_response_timestamps == 0 &&
           "test setup wrong: a freshly constructed CNetMessageProcessor must start empty");
    assert(orphan_mgr->GetOrphanCount() == 0 &&
           "test setup wrong: a freshly constructed COrphanManager must start empty");

    const int kBasePeerId = 500000;  // well clear of any other test's peer-id range
    const int kNumPeers = 500;

    for (int i = 0; i < kNumPeers; i++) {
        const int peer_id = kBasePeerId + i;
        auto peer = pm.AddPeerWithId(peer_id);
        assert(peer && "AddPeerWithId returned null");

        // Populate one entry per map (mirrors what a real handshake + a few
        // INV/ADDR/DNA messages would leave behind), incl. last_mempool_response
        // (P2P-13, seeded as the 10th map since this fix).
        mp.SeedPeerStateForTest(peer_id);

        // P2P-12: feed this synthetic peer one real orphan block (nVersion=4
        // -> SHA3-256 GetHash(), no RandomX VM/dataset needed in a standalone
        // test binary), keyed uniquely per peer via nNonce so 500 orphans don't
        // collide on the same hash and silently no-op into one map entry.
        CBlock orphan_block;
        orphan_block.nVersion = 4;
        orphan_block.nNonce = static_cast<uint32_t>(peer_id);
        assert(orphan_mgr->AddOrphanBlock(peer_id, orphan_block) &&
               "AddOrphanBlock rejected a fresh synthetic orphan");
        // Non-vacuity check: the by-peer map must genuinely hold this peer's
        // orphan BEFORE disconnect, not just read as zero because nothing was
        // ever added.
        assert(orphan_mgr->GetOrphanCountForPeer(peer_id) == 1 &&
               "test setup wrong: orphan not populated for synthetic peer "
               "(P2P-12 assertion below would be vacuous)");

        // Real disconnect chokepoint. No live CNode exists in this synthetic
        // scenario, so mirror EvictPeersIfNeeded's own "no live CNode" fallback
        // (peers.cpp ~1124-1133): dispatch the disconnect, then RemovePeer.
        pm.OnPeerDisconnected(peer_id);
        pm.RemovePeer(peer_id);

        // Per-peer check, right after disconnect: this peer's orphan must be
        // gone immediately, not just "eventually" via some other peer's pass.
        assert(orphan_mgr->GetOrphanCountForPeer(peer_id) == 0 &&
               "COrphanManager::mapOrphanBlocksByPeer leaked this peer's orphan "
               "across disconnect (P2P-12)");
    }

    const auto after = mp.GetPeerStateMapSizesForTest();
    const size_t after_orphan_count = orphan_mgr->GetOrphanCount();
    std::cout << "  after 500 connect/disconnect cycles: inv=" << after.inv_timestamps
              << " addr=" << after.addr_timestamps
              << " dna_ping=" << after.dna_ping_timestamps
              << " dna_tsync=" << after.dna_tsync_timestamps
              << " dna_bwtest=" << after.dna_bwtest_timestamps
              << " dna_ident=" << after.dna_ident_timestamps
              << " dna_verify=" << after.dna_verify_timestamps
              << " dna_attest=" << after.dna_attest_timestamps
              << " dna_nonces=" << after.dna_pending_nonces
              << " mempool_resp=" << after.mempool_response_timestamps
              << " orphans_by_peer=" << after_orphan_count << std::endl;

    assert(after.inv_timestamps == baseline.inv_timestamps &&
           "peer_inv_timestamps leaked across disconnect");
    assert(after.addr_timestamps == baseline.addr_timestamps &&
           "peer_addr_timestamps leaked across disconnect");
    assert(after.dna_ping_timestamps == baseline.dna_ping_timestamps &&
           "peer_dna_ping_timestamps leaked across disconnect");
    assert(after.dna_tsync_timestamps == baseline.dna_tsync_timestamps &&
           "peer_dna_tsync_timestamps leaked across disconnect");
    assert(after.dna_bwtest_timestamps == baseline.dna_bwtest_timestamps &&
           "peer_dna_bwtest_timestamps leaked across disconnect");
    assert(after.dna_ident_timestamps == baseline.dna_ident_timestamps &&
           "peer_dna_ident_timestamps leaked across disconnect");
    assert(after.dna_verify_timestamps == baseline.dna_verify_timestamps &&
           "peer_dna_verify_timestamps leaked across disconnect");
    assert(after.dna_attest_timestamps == baseline.dna_attest_timestamps &&
           "peer_dna_attest_timestamps leaked across disconnect");
    assert(after.dna_pending_nonces == baseline.dna_pending_nonces &&
           "dna_pending_nonces_ leaked across disconnect");
    assert(after.mempool_response_timestamps == baseline.mempool_response_timestamps &&
           "last_mempool_response leaked across disconnect (P2P-13)");

    // P2P-12 aggregate check: total orphan count (hash-keyed primary storage)
    // must also be back to baseline. This is a genuinely independent signal
    // from the per-peer checks inside the loop above — EraseOrphansForPeer
    // erases the by-peer index AND the primary mapOrphanBlocks AND the
    // mapOrphanBlocksByPrev index (orphan_manager.cpp EraseOrphanInternal), so
    // if any of those three were to regress independently, this line and/or
    // the per-peer GetOrphanCountForPeer checks above would catch it.
    assert(after_orphan_count == 0 &&
           "COrphanManager total orphan count did not return to baseline — "
           "an orphan survived its peer's disconnect via a map "
           "EraseOrphansForPeer's caller doesn't reach (P2P-12)");

    // Sanity control: the `peers` map itself (the C-28 / BUG #105 subject, and
    // the thing RemovePeer directly erases) must also be back to zero — proves
    // the harness's disconnect sequence is the real one, not a no-op.
    const auto stats = pm.GetStats();
    assert(stats.total_peers == 0 &&
           "test setup wrong: CPeerManager::peers did not return to baseline "
           "(RemovePeer/OnPeerDisconnected sequence is not what production uses)");

    g_message_processor.store(prev);
    g_node_context.orphan_manager = std::move(prev_orphan_mgr);

    std::cout << "  \xE2\x9C\x93 all 9 peer-scoped maps + mempool-response map + "
                 "orphan-by-peer map returned to baseline after 500 disconnects"
              << std::endl;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "C-28 peer-eviction gate tests" << std::endl;
    std::cout << "========================================" << std::endl;
    try {
        std::cout << "Gate ignores disconnected map entries..." << std::endl;
        TestGateIgnoresDisconnectedMapEntries();
        std::cout << "Gate still fires on genuine saturation..." << std::endl;
        TestGateStillFiresOnGenuineSaturation();
        std::cout << "A-13: peer-scoped maps released on disconnect..." << std::endl;
        TestPeerScopedMapsReleasedOnDisconnect();
        std::cout << "\nAll C-28 peer-eviction gate tests PASSED" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Test failed: " << e.what() << std::endl;
        return 1;
    }
}
