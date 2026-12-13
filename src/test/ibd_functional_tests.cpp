// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Functional tests for Initial Block Download (IBD) scenarios
 *
 * Tests end-to-end IBD behavior:
 * - Headers sync coordination
 * - Block download queueing
 * - Peer disconnection handling
 * - Timeout and retry logic
 *
 * These are higher-level tests that exercise the full IBD pipeline
 * rather than individual components.
 */

// Part of main Boost test suite (no BOOST_TEST_MODULE here)
#include <boost/test/unit_test.hpp>

#include <node/ibd_coordinator.h>
#include <core/node_context.h>
#include <consensus/chain.h>
#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/headers_manager.h>
#include <net/orphan_manager.h>
#include <net/peers.h>
#include <net/net.h>
#include <net/socket.h>
#include <net/connman.h>
#include <net/protocol.h>
#include <node/block_validation_queue.h>
#include <primitives/block.h>
#include <core/chainparams.h>
#include <test/scoped_chain_params.h>
#include <test/slot_clock_violation_fixture.h>
#include <iostream>
#include <sstream>
#include <node/fork_manager.h>
#include <algorithm>
#include <map>

// Every case gets a value-initialised ChainParams (every scalar zero, what the
// cases used to `new` into Dilithion::g_chainParams) installed for its own scope,
// and the previous pointer back afterwards. The cases used to install it "if not
// already set" and never restore it, so this suite left params with
// halvingInterval == 0 in the global for every later suite in the process:
// consensus_validation_tests then divided by zero in CalculateBlockSubsidy and
// killed the unfiltered Windows run (register row
// FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-CHAINPARAMS). The first case
// installed it and every later case in this file read it, so a fixture on every
// case is what each case already saw in a whole-suite run.
struct IbdFunctionalParamsFixture {
    dilithion_test::ScopedChainParams chainParamsScope{Dilithion::ChainParams()};
};

// NETH-1 R2i: defined in fdset_guard_tests.cpp (owner of the friend access), global namespace.
CNode* NethAddNode(CConnman& c, int id);

// The suite runs under the clock violation fixture as well: a contract violation the clock counts must fail the
// case that provoked it (none of these cases declares one).
struct IbdFunctionalSuiteFixture : IbdFunctionalParamsFixture, SlotClockViolationFixture {};

BOOST_FIXTURE_TEST_SUITE(ibd_functional_tests, IbdFunctionalSuiteFixture)

BOOST_AUTO_TEST_CASE(test_ibd_coordinator_integration) {
    // Test that IBD coordinator integrates correctly with all components
    CChainState chainstate;
    NodeContext node_context;

    // Initialize NodeContext components
    node_context.chainstate = &chainstate;
    node_context.peer_manager = std::make_unique<CPeerManager>("");
    node_context.headers_manager = std::make_unique<CHeadersManager>();
    node_context.orphan_manager = std::make_unique<COrphanManager>();
    node_context.block_tracker = std::make_unique<CBlockTracker>();
    node_context.block_fetcher = std::make_unique<CBlockFetcher>(node_context.peer_manager.get());

    CIbdCoordinator coordinator(chainstate, node_context);

    // Verify initial state
    BOOST_CHECK_EQUAL(chainstate.GetHeight(), -1);  // No blocks yet
    // Note: HeadersManager now auto-adds genesis block, so best height is 0
    BOOST_CHECK_EQUAL(node_context.headers_manager->GetBestHeight(), 0);  // Genesis added by constructor
    BOOST_CHECK_EQUAL(node_context.block_fetcher->GetInFlightCount(), 0);  // No blocks in flight
    BOOST_CHECK_EQUAL(node_context.peer_manager->GetConnectionCount(), 0);  // No peers

    // Tick should do nothing when synced
    coordinator.Tick();

    BOOST_CHECK_EQUAL(node_context.block_fetcher->GetInFlightCount(), 0);  // Still no blocks
}

BOOST_AUTO_TEST_CASE(test_block_fetcher_request_tracking) {
    // Test that block fetcher correctly tracks block requests by height
    CPeerManager peer_manager("");
    CBlockFetcher fetcher(&peer_manager);

    // Set up g_node_context.block_tracker (required by RequestBlockFromPeer)
    auto block_tracker = std::make_unique<CBlockTracker>();
    auto old_tracker = std::move(g_node_context.block_tracker);
    g_node_context.block_tracker = std::move(block_tracker);

    // Initially no blocks in flight
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 0);

    // Create test hashes
    uint256 hash1, hash2, hash3;
    hash1.data[0] = 1;
    hash2.data[0] = 2;
    hash3.data[0] = 3;

    // Request blocks from a mock peer (peer_id = 1)
    NodeId peer_id = 1;
    BOOST_CHECK(fetcher.RequestBlockFromPeer(peer_id, 100, hash1));
    BOOST_CHECK(fetcher.RequestBlockFromPeer(peer_id, 101, hash2));
    BOOST_CHECK(fetcher.RequestBlockFromPeer(peer_id, 102, hash3));

    // Verify blocks are in flight
    BOOST_CHECK(fetcher.IsHeightInFlight(100));
    BOOST_CHECK(fetcher.IsHeightInFlight(101));
    BOOST_CHECK(fetcher.IsHeightInFlight(102));
    BOOST_CHECK(!fetcher.IsHeightInFlight(103));  // Not requested

    // Verify total count
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 3);

    // Verify per-peer count
    BOOST_CHECK_EQUAL(fetcher.GetPeerBlocksInFlight(peer_id), 3);
    BOOST_CHECK_EQUAL(fetcher.GetPeerBlocksInFlight(999), 0);  // Unknown peer

    // Restore previous tracker
    g_node_context.block_tracker = std::move(old_tracker);
}

BOOST_AUTO_TEST_CASE(test_block_fetcher_deduplication) {
    // Test that block fetcher doesn't track duplicate heights
    CPeerManager peer_manager("");
    CBlockFetcher fetcher(&peer_manager);

    // Set up g_node_context.block_tracker (required by RequestBlockFromPeer)
    auto block_tracker = std::make_unique<CBlockTracker>();
    auto old_tracker = std::move(g_node_context.block_tracker);
    g_node_context.block_tracker = std::move(block_tracker);

    uint256 hash;
    hash.data[0] = 42;

    NodeId peer_id = 1;

    // Request same height twice
    BOOST_CHECK(fetcher.RequestBlockFromPeer(peer_id, 100, hash));
    BOOST_CHECK(!fetcher.RequestBlockFromPeer(peer_id, 100, hash));  // Already tracked

    // Should only be tracked once
    BOOST_CHECK(fetcher.IsHeightInFlight(100));
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 1);

    // Restore previous tracker
    g_node_context.block_tracker = std::move(old_tracker);
}

BOOST_AUTO_TEST_CASE(test_block_fetcher_receive) {
    // Test marking blocks as received
    CPeerManager peer_manager("");
    CBlockFetcher fetcher(&peer_manager);

    // Set up g_node_context.block_tracker (required by RequestBlockFromPeer/OnBlockReceived)
    auto block_tracker = std::make_unique<CBlockTracker>();
    auto old_tracker = std::move(g_node_context.block_tracker);
    g_node_context.block_tracker = std::move(block_tracker);

    uint256 hash1, hash2;
    hash1.data[0] = 1;
    hash2.data[0] = 2;

    NodeId peer_id = 1;

    // Request blocks
    fetcher.RequestBlockFromPeer(peer_id, 100, hash1);
    fetcher.RequestBlockFromPeer(peer_id, 101, hash2);
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 2);

    // Receive first block
    BOOST_CHECK(fetcher.OnBlockReceived(peer_id, 100, hash1));
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 1);
    BOOST_CHECK(!fetcher.IsHeightInFlight(100));
    BOOST_CHECK(fetcher.IsHeightInFlight(101));

    // Receive second block
    BOOST_CHECK(fetcher.OnBlockReceived(peer_id, 101, hash2));
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 0);

    // Restore previous tracker
    g_node_context.block_tracker = std::move(old_tracker);
}

BOOST_AUTO_TEST_CASE(test_addblock_rejects_completed_height_dedup_livelock) {
    // Regression for the DilV IBD dedup-livelock (mission dilv-dedup-livelock-fix, F-001).
    //
    // ROOT CAUSE: CBlockTracker::AddBlock (block_tracker.h:70) deduplicates ONLY against
    // m_heights (in-flight), never m_completed_heights -- while IsTracked checks BOTH.
    // During async IBD a received-but-unconnected block is an orphan whose height is
    // MarkCompleted'd (block_processing.cpp:1257). So:
    //   - GetNextBlocksToRequest (selection) skips it via IsTracked  -> the per-block
    //     request site ibd_coordinator.cpp:1674 never fires (so A2/A1 selection-layer
    //     fixes are INERT), BUT
    //   - the stall-recovery DIRECT path (ibd_coordinator.cpp:2135/2057/1657) calls
    //     RequestBlockFromPeer -> AddBlock directly, which checks only m_heights and
    //     RE-REQUESTS the completed height every ~1s -> duplicate-GETDATA storm ->
    //     the seed force-disconnects after 3 monotonic strikes -> IBD stalls.
    //
    // This test reproduces the exact tracker state and asserts the direct re-request is
    // REFUSED. It FAILS today (AddBlock returns true) and PASSES after the one-line
    // m_completed_heights guard in AddBlock.
    CPeerManager peer_manager("");
    CBlockFetcher fetcher(&peer_manager);

    auto block_tracker = std::make_unique<CBlockTracker>();
    auto old_tracker = std::move(g_node_context.block_tracker);
    g_node_context.block_tracker = std::move(block_tracker);

    const int H = 100;
    uint256 hash; hash.data[0] = 0xAB;
    const NodeId peer_id = 1;

    // 1. Request + receive the block (mirrors the async receive path: OnBlockReceived
    //    erases the in-flight tracker entry, so H leaves m_heights).
    BOOST_CHECK(fetcher.RequestBlockFromPeer(peer_id, H, hash));
    BOOST_CHECK(fetcher.OnBlockReceived(peer_id, H, hash));
    BOOST_CHECK(!fetcher.IsHeightInFlight(H));  // no longer in-flight

    // 2. Mark the orphan height completed (the orphan receive path does exactly this
    //    via MarkCompleted(parent_height + 1) in block_processing.cpp:1257).
    g_node_context.block_tracker->MarkCompleted(hash, H);

    // 3. D5 route C: a completed block is a fact BY HASH (AlreadyHave), not a tracked height. IsTracked(H)
    //    is true only while a LIVE fetch entry holds H, so the selection layer no longer suppresses the
    //    height; the suppression is at admission (step 4), which is the path the stall recovery takes.
    //    (Old assertions: IsTracked(H) was true and GetNextBlocksToRequest skipped H; both were by height.)
    BOOST_CHECK(g_node_context.block_tracker->AlreadyHave(hash));
    BOOST_CHECK(!g_node_context.block_tracker->IsTracked(H));

    // 4. The DIRECT stall-recovery re-request must be REFUSED for a completed
    //    block: admission must consult the completed memo (by hash), not only the in-flight set.
    BOOST_CHECK(!fetcher.RequestBlockFromPeer(peer_id, H, hash));
    // And the refused request must not have re-entered the IN-FLIGHT set as a side effect.
    // NOTE: use GetInFlightCount() (delegates to GetTotalInFlight() = m_heights only), NOT
    // IsHeightInFlight() -- the latter delegates to IsTracked(), which is true for
    // m_completed_heights entries too, so it is the wrong API for an "in-flight only" check.
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 0);

    g_node_context.block_tracker = std::move(old_tracker);
}

BOOST_AUTO_TEST_CASE(test_clear_above_height_reenables_completed_refetch_after_reorg) {
    // Reorg-safety regression for Part A (mission dilv-dedup-livelock-fix, L-e / F-004 LOW-4).
    //
    // Part A's AddBlock rejects any height in m_completed_heights so the direct
    // stall-recovery path can't re-request a height already in the DB
    // (test_addblock_rejects_completed_height_dedup_livelock proves the reject).
    // The LOAD-BEARING-BUT-UNTESTED other half of that invariant is reorg safety:
    // after a reorg, ClearAboveHeight(fork_point) MUST clear m_completed_heights
    // above the fork point so the orphaned-then-completed height becomes
    // re-requestable again. If ClearAboveHeight did NOT clear m_completed_heights,
    // a height completed on the losing fork would be permanently un-fetchable on
    // the winning fork = a stall. This test exercises that clear-and-re-enable path
    // end to end through the public CBlockFetcher API.
    CPeerManager peer_manager("");
    CBlockFetcher fetcher(&peer_manager);

    auto block_tracker = std::make_unique<CBlockTracker>();
    auto old_tracker = std::move(g_node_context.block_tracker);
    g_node_context.block_tracker = std::move(block_tracker);

    const int H = 150;
    uint256 hash; hash.data[0] = 0xCD;
    const NodeId peer_id = 1;

    // 1. Mark block (hash, H) completed (orphan-with-data path). D5 route C: the memo is BY HASH.
    g_node_context.block_tracker->MarkCompleted(hash, H);
    BOOST_CHECK(g_node_context.block_tracker->AlreadyHave(hash));   // old: IsTracked(H) (by height)

    // 2. AddBlock for that block is REFUSED while it is completed (AlreadyHave guard).
    BOOST_CHECK(!fetcher.RequestBlockFromPeer(peer_id, H, hash));
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 0);

    // 3. A reorg clears everything above the fork point H-1. E17: ClearAboveHeight LEAVES the completed
    //    memo (the block is still in the DB; only a fetch slot is a reorg's business). Old assertion:
    //    the completed flag was dropped (!IsTracked(H)). New: the memo survives the reorg.
    fetcher.ClearAboveHeight(H - 1);
    BOOST_CHECK(g_node_context.block_tracker->AlreadyHave(hash));
    BOOST_CHECK(!fetcher.RequestBlockFromPeer(peer_id, H, hash));   // the same block is still not re-requested

    // 4. THE RE-ENABLE, by hash: the winning fork's block at H has a DIFFERENT hash, so it is not AlreadyHave
    //    and is fetchable at once. Old: the same hash became re-requestable because the height flag was cleared.
    uint256 winner; winner.data[0] = 0xCE;
    BOOST_CHECK(!g_node_context.block_tracker->AlreadyHave(winner));
    BOOST_CHECK(fetcher.RequestBlockFromPeer(peer_id, H, winner));
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 1);
    BOOST_CHECK(fetcher.IsHeightInFlight(H));

    g_node_context.block_tracker = std::move(old_tracker);
}

BOOST_AUTO_TEST_CASE(test_completed_height_ages_out_on_divergent_hash_no_reorg) {
    // M-2 LIVENESS regression (F-013 §M-2, mission m2-liveness).
    //
    // THE BUG: the dedup fix's AddBlock rejects any height in m_completed_heights. That
    // set is cleared ONLY by Clear() (reset) and ClearAboveHeight() (reorg). On the
    // narrow divergent-hash-at-same-height-WITHOUT-reorg path, a completed height gets
    // stuck:
    //   - DB re-process (ibd_coordinator.cpp:2090) keys on the IBD-EXPECTED hash and
    //     MISSES because the stored block's hash diverges from it (a fork at that height);
    //   - GetTrackingAge(next) returns -1 (it consults m_heights only, NOT
    //     m_completed_heights, block_tracker.h:345-351), so the stall-recovery branch
    //     takes the FORCE-REQUEST path (ibd_coordinator.cpp:2132-2140);
    //   - that path calls RequestBlockFromPeer -> AddBlock, which returns FALSE
    //     (completed-height reject) -> no GETDATA pushed -> SILENT STALL.
    //   No reorg => ClearAboveHeight never fires => the entry is stuck FOREVER. The old
    //   ~1s re-request escape valve was removed and nothing replaced it for this path.
    //
    // THE FIX (option (a) — coarse age-out): MarkCompleted timestamps each entry, and the
    // existing RetryTimeoutsAndStalls cadence calls RetryStaleCompleted() to drop entries
    // older than the TTL. Once aged out, the next force-request's AddBlock SUCCEEDS and a
    // GETDATA flows -> liveness restored. Option (b) was rejected: making GetTrackingAge
    // consult m_completed_heights would change which branch is taken but the re-request at
    // :2135 would STILL hit AddBlock's completed-height reject -> still no GETDATA, unless
    // a force-clear is ALSO added -- which is exactly this age-out, just triggered
    // elsewhere. (a) is self-contained in CBlockTracker + one call site and reorg-safe.
    //
    // RED on HEAD / GREEN after fix: the divergent-completed height is REFUSED by
    // RequestBlockFromPeer (the stuck condition) and STAYS refused forever on HEAD --
    // there is no API that clears it without a reorg. After the fix, RetryStaleCompleted()
    // ages it out and the height becomes re-requestable. (This test references the new
    // RetryStaleCompleted backstop, which does not exist on HEAD; see the mission report
    // for the HEAD-compatible probe used to demonstrate the red state.)
    CPeerManager peer_manager("");
    CBlockFetcher fetcher(&peer_manager);

    auto block_tracker = std::make_unique<CBlockTracker>();
    auto old_tracker = std::move(g_node_context.block_tracker);
    g_node_context.block_tracker = std::move(block_tracker);

    const int H = 200;
    // IBD-expected (header-canonical) hash for height H.
    uint256 expected_hash; expected_hash.data[0] = 0xEE;
    // The block actually stored/completed at height H is a DIVERGENT fork block: its hash
    // differs from expected_hash. This is the M-2 precondition (fork at same height, no reorg).
    uint256 divergent_hash; divergent_hash.data[0] = 0xDD;
    const NodeId peer_id = 1;

    // 1. The divergent block at H is MarkCompleted (orphan-with-data path); NO reorg occurs.
    //    D5 route C: the memo is BY HASH, so only the divergent hash is a known fact.
    g_node_context.block_tracker->FreezeClockForTest();
    g_node_context.block_tracker->MarkCompleted(divergent_hash, H);
    BOOST_CHECK(g_node_context.block_tracker->AlreadyHave(divergent_hash));
    BOOST_CHECK(!g_node_context.block_tracker->AlreadyHave(expected_hash));
    BOOST_CHECK(!g_node_context.block_tracker->IsTracked(H));   // old: true (the memo was by height)

    // 2. THE STUCK STATE IS GONE BY CONSTRUCTION: the stall-recovery force-request for the IBD-expected hash
    //    is ADMITTED (old: REFUSED forever without a reorg). A GETDATA flows with no age-out needed.
    BOOST_CHECK(fetcher.RequestBlockFromPeer(peer_id, H, expected_hash));
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 1);
    fetcher.ClearAboveHeight(H - 1);   // withdraw it again; the memo is left (E17)
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 0);

    // 3. The age-out backstop is still time-gated: a fresh entry is NOT stale, so the divergent block itself
    //    stays refused (old: RetryStaleCompleted(3600) == 0; now the TTL is the memo's own 120 s).
    BOOST_CHECK_EQUAL(g_node_context.block_tracker->RetryStaleCompleted(), 0);
    BOOST_CHECK(g_node_context.block_tracker->AlreadyHave(divergent_hash));
    BOOST_CHECK(!fetcher.RequestBlockFromPeer(peer_id, H, divergent_hash));

    // 4. Past the TTL the entry ages out (old: RetryStaleCompleted(0) forced it): the divergent block becomes
    //    re-requestable. Clock advanced by TTL + 1 s on the frozen test clock.
    BOOST_REQUIRE(g_node_context.block_tracker->AdvanceClockForTest(std::chrono::seconds(121)));
    BOOST_CHECK_EQUAL(g_node_context.block_tracker->RetryStaleCompleted(), 1);
    BOOST_CHECK(!g_node_context.block_tracker->AlreadyHave(divergent_hash));
    BOOST_CHECK(fetcher.RequestBlockFromPeer(peer_id, H, divergent_hash));
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 1);
    BOOST_CHECK(fetcher.IsHeightInFlight(H));

    // 5. REORG-SAFETY is unaffected: ClearAboveHeight still clears the in-flight height above a fork point.
    fetcher.ClearAboveHeight(H - 1);
    BOOST_CHECK(!fetcher.IsHeightInFlight(H));
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 0);

    g_node_context.block_tracker = std::move(old_tracker);
}

BOOST_AUTO_TEST_CASE(test_headers_manager_basic) {
    // Test basic headers manager functionality
    CHeadersManager manager;

    // HeadersManager now auto-adds genesis in constructor, so best height is 0
    BOOST_CHECK_EQUAL(manager.GetBestHeight(), 0);

    // Create a test header
    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1000000000;
    header.nBits = 0x1d00ffff;
    header.nNonce = 0;

    // Process header (should work even without parent for genesis)
    std::vector<CBlockHeader> headers;
    headers.push_back(header);

    // Note: Full processing requires proper parent linkage
    // This test verifies the manager can be instantiated and queried
    BOOST_CHECK_EQUAL(manager.GetBestHeight(), 0);  // Still 0 until more headers processed
}

BOOST_AUTO_TEST_CASE(test_peer_manager_misbehavior) {
    // Test that peer manager tracks misbehavior correctly
    CPeerManager peer_manager("");

    // Add a peer
    NetProtocol::CAddress addr;
    addr.SetIPv4(0x7F000001);  // 127.0.0.1
    addr.port = 8444;
    auto peer = peer_manager.AddPeer(addr);

    BOOST_CHECK(peer != nullptr);
    if (peer) {
        int peer_id = peer->id;

        // Initially no misbehavior (Phase 2 port: query via manager accessor)
        BOOST_CHECK_EQUAL(peer_manager.GetMisbehaviorScore(peer_id), 0);

        // Apply misbehavior penalty
        peer_manager.Misbehaving(peer_id, 10);

        // Verify score increased
        auto peer_after = peer_manager.GetPeer(peer_id);
        BOOST_CHECK(peer_after != nullptr);
        if (peer_after) {
            BOOST_CHECK_GE(peer_manager.GetMisbehaviorScore(peer_id), 10);
        }
    }
}

BOOST_AUTO_TEST_CASE(test_ban_threshold_logic) {
    // Test that peers are marked when exceeding threshold
    CPeerManager peer_manager("");

    // Add a peer
    NetProtocol::CAddress addr;
    addr.SetIPv4(0x7F000001);
    addr.port = 8444;
    auto peer = peer_manager.AddPeer(addr);

    if (peer) {
        int peer_id = peer->id;
        int ban_threshold = CPeerManager::BAN_THRESHOLD;  // 100

        // Accumulate misbehavior up to threshold
        for (int i = 0; i < ban_threshold; i += 10) {
            peer_manager.Misbehaving(peer_id, 10);
        }

        // Verify peer score reached threshold
        auto peer_final = peer_manager.GetPeer(peer_id);
        BOOST_CHECK(peer_final != nullptr);
        if (peer_final) {
            BOOST_CHECK_GE(peer_manager.GetMisbehaviorScore(peer_id), ban_threshold);
        }
    }
}

BOOST_AUTO_TEST_CASE(test_get_next_blocks_to_request) {
    // Test the GetNextBlocksToRequest function
    CPeerManager peer_manager("");
    CBlockFetcher fetcher(&peer_manager);

    // Set up g_node_context.block_tracker (required by GetNextBlocksToRequest)
    auto block_tracker = std::make_unique<CBlockTracker>();
    auto old_tracker = std::move(g_node_context.block_tracker);
    g_node_context.block_tracker = std::move(block_tracker);

    // With chain at height 10 and headers at height 20, should request blocks 11-20
    auto blocks = fetcher.GetNextBlocksToRequest(5, 10, 20);
    BOOST_CHECK_EQUAL(blocks.size(), 5);

    // First block should be 11 (chain_height + 1)
    if (!blocks.empty()) {
        BOOST_CHECK_EQUAL(blocks[0], 11);
    }

    // Restore previous tracker
    g_node_context.block_tracker = std::move(old_tracker);
}

BOOST_AUTO_TEST_CASE(test_clear_above_height) {
    // Test fork recovery by clearing blocks above a fork point
    CPeerManager peer_manager("");
    CBlockFetcher fetcher(&peer_manager);

    // Set up g_node_context.block_tracker (required by RequestBlockFromPeer/ClearAboveHeight)
    auto block_tracker = std::make_unique<CBlockTracker>();
    auto old_tracker = std::move(g_node_context.block_tracker);
    g_node_context.block_tracker = std::move(block_tracker);

    uint256 hash;
    hash.data[0] = 1;
    NodeId peer_id = 1;

    // Request blocks at heights 100-105
    for (int h = 100; h <= 105; h++) {
        hash.data[0] = static_cast<uint8_t>(h);
        fetcher.RequestBlockFromPeer(peer_id, h, hash);
    }
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 6);

    // Clear blocks above height 102 (fork recovery)
    int cleared = fetcher.ClearAboveHeight(102);
    BOOST_CHECK_EQUAL(cleared, 3);  // Heights 103, 104, 105

    // Only heights 100-102 should remain
    BOOST_CHECK_EQUAL(fetcher.GetInFlightCount(), 3);
    BOOST_CHECK(fetcher.IsHeightInFlight(100));
    BOOST_CHECK(fetcher.IsHeightInFlight(101));
    BOOST_CHECK(fetcher.IsHeightInFlight(102));
    BOOST_CHECK(!fetcher.IsHeightInFlight(103));

    // Restore previous tracker
    g_node_context.block_tracker = std::move(old_tracker);
}

// ============================================================================
// Part B seed-side rate-limited re-send test
// (dilv-dedup-livelock-fix mission, LOW-1 deterministic proof)
//
// Seam: CNetMessageProcessor::ProcessMessage() (public) dispatches to the
// private ProcessGetDataMessage which contains all the Part B logic.
//
// We drive the seam with serialized "getdata" CNetMessages. Pre-seeding the
// served-block state is automatic: the code records every block hash served
// via on_getdata in g_peer_served_blocks at the end of ProcessGetDataMessage.
//
// Time mocking: GetTime() is a thin inline over time(nullptr) with no mock
// hook. Assertions that require wall-clock gaps (cooldown) use distinct hashes
// so each gets its own per-(peer,hash) cooldown entry. Assertions that do NOT
// require time mocking (budget breach, cleanup observable) work deterministically.
//
// Disconnect observable: CleanupPeerRateLimitState() erases g_peer_served_blocks
// for the disconnected peer. We observe this by sending a post-disconnect GETDATA
// with one of the previously-served hashes and checking on_getdata fires (meaning
// the hash is no longer in the served set = cleanup occurred).
// ============================================================================
BOOST_AUTO_TEST_CASE(test_partb_seed_rate_limited_resend) {

    // -----------------------------------------------------------------------
    // Scaffold: a CPeerManager + CNetMessageProcessor with a minimal connman
    // so DisconnectNode() doesn't crash when called with an unknown peer ID.
    // CConnman::DisconnectNode iterates m_nodes and silently returns if the
    // peer ID is not found — safe to call on a default-constructed connman.
    // -----------------------------------------------------------------------
    CPeerManager peer_manager("");
    CNetMessageProcessor proc(peer_manager);

    // Wire g_node_context.connman so the disconnect path in ProcessGetDataMessage
    // doesn't dereference a null pointer.
    auto connman = std::make_unique<CConnman>();
    g_node_context.connman = std::move(connman);

    // Counters / observables updated by the on_getdata callback.
    std::atomic<int> getdata_call_count{0};
    std::vector<uint256> served_hashes;
    std::mutex served_mu;

    proc.SetGetDataHandler([&](int /*peer_id*/, const std::vector<NetProtocol::CInv>& items) {
        getdata_call_count.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(served_mu);
        for (const auto& inv : items) {
            if (inv.type == NetProtocol::MSG_BLOCK_INV)
                served_hashes.push_back(inv.hash);
        }
    });

    // Helper: build a serialized "getdata" CNetMessage for a list of CInv.
    // Mirrors CNetMessageProcessor::SerializeInvMessage + CreateGetDataMessage.
    auto make_getdata = [](const std::vector<NetProtocol::CInv>& invs) {
        CDataStream s;
        s.WriteCompactSize(invs.size());
        for (const auto& inv : invs) {
            s.WriteUint32(inv.type);
            s.WriteUint256(inv.hash);
        }
        return CNetMessage("getdata", s.GetData());
    };

    // Helper: build a single-hash CInv (MSG_BLOCK_INV).
    auto block_inv = [](uint8_t seed) {
        NetProtocol::CInv inv;
        inv.type = NetProtocol::MSG_BLOCK_INV;
        inv.hash.data[0] = seed;
        return inv;
    };

    // Pre-register test peer IDs with the peer manager so Misbehaving() is not
    // a no-op (CPeerManager::Misbehaving returns early when GetPeer(id) returns
    // null).  AddPeerWithId creates a minimal CPeer entry without requiring a
    // live socket or address.
    const int peer_a = 10, peer_b_id = 10, peer_c = 20, peer_d = 30, peer_e = 40;
    peer_manager.AddPeerWithId(peer_a);
    peer_manager.AddPeerWithId(peer_c);
    peer_manager.AddPeerWithId(peer_d);
    peer_manager.AddPeerWithId(peer_e);
    // NETH-1 R2i: a served-state record now undoes itself when the connection manager no longer
    // lists the peer as live (the peer was reaped mid-request). These peers stand for live
    // connections, so each gets a socketless node, as a production peer would have.
    std::map<int, CNode*> nodes;
    for (int id : {peer_a, peer_c, peer_d, peer_e}) nodes[id] = NethAddNode(*g_node_context.connman, id);

    // NETH-2: with a connection manager present, a getdata is queued on the peer and served from its
    // backlog at most ONE block per pass (Core's ProcessGetData); the rest waits for the message
    // handler's next pass (ProcessPendingGetData). The served record the re-send budget keys on is
    // written per block as it is served, so a case that needs N hashes recorded as served must run
    // the passes the production handler would run. This also pins that precondition: all N handler
    // calls happened and all N hashes are recorded. Without it a change to the serving order turns the
    // budget cases vacuous (a repeat of a hash the server never recorded is not a re-send), which is
    // how (c) passed without testing anything and (d) and (e) failed.
    auto serve_all = [&](int peer, const std::vector<NetProtocol::CInv>& invs) {
        const int calls_before = getdata_call_count.load();
        BOOST_CHECK(proc.ProcessMessage(peer, make_getdata(invs)));
        CNode* node = nodes.at(peer);
        for (size_t pass = 0; pass < invs.size() && node->HasPendingGetData(); ++pass) {
            proc.ProcessPendingGetData(peer);
        }
        BOOST_REQUIRE(!node->HasPendingGetData());
        BOOST_REQUIRE_EQUAL(getdata_call_count.load() - calls_before, static_cast<int>(invs.size()));
        for (const auto& inv : invs) BOOST_REQUIRE(proc.IsBlockServedToPeer(peer, inv.hash));
    };

    // -----------------------------------------------------------------------
    // (a) Re-send happens: a first GETDATA for an already-served block triggers
    //     a re-send (via on_getdata), not a permanent skip.
    //
    // Peer 10 serves hash A (first time, no duplicate). Then re-requests hash A
    // (now a duplicate). Under Part B, on_getdata should fire again (re-send
    // approved, within budget, cooldown just started this instant).
    //
    // NOTE: cooldown is RESEND_COOLDOWN_SECONDS=2. The cooldown timer is only
    // SET after a re-send is approved. Therefore the first re-request of a hash
    // is ALWAYS approved (no prior cooldown entry for that hash). The second
    // re-request of the SAME hash within 2s is what cooldown blocks (in (b)).
    // -----------------------------------------------------------------------
    {
        uint256 hash_a; hash_a.data[0] = 0x01;

        // First serve: non-duplicate, recorded in served set.
        getdata_call_count = 0;
        BOOST_CHECK(proc.ProcessMessage(peer_a, make_getdata({block_inv(0x01)})));
        BOOST_CHECK_EQUAL(getdata_call_count.load(), 1);  // served first time

        // Second send (duplicate): first re-request of this hash → no prior cooldown
        // entry → approved for re-send.
        int before = getdata_call_count.load();
        BOOST_CHECK(proc.ProcessMessage(peer_a, make_getdata({block_inv(0x01)})));
        // on_getdata must have fired again: re-send approved, not permanently skipped.
        BOOST_CHECK_GT(getdata_call_count.load(), before);  // (a) PASS
    }

    // -----------------------------------------------------------------------
    // (b) Cooldown: a re-request for a hash whose re-send was approved earlier in
    //     THIS test, within RESEND_COOLDOWN_SECONDS (2s), does NOT trigger another
    //     re-send and is NOT penalized (cooldown skip is silent).
    //
    //     L-d (wall-clock robustness): rather than rely on the (a)->(b) gap being
    //     < 2s (whole-second GetTime() with no mock hook — a stalled CI box could
    //     in principle straddle a 2s boundary), we make the cooldown set-and-test
    //     a single tight pair on a FRESH hash inside this block: approve a re-send
    //     for hash 0x02 (sets its cooldown at GetTime()=T), then IMMEDIATELY
    //     re-request 0x02 again. The two ProcessMessage calls are adjacent
    //     statements (microseconds apart), so the second is guaranteed to fall in
    //     [T, T+1] << 2s regardless of scheduling jitter. This removes the
    //     dependency on when (a) ran. peer_b_id = 10 (same peer as (a)).
    // -----------------------------------------------------------------------
    {
        // Serve a fresh hash 0x02 first (non-duplicate), so the next request is its
        // FIRST re-request → re-send approved → cooldown timer set at GetTime()=T.
        BOOST_CHECK(proc.ProcessMessage(peer_b_id, make_getdata({block_inv(0x02)})));   // serve
        int after_serve = getdata_call_count.load();
        BOOST_CHECK(proc.ProcessMessage(peer_b_id, make_getdata({block_inv(0x02)})));   // 1st re-request: approved
        BOOST_CHECK_GT(getdata_call_count.load(), after_serve);  // re-send happened, cooldown now set at T

        int before = getdata_call_count.load();
        int score_before = peer_manager.GetMisbehaviorScore(peer_b_id);

        // 2nd re-request of 0x02, adjacent statement → within [T, T+1] << 2s cooldown.
        BOOST_CHECK(proc.ProcessMessage(peer_b_id, make_getdata({block_inv(0x02)})));

        // on_getdata must NOT have fired: the single-item batch is purely cooldown-blocked.
        BOOST_CHECK_EQUAL(getdata_call_count.load(), before);  // (b) re-send count unchanged

        // Misbehaving must not have been called (cooldown skip is not a budget breach).
        BOOST_CHECK_EQUAL(peer_manager.GetMisbehaviorScore(peer_b_id), score_before);  // (b) no penalty
    }

    // -----------------------------------------------------------------------
    // (c) Within-budget = FREE: an honest peer doing within-budget re-requests
    //     (distinct hashes, each re-requested once) gets ZERO Misbehaving calls
    //     and is NOT disconnected.
    //
    //     Budget = RESEND_BUDGET_BLOCK_EQUIV (8) worst-case-block re-sends * 4 MiB
    //     = 32 MiB per 60s window.
    //     We issue 7 distinct-hash re-requests (under the 8 worst-case-block budget)
    //     using a fresh peer ID (peer 20) so the budget starts full.
    //     Each hash is re-requested only once (no cooldown issue — each has
    //     its own cooldown timer, and the timer is only set on re-send approval).
    //
    //     Assertion: misbehavior score stays 0 for the whole batch.
    // -----------------------------------------------------------------------
    {
        const int peer_c = 20;
        const int WITHIN_BUDGET_REQS = 7;  // 7 < 8 = budget capacity (block-equiv)

        // First: serve 15 distinct hashes to populate served set.
        {
            std::vector<NetProtocol::CInv> first_batch;
            for (int i = 0; i < WITHIN_BUDGET_REQS; ++i) {
                first_batch.push_back(block_inv(static_cast<uint8_t>(0x10 + i)));
            }
            serve_all(peer_c, first_batch);
        }

        int score_before = peer_manager.GetMisbehaviorScore(peer_c);
        BOOST_CHECK_EQUAL(score_before, 0);  // sanity: no prior misbehavior

        // Re-request all 15 in a single batch (distinct hashes, each re-send
        // is the FIRST re-send for its hash so no cooldown applies).
        {
            std::vector<NetProtocol::CInv> dup_batch;
            for (int i = 0; i < WITHIN_BUDGET_REQS; ++i) {
                dup_batch.push_back(block_inv(static_cast<uint8_t>(0x10 + i)));
            }
            const int calls_before = getdata_call_count.load();
            BOOST_CHECK(proc.ProcessMessage(peer_c, make_getdata(dup_batch)));
            // All 7 were approved for re-send (none skipped): each was either served in this pass or
            // is waiting on the peer's backlog.
            BOOST_CHECK_EQUAL(static_cast<size_t>(getdata_call_count.load() - calls_before) + nodes.at(peer_c)->PendingGetDataCount(),
                              static_cast<size_t>(WITHIN_BUDGET_REQS));
        }

        // Misbehaving must be ZERO: within-budget re-requests are served free.
        BOOST_CHECK_EQUAL(peer_manager.GetMisbehaviorScore(peer_c), 0);  // (c) PASS: no false positive
    }

    // -----------------------------------------------------------------------
    // (d) Budget breach penalizes: a peer that exhausts the byte budget by
    //     rotating distinct already-served hashes triggers a Misbehaving
    //     penalty on the batch that exceeds the budget.
    //
    //     Budget capacity = RESEND_BUDGET_BLOCK_EQUIV = 8 worst-case-block re-sends/window.
    //     RESEND_COST_BYTES = MAX_BLOCK_SIZE = 4 MiB per re-send.
    //     RESEND_BYTE_BUDGET_PER_WINDOW = 8 * 4 MiB = 32 MiB.
    //
    //     Strategy: serve 20 distinct hashes to peer 30 (so they're in served
    //     set). Then re-request all 20 in a single batch. The first 8 are
    //     approved (draining the budget), the 9th triggers budget_breached =
    //     true → Misbehaving is called with a non-zero penalty.
    //
    //     We use a fresh peer (peer 30) so budget starts full.
    // -----------------------------------------------------------------------
    {
        const int peer_d = 30;
        const int OVER_BUDGET_HASHES = 20;  // 20 > 8 (budget capacity, block-equiv)

        // First: serve 20 distinct hashes.
        {
            std::vector<NetProtocol::CInv> first_batch;
            for (int i = 0; i < OVER_BUDGET_HASHES; ++i) {
                first_batch.push_back(block_inv(static_cast<uint8_t>(0x30 + i)));
            }
            serve_all(peer_d, first_batch);
        }

        int score_before = peer_manager.GetMisbehaviorScore(peer_d);
        BOOST_CHECK_EQUAL(score_before, 0);  // no prior misbehavior

        // Re-request all 20 (first 16 approved, 17th breaches budget).
        {
            std::vector<NetProtocol::CInv> dup_batch;
            for (int i = 0; i < OVER_BUDGET_HASHES; ++i) {
                dup_batch.push_back(block_inv(static_cast<uint8_t>(0x30 + i)));
            }
            BOOST_CHECK(proc.ProcessMessage(peer_d, make_getdata(dup_batch)));
        }

        // Misbehaving must have been called with a non-zero penalty.
        BOOST_CHECK_GT(peer_manager.GetMisbehaviorScore(peer_d), score_before);  // (d) PASS
    }

    // -----------------------------------------------------------------------
    // (e) Backstop disconnects on sustained abuse: 3 budget-breach batches
    //     accumulate 3 strikes → disconnect fires (via MAX_DEDUP_STRIKES = 3).
    //
    //     Strategy: peer 40 serves 20 hashes. We re-request all 20 three times.
    //     Each batch drains the budget past the breach threshold and increments
    //     the strike counter. After 3 batches, strikes = 3 = MAX_DEDUP_STRIKES
    //     → DisconnectNode() + CleanupPeerRateLimitState().
    //
    //     Observable: after disconnect, sending the same hash again must trigger
    //     on_getdata (the served set was erased by cleanup, so the hash is no
    //     longer a "known duplicate" and gets served as a first-time block).
    //
    //     NOTE: the byte token bucket refills at RESEND_BYTE_BUDGET_PER_WINDOW
    //     / RESEND_BUDGET_WINDOW_SECONDS per second of elapsed time. Within the
    //     same wall-clock second all three batches arrive, so the bucket stays
    //     drained (no meaningful refill). The first batch re-sends 8 hashes
    //     (budget exhausted), then reaches budget_breached, incrementing the
    //     strike counter once per batch (subsequent batches breach immediately
    //     since the budget is already drained). After 3 batches → 3 strikes →
    //     disconnect.
    //
    //     The second and third batches are NEW rotated hash sets (different
    //     seeds 0x40+20..0x40+39 and 0x40+40..0x40+59) to avoid the cooldown
    //     on hashes from the first batch that WERE approved for re-send.
    //     Budget is already exhausted from the first batch regardless.
    // -----------------------------------------------------------------------
    {
        const int peer_e = 40;
        const int HASHES_PER_BATCH = 20;   // > 8 (triggers breach on each batch)
        const int NUM_STRIKE_BATCHES = 3;  // = MAX_DEDUP_STRIKES

        // First: serve HASHES_PER_BATCH * NUM_STRIKE_BATCHES distinct hashes
        // so we have enough unique "already-served" hashes to rotate across batches.
        {
            std::vector<NetProtocol::CInv> first_serve;
            for (int b = 0; b < NUM_STRIKE_BATCHES; ++b) {
                for (int i = 0; i < HASHES_PER_BATCH; ++i) {
                    NetProtocol::CInv inv;
                    inv.type = NetProtocol::MSG_BLOCK_INV;
                    inv.hash.data[0] = static_cast<uint8_t>(0x40 + b * HASHES_PER_BATCH + i);
                    inv.hash.data[1] = 0xEE;  // distinguish from other test peers
                    first_serve.push_back(inv);
                }
            }
            serve_all(peer_e, first_serve);
        }

        // Three breach batches — one per strike.
        for (int b = 0; b < NUM_STRIKE_BATCHES; ++b) {
            std::vector<NetProtocol::CInv> dup_batch;
            for (int i = 0; i < HASHES_PER_BATCH; ++i) {
                NetProtocol::CInv inv;
                inv.type = NetProtocol::MSG_BLOCK_INV;
                inv.hash.data[0] = static_cast<uint8_t>(0x40 + b * HASHES_PER_BATCH + i);
                inv.hash.data[1] = 0xEE;
                dup_batch.push_back(inv);
            }
            proc.ProcessMessage(peer_e, make_getdata(dup_batch));
            // Strikes 1 and 2 only score; the THIRD strike is the one that disconnects.
            BOOST_CHECK_EQUAL(g_node_context.connman->IsNodeLive(peer_e), b + 1 < NUM_STRIKE_BATCHES);
        }

        // After 3 strike batches the code calls DisconnectNode(peer_e) then
        // CleanupPeerRateLimitState(peer_e). NETH-1 R2k: a disconnect-marked peer that is still
        // registered is not live, so a further getdata from it is REFUSED at admission, unscored,
        // before any serving state is created: the handler is not invoked and no state is rebuilt.
        // (That the cleanup erased the state is pinned by p2p_size_cap_tests
        // r2k_not_live_peer_is_refused_before_any_state_or_read; here the observable is that the
        // disconnect fired and the peer is no longer served.)
        int before = getdata_call_count.load();
        {
            NetProtocol::CInv inv;
            inv.type = NetProtocol::MSG_BLOCK_INV;
            inv.hash.data[0] = 0x40;
            inv.hash.data[1] = 0xEE;
            BOOST_CHECK(!proc.ProcessMessage(peer_e, make_getdata({inv})));
        }
        BOOST_CHECK_EQUAL(getdata_call_count.load(), before);  // (e) the disconnected peer is not served

        // Document which lever fired: the strike counter is the primary lever here.
        // MAX_DEDUP_STRIKES = 3. Each breach batch increments strikes by 1.
        // 3 batches → strikes = 3 = MAX_DEDUP_STRIKES → disconnect.
        // The RESEND_BACKSTOP_TOTAL_BYTES lever (2 GiB = 512 re-sends * 4 MiB) would
        // require ~512 re-sends to trip alone; only the FIRST batch re-sends (8, then
        // budget drained), so we are far below the backstop — the strike lever fires.
    }

    // Teardown: restore g_node_context.connman to avoid leaking into other tests.
    g_node_context.connman.reset();
}

// ---------------------------------------------------------------------------
// D5 P1: the fetcher's typed Admission (SLOT_EXISTS goes to the next peer; RETRY repeats the walk from a fresh
// BeginWalk token, bounded) and the next-height walk over the by-hash memo.
// ---------------------------------------------------------------------------
namespace {
using FAdm = CPeerDownloadClock::Admission;
struct FetcherWalkRig {
    CPeerManager peer_manager{""};
    CBlockFetcher fetcher{&peer_manager};
    std::shared_ptr<CPeerDownloadClock> clk = std::make_shared<CPeerDownloadClock>();
    std::unique_ptr<CBlockTracker> saved = std::move(g_node_context.block_tracker);
    FetcherWalkRig() {
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
        BOOST_REQUIRE(g_node_context.block_tracker->AttachDownloadClock(clk));
        g_node_context.block_tracker->FreezeClockForTest();
    }
    ~FetcherWalkRig() {
        fetcher.SetWalkHookForTest(nullptr);
        g_node_context.block_tracker = std::move(saved);
    }
    static uint256 Hh(uint32_t n) { uint256 h; h.data[0] = uint8_t(n); h.data[1] = uint8_t(n >> 8); h.data[2] = 0xF7; return h; }
    // best_known of `peer` advanced: the token a walk read before this call is stale.
    void BumpBestKnown(int peer) {
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::Txn t(*clk, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        bool again = false;
        t.CommitHeaders(peer, CPeerDownloadClock::Watch{}, Hh(0xBEEF), true, true, {}, {}, {}, d, again);
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(fetcher_slot_exists_goes_to_next_peer) {
    FetcherWalkRig r;
    const uint256 X = r.Hh(5);
    BOOST_REQUIRE(r.fetcher.RequestBlockFromPeer(1, 5, X));
    g_node_context.block_tracker->WithdrawHeight(5);
    BOOST_REQUIRE(!g_node_context.block_tracker->IsTracked(5));            // peer 1's request is now an owed row; its slot stays
    // a single-peer ask repeats the same (peer, hash): refused, no other peer to try
    NodeId got = -1;
    BOOST_CHECK(r.fetcher.RequestBlock({1}, 5, X, &got) == FAdm::SLOT_EXISTS);
    BOOST_CHECK(!g_node_context.block_tracker->IsTracked(5));
    // with a second peer in the list the walk moves on and admits it there
    BOOST_CHECK(r.fetcher.RequestBlock({1, 2}, 5, X, &got) == FAdm::ADMITTED);
    BOOST_CHECK_EQUAL(got, 2);
    BOOST_CHECK(g_node_context.block_tracker->IsTracked(5));
    BOOST_CHECK_EQUAL(g_node_context.block_tracker->GetPeerInFlightCount(2), 1);
}

BOOST_AUTO_TEST_CASE(fetcher_retry_repeats_the_walk_with_a_fresh_token) {
    FetcherWalkRig r;
    int calls = 0;
    r.fetcher.SetWalkHookForTest([&] { if (++calls == 1) r.BumpBestKnown(1); });   // best_known moves once, after the token is read
    NodeId got = -1;
    BOOST_CHECK(r.fetcher.RequestBlock({1}, 7, r.Hh(7), &got) == FAdm::ADMITTED);
    BOOST_CHECK_EQUAL(calls, 2);                                                   // the first commit answered RETRY; the repeat admitted
    BOOST_CHECK(g_node_context.block_tracker->IsTracked(7));
    BOOST_CHECK_EQUAL(got, 1);
}

BOOST_AUTO_TEST_CASE(fetcher_retry_is_bounded_and_admits_nothing_when_best_known_keeps_moving) {
    FetcherWalkRig r;
    int calls = 0;
    r.fetcher.SetWalkHookForTest([&] { ++calls; r.BumpBestKnown(1); });            // moves on every walk
    BOOST_CHECK(r.fetcher.RequestBlock({1}, 8, r.Hh(8)) == FAdm::RETRY);
    BOOST_CHECK_EQUAL(calls, CBlockFetcher::kMaxAdmissionWalks);
    BOOST_CHECK(!g_node_context.block_tracker->IsTracked(8));
}

BOOST_AUTO_TEST_CASE(next_height_walk_is_over_the_by_hash_memo) {
    FetcherWalkRig r;
    const auto hash_at = [&](int h) { return r.Hh(uint32_t(h)); };
    g_node_context.block_tracker->MarkCompleted(r.Hh(101), 101);                   // the block at 101 is a fact (memo, by hash)
    auto with = r.fetcher.GetNextBlocksToRequest(10, 100, 105, hash_at);
    BOOST_CHECK(std::find(with.begin(), with.end(), 101) == with.end());           // skipped by hash
    BOOST_CHECK(std::find(with.begin(), with.end(), 102) != with.end());
    // a different block at the same height (fork recovery) is not in the memo: it is walked
    const auto fork_hash_at = [&](int h) { return h == 101 ? r.Hh(9001) : r.Hh(uint32_t(h)); };
    auto fork = r.fetcher.GetNextBlocksToRequest(10, 100, 105, fork_hash_at);
    BOOST_CHECK(std::find(fork.begin(), fork.end(), 101) != fork.end());
    // no resolver: the walk is the old height walk (a memo hit is then refused at admission instead)
    auto none = r.fetcher.GetNextBlocksToRequest(10, 100, 105);
    BOOST_CHECK(std::find(none.begin(), none.end(), 101) != none.end());
}

// A-12b (AM-6): the fork-bias transition is keyed on the candidate being active, not on its fork point lying below
// the base: a candidate whose fork point equals the base still logs FORK-BIAS-ACTIVATED (scripts/four_node_local.sh
// counts that marker). The start is not lowered (the fork point is not below the base).
BOOST_AUTO_TEST_CASE(fork_bias_marker_for_a_candidate_at_the_base) {
    FetcherWalkRig r;
    ForkManager& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "A-12b: reset");
    auto f = fm.CreateForkCandidate(g_node_context, r.Hh(9100), 100, 100, 105, {}).fork;
    BOOST_REQUIRE(f != nullptr);
    std::ostringstream ss;
    std::streambuf* old = std::cout.rdbuf(ss.rdbuf());
    const auto hash_at = [&](int h) { return r.Hh(uint32_t(h)); };
    auto got = r.fetcher.GetNextBlocksToRequest(10, 100, 105, hash_at);
    std::cout.flush();
    std::cout.rdbuf(old);
    fm.CancelActive(g_node_context, CancelReason::Operator, "A-12b: done");
    BOOST_CHECK_MESSAGE(ss.str().find("FORK-BIAS-ACTIVATED fork_point=100") != std::string::npos,
                        "the transition is logged for a candidate at the base; output: " << ss.str());
    BOOST_CHECK(!got.empty() && got.front() == 101);   // the start is not lowered
}

BOOST_AUTO_TEST_SUITE_END()
