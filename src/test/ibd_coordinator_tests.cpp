// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Unit tests for CIbdCoordinator
 *
 * Tests the Initial Block Download coordination logic:
 * - Exponential backoff when no peers available
 * - Backoff reset when new headers arrive
 * - Block queueing and download dispatch
 * - Timeout handling and peer disconnection
 *
 * Note: These are integration-style tests that work with actual classes
 * rather than mocks, since the classes don't use virtual methods.
 */

// Part of main Boost test suite (no BOOST_TEST_MODULE here)
#include <boost/test/unit_test.hpp>

#include <node/ibd_coordinator.h>
#include <core/node_context.h>
#include <core/chainparams.h>
#include <consensus/chain.h>
#include <consensus/chain_work.h>
#include <node/block_index.h>
#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/headers_manager.h>
#include <net/orphan_manager.h>
#include <net/peers.h>
#include <net/net.h>
#include <net/socket.h>
#include <net/connman.h>
#include <node/block_validation_queue.h>
#include <test/slot_clock_violation_fixture.h>
#include <chrono>
#include <cstring>
#include <thread>

namespace {

using ns = std::chrono::nanoseconds;

// CI-9: this suite failed 4/4 when run in isolation
// (`--run_test=ibd_coordinator_tests`) with "Chain parameters not initialized.
// Call InitChainParams() first." -- it only passed when an earlier suite in the
// same process had installed Dilithion::g_chainParams. Own the dependency: each
// case installs a Regtest ChainParams for its lifetime and restores whatever was
// there before, the same shape as reorg_belt_rebuild_flag_tests BeltParamsFixture.
struct IbdParamsFixture {
    Dilithion::ChainParams params;
    Dilithion::ChainParams* saved{nullptr};
    IbdParamsFixture() : params(Dilithion::ChainParams::Regtest()) {
        saved = Dilithion::g_chainParams;
        Dilithion::g_chainParams = &params;
    }
    ~IbdParamsFixture() { Dilithion::g_chainParams = saved; }
};

// Chain parameters plus the clock violation check: a contract violation the clock counts fails the case
// that provoked it (none of these cases declares one).
struct IbdSuiteFixture : IbdParamsFixture, SlotClockViolationFixture {};

// A REJECTED compact-block tombstone for (peer, hash) in a context WITHOUT a block tracker: an announced fetch
// slot is admitted on the clock (the walk token is read BEFORE the Txn), then its frame completes and is
// rejected through the production route. A tombstone cannot come from a fresh mark: a REJECTED end of a
// blocktxn-kind key is a contract violation, so the tombstone must start from a fetch slot.
void MakeTombstone(NodeContext& ctx, int peer, const uint256& hash, int height)
{
    const uint64_t token = ctx.download_clock->BeginWalk(peer).best_known_token;
    {
        std::vector<CPeerDownloadClock::Delta> d;
        CPeerDownloadClock::Txn txn(*ctx.download_clock, CPeerDownloadClock::Held::TRACKER, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(txn.AdmitFetch(peer, hash, height, true, token, d) == CPeerDownloadClock::Admission::ADMITTED);
    }
    ctx.MarkCmpctRejected(hash, peer);
    BOOST_REQUIRE_EQUAL(ctx.CmpctInFlightState(hash, peer), static_cast<int>(NodeContext::CmpctInFlight::State::REJECTED));
}

}  // namespace

BOOST_FIXTURE_TEST_SUITE(ibd_coordinator_tests, IbdSuiteFixture)

BOOST_AUTO_TEST_CASE(test_coordinator_construction) {
    // Test that CIbdCoordinator can be constructed with NodeContext
    CChainState chainstate;
    NodeContext node_context;

    // Initialize NodeContext components
    node_context.chainstate = &chainstate;
    node_context.peer_manager = std::make_unique<CPeerManager>("");
    node_context.headers_manager = std::make_unique<CHeadersManager>();
    node_context.orphan_manager = std::make_unique<COrphanManager>();
    node_context.block_fetcher = std::make_unique<CBlockFetcher>(node_context.peer_manager.get());

    // Should construct without errors
    CIbdCoordinator coordinator(chainstate, node_context);

    BOOST_CHECK(true);  // Test passes if construction succeeds
}

BOOST_AUTO_TEST_CASE(test_tick_when_synced) {
    // Test that Tick() does nothing when chain is synced (headers not ahead)
    CChainState chainstate;
    NodeContext node_context;

    // Initialize NodeContext components
    node_context.chainstate = &chainstate;
    node_context.peer_manager = std::make_unique<CPeerManager>("");
    node_context.headers_manager = std::make_unique<CHeadersManager>();
    node_context.orphan_manager = std::make_unique<COrphanManager>();
    node_context.block_fetcher = std::make_unique<CBlockFetcher>(node_context.peer_manager.get());

    CIbdCoordinator coordinator(chainstate, node_context);

    // Chain is synced (headers not ahead of chain)
    // GetHeight() and GetBestHeight() both return 0 initially

    // Tick should do nothing when synced
    coordinator.Tick();

    // Verify no blocks were queued (block fetcher starts empty)
    BOOST_CHECK_EQUAL(node_context.block_fetcher->GetInFlightCount(), 0);
}

// The coordinator tick expires REJECTED cmpctblock tombstones (erase only) and
// leaves LIVE marks alone: a live mark is freed by receipt, disconnect or the D5
// in-flight timeout, never by age (v4.6.0 lane D5, D-3).
// Kills M-S (the Tick call removed) and the live-expiry regression (an age-based
// erase of a PENDING entry).
BOOST_AUTO_TEST_CASE(test_tick_expires_cmpct_in_flight) {
    CChainState chainstate;
    NodeContext node_context;
    node_context.chainstate = &chainstate;
    node_context.peer_manager = std::make_unique<CPeerManager>("");
    node_context.headers_manager = std::make_unique<CHeadersManager>();
    node_context.orphan_manager = std::make_unique<COrphanManager>();
    node_context.block_fetcher = std::make_unique<CBlockFetcher>(node_context.peer_manager.get());
    CIbdCoordinator coordinator(chainstate, node_context);

    uint256 stale, fresh, live;
    std::memset(stale.data, 0, 32);
    std::memset(fresh.data, 0, 32);
    std::memset(live.data, 0, 32);
    stale.data[0] = 0x51;
    fresh.data[0] = 0xF2;
    live.data[0] = 0x6C;
    // The clock decides every age (D5): freeze it, so "older than the ttl" is exact. The stale tombstone and the
    // live mark are born at t0; the fresh tombstone 5 s before the tick, after the others are > ttl old.
    // Old: entries were planted directly with a back-dated `since` and the tick passed wall time + ttl.
    node_context.download_clock->FreezeForTest();
    const ns ttl_ns = std::chrono::duration_cast<ns>(std::chrono::seconds(CPeerDownloadClock::TOMBSTONE_TTL_SECONDS + 60));
    MakeTombstone(node_context, 5, stale, 1);
    BOOST_REQUIRE(node_context.MarkCmpctInFlight(live, 5, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    BOOST_REQUIRE(node_context.download_clock->AdvanceForTest(ttl_ns));
    MakeTombstone(node_context, 5, fresh, 2);
    coordinator.Tick();
    BOOST_CHECK_EQUAL(node_context.CountCmpctInFlight(stale), 0u);
    BOOST_CHECK_EQUAL(node_context.CountCmpctInFlight(fresh), 1u);
    BOOST_CHECK_MESSAGE(node_context.CountCmpctInFlight(live) == 1u,
                        "a LIVE mark older than the ttl is NOT expired by age");
}

// Tombstone expiry is `age > ttl`. A tombstone exactly ttl old is NOT yet
// eligible; ttl + 1 s is. Kills M-X (`>` weakened to `>=`) and M-N (never
// erases). A live entry of the same age is never erased.
BOOST_AUTO_TEST_CASE(test_cmpct_expiry_exact_boundary) {
    NodeContext node_context;
    uint256 h, live;
    std::memset(h.data, 0, 32);
    std::memset(live.data, 0, 32);
    h.data[0] = 0x77;
    live.data[0] = 0x78;
    node_context.download_clock->FreezeForTest();   // marks and tombstones sample the clock; freeze it for exact ages
    const ns ttl = std::chrono::duration_cast<ns>(std::chrono::seconds(CPeerDownloadClock::TOMBSTONE_TTL_SECONDS));
    MakeTombstone(node_context, 5, h, 1);   // tombstone born now
    BOOST_REQUIRE(node_context.MarkCmpctInFlight(live, 6, std::nullopt, nullptr, false) == NodeContext::MarkResult::MARKED);
    // Old: ExpireCmpctInFlight(t0 + ttl, ttl) took the instant as an argument; the clock now decides it.
    BOOST_REQUIRE(node_context.download_clock->AdvanceForTest(ttl));
    BOOST_CHECK_EQUAL(node_context.ExpireCmpctInFlight(), 0u);   // exactly ttl old: not yet eligible
    BOOST_CHECK_EQUAL(node_context.CountCmpctInFlight(h), 1u);
    BOOST_REQUIRE(node_context.download_clock->AdvanceForTest(ns(1)));
    BOOST_CHECK_EQUAL(node_context.ExpireCmpctInFlight(), 1u);   // ttl + 1 ns: eligible
    BOOST_CHECK_EQUAL(node_context.CountCmpctInFlight(h), 0u);
    BOOST_CHECK_MESSAGE(node_context.CountCmpctInFlight(live) == 1u,
                        "the live entry (same age) survives the expiry");
}

BOOST_AUTO_TEST_CASE(test_backoff_reset_mechanism) {
    // Test that backoff is reset when new headers arrive
    // This tests the ResetBackoffOnNewHeaders logic
    CChainState chainstate;
    NodeContext node_context;

    // Initialize NodeContext components
    node_context.chainstate = &chainstate;
    node_context.peer_manager = std::make_unique<CPeerManager>("");
    node_context.headers_manager = std::make_unique<CHeadersManager>();
    node_context.orphan_manager = std::make_unique<COrphanManager>();
    node_context.block_fetcher = std::make_unique<CBlockFetcher>(node_context.peer_manager.get());

    CIbdCoordinator coordinator(chainstate, node_context);

    // Simulate headers ahead scenario
    // Note: This is a simplified test - full testing would require
    // setting up headers in the headers_manager

    // First tick with no peers - should enter backoff
    node_context.peer_manager->GetConnectionCount();  // Returns 0
    coordinator.Tick();

    // Verify coordinator handles the no-peer case gracefully
    BOOST_CHECK(true);  // Test passes if no crash
}

BOOST_AUTO_TEST_CASE(test_exponential_backoff_timing) {
    // Test exponential backoff timing logic
    // Backoff should be: 1s, 2s, 4s, 8s, 16s, 30s (max)
    CChainState chainstate;
    NodeContext node_context;

    // Initialize NodeContext components
    node_context.chainstate = &chainstate;
    node_context.peer_manager = std::make_unique<CPeerManager>("");
    node_context.headers_manager = std::make_unique<CHeadersManager>();
    node_context.orphan_manager = std::make_unique<COrphanManager>();
    node_context.block_fetcher = std::make_unique<CBlockFetcher>(node_context.peer_manager.get());

    CIbdCoordinator coordinator(chainstate, node_context);

    // Test that coordinator handles backoff correctly
    // (Actual timing would require more complex setup)
    coordinator.Tick();

    BOOST_CHECK(true);  // Test passes if no crash
}

// A-4 (headers freeze): the coordinator's view after a tip callback. A reorg tip whose parent the header map has never
// seen is activated with the block index's height and chainwork; the header height the coordinator reads is then not
// below the chain height, so the "headers ahead of the chain" gate cannot starve the fetch. The four-argument
// OnBlockActivated is reached through a detection trait (the same file runs on the tree before the change, where the
// index values are dropped and the header height stays below the chain: RED).
namespace {
template <class M>
auto ActivateWithIndex(M& m, const CBlockHeader& hd, const uint256& h, int ih, const uint256& iw, int)
    -> decltype(m.OnBlockActivated(hd, h, ih, iw), void()) { m.OnBlockActivated(hd, h, ih, iw); }
template <class M>
void ActivateWithIndex(M& m, const CBlockHeader& hd, const uint256& h, int, const uint256&, long) { m.OnBlockActivated(hd, h); }
}

BOOST_AUTO_TEST_CASE(test_header_height_not_below_chain_after_tip_callback) {
    params.checkpoints.clear();
    CChainState chainstate;
    NodeContext node_context;
    node_context.chainstate = &chainstate;
    node_context.peer_manager = std::make_unique<CPeerManager>("");
    node_context.headers_manager = std::make_unique<CHeadersManager>();
    node_context.orphan_manager = std::make_unique<COrphanManager>();
    node_context.block_fetcher = std::make_unique<CBlockFetcher>(node_context.peer_manager.get());

    const uint32_t bits = Dilithion::ChainParams::Regtest().genesisNBits;
    const uint256 w = dilithion::consensus::ComputeChainWork(bits);
    auto work = [&](int n) { uint256 t; for (int i = 0; i < n; ++i) t = dilithion::consensus::AddChainWork(t, w); return t; };
    auto id = [](uint32_t n) { uint256 x; std::memset(x.data, 0x4D, 32); x.data[0] = (uint8_t)n; x.data[1] = (uint8_t)(n >> 8); return x; };
    auto mk = [&](const uint256& prev, uint32_t nonce) {
        CBlockHeader b; b.nVersion = 1; b.hashPrevBlock = prev; b.nTime = 1700000000 + nonce; b.nBits = bits; b.nNonce = nonce; return b; };

    // Chain 0..11 in the header map and in the index; the tip T'(11) then a child C(12) whose parent the map never saw.
    std::vector<ActiveChainHeader> chain;
    uint256 prev;
    CBlockIndex* pprev = nullptr;
    for (int i = 0; i <= 11; ++i) {
        CBlockHeader b = mk(prev, 1000 + (uint32_t)i);
        const uint256 hid = id(100 + (uint32_t)i);
        chain.push_back(ActiveChainHeader{hid, b, i});
        auto p = std::make_unique<CBlockIndex>(b);
        p->phashBlock = hid; p->pprev = pprev; p->nHeight = i; p->nChainWork = work(i + 1);
        p->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(chainstate.AddBlockIndex(hid, std::move(p)));
        pprev = chainstate.GetBlockIndex(hid);
        prev = hid;
    }
    node_context.headers_manager->BulkLoadHeaders(chain);
    // T' replaces the loaded tip: a different block at 11 that the map never saw (its own callback is not made, as in the observed shape).
    CBlockHeader tp = mk(id(100 + 10), 4000);
    const uint256 tpId = id(900);
    {
        auto p = std::make_unique<CBlockIndex>(tp);
        p->phashBlock = tpId; p->pprev = chainstate.GetBlockIndex(id(100 + 10)); p->nHeight = 11; p->nChainWork = work(12);
        p->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(chainstate.AddBlockIndex(tpId, std::move(p)));
    }
    CBlockHeader c = mk(tpId, 4001);
    const uint256 cId = id(901);
    {
        auto p = std::make_unique<CBlockIndex>(c);
        p->phashBlock = cId; p->pprev = chainstate.GetBlockIndex(tpId); p->nHeight = 12; p->nChainWork = work(13);
        p->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(chainstate.AddBlockIndex(cId, std::move(p)));
    }
    chainstate.SetTip(chainstate.GetBlockIndex(cId));
    ActivateWithIndex(*node_context.headers_manager, c, cId, 12, work(13), 0);

    CIbdCoordinator coordinator(chainstate, node_context);
    BOOST_CHECK_EQUAL(chainstate.GetHeight(), 12);
    BOOST_CHECK_MESSAGE(node_context.headers_manager->GetBestHeight() >= chainstate.GetHeight(),
                        "header height " << node_context.headers_manager->GetBestHeight() << " is below chain height "
                        << chainstate.GetHeight());
}

BOOST_AUTO_TEST_SUITE_END()
