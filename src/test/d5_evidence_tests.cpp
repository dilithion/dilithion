// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// v4.6.0 lane D5, Phase 3 segment 1: the evidence writers (TRANSITIONS E2 step 1-2, E3, E4).
// The tracker wrappers (RecordAnnouncement / CommitHeaders under m_mutex, deltas applied in scope) and the headers
// manager's E4 commit (CHeadersManager::CommitHeadersEvidence: connects / more_work / ancestry under cs_headers,
// cs_headers released, then the wrapper) are driven against a seeded header tree and a real clock.
//
// Mutation arms (hand-applied edits, each run against the named case):
//   w1_credits_our_tip                       the commit names OUR best tip as the peer's best_known     -> partial_headers_message_best_known_is_its_last_hash_not_ours
//   x_best_known_replaced_on_every_headers   more_work forced true                                       -> best_known_advances_only_on_strictly_more_work_older_tip_kept_in_ring
//   x_e4_last_header_only                    a non-advancing message records only its last header       -> e4_non_advancing_connecting_message_records_every_header_first_header_request_admitted_S3
//   x_e4_records_every_header_always         an advancing message records every header                  -> e4_more_work_message_promotes_by_ancestry_ring_unchanged
//   x_unconnected_headers_inserted           an orphan message also advances best_known / promotes       -> non_connecting_headers_write_one_unknown_entry_and_nothing_else
//   x_hdrx_promotes                          step 3 runs for a non-connecting message                    -> non_connecting_headers_write_one_unknown_entry_and_nothing_else
//   x_e4_no_rescan                           the watermark repeat is not run                             -> e4_watermark_addblock_between_clock_sections_ends_S3_with_exactly_one_repeat



#include <net/block_tracker.h>
#include <net/headers_manager.h>
#include <core/node_context.h>
#include <test/slot_clock_violation_fixture.h>
#include <core/chainparams.h>
#include <net/net.h>
#include <net/peers.h>
#include <net/block_fetcher.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <functional>
#include <memory>
#include <thread>

// The tree is seeded directly (no PoW, no RandomX): a test-only friend of the manager.
struct D5EvidenceTestAccess {
    static void Seed(CHeadersManager& m, const uint256& h, const uint256& prev, int height, int work) {
        CHeadersManager::HeaderWithChainWork hw;
        hw.height = height;
        hw.hashPrevBlock = prev;
        hw.chainWork.data[0] = static_cast<uint8_t>(work);
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.mapHeaders[h] = hw;
    }
    static uint256 Best(CHeadersManager& m) { return m.GetBestHash(); }
    // Seed with the height index too (the erase paths ClearAboveHeight and PruneOrphanedHeaders walk it).
    static void SeedIndexed(CHeadersManager& m, const uint256& h, const uint256& prev, int height, int work) {
        Seed(m, h, prev, height, work);
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.mapHeightIndex[height].insert(h);
    }
    static void SetBest(CHeadersManager& m, const uint256& h, int height) {
        std::lock_guard<std::mutex> l(m.cs_headers);
        m.hashBestHeader = h;
        m.nBestHeight = height;
    }
};

namespace {
using C = CPeerDownloadClock;
using S = C::State;

uint256 H(int n) {
    uint256 h;
    h.data[0] = static_cast<uint8_t>(n);
    h.data[1] = static_cast<uint8_t>(n >> 8);
    h.data[31] = 0x7e;
    return h;
}
uint256 F(int n) { uint256 h = H(n); h.data[30] = 0xf0; return h; }   // a fork header at the same height

struct EvRig {
    std::shared_ptr<C> clk = std::make_shared<C>();
    CBlockTracker tracker;
    CHeadersManager hm;
    EvRig() {
        BOOST_REQUIRE(tracker.AttachDownloadClock(clk));
        tracker.FreezeClockForTest();
        // main chain H(1)..H(10), work == height
        for (int i = 1; i <= 10; ++i) D5EvidenceTestAccess::Seed(hm, H(i), i == 1 ? uint256() : H(i - 1), i, i);
    }
    // a CONNECTED message naming H(a)..H(b)
    HeadersMessageFacts Msg(int a, int b) {
        HeadersMessageFacts f;
        f.kind = HeadersMessageFacts::Kind::CONNECTED;
        for (int i = a; i <= b; ++i) f.hashes.push_back(H(i));
        return f;
    }
    std::vector<CBlockHeader> Hdrs(size_t n) { return std::vector<CBlockHeader>(n); }
    void Commit(int peer, const HeadersMessageFacts& f, const std::function<void(bool)>& seam = nullptr) {
        hm.CommitHeadersEvidence(&tracker, peer, Hdrs(f.hashes.size()), f, seam);
    }
    S St(int peer, const uint256& h) { return clk->PreRead(peer, h).state; }
    // an unannounced fetch slot for (peer, block n) at height n
    void Slot(int peer, int n) { BOOST_REQUIRE(tracker.AdmitBlock(n, H(n), peer) == CBlockTracker::Admission::ADMITTED); }
};
} // namespace


// ---- Phase 3 segment 2: E1 at the fetcher (ancestry bit computed with the clock released, validated by token) ----
namespace {
struct FetchRig {
    std::unique_ptr<CBlockTracker> saved_t = std::move(g_node_context.block_tracker);
    std::unique_ptr<CHeadersManager> saved_h = std::move(g_node_context.headers_manager);
    std::shared_ptr<C> clk = std::make_shared<C>();
    CPeerManager pm{""};
    CBlockFetcher fetcher{&pm};
    FetchRig() {
        g_node_context.block_tracker = std::make_unique<CBlockTracker>();
        BOOST_REQUIRE(g_node_context.block_tracker->AttachDownloadClock(clk));
        g_node_context.block_tracker->FreezeClockForTest();
        g_node_context.headers_manager = std::make_unique<CHeadersManager>();
        // main chain H(1)..H(10), work == height; a fork F(4)..F(7) off H(3), work == height
        for (int i = 1; i <= 10; ++i) D5EvidenceTestAccess::Seed(hm(), H(i), i == 1 ? uint256() : H(i - 1), i, i);
        for (int i = 4; i <= 7; ++i) D5EvidenceTestAccess::Seed(hm(), F(i), i == 4 ? H(3) : F(i - 1), i, i);
    }
    ~FetchRig() {
        fetcher.SetWalkHookForTest(nullptr);
        g_node_context.headers_manager = std::move(saved_h);
        g_node_context.block_tracker = std::move(saved_t);
    }
    CHeadersManager& hm() { return *g_node_context.headers_manager; }
    CBlockTracker& tr() { return *g_node_context.block_tracker; }
    HeadersMessageFacts Chain(bool fork, int a, int b) {
        HeadersMessageFacts f;
        f.kind = HeadersMessageFacts::Kind::CONNECTED;
        for (int i = a; i <= b; ++i) f.hashes.push_back(fork ? F(i) : H(i));
        return f;
    }
    void Announce(int peer, const HeadersMessageFacts& f) {   // a headers message through the production E4 commit
        hm().CommitHeadersEvidence(&tr(), peer, std::vector<CBlockHeader>(f.hashes.size()), f);
    }
    // best_known set with NO ring record (a bare more-work commit): isolates the ancestry bit from ring membership
    void SetBestKnownOnly(int peer, const uint256& tip) {
        const C::Watch w = tr().BeginWalk(peer);
        bool again = false;
        tr().CommitHeaders(peer, w, tip, true, true, {}, {}, {}, again);
    }
    S St(int peer, const uint256& h) { return clk->PreRead(peer, h).state; }
    C::Admission Req(int peer, int height, const uint256& h) { return fetcher.RequestBlock({peer}, height, h); }
};
}  // namespace

namespace {
struct EvidenceFixture : SlotClockViolationFixture {
    Dilithion::ChainParams params{Dilithion::ChainParams::Regtest()};
    Dilithion::ChainParams* saved{nullptr};
    EvidenceFixture() { saved = Dilithion::g_chainParams; Dilithion::g_chainParams = &params; }
    ~EvidenceFixture() { Dilithion::g_chainParams = saved; }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(d5_evidence_tests, EvidenceFixture)

BOOST_AUTO_TEST_CASE(tracker_record_announcement_promotes_and_reseqs_the_entry) {
    EvRig r;
    r.Slot(1, 4);
    BOOST_CHECK(r.St(1, H(4)) == S::S1);
    const uint64_t seq0 = r.clk->PreRead(1, H(4)).seq;
    r.tracker.RecordAnnouncement(1, H(4), true);                 // E3: the inv names the block
    BOOST_CHECK(r.St(1, H(4)) == S::S3);
    BOOST_CHECK_GT(r.clk->PreRead(1, H(4)).seq, seq0);
    BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());  // the tracker entry's clock_seq agrees (projection checked at Txn release)
    // another peer's slot for the same hash is not promoted by peer 1's inv
    r.Slot(2, 5);
    r.tracker.RecordAnnouncement(1, H(5), true);
    BOOST_CHECK(r.St(2, H(5)) == S::S1);
}

BOOST_AUTO_TEST_CASE(partial_headers_message_best_known_is_its_last_hash_not_ours) {
    EvRig r;
    r.Commit(1, r.Msg(1, 3));                                    // a partial message: our own tip is H(10)
    const C::Watch w = r.clk->BeginWalk(1);
    BOOST_REQUIRE(w.has_best_known);
    BOOST_CHECK(w.best_known == H(3));
    BOOST_CHECK(!(w.best_known == D5EvidenceTestAccess::Best(r.hm)));
}

BOOST_AUTO_TEST_CASE(best_known_advances_only_on_strictly_more_work_older_tip_kept_in_ring) {
    EvRig r;
    r.Commit(1, r.Msg(5, 5));
    BOOST_CHECK(r.clk->BeginWalk(1).best_known == H(5));
    const uint64_t t1 = r.clk->BeginWalk(1).best_known_token;
    r.Commit(1, r.Msg(2, 3));                                    // less work: best_known kept
    BOOST_CHECK(r.clk->BeginWalk(1).best_known == H(5));
    BOOST_CHECK_EQUAL(r.clk->BeginWalk(1).best_known_token, t1);
    // equal work on a fork is NOT strictly more
    D5EvidenceTestAccess::Seed(r.hm, F(5), H(4), 5, 5);
    HeadersMessageFacts f;
    f.kind = HeadersMessageFacts::Kind::CONNECTED;
    f.hashes = {F(5)};
    r.Commit(1, f);
    BOOST_CHECK(r.clk->BeginWalk(1).best_known == H(5));
    // strictly more work advances
    r.Commit(1, r.Msg(6, 7));
    BOOST_CHECK(r.clk->BeginWalk(1).best_known == H(7));
    BOOST_CHECK_GT(r.clk->BeginWalk(1).best_known_token, t1);
    // the older tip stays in the ring: a slot for it is announced
    r.Slot(1, 5);
    BOOST_CHECK(r.St(1, H(5)) == S::S3);
}

BOOST_AUTO_TEST_CASE(e4_non_advancing_connecting_message_records_every_header_first_header_request_admitted_S3) {
    EvRig r;
    r.Commit(1, r.Msg(8, 8));                                    // best_known H(8)
    r.Commit(1, r.Msg(1, 4));                                    // connects, no more work: every header recorded (P1-3)
    for (int n = 1; n <= 4; ++n) {
        r.Slot(1, n);
        BOOST_CHECK_MESSAGE(r.St(1, H(n)) == S::S3, "header " << n);
    }
    BOOST_CHECK_EQUAL(r.clk->RingSize(1), 5u);                   // H8 + H1..H4
}

BOOST_AUTO_TEST_CASE(e4_more_work_message_promotes_by_ancestry_ring_unchanged) {
    EvRig r;
    r.Slot(1, 3);                                                // unannounced, before any evidence
    r.Slot(1, 9);                                                // not on the new best_known's chain below
    r.Commit(1, r.Msg(1, 6));                                    // more work: only the last is recorded
    BOOST_CHECK_EQUAL(r.clk->RingSize(1), 1u);                   // x_e4_last_header_only control: H6 only
    BOOST_CHECK(r.St(1, H(3)) == S::S3);                         // promoted by ancestry (ancestor_at(H6, 3) == H3)
    BOOST_CHECK(r.St(1, H(9)) == S::S1);                         // above best_known: unannounced
}

BOOST_AUTO_TEST_CASE(fork_request_announced_only_by_fork_announcer) {
    EvRig r;
    D5EvidenceTestAccess::Seed(r.hm, F(4), H(3), 4, 4);          // a fork block at height 4
    BOOST_REQUIRE(r.tracker.AdmitBlock(4, F(4), 1) == CBlockTracker::Admission::ADMITTED);
    r.Commit(1, r.Msg(1, 6));                                    // peer 1 announces the main chain: F(4) is NOT its ancestor
    BOOST_CHECK(r.St(1, F(4)) == S::S1);
    HeadersMessageFacts f;
    f.kind = HeadersMessageFacts::Kind::CONNECTED;
    f.hashes = {F(4)};
    D5EvidenceTestAccess::Seed(r.hm, F(5), F(4), 5, 5);
    f.hashes = {F(4), F(5)};
    r.Commit(1, f);                                              // equal-work fork: no advance, but F(4) is in the ring
    BOOST_CHECK(r.St(1, F(4)) == S::S3);
}

BOOST_AUTO_TEST_CASE(non_connecting_headers_write_one_unknown_entry_and_nothing_else) {
    EvRig r;
    r.Commit(1, r.Msg(5, 5));
    const C::Watch w0 = r.clk->BeginWalk(1);
    r.Slot(1, 9);
    HeadersMessageFacts f;
    f.kind = HeadersMessageFacts::Kind::ORPHAN;
    // the headers of an orphan message are not in the tree: its last header hashes to something unknown. The test
    // supplies CBlockHeaders whose hash we cannot choose, so only the effects are asserted.
    std::vector<CBlockHeader> hs(3);
    for (size_t i = 0; i < hs.size(); ++i) { hs[i].nVersion = 4; hs[i].nNonce = static_cast<uint32_t>(i + 1); }
    r.hm.CommitHeadersEvidence(&r.tracker, 1, hs, f);
    const C::Watch w1 = r.clk->BeginWalk(1);
    BOOST_CHECK(w1.best_known == w0.best_known);                 // best_known unchanged
    BOOST_CHECK_EQUAL(w1.best_known_token, w0.best_known_token);
    BOOST_CHECK_EQUAL(r.clk->RingSize(1), 2u);                   // H5 + exactly one unknown entry
    BOOST_CHECK(r.St(1, H(9)) == S::S1);                         // nothing promoted
    // a NONE message (rate limited / rejected) writes nothing
    HeadersMessageFacts none;
    r.hm.CommitHeadersEvidence(&r.tracker, 1, hs, none);
    BOOST_CHECK_EQUAL(r.clk->RingSize(1), 2u);
}

BOOST_AUTO_TEST_CASE(e4_watermark_addblock_between_clock_sections_ends_S3_with_exactly_one_repeat) {
    EvRig r;
    int passes = 0;
    r.Commit(1, r.Msg(1, 6), [&](bool first) {
        ++passes;
        if (first) r.Slot(1, 3);                                 // an AddBlock-like admission between the two clock sections
    });
    BOOST_CHECK_EQUAL(passes, 2);                                // the first pass and exactly one repeat
    BOOST_CHECK(r.St(1, H(3)) == S::S3);                         // ancestry against the new best_known
    BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());
}

BOOST_AUTO_TEST_CASE(e4_no_interleaving_zero_repeats) {
    EvRig r;
    int passes = 0;
    r.Slot(1, 9);                                                // unannounced and stays so
    r.Commit(1, r.Msg(1, 6), [&](bool) { ++passes; });
    BOOST_CHECK_EQUAL(passes, 1);
    BOOST_CHECK(r.St(1, H(9)) == S::S1);
}

BOOST_AUTO_TEST_CASE(e4_peer_disconnect_between_sections_resurrects_no_slot) {
    EvRig r;
    r.Slot(1, 3);
    r.Commit(1, r.Msg(1, 6), [&](bool first) {
        if (first) {
            std::vector<C::Delta> d;
            C::Txn t(*r.clk, static_cast<C::Held>(3), CPeerDownloadClock::WriterKey::ForTest());
            t.OnPeerDisconnected(1, d);                          // E18 between the two sections
        }
    });
    BOOST_CHECK(r.St(1, H(3)) == S::S0);
    BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());
}


// E3: the inv handler records each MSG_BLOCK_INV (no admission from inv) and promotes every unannounced slot the ring
// now announces; a transaction inv records nothing.
BOOST_AUTO_TEST_CASE(inv_promotes_every_u_slot_whose_hash_is_now_announced) {
    std::unique_ptr<CBlockTracker> saved_t = std::move(g_node_context.block_tracker);
    std::unique_ptr<CHeadersManager> saved_h = std::move(g_node_context.headers_manager);
    std::shared_ptr<C> clk = std::make_shared<C>();
    g_node_context.block_tracker = std::make_unique<CBlockTracker>();
    BOOST_REQUIRE(g_node_context.block_tracker->AttachDownloadClock(clk));
    g_node_context.block_tracker->FreezeClockForTest();
    g_node_context.headers_manager = std::make_unique<CHeadersManager>();
    D5EvidenceTestAccess::Seed(*g_node_context.headers_manager, H(2), H(1), 2, 2);
    {
        CPeerManager pm("");
        pm.AddPeerWithId(1);
        CNetMessageProcessor proc(pm);
        BOOST_REQUIRE(g_node_context.block_tracker->AdmitBlock(2, H(2), 1) == CBlockTracker::Admission::ADMITTED);
        BOOST_REQUIRE(g_node_context.block_tracker->AdmitBlock(7, H(7), 1) == CBlockTracker::Admission::ADMITTED);
        BOOST_REQUIRE(g_node_context.block_tracker->AdmitBlock(9, H(9), 1) == CBlockTracker::Admission::ADMITTED);
        // a tx inv records nothing
        proc.ProcessMessage(1, proc.CreateInvMessage({NetProtocol::CInv(NetProtocol::MSG_TX_INV, H(9))}));
        BOOST_CHECK_EQUAL(clk->RingSize(1), 0u);
        BOOST_CHECK(clk->PreRead(1, H(9)).state == S::S1);
        // a block inv of a hash in our tree (known) and of an unknown hash: both recorded, both promote their slot
        proc.ProcessMessage(1, proc.CreateInvMessage({NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, H(2)),
                                                      NetProtocol::CInv(NetProtocol::MSG_BLOCK_INV, H(7))}));
        BOOST_CHECK_EQUAL(clk->RingSize(1), 2u);
        BOOST_CHECK(clk->PreRead(1, H(2)).state == S::S3);
        BOOST_CHECK(clk->PreRead(1, H(7)).state == S::S3);
        BOOST_CHECK(clk->PreRead(1, H(9)).state == S::S1);       // not named: untouched
        BOOST_CHECK_EQUAL(clk->CheckInvariants(), std::string());
    }
    g_node_context.headers_manager = std::move(saved_h);
    g_node_context.block_tracker = std::move(saved_t);
}

// E1 (P6): the ancestry bit is computed under the headers manager's lock with the clock released; a seam between that
// walk and the commit advances best_known, the commit answers RETRY, and the walk is repeated against the fresh
// best_known. A bit carried over from the first walk would admit H(4) announced (S3) against a chain that no longer
// contains it.  Kills: e1_ancestry_outside_loop (the bit computed once, before the loop).
BOOST_AUTO_TEST_CASE(admission_predicate_evaluated_inside_transaction_never_with_clock_released_between_read_and_write) {
    FetchRig r;
    r.Announce(1, r.Chain(false, 1, 6));                          // best_known H(6): H(4) is its ancestor
    int calls = 0;
    r.fetcher.SetWalkHookForTest([&] {
        if (++calls == 1) r.Announce(1, r.Chain(true, 4, 7));     // strictly more work on the fork: best_known := F(7)
    });
    NodeId got = -1;
    BOOST_CHECK(r.fetcher.RequestBlock({1}, 4, H(4), &got) == C::Admission::ADMITTED);
    BOOST_CHECK_EQUAL(calls, 2);                                  // the first commit answered RETRY, the repeat admitted
    BOOST_CHECK(r.clk->BeginWalk(1).best_known == F(7));
    BOOST_CHECK_MESSAGE(r.St(1, H(4)) == S::S1, "the bit was recomputed against F(7): H(4) is not its ancestor");
    BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());
    // control: no interleaving, the bit stands
    r.fetcher.SetWalkHookForTest(nullptr);
    r.Announce(2, r.Chain(false, 1, 6));
    r.tr().WithdrawHeight(4);                                     // frees the height; peer 1's slot stays
    BOOST_CHECK(r.Req(2, 4, H(4)) == C::Admission::ADMITTED);
    BOOST_CHECK(r.St(2, H(4)) == S::S3);
}

// E1 domain: the hash must be in the tree at exactly the requested height. Kills x_e1_domain_unchecked.
BOOST_AUTO_TEST_CASE(e1_domain_hash_not_at_requested_height_is_unevidenced) {
    FetchRig r;
    r.SetBestKnownOnly(1, H(8));                                  // best_known H(8), no ring record
    BOOST_REQUIRE(r.clk->BeginWalk(1).best_known == H(8));
    BOOST_CHECK(r.Req(1, 9, H(8)) == C::Admission::ADMITTED);     // H(8) is at height 8, not 9
    BOOST_CHECK_MESSAGE(r.St(1, H(8)) == S::S1, "a hash off its height is never evidenced by ancestry");
    BOOST_CHECK(r.Req(1, 12, H(12)) == C::Admission::ADMITTED);   // not in our tree at all
    BOOST_CHECK(r.St(1, H(12)) == S::S1);
    BOOST_CHECK(r.Req(1, 13, H(10)) == C::Admission::ADMITTED);   // in the tree at 10, asked at 13, above best_known
    BOOST_CHECK(r.St(1, H(10)) == S::S1);
    BOOST_CHECK(r.Req(1, 5, H(5)) == C::Admission::ADMITTED);    // control: on the chain at its own height
    BOOST_CHECK(r.St(1, H(5)) == S::S3);
}

// The slot's admission height is the caller's, never re-derived from the tree. Kills x_admit_height_from_tree.
BOOST_AUTO_TEST_CASE(admission_height_is_the_callers_not_the_trees) {
    FetchRig r;
    BOOST_CHECK(r.Req(1, 12, H(5)) == C::Admission::ADMITTED);    // H(5) is at tree height 5
    BOOST_CHECK(r.tr().IsTracked(12));
    BOOST_CHECK(!r.tr().IsTracked(5));
    BOOST_CHECK_EQUAL(r.clk->PreRead(1, H(5)).height, 12);
}

// A height at or above h is never evidence by itself: the fork block is announced only by a peer whose best_known
// chain contains it. Kills no_chain_precondition (and fork_ancestry_evidence at the node level).
BOOST_AUTO_TEST_CASE(fork_request_through_the_fetcher_announced_only_by_fork_announcer) {
    FetchRig r;
    r.Announce(1, r.Chain(false, 1, 10));                         // peer 1: the main chain, height 10 >= 4
    r.Announce(2, r.Chain(true, 4, 7));                           // peer 2: the fork
    BOOST_CHECK(r.Req(1, 4, F(4)) == C::Admission::ADMITTED);
    BOOST_CHECK_MESSAGE(r.St(1, F(4)) == S::S1, "height(best_known) >= 4 is not evidence for the fork block");
    r.tr().WithdrawHeight(4);                                     // frees the height; peer 1's slot stays
    BOOST_CHECK(r.Req(2, 4, F(4)) == C::Admission::ADMITTED);
    BOOST_CHECK_MESSAGE(r.St(2, F(4)) == S::S3, "F(4) is an ancestor of peer 2's best_known");
    BOOST_CHECK(r.Req(2, 3, H(3)) == C::Admission::ADMITTED);     // the shared ancestor
    BOOST_CHECK(r.St(2, H(3)) == S::S3);
    BOOST_CHECK(r.Req(2, 8, H(8)) == C::Admission::ADMITTED);     // above the fork tip
    BOOST_CHECK(r.St(2, H(8)) == S::S1);
}

// A request and a delivery write no best_known / ring entry of any kind; the evidence is the peer's own.
// Kills the node-only mutant "request credits best_known".
BOOST_AUTO_TEST_CASE(request_time_best_known_write_never_announces) {
    FetchRig r;
    const C::Watch w0 = r.clk->BeginWalk(1);
    BOOST_CHECK(r.Req(1, 5, H(5)) == C::Admission::ADMITTED);
    const C::Watch w1 = r.clk->BeginWalk(1);
    BOOST_CHECK(!w1.has_best_known);
    BOOST_CHECK_EQUAL(w1.best_known_token, w0.best_known_token);
    BOOST_CHECK_EQUAL(r.clk->RingSize(1), 0u);
    BOOST_CHECK(r.Req(1, 4, H(4)) == C::Admission::ADMITTED);     // would be an ancestor of a credited H(5)
    BOOST_CHECK_MESSAGE(r.St(1, H(4)) == S::S1, "asking for H(5) did not announce its ancestors");
    BOOST_CHECK(r.fetcher.OnBlockReceived(1, 5, H(5)));           // the delivery
    BOOST_CHECK(!r.clk->BeginWalk(1).has_best_known);
    BOOST_CHECK_EQUAL(r.clk->RingSize(1), 0u);
    BOOST_CHECK(r.Req(1, 3, H(3)) == C::Admission::ADMITTED);
    BOOST_CHECK(r.St(1, H(3)) == S::S1);
}

// IsAncestorAt keeps a path so a run of requests along one chain walks the tree once. The cached answers equal the
// plain walk's, for the chain it was built on, a fork that shares part of it, and the domain refusals.
BOOST_AUTO_TEST_CASE(is_ancestor_at_cache_agrees_with_the_plain_walk) {
    CHeadersManager hm;
    const int N = 300;
    for (int i = 1; i <= N; ++i) D5EvidenceTestAccess::Seed(hm, H(i), i == 1 ? uint256() : H(i - 1), i, i % 250);
    for (int i = 150; i <= 250; ++i) D5EvidenceTestAccess::Seed(hm, F(i), i == 150 ? H(149) : F(i - 1), i, i % 250);
    for (int round = 0; round < 2; ++round) {                     // round 0 builds the cache, round 1 reads it
        for (int h = N; h >= 1; h -= 7) BOOST_CHECK_MESSAGE(hm.IsAncestorAt(H(N), h, H(h)), "main h=" << h << " round " << round);
        for (int h = 1; h <= N; h += 11) BOOST_CHECK_MESSAGE(hm.IsAncestorAt(H(N), h, H(h)), "main up h=" << h);
        for (int h = 150; h <= 250; h += 9) {
            BOOST_CHECK_MESSAGE(hm.IsAncestorAt(F(250), h, F(h)), "fork h=" << h);
            BOOST_CHECK_MESSAGE(!hm.IsAncestorAt(F(250), h, H(h)), "fork tip, main block h=" << h);
            BOOST_CHECK_MESSAGE(!hm.IsAncestorAt(H(N), h, F(h)), "main tip, fork block h=" << h);
        }
        BOOST_CHECK(hm.IsAncestorAt(F(250), 100, H(100)));        // below the fork point: shared
        BOOST_CHECK(!hm.IsAncestorAt(H(200), 201, H(201)));       // h above best_known
        BOOST_CHECK(!hm.IsAncestorAt(H(N), 5, H(6)));             // hash not at h
        BOOST_CHECK(!hm.IsAncestorAt(H(N), 400, H(400)));         // not in the tree
        BOOST_CHECK(!hm.IsAncestorAt(H(400), 5, H(5)));           // best_known not in the tree
    }
}

// ---- the IsAncestorAt path cache must not outlive an erase of a header it holds ------------------------------------
// A path of >= kAncestryCacheMinWalk steps is cached. If a header on it is then erased and best_known is left standing
// over the gap, the plain walk fails at the missing node (answer: not an ancestor); a cache that was not cleared at
// the erase site still holds the erased node and answers "yes". One case per mapHeaders erase site; each leaves H(1)
// and the top of the chain H(top_from..N) in the tree, with the interior gone, then re-asks.
// Kills: anc_cache_not_cleared_on_erase (the m_anc_chain.clear() dropped at one site; four mutants, one per site).
namespace {
void SeedChain(CHeadersManager& hm, int from, int to, bool indexed) {
    for (int i = from; i <= to; ++i) {
        const uint256 prev = i == 1 ? uint256() : H(i - 1);
        if (indexed) D5EvidenceTestAccess::SeedIndexed(hm, H(i), prev, i, i % 250);
        else D5EvidenceTestAccess::Seed(hm, H(i), prev, i, i % 250);
    }
}
// Build the cache over H(1)..H(top) and prove it is warm and right.
void WarmCache(CHeadersManager& hm, int top) {
    BOOST_REQUIRE(hm.IsAncestorAt(H(top), 1, H(1)));
    BOOST_REQUIRE(hm.IsAncestorAt(H(top), 1, H(1)));           // second ask reads the cache
    BOOST_REQUIRE(hm.IsAncestorAt(H(top), top / 2, H(top / 2)));
}
// After the erase: only H(1) and H(gap_end+1)..H(top) stand; the interior 2..gap_end is gone.
void ExpectGapNotAncestor(CHeadersManager& hm, int top, int gap_end) {
    BOOST_CHECK_MESSAGE(!hm.IsAncestorAt(H(top), 1, H(1)), "best_known is not connected to H(1): the cached path must not say it is");
    BOOST_CHECK_MESSAGE(!hm.IsAncestorAt(H(top), top / 2, H(top / 2)) || top / 2 > gap_end, "interior node");
    BOOST_CHECK(hm.IsAncestorAt(H(top), gap_end + 2, H(gap_end + 2)));   // the surviving top segment is still answered
}
}  // namespace

BOOST_AUTO_TEST_CASE(anc_cache_cleared_on_clear) {
    CHeadersManager hm;
    SeedChain(hm, 1, 200, false);
    WarmCache(hm, 200);
    hm.Clear();
    SeedChain(hm, 1, 1, false);
    SeedChain(hm, 150, 200, false);
    ExpectGapNotAncestor(hm, 200, 149);
}

BOOST_AUTO_TEST_CASE(anc_cache_cleared_on_clear_above_height) {
    CHeadersManager hm;
    SeedChain(hm, 1, 200, true);
    WarmCache(hm, 200);
    hm.ClearAboveHeight(100, uint256());                        // H(101)..H(200) erased
    SeedChain(hm, 150, 200, true);
    ExpectGapNotAncestor(hm, 200, 149);
}

BOOST_AUTO_TEST_CASE(anc_cache_cleared_on_invalidate) {
    CHeadersManager hm;
    SeedChain(hm, 1, 200, true);
    WarmCache(hm, 200);
    BOOST_REQUIRE_GT(hm.InvalidateHeader(H(100)), 0u);          // H(100)..H(200) erased
    SeedChain(hm, 150, 200, true);
    ExpectGapNotAncestor(hm, 200, 149);
}

BOOST_AUTO_TEST_CASE(anc_cache_cleared_on_prune_orphans) {
    CHeadersManager hm;
    SeedChain(hm, 1, 100, true);                                // the orphan branch: heights 1..100
    // the best chain: F(1)..F(121), 21 blocks above the orphan tip, so the orphan branch is past the expiry
    for (int i = 1; i <= 121; ++i) D5EvidenceTestAccess::SeedIndexed(hm, F(i), i == 1 ? uint256() : F(i - 1), i, i % 250);
    D5EvidenceTestAccess::SetBest(hm, F(121), 121);
    WarmCache(hm, 100);
    BOOST_REQUIRE_GT(hm.PruneOrphanedHeaders(), 0u);            // the whole orphan branch goes
    SeedChain(hm, 1, 1, true);
    SeedChain(hm, 50, 100, true);
    ExpectGapNotAncestor(hm, 100, 49);
}


// ---- Phase 3 segment 3b: the P8 TSan arms (TRANSITIONS P8; plan item 14). Plain they assert the end state and the
// release-boundary invariants; under ThreadSanitizer they are the data-race / lock-order check for the Phase 3
// writers. Headers (E4), inv and cmpctblock (RecordAnnouncement) run on their own threads against an AdmitFetch loop,
// against a handler's end transaction, and against a reorg; one arm puts the AdmitFetch between the two clock sections
// of a headers message from a SECOND thread. A deadlock turns into a loud exit, never a hang. ----
namespace {
struct P8Go {   // a start barrier: every worker spins until all are ready
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    void Arrive(int n) { if (ready.fetch_add(1) + 1 == n) go.store(true, std::memory_order_release); while (!go.load(std::memory_order_acquire)) std::this_thread::yield(); }
};
class P8Watchdog {
public:
    explicit P8Watchdog(const char* what) : m_thr([this, what] {
        std::unique_lock<std::mutex> l(m_m);
        if (!m_cv.wait_for(l, std::chrono::seconds(120), [this] { return m_done; })) {
            std::fprintf(stderr, "P8 ARM DEADLOCK in %s\n", what);
            std::fflush(stderr);
            std::_Exit(97);
        }
    }) {}
    ~P8Watchdog() { { std::lock_guard<std::mutex> l(m_m); m_done = true; } m_cv.notify_all(); m_thr.join(); }
private:
    std::mutex m_m;
    std::condition_variable m_cv;
    bool m_done{false};
    std::thread m_thr;
};
constexpr int kP8Iters = 150;
}  // namespace

// P8 arm 1: headers / inv / cmpctblock records arriving during an AdmitFetch loop (one peer, overlapping hashes).
BOOST_AUTO_TEST_CASE(p8_headers_inv_cmpct_records_during_admitfetch) {
    P8Watchdog wd("p8_headers_inv_cmpct_records_during_admitfetch");
    EvRig r;
    P8Go g;
    std::thread headers([&] { g.Arrive(4); for (int i = 0; i < kP8Iters; ++i) r.Commit(1, r.Msg(1, 1 + (i % 6))); });
    std::thread inv([&] { g.Arrive(4); for (int i = 0; i < kP8Iters; ++i) r.tracker.RecordAnnouncement(1, H(1 + (i % 10)), (i & 1) != 0); });
    std::thread cmpct([&] { g.Arrive(4); for (int i = 0; i < kP8Iters; ++i) r.tracker.RecordAnnouncement(1, H(3 + (i % 7)), true); });
    std::thread fetch([&] {
        g.Arrive(4);
        for (int i = 0; i < kP8Iters; ++i) {
            const int n = 1 + (i % 10);
            r.tracker.AdmitBlock(n, H(n), 1);
            r.tracker.OnBlockReceived(H(n), 1);
        }
    });
    headers.join(); inv.join(); cmpct.join(); fetch.join();
    BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());
}

// P8 arm 2: the same writers during a handler's end transaction (EndAndRelieve via OnBlockReceived on another thread
// while the slots are held by two peers).
BOOST_AUTO_TEST_CASE(p8_headers_inv_cmpct_records_during_handler_end) {
    P8Watchdog wd("p8_headers_inv_cmpct_records_during_handler_end");
    EvRig r;
    for (int n = 1; n <= 10; ++n) { r.Slot(1, n); r.tracker.AdmitBlock(n, H(n), 2); }
    P8Go g;
    std::thread headers([&] { g.Arrive(4); for (int i = 0; i < kP8Iters; ++i) r.Commit(1, r.Msg(1, 1 + (i % 6))); });
    std::thread inv([&] { g.Arrive(4); for (int i = 0; i < kP8Iters; ++i) r.tracker.RecordAnnouncement(2, H(1 + (i % 10)), true); });
    std::thread cmpct([&] { g.Arrive(4); for (int i = 0; i < kP8Iters; ++i) r.tracker.RecordAnnouncement(1, H(1 + (i % 10)), false); });
    std::thread ender([&] {
        g.Arrive(4);
        for (int n = 1; n <= 10; ++n) { r.tracker.OnBlockReceived(H(n), 1); r.tracker.OnBlockReceived(H(n), 2); }
    });
    headers.join(); inv.join(); cmpct.join(); ender.join();
    BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());
    for (int n = 1; n <= 10; ++n) BOOST_CHECK(r.St(1, H(n)) == S::S0);   // every ended slot is gone, none resurrected
}

// P8 arm 3: an AdmitFetch BETWEEN the two clock sections of a headers message, performed by a second thread. The
// admitted slot ends in S3 with exactly one repeat; the control with no interleaving asserts zero repeats.
BOOST_AUTO_TEST_CASE(p8_addblock_between_the_two_clock_sections_from_another_thread) {
    P8Watchdog wd("p8_addblock_between_the_two_clock_sections_from_another_thread");
    {
        EvRig r;
        int passes = 0;
        r.Commit(1, r.Msg(1, 6), [&](bool first) {
            ++passes;
            if (first) { std::thread t([&] { r.Slot(1, 3); }); t.join(); }
        });
        BOOST_CHECK_EQUAL(passes, 2);
        BOOST_CHECK(r.St(1, H(3)) == S::S3);
        BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());
    }
    {   // control: a concurrent but non-interleaving admission (before the commit starts) -> zero repeats
        EvRig r;
        int passes = 0;
        std::thread t([&] { r.Slot(1, 9); });
        t.join();
        r.Commit(1, r.Msg(1, 6), [&](bool) { ++passes; });
        BOOST_CHECK_EQUAL(passes, 1);
        BOOST_CHECK(r.St(1, H(9)) == S::S1);
    }
}

// P8 arm 4: a reorg (ClearAboveHeight) and a peer disconnect during pending handlers and headers commits.
BOOST_AUTO_TEST_CASE(p8_reorg_during_pending_handler) {
    P8Watchdog wd("p8_reorg_during_pending_handler");
    EvRig r;
    P8Go g;
    std::thread headers([&] { g.Arrive(4); for (int i = 0; i < kP8Iters; ++i) r.Commit(1, r.Msg(1, 1 + (i % 6))); });
    std::thread fetch([&] {
        g.Arrive(4);
        for (int i = 0; i < kP8Iters; ++i) { const int n = 1 + (i % 10); r.tracker.AdmitBlock(n, H(n), 1); r.tracker.AdmitBlock(n, H(n), 2); }
    });
    std::thread reorg([&] { g.Arrive(4); for (int i = 0; i < kP8Iters; ++i) r.tracker.ClearAboveHeight(3 + (i % 4)); });
    std::thread handler([&] {
        g.Arrive(4);
        for (int i = 0; i < kP8Iters; ++i) { r.tracker.OnBlockReceived(H(1 + (i % 10)), 1); if ((i % 25) == 24) r.tracker.OnPeerDisconnected(2); }
    });
    headers.join(); fetch.join(); reorg.join(); handler.join();
    BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());
}

// ---- Phase 3 segment 3c: P8 arms that make the tracker-wrapper locks VISIBLE to ThreadSanitizer. The 3b arms were
// clean but could not see a missing m_mutex in RecordAnnouncement or an inverted order in CommitHeaders: every
// tracker projection write runs inside a clock transaction, so the clock mutex already orders the writers and only
// the lock ORDER and the one writer outside the clock mutex (Clear, which swaps m_clock) can expose the tracker lock. ----

// P8 arm 5: lock order. m_mutex then the clock is observed on one thread (inv/cmpct records, admission, end), and then
// the headers commit runs on another. The phases are joined, never concurrent, so a reversed order in a wrapper is
// reported as a lock-order cycle by ThreadSanitizer without ever deadlocking.
BOOST_AUTO_TEST_CASE(p8_tracker_wrapper_lock_order_is_observed_across_threads) {
    P8Watchdog wd("p8_tracker_wrapper_lock_order_is_observed_across_threads");
    EvRig r;
    std::thread records([&] {
        for (int i = 0; i < kP8Iters; ++i) {
            r.tracker.RecordAnnouncement(1, H(1 + (i % 10)), (i & 1) != 0);
            const int n = 1 + (i % 10);
            r.tracker.AdmitBlock(n, H(n), 2);
            r.tracker.OnBlockReceived(H(n), 2);
        }
    });
    records.join();
    std::thread headers([&] { for (int i = 0; i < kP8Iters; ++i) r.Commit(1, r.Msg(1, 1 + (i % 6))); });
    headers.join();
    std::thread again([&] { for (int i = 0; i < kP8Iters; ++i) r.tracker.RecordAnnouncement(1, H(1 + (i % 10)), true); });
    again.join();
    BOOST_CHECK_EQUAL(r.clk->CheckInvariants(), std::string());
}

// P8 arm 6: RecordAnnouncement against Clear() (the one tracker writer that is not inside a clock section: it swaps
// m_clock). Only the tracker m_mutex orders them; with it the recorder always sees one whole clock.
BOOST_AUTO_TEST_CASE(p8_record_announcement_vs_clear_is_ordered_by_the_tracker_lock) {
    P8Watchdog wd("p8_record_announcement_vs_clear_is_ordered_by_the_tracker_lock");
    EvRig r;
    P8Go g;
    std::thread recorder([&] { g.Arrive(2); for (int i = 0; i < 2 * kP8Iters; ++i) r.tracker.RecordAnnouncement(1, H(1 + (i % 10)), true); });
    std::thread clearer([&] { g.Arrive(2); for (int i = 0; i < 2 * kP8Iters; ++i) r.tracker.Clear(); });
    recorder.join(); clearer.join();
    BOOST_CHECK_EQUAL(r.tracker.GetTotalInFlight(), 0);
}

BOOST_AUTO_TEST_SUITE_END()
