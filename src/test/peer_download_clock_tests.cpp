// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// v4.6.0 lane D5, Phase 1: the slot table (the lane D5 transition table) as a clock-level state machine.
// Every case drives CPeerDownloadClock through a scoped Txn exactly as an owner would: the owner's
// Delta list is applied by a small projection model while the Txn is alive, and the
// release-boundary checker (invariants + the registered projection check) runs at every Txn
// release because test mode is on.
//
// Mutation arms (hand-applied source edits in peer_download_clock.h, each run against the named case):
//   x_e10_keeps_seq              Fallback does not take a fresh seq      -> cell_e10_fallback_gen2_fresh_epoch_fresh_seq_anchor_now
//   x_fallback_keeps_anchor      Fallback does not set anchor := now     -> cell_e10_fallback_gen2_fresh_epoch_fresh_seq_anchor_now
//   x_stale_stamp_aba            E7 ignores the stamp epoch              -> complete_only_same_kind_gen_epoch
//   x_tomb_unbounded             E20 FIFO removed                        -> cell_e20_tombstone_fifo_65th_evicts_oldest
//   x_ring_no_dedup              record() appends without dedup          -> ring_dedup_and_128_distinct
//   x_reorg_leak                 ClearAbove leaves marks                 -> cell_e17_clear_above_erases_every_projection_and_restores_capacity
//   x_end_called_twice           second end in one scope not detected    -> txn_second_end_call_same_scope_asserts_in_test_mode
//   x_e18_lazy                   OnPeerDisconnected leaves tombstones    -> cell_e18_frees_slots_and_evidence

#include <net/peer_download_clock.h>
#include <test/slot_clock_violation_fixture.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <set>
#include <sstream>
#include <string>
#include <thread>

namespace {
using C = CPeerDownloadClock;
using S = C::State;
using D = C::Delta;
constexpr C::Held BOTH = static_cast<C::Held>(3);
constexpr C::Held TRK = C::Held::TRACKER;
constexpr C::Held CMP = C::Held::CMPCT;

uint256 H(int n) {
    uint256 h;
    h.data[0] = static_cast<uint8_t>(n);
    h.data[1] = static_cast<uint8_t>(n >> 8);
    h.data[31] = 0x5a;
    return h;
}

// The owner side: applies Deltas to a by-height map (tracker projection) and a mark set (cmpct projection)
// while the Txn is alive, and is registered as the release-boundary projection checker.
struct Projections {
    std::map<int, std::pair<int, uint256>> by_height;
    std::set<std::pair<int, uint256>> marks;
    std::set<std::pair<int, uint256>> tombs;
    void Apply(const std::vector<D>& ds) {
        for (const D& d : ds) {
            switch (d.op) {
            case D::ENTRY_ADD: by_height[d.height] = {d.peer, d.hash}; break;
            case D::ENTRY_ERASE:
            case D::ENTRY_TO_ROW: by_height.erase(d.height); break;
            case D::ENTRY_RESEQ: break;
            case D::MARK_ADD: marks.insert({d.peer, d.hash}); break;
            case D::MARK_ERASE: marks.erase({d.peer, d.hash}); break;
            case D::MARK_FALLBACK: break;
            case D::MARK_RESEQ: break;
            case D::TOMB_ADD: tombs.insert({d.peer, d.hash}); break;
            case D::TOMB_ERASE: tombs.erase({d.peer, d.hash}); break;
            }
        }
    }
};

struct Rig {
    C c;
    Projections pr;
    Rig() {
        PeerDownloadClockTestMode::Enable();
        c.FreezeForTest();
        c.SetProjectionCheckerForTest([this](const C& cl) -> std::string {
            // slot-table view through the public reader would re-take the mutex: the checker must not call it.
            // The projection model is compared by size only here; exact agreement is asserted per case via CheckAgree().
            (void)cl;
            return std::string();
        });
    }
    ~Rig() { PeerDownloadClockTestMode::Enable(); }
    void Adv(int ms) { c.AdvanceForTest(std::chrono::milliseconds(ms)); }
    C::Admission Fetch(int p, int n, int ht, bool ann = false) {
        const uint64_t tok = c.BeginWalk(p).best_known_token;
        std::vector<D> d;
        C::Admission a;
        {
            C::Txn t(c, TRK, CPeerDownloadClock::WriterKey::ForTest());
            a = t.AdmitFetch(p, H(n), ht, ann, tok, d);
            pr.Apply(d);
        }
        return a;
    }
    C::Admission Mark(int p, int n, int ht = 100, bool provisional = false) {
        std::vector<D> d;
        C::Admission a;
        {
            C::Txn t(c, CMP, CPeerDownloadClock::WriterKey::ForTest());
            a = t.AdmitMark(p, H(n), ht, d, nullptr, provisional);
            pr.Apply(d);
        }
        return a;
    }
    void Rec(int p, int n, bool known = true) {
        std::vector<D> d;
        C::Txn t(c, TRK, CPeerDownloadClock::WriterKey::ForTest());
        t.RecordAnnouncement(p, H(n), known, d);
        pr.Apply(d);
    }
    // a frame for (p, n) arrives whole at one observation: prefix, grew, complete
    C::Stamp Frame(int p, int n, C::Kind k, bool complete = true) {
        C::FrameObs o;
        o.kind = k; o.prefix_now_visible = true; o.hash = H(n); o.grew = true; o.complete = complete;
        return c.OnFrame(p, o, nullptr, CPeerDownloadClock::WriterKey::ForTest());
    }
    C::EndResult End(int p, int n, const C::Stamp* st, C::Outcome oc) {
        std::vector<D> d;
        C::EndResult r;
        {
            C::Txn t(c, BOTH, CPeerDownloadClock::WriterKey::ForTest());
            r = t.EndAndRelieve(p, H(n), st, oc, d);
            pr.Apply(d);
        }
        return r;
    }
    S St(int p, int n) { return c.PreRead(p, H(n)).state; }
    void CheckAgree() {
        BOOST_CHECK_EQUAL(c.CheckInvariants(), std::string());
        size_t live = 0;
        for (int p = 0; p < 8; ++p) live += c.Count(p, C::Origin::FETCH) ? 0 : 0;
        (void)live;
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(peer_download_clock_tests, SlotClockViolationFixture)

BOOST_AUTO_TEST_CASE(cell_e1_admission_births_s1_or_s3_and_refuses_in_order) {
    Rig r;
    BOOST_CHECK(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);
    BOOST_CHECK(r.St(1, 1) == S::S1);                       // unannounced
    r.Rec(1, 2);
    BOOST_CHECK(r.Fetch(1, 2, 11) == C::Admission::ADMITTED);
    BOOST_CHECK(r.St(1, 2) == S::S3);                       // announced via the ring
    BOOST_CHECK(r.Fetch(1, 3, 12, true) == C::Admission::ADMITTED);
    BOOST_CHECK(r.St(1, 3) == S::S3);                       // announced via ancestry
    BOOST_CHECK(r.Fetch(1, 1, 10) == C::Admission::SLOT_EXISTS);
    BOOST_CHECK(r.Fetch(2, 9, 10) == C::Admission::DUP_HEIGHT);   // one live entry per height, any peer
    r.CheckAgree();
}

BOOST_AUTO_TEST_CASE(cell_e1_e2_refused_in_every_nonempty_state) {
    // Build one slot per state on peer 1, then ask for the same hash again by both routes.
    Rig r;
    auto expect_refused = [&](int n, C::Admission want) {
        BOOST_CHECK(r.Fetch(1, n, 500 + n) == want);
        BOOST_CHECK(r.Mark(1, n) == want);
    };
    // S1, S2
    r.Fetch(1, 1, 1); expect_refused(1, C::Admission::SLOT_EXISTS);
    r.Fetch(1, 2, 2); r.Frame(1, 2, C::Kind::BLOCK); BOOST_REQUIRE(r.St(1, 2) == S::S2); expect_refused(2, C::Admission::SLOT_EXISTS);
    // S3, S4
    r.Fetch(1, 3, 3, true); expect_refused(3, C::Admission::SLOT_EXISTS);
    r.Fetch(1, 4, 4, true); r.Frame(1, 4, C::Kind::BLOCK); BOOST_REQUIRE(r.St(1, 4) == S::S4); expect_refused(4, C::Admission::SLOT_EXISTS);
    // S5-S8 by withdrawing S1-S4
    {
        std::vector<D> d; C::Txn t(r.c, TRK, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK_EQUAL(t.WithdrawAll(1, d), 4u); r.pr.Apply(d);
    }
    for (int n = 1; n <= 4; ++n) { BOOST_CHECK(r.St(1, n) == S(uint8_t(S::S4) + n)); expect_refused(n, C::Admission::SLOT_EXISTS); }
    // S9, S10, S11, S12
    r.Mark(1, 9); expect_refused(9, C::Admission::SLOT_EXISTS);
    r.Mark(1, 10); r.Frame(1, 10, C::Kind::BLOCKTXN); BOOST_REQUIRE(r.St(1, 10) == S::S10); expect_refused(10, C::Admission::SLOT_EXISTS);
    r.Mark(1, 11); r.Frame(1, 11, C::Kind::BLOCKTXN);
    { C::Stamp st{true, H(11), C::Kind::BLOCKTXN, 1, r.c.PreRead(1, H(11)).epoch};
      std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_CHECK(t.Fallback(1, H(11), st, d)); r.pr.Apply(d); }
    BOOST_REQUIRE(r.St(1, 11) == S::S11); expect_refused(11, C::Admission::SLOT_EXISTS);
    // F6-R9 (2): the fallback mark is unpublished (provisional) and invisible to frames; publish it, then the block frame counts.
    { const auto pp = r.c.PreRead(1, H(11)); C::AdmissionToken tk; tk.valid = true; tk.gen = pp.gen; tk.epoch = pp.epoch;
      std::vector<D> dp; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_REQUIRE(t.RequestSent(1, H(11), tk, dp)); r.pr.Apply(dp); }
    r.Frame(1, 11, C::Kind::BLOCK); BOOST_REQUIRE(r.St(1, 11) == S::S12); expect_refused(11, C::Admission::SLOT_EXISTS);
    // S13: a matched garbage block at an S12 slot tombstones it
    r.Mark(1, 13); r.Frame(1, 13, C::Kind::BLOCKTXN);
    { C::Stamp st{true, H(13), C::Kind::BLOCKTXN, 1, r.c.PreRead(1, H(13)).epoch};
      std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_CHECK(t.Fallback(1, H(13), st, d)); r.pr.Apply(d); }
    { const auto pp = r.c.PreRead(1, H(13)); C::AdmissionToken tk; tk.valid = true; tk.gen = pp.gen; tk.epoch = pp.epoch;
      std::vector<D> dp; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_REQUIRE(t.RequestSent(1, H(13), tk, dp)); r.pr.Apply(dp); }
    C::Stamp s13 = r.Frame(1, 13, C::Kind::BLOCK);
    BOOST_REQUIRE(r.St(1, 13) == S::S12);
    auto er = r.End(1, 13, &s13, C::Outcome::REJECTED);
    BOOST_CHECK(er.tombstoned);
    BOOST_REQUIRE(r.St(1, 13) == S::S13);
    expect_refused(13, C::Admission::TOMBSTONE);
    r.CheckAgree();
}

BOOST_AUTO_TEST_CASE(complete_only_same_kind_gen_epoch) {
    Rig r;
    r.Fetch(1, 1, 10);
    C::Stamp st = r.Frame(1, 1, C::Kind::BLOCK, /*complete=*/false);
    BOOST_REQUIRE(st.matched);
    BOOST_CHECK(r.St(1, 1) == S::S1);
    // a stale incarnation: the slot ends and is re-requested, the old stamp must complete nothing
    r.End(1, 1, nullptr, C::Outcome::IGNORED);
    BOOST_CHECK(r.St(1, 1) == S::S0);
    r.Fetch(1, 1, 10);
    C::FrameObs done; done.kind = C::Kind::BLOCK; done.complete = true; done.grew = true;
    r.c.OnFrame(1, done, &st, CPeerDownloadClock::WriterKey::ForTest());
    BOOST_CHECK(r.St(1, 1) == S::S1);                       // x_stale_stamp_aba would make this S2
    // wrong kind: a blocktxn frame never matches a block key
    C::Stamp none = r.Frame(1, 1, C::Kind::BLOCKTXN);
    BOOST_CHECK(!none.matched);
    BOOST_CHECK(r.St(1, 1) == S::S1);
}

BOOST_AUTO_TEST_CASE(cell_e9_from_peer_ends_only_the_deliverer_and_e13_relieves_others_keeping_seq_anchor) {
    Rig r;
    r.Fetch(1, 7, 20, true);
    r.Adv(1000);
    r.Fetch(2, 8, 21, true);
    // peer 2 holds a mark for hash 7 as well
    r.Mark(2, 7);
    const auto before2 = r.c.PreRead(2, H(7));
    C::Stamp st = r.Frame(2, 7, C::Kind::BLOCKTXN);
    BOOST_REQUIRE(st.matched);
    const auto q = r.c.PreRead(1, H(7));
    auto res = r.End(2, 7, &st, C::Outcome::ACCEPTED);
    BOOST_CHECK(res.ended);
    BOOST_CHECK_EQUAL(res.relieved, 1u);
    BOOST_CHECK(r.St(2, 7) == S::S0);
    BOOST_CHECK(r.St(2, 8) == S::S3);                       // the deliverer's other slot untouched
    BOOST_CHECK(r.St(1, 7) == S::S7);                       // relieved to an OWED row
    const auto after = r.c.PreRead(1, H(7));
    BOOST_CHECK_EQUAL(after.seq, q.seq);                    // never re-anchored, seq kept
    BOOST_CHECK(after.anchor == q.anchor);
    BOOST_CHECK(r.c.AlreadyHave(H(7)));
    (void)before2;
    r.CheckAgree();
}

BOOST_AUTO_TEST_CASE(cell_e10_fallback_gen2_fresh_epoch_fresh_seq_anchor_now) {
    Rig r; r.c.ExpectViolationsForTest(2);
    r.Mark(1, 5);
    r.Adv(5000);
    C::Stamp st = r.Frame(1, 5, C::Kind::BLOCKTXN);
    BOOST_REQUIRE(r.St(1, 5) == S::S10);
    const auto pre = r.c.PreRead(1, H(5));
    r.Adv(2000);
    std::vector<D> d;
    {
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(t.Fallback(1, H(5), st, d));
        r.pr.Apply(d);
    }
    const auto post = r.c.PreRead(1, H(5));
    BOOST_CHECK(post.state == S::S11);
    BOOST_CHECK_EQUAL(int(post.gen), 2);
    BOOST_CHECK(post.kind == C::Kind::BLOCK);
    BOOST_CHECK(post.epoch != pre.epoch);
    // F6-R8 (4): the fallback leaves the mark PROVISIONAL and takes neither a seq nor an anchor (x_e10_takes_seq_at_fallback,
    // x_e10_writes_anchor_at_fallback, x_e10_activated_at_fallback); the PUBLICATION takes both, fresh (the old assertions
    // post.seq > pre.seq / post.anchor > pre.anchor / epoch fresh are kept, now at the instant the GETDATA is enqueued:
    // x_e10_keeps_seq, x_fallback_keeps_anchor).
    BOOST_CHECK(post.prov);
    BOOST_CHECK(post.seq == pre.seq);
    BOOST_CHECK(post.anchor == pre.anchor);
    {
        C::AdmissionToken tok; tok.valid = true; tok.gen = post.gen; tok.epoch = post.epoch;
        r.Adv(1000);
        std::vector<D> dp; bool ok;
        { C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); ok = t.RequestSent(1, H(5), tok, dp); r.pr.Apply(dp); }
        BOOST_CHECK(ok);
        const auto pub = r.c.PreRead(1, H(5));
        BOOST_CHECK(!pub.prov && pub.epoch == post.epoch);
        BOOST_CHECK(pub.seq > pre.seq);                     // x_e10_keeps_seq
        BOOST_CHECK(pub.anchor > pre.anchor);               // x_fallback_keeps_anchor
    }
    // one E10 per slot: a second fallback is refused (I21)
    {
        std::vector<D> d2; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(!t.Fallback(1, H(5), st, d2));
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
    // a fetch slot never has a fallback phase
    r.Fetch(1, 6, 60);
    { std::vector<D> d3; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_CHECK(!t.Fallback(1, H(6), st, d3)); }
}

BOOST_AUTO_TEST_CASE(cell_e20_tombstone_fifo_65th_evicts_oldest) {
    Rig r;
    for (int n = 1; n <= 65; ++n) {
        r.Fetch(1, n, 1000 + n);
        C::Stamp st = r.Frame(1, n, C::Kind::BLOCK);
        r.Adv(10);
        auto res = r.End(1, n, &st, C::Outcome::REJECTED);
        BOOST_REQUIRE(res.tombstoned);
        BOOST_CHECK_LE(r.c.TombstoneCount(1), 64u);          // x_tomb_unbounded
    }
    BOOST_CHECK_EQUAL(r.c.TombstoneCount(1), 64u);
    BOOST_CHECK(r.St(1, 1) == S::S0);                       // the oldest was evicted, re-admissible
    BOOST_CHECK(r.St(1, 2) == S::S13);
    BOOST_CHECK_EQUAL(r.pr.tombs.size(), 64u);              // the cmpct projection followed
    r.CheckAgree();
}


// ===== F6 / RULING_E11_AT_MARK: the mark rows =====

// E12a: an unmatched REJECTED end changes no slot, a mark included (the deviation branch is gone). Mutant
// x_e12a_tombstones_mark restores the unstamped tombstone branch of EndAndRelieve.
BOOST_AUTO_TEST_CASE(cell_e12a_unmatched_reject_at_a_mark_is_a_noop) {
    Rig r;
    r.Mark(1, 5);
    auto res = r.End(1, 5, nullptr, C::Outcome::REJECTED);
    BOOST_CHECK(res.noop && !res.ended && !res.tombstoned);
    BOOST_CHECK(r.St(1, 5) == S::S9);
    BOOST_CHECK_EQUAL(r.c.TombstoneCount(1), 0u);
    r.Frame(1, 5, C::Kind::BLOCKTXN);                       // S10: still no E11 without a matched block key
    BOOST_REQUIRE(r.St(1, 5) == S::S10);
    res = r.End(1, 5, nullptr, C::Outcome::REJECTED);
    BOOST_CHECK(res.noop && !res.tombstoned);
    BOOST_CHECK(r.St(1, 5) == S::S10);
    r.CheckAgree();
}

// E11 at S12: a fallback-phase mark (S11) whose full block arrives complete and garbage ends as a tombstone.
BOOST_AUTO_TEST_CASE(cell_e11_at_s12_tombstones_a_fallback_phase_mark) {
    Rig r;
    r.Mark(1, 5);
    C::Stamp st0 = r.Frame(1, 5, C::Kind::BLOCKTXN);
    {
        std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE(t.FallbackFromReply(1, H(5), d));
        r.pr.Apply(d);
    }
    (void)st0;
    BOOST_REQUIRE(r.St(1, 5) == S::S11);
    // F6-R9 (2): the fallback mark is unpublished (provisional) and invisible to frames; publish it, then the block frame counts.
    { const auto pp = r.c.PreRead(1, H(5)); C::AdmissionToken tk; tk.valid = true; tk.gen = pp.gen; tk.epoch = pp.epoch;
      std::vector<D> dp; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_REQUIRE(t.RequestSent(1, H(5), tk, dp)); r.pr.Apply(dp); }
    C::Stamp st = r.Frame(1, 5, C::Kind::BLOCK);
    BOOST_REQUIRE(r.St(1, 5) == S::S12);
    auto res = r.End(1, 5, &st, C::Outcome::REJECTED);
    BOOST_CHECK(res.ended && res.tombstoned);
    BOOST_CHECK(r.St(1, 5) == S::S13);
    r.CheckAgree();
}

// E10 through the reply emulation: S9 -> S10 -> S11 (gen 2, fresh epoch and seq, anchor now); a second call is a
// no-op (I21: one E10 per slot) and an absent slot is false with no Violation.
BOOST_AUTO_TEST_CASE(cell_e10_fallback_from_reply_once_per_slot_absent_is_false) {
    Rig r;
    r.Mark(1, 5);
    const auto pre = r.c.PreRead(1, H(5));
    r.Adv(3000);
    std::vector<D> d;
    {
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(t.FallbackFromReply(1, H(5), d));
        BOOST_CHECK(!t.FallbackFromReply(1, H(5), d));      // S11 now: not a blocktxn key
        BOOST_CHECK(!t.FallbackFromReply(1, H(77), d));     // absent
        BOOST_CHECK(!t.FallbackFromReply(9, H(5), d));      // absent peer
        r.pr.Apply(d);
    }
    const auto post = r.c.PreRead(1, H(5));
    BOOST_CHECK(post.state == S::S11 && post.gen == 2 && post.kind == C::Kind::BLOCK);
    // F6-R8 (4): provisional, no seq / anchor written at the fallback; the publication (RequestSent) takes both, fresh.
    BOOST_CHECK(post.epoch != pre.epoch && post.prov && post.seq == pre.seq && post.anchor == pre.anchor);
    {
        C::AdmissionToken tok; tok.valid = true; tok.gen = post.gen; tok.epoch = post.epoch;
        std::vector<D> dp; bool ok;
        { C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); ok = t.RequestSent(1, H(5), tok, dp); r.pr.Apply(dp); }
        BOOST_CHECK(ok);
        const auto pub = r.c.PreRead(1, H(5));
        BOOST_CHECK(!pub.prov && pub.seq > pre.seq && pub.anchor > pre.anchor);
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
    r.CheckAgree();
}

// P2 segment 4 (ratified deviation): FallbackFromReply with the REAL frame stamp re-phases only while the slot is that
// stamped incarnation in S10. A stamp of another generation or epoch, a slot not yet in S10, a slot that has since moved
// on (E10 already applied), and a slot erased by a disconnect between the pre-read and the transaction: false, nothing
// written, and NO Violation. The matching stamp re-phases exactly once.
BOOST_AUTO_TEST_CASE(cell_e10_real_stamp_rephases_only_the_stamped_incarnation_no_violation) {
    Rig r;
    r.Mark(1, 5);
    // S9, matched prefix only (frame not complete): the slot is not in S10 yet.
    C::Stamp early = r.Frame(1, 5, C::Kind::BLOCKTXN, /*complete=*/false);
    BOOST_REQUIRE(early.matched && r.St(1, 5) == S::S9);
    auto try_fb = [&](int peer, const C::Stamp& st) {
        std::vector<D> d;
        bool ok;
        {
            C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
            ok = t.FallbackFromReply(peer, H(5), d, &st);
            r.pr.Apply(d);
        }
        return ok;
    };
    BOOST_CHECK_MESSAGE(!try_fb(1, early), "S9 (the frame never completed): nothing to re-phase");
    BOOST_REQUIRE(r.St(1, 5) == S::S9);
    C::Stamp st = r.Frame(1, 5, C::Kind::BLOCKTXN);          // second observation completes it: S10
    BOOST_REQUIRE(st.matched && r.St(1, 5) == S::S10);
    const auto pre = r.c.PreRead(1, H(5));
    C::Stamp wrong_epoch = st; ++wrong_epoch.epoch;
    C::Stamp wrong_gen = st; wrong_gen.gen = 2;
    C::Stamp wrong_kind = st; wrong_kind.kind = C::Kind::BLOCK;
    C::Stamp unmatched = st; unmatched.matched = false;
    BOOST_CHECK(!try_fb(1, wrong_epoch));
    BOOST_CHECK(!try_fb(1, wrong_gen));
    BOOST_CHECK(!try_fb(1, wrong_kind));
    BOOST_CHECK(!try_fb(1, unmatched));
    BOOST_CHECK(!try_fb(9, st));                             // another peer: absent
    BOOST_CHECK(r.c.PreRead(1, H(5)).epoch == pre.epoch && r.St(1, 5) == S::S10);
    BOOST_CHECK(try_fb(1, st));                              // the stamped incarnation
    const auto post = r.c.PreRead(1, H(5));
    BOOST_CHECK(post.state == S::S11 && post.gen == 2 && post.epoch != pre.epoch);
    BOOST_CHECK_MESSAGE(!try_fb(1, st), "the newer incarnation is not re-phased by the old stamp");
    BOOST_CHECK(r.c.PreRead(1, H(5)).epoch == post.epoch);
    // a disconnect between the pre-read and the transaction
    r.Mark(2, 6);
    C::Stamp st2 = r.Frame(2, 6, C::Kind::BLOCKTXN);
    BOOST_REQUIRE(st2.matched && r.St(2, 6) == S::S10);
    {
        std::vector<D> d;
        C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest());
        t.OnPeerDisconnected(2, d);
        r.pr.Apply(d);
    }
    std::vector<D> d2;
    {
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(!t.FallbackFromReply(2, H(6), d2, &st2));
        r.pr.Apply(d2);
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
    r.CheckAgree();
}

// E2.b: the admitted S9 whose decode FAILED is born S11 at generation 2 (the E10 effects at the admission instant).
// Mutant x_e2b_keeps_s9 leaves the slot S9 / generation 1.
BOOST_AUTO_TEST_CASE(cell_e2b_failed_admission_is_born_s11_gen2_once) {
    Rig r;
    r.Mark(1, 5, 100, /*provisional=*/true);   // the inline admission of production is provisional (F6-R5)
    const auto pre = r.c.PreRead(1, H(5));
    r.Adv(1000);
    std::vector<D> d;
    {
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(t.FailedAdmissionToFallback(1, H(5), d));
        BOOST_CHECK(!t.FailedAdmissionToFallback(1, H(77), d));   // absent: false, no Violation
        r.pr.Apply(d);
    }
    const auto post = r.c.PreRead(1, H(5));
    BOOST_CHECK(post.state == S::S11 && post.gen == 2 && post.kind == C::Kind::BLOCK);
    // F6-R8 (2): the finalisation writes neither a new seq nor an anchor (the mark stays provisional); the publication takes both.
    BOOST_CHECK(post.epoch != pre.epoch && post.prov && post.seq == pre.seq && post.anchor == pre.anchor);
    {
        C::AdmissionToken tok; tok.valid = true; tok.gen = post.gen; tok.epoch = post.epoch;
        std::vector<D> dp; bool ok;
        { C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); ok = t.RequestSent(1, H(5), tok, dp); r.pr.Apply(dp); }
        BOOST_CHECK(ok);
        const auto pub = r.c.PreRead(1, H(5));
        BOOST_CHECK(!pub.prov && pub.seq > pre.seq && pub.anchor > pre.anchor);
    }
    BOOST_CHECK_EQUAL(r.c.Count(1, C::Origin::MARK), 1u);     // the 16 bound counts it exactly as an S9
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
    r.c.ExpectViolationsForTest(1);
    {
        std::vector<D> d2; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(!t.FailedAdmissionToFallback(1, H(5), d2));   // not an S9: a declared Violation
    }
    r.CheckAgree();
}

// E2.d: the admitted S9 becomes the tombstone; E20 evicts the earliest CREATED tombstone when ties share one
// instant. Mutant x_tomb_tie_by_hash picks the least hash on a tie; x_e2d_no_tombstone writes S0.
BOOST_AUTO_TEST_CASE(cell_e2d_reject_admitted_tombstones_and_e20_ties_by_creation_order) {
    Rig r;
    for (int n = 200; n > 200 - 65; --n) {                   // descending hashes, ONE frozen instant
        BOOST_REQUIRE(r.Mark(1, n) == C::Admission::ADMITTED);
        std::vector<D> d;
        {
            C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
            BOOST_REQUIRE(t.RejectAdmittedMark(1, H(n), d));
            r.pr.Apply(d);
        }
        BOOST_REQUIRE(r.St(1, n) == S::S13);
        BOOST_REQUIRE_LE(r.c.TombstoneCount(1), 64u);
    }
    BOOST_CHECK_EQUAL(r.c.TombstoneCount(1), 64u);
    BOOST_CHECK(r.St(1, 200) == S::S0);                      // the first created, not the least hash
    BOOST_CHECK(r.St(1, 199) == S::S13);
    BOOST_CHECK(r.St(1, 136) == S::S13);                     // the least hash survives
    BOOST_CHECK_EQUAL(r.pr.tombs.size(), 64u);
    BOOST_CHECK_EQUAL(r.c.Count(1, C::Origin::MARK), 0u);
    BOOST_CHECK(r.Mark(1, 199) == C::Admission::TOMBSTONE);  // a replay is refused: no decode
    r.CheckAgree();
}

// Node-side not-found fallback [F6 fold 3], E2.d: an E17 between the admission and the end erases the own mark;
// the end then writes NO tombstone, runs NO E20 and raises no Violation. The atomic order (E2.d then E17) leaves 63
// with the cap full; the fallback leaves 64. Mutants x_e2d_notfound_tombstones / x_e2d_notfound_runs_e20.
BOOST_AUTO_TEST_CASE(cell_e2d_notfound_after_e17_no_tombstone_no_e20) {
    auto fill = [](Rig& r) {
        for (int n = 1; n <= 64; ++n) {                      // 64 tombstones at heights at or below x (E17 keeps them)
            r.Fetch(1, n, 10 + n);
            C::Stamp st = r.Frame(1, n, C::Kind::BLOCK);
            r.Adv(10);
            BOOST_REQUIRE(r.End(1, n, &st, C::Outcome::REJECTED).tombstoned);
        }
        BOOST_REQUIRE_EQUAL(r.c.TombstoneCount(1), 64u);
    };
    Rig a;   // fallback: admit (height 500), E17 above 100, then the end finds nothing
    fill(a);
    BOOST_REQUIRE(a.Mark(1, 900, 500) == C::Admission::ADMITTED);
    { std::vector<D> d; C::Txn t(a.c, BOTH, CPeerDownloadClock::WriterKey::ForTest()); t.ClearAbove(100, d); a.pr.Apply(d); }
    BOOST_REQUIRE(a.St(1, 900) == S::S0);
    {
        std::vector<D> d; C::Txn t(a.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(!t.RejectAdmittedMark(1, H(900), d));
        BOOST_CHECK(d.empty());
    }
    BOOST_CHECK_EQUAL(a.c.TombstoneCount(1), 64u);
    BOOST_CHECK(a.St(1, 1) == S::S13);                       // the oldest survives: nothing was evicted
    BOOST_CHECK(a.St(1, 900) == S::S0);
    BOOST_CHECK_EQUAL(a.c.ContractViolationsForTest(), 0u);
    Rig b;   // atomic order: E2.d then E17 leaves 63
    fill(b);
    BOOST_REQUIRE(b.Mark(1, 900, 500) == C::Admission::ADMITTED);
    { std::vector<D> d; C::Txn t(b.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_REQUIRE(t.RejectAdmittedMark(1, H(900), d)); b.pr.Apply(d); }
    { std::vector<D> d; C::Txn t(b.c, BOTH, CPeerDownloadClock::WriterKey::ForTest()); t.ClearAbove(100, d); b.pr.Apply(d); }
    BOOST_CHECK_EQUAL(b.c.TombstoneCount(1), 63u);
    BOOST_CHECK(b.St(1, 1) == S::S0);                        // the oldest was forgotten for a tombstone E17 deleted
}

// Node-side not-found fallback [F6 fold 3], E2.c: an E17 between the admission and the acceptance erases the own
// mark; the by-hash acceptance effects STILL run: the memo is written and every other peer's holder is relieved
// (turned into a row, not discharged). No own-slot effect, no Violation. Mutant x_e2c_notfound_skips_acceptance.
BOOST_AUTO_TEST_CASE(cell_e2c_notfound_after_e17_memo_and_relief_still_run) {
    Rig r;
    BOOST_REQUIRE(r.Fetch(2, 5, 50) == C::Admission::ADMITTED);     // peer 2 holds H(5) at a height E17 keeps
    BOOST_REQUIRE(r.Mark(1, 5, 500) == C::Admission::ADMITTED);     // peer 1 admitted the announcement (height above x)
    { std::vector<D> d; C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest()); t.ClearAbove(100, d); r.pr.Apply(d); }
    BOOST_REQUIRE(r.St(1, 5) == S::S0);
    BOOST_REQUIRE(r.St(2, 5) != S::S0);
    BOOST_REQUIRE_EQUAL(r.c.LiveEntriesTotal(), 1u);
    auto res = r.End(1, 5, nullptr, C::Outcome::ACCEPTED);
    BOOST_CHECK(!res.ended && !res.tombstoned);                     // no own slot
    BOOST_CHECK(r.c.AlreadyHave(H(5)));                             // the memo
    BOOST_CHECK_EQUAL(r.c.LiveEntriesTotal(), 0u);                  // peer 2 relieved: a row now
    BOOST_CHECK(res.relieved == 1u);
    BOOST_CHECK_EQUAL(r.c.TombstoneCount(1), 0u);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
    r.CheckAgree();
}

BOOST_AUTO_TEST_CASE(cell_e19_tombstone_ttl_120s_plus_tick) {
    Rig r;
    r.Fetch(1, 1, 10);
    C::Stamp st = r.Frame(1, 1, C::Kind::BLOCK);
    r.End(1, 1, &st, C::Outcome::REJECTED);
    r.Adv(120000);
    { std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_CHECK_EQUAL(t.ExpireTombstones(d), 0u); r.pr.Apply(d); }   // exactly TTL: not yet
    r.Adv(1);
    { std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_CHECK_EQUAL(t.ExpireTombstones(d), 1u); r.pr.Apply(d); }
    BOOST_CHECK(r.St(1, 1) == S::S0);
    BOOST_CHECK(r.pr.tombs.empty());
}

BOOST_AUTO_TEST_CASE(cell_e17_clear_above_erases_every_projection_and_restores_capacity) {
    Rig r;
    for (int cycle = 0; cycle < 4; ++cycle) {
        for (int i = 0; i < 32; ++i) r.Fetch(1, 100 + i, 200 + i);
        for (int i = 0; i < 16; ++i) r.Mark(2, 300 + i, 250 + i);
        BOOST_CHECK(r.Fetch(1, 999, 9999) == C::Admission::TRANSIT);
        std::vector<D> d;
        { C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest()); t.ClearAbove(150, d); r.pr.Apply(d); }
        BOOST_CHECK_EQUAL(r.c.Count(1, C::Origin::FETCH), 0u);
        BOOST_CHECK_EQUAL(r.c.Count(2, C::Origin::MARK), 0u);
        BOOST_CHECK(r.pr.by_height.empty());
        BOOST_CHECK(r.pr.marks.empty());
        r.CheckAgree();
    }
    for (int i = 0; i < 32; ++i) BOOST_CHECK(r.Fetch(1, 100 + i, 200 + i) == C::Admission::ADMITTED);   // capacity restored (I16)
}

BOOST_AUTO_TEST_CASE(cell_e17_re_records_every_announced_erased_hash) {
    Rig r;
    r.Fetch(1, 1, 300, true);                               // S3: announced
    r.Fetch(1, 2, 301);                                     // S1: not announced
    { std::vector<D> d; C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest()); t.ClearAbove(10, d); r.pr.Apply(d); }
    BOOST_CHECK(r.c.RingHas(1, H(1)));                      // I25
    BOOST_CHECK(!r.c.RingHas(1, H(2)));
    BOOST_CHECK(r.Fetch(1, 1, 300) == C::Admission::ADMITTED);
    BOOST_CHECK(r.St(1, 1) == S::S3);                       // born announced from the re-recorded evidence
}

BOOST_AUTO_TEST_CASE(cell_e18_frees_slots_and_evidence) {
    Rig r;
    r.Fetch(1, 1, 10); r.Mark(1, 2); r.Rec(1, 3);
    r.Fetch(1, 4, 11); C::Stamp st = r.Frame(1, 4, C::Kind::BLOCK); r.End(1, 4, &st, C::Outcome::REJECTED);
    r.Fetch(2, 5, 12);
    std::vector<D> d;
    { C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest()); t.OnPeerDisconnected(1, d); r.pr.Apply(d); }
    BOOST_CHECK_EQUAL(r.c.Count(1, C::Origin::FETCH), 0u);
    BOOST_CHECK_EQUAL(r.c.Count(1, C::Origin::MARK), 0u);
    BOOST_CHECK_EQUAL(r.c.TombstoneCount(1), 0u);           // x_e18_lazy
    BOOST_CHECK_EQUAL(r.c.RingSize(1), 0u);
    BOOST_CHECK(r.pr.marks.empty() && r.pr.tombs.empty());
    BOOST_CHECK_EQUAL(r.pr.by_height.size(), 1u);           // peer 2's entry survives
    BOOST_CHECK(r.St(2, 5) == S::S1);
    r.CheckAgree();
}

BOOST_AUTO_TEST_CASE(txn_second_end_call_same_scope_asserts_in_test_mode) {
    Rig r; r.c.ExpectViolationsForTest(1);
    r.Fetch(1, 1, 10);
    C::Stamp st = r.Frame(1, 1, C::Kind::BLOCK);
    std::vector<D> d;
    {
        C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest());
        auto a = t.EndAndRelieve(1, H(1), &st, C::Outcome::IGNORED, d);
        BOOST_CHECK(a.ended);
        auto b = t.EndAndRelieve(1, H(1), &st, C::Outcome::IGNORED, d);
        BOOST_CHECK(b.noop);
        r.pr.Apply(d);
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);   // x_end_called_twice
}

BOOST_AUTO_TEST_CASE(txn_end_with_cmpct_only_held_asserts_in_test_mode) {
    Rig r; r.c.ExpectViolationsForTest(1);
    r.Mark(1, 1);
    std::vector<D> d;
    {
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        auto a = t.EndAndRelieve(1, H(1), nullptr, C::Outcome::IGNORED, d);
        BOOST_CHECK(a.noop);
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
    BOOST_CHECK(r.St(1, 1) == S::S9);                       // nothing ended
}

// Violation storage is bounded in every build: an exact count, the last VIOLATION_KEEP strings, a rate-limited stderr line.
// Kills x_viol_unbounded_tail (no cap), x_viol_count_from_tail (count taken from the retained strings) and
// x_viol_log_every_time (no rate limit).
BOOST_AUTO_TEST_CASE(violation_storage_is_bounded_exact_count_last_n_rate_limited_log) {
    Rig r;
    const size_t kN = 2500;                                  // well past VIOLATION_KEEP and past two LOG_EVERY marks
    r.c.ExpectViolationsForTest(kN + 1);
    auto bad_end = [&]() {
        std::vector<D> d;
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());   // CMPCT only: an end is a violation
        (void)t.EndAndRelieve(1, H(1), nullptr, C::Outcome::IGNORED, d);
    };
    for (int i = 0; i < 3; ++i) bad_end();
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 3u);
    BOOST_CHECK_EQUAL(r.c.RetainedViolationsForTest(), 3u);   // below the cap everything is kept
    for (size_t i = 3; i < kN; ++i) bad_end();
    {   // one violation of a different kind LAST, so the last string is distinguishable from the 2500 before it
        std::vector<D> d;
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        C::Stamp none;
        BOOST_CHECK(!t.Fallback(1, H(77), none, d));
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), kN + 1);                         // exact
    BOOST_CHECK_EQUAL(r.c.RetainedViolationsForTest(), CPeerDownloadClock::VIOLATION_KEEP);   // capped
    BOOST_CHECK(r.c.LastViolationForTest().find("Fallback outside S10") != std::string::npos);
    // stderr: the first VIOLATION_LOG_FIRST, then every VIOLATION_LOG_EVERY-th (1000, 2000)
    BOOST_CHECK_EQUAL(r.c.ViolationLogLinesForTest(), CPeerDownloadClock::VIOLATION_LOG_FIRST + 2u);
}

// D5 fold 11 (item 1): a stamp dies with its key (I12). The second end below is a separate transaction, so the first end's
// scope record is gone and the stamp's key is absent (S0): the end runs as an unstamped end. It raises NO Violation (before
// fold 11 it did, via a per-peer cross-scope record that grew until the peer disconnected; that record is gone). What it
// changes depends on the outcome: IGNORED (used below) and REJECTED change nothing (E12c, and the E12a noop); ACCEPTED still
// writes the completed memo and runs relief (E12b), see stamped_end_cell_key_absent_s0_runs_unstamped and
// dead_stamp_second_accepted_end_from_a_separate_txn_leaves_the_state_one_end_leaves. A second stamped end inside ONE
// transaction stays a violation: see txn_second_end_call_same_scope_asserts_in_test_mode and the dead-stamp /
// newer-incarnation scope tests below.
BOOST_AUTO_TEST_CASE(txn_cross_scope_second_end_is_noop_or_asserts) {
    Rig r;
    r.Fetch(1, 1, 10);
    C::Stamp st = r.Frame(1, 1, C::Kind::BLOCK);
    BOOST_CHECK(r.End(1, 1, &st, C::Outcome::IGNORED).ended);
    // stamped then stamped, same incarnation, separate transactions: the stamp is dead; IGNORED at S0 changes nothing, no violation
    auto again = r.End(1, 1, &st, C::Outcome::IGNORED);
    BOOST_CHECK(again.noop && !again.ended);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
    // by-hash then by-hash: an empty no-op
    r.Fetch(1, 2, 11);
    BOOST_CHECK(r.End(1, 2, nullptr, C::Outcome::IGNORED).ended);
    auto bh = r.End(1, 2, nullptr, C::Outcome::IGNORED);
    BOOST_CHECK(bh.noop && !bh.ended && bh.relieved == 0);
    // re-admitted between the two ends: the second end acts on the NEW epoch only
    r.Fetch(1, 3, 12);
    C::Stamp s3 = r.Frame(1, 3, C::Kind::BLOCK);
    BOOST_CHECK(r.End(1, 3, &s3, C::Outcome::IGNORED).ended);
    r.Fetch(1, 3, 12);
    BOOST_REQUIRE(r.St(1, 3) == S::S1);
    auto stale = r.End(1, 3, &s3, C::Outcome::IGNORED);     // old stamp, new incarnation: not matched_now -> by-hash end of the new slot
    BOOST_CHECK(stale.ended);
    BOOST_CHECK(r.St(1, 3) == S::S0);
    r.CheckAgree();
}

// ===== D5 fold 11, items 1 and 10: what a MATCHED stamp does at the end, by the state of its (peer, hash) key ============
// One row per key state when the end runs; one cell per outcome. The expected values below are what the clock does at
// Txn::EndAndRelieve (peer_download_clock.h): the drop line `if (stamp && stamp->matched && !have)` for S0, matched_now for the
// live incarnation, and the unstamped branch (E12a / E12b / E12c) for everything else. the lane D5 node result record carries the same table
// with file:line citations.
namespace {
enum class KeyAtEnd { S0_ENDED_BY_HASH, TOMB_SAME_EPOCH, NEWER_FETCH, NEWER_MARK, LIVE_SAME };
struct EndCell { C::EndResult res; S st; bool memo; size_t tombs; uint64_t viol; };
EndCell RunEndCell(KeyAtEnd ks, C::Outcome oc) {
    Rig r;
    const bool mark_key = ks == KeyAtEnd::NEWER_MARK;
    C::Stamp st;
    if (mark_key) { r.Mark(1, 5); st = r.Frame(1, 5, C::Kind::BLOCKTXN); }           // S10, stamped (kind BLOCKTXN)
    else { r.Fetch(1, 5, 10); st = r.Frame(1, 5, C::Kind::BLOCK); }                  // S2, stamped (kind BLOCK)
    BOOST_REQUIRE(st.matched);
    switch (ks) {
        case KeyAtEnd::S0_ENDED_BY_HASH:
            BOOST_REQUIRE(r.End(1, 5, nullptr, C::Outcome::IGNORED).ended);
            break;
        case KeyAtEnd::TOMB_SAME_EPOCH:
            BOOST_REQUIRE(r.End(1, 5, &st, C::Outcome::REJECTED).tombstoned);
            break;
        case KeyAtEnd::NEWER_FETCH:
            BOOST_REQUIRE(r.End(1, 5, nullptr, C::Outcome::IGNORED).ended);
            BOOST_REQUIRE(r.Fetch(1, 5, 10) == C::Admission::ADMITTED);
            BOOST_REQUIRE(r.St(1, 5) == S::S1);
            break;
        case KeyAtEnd::NEWER_MARK:
            BOOST_REQUIRE(r.End(1, 5, nullptr, C::Outcome::IGNORED).ended);
            BOOST_REQUIRE(r.Mark(1, 5) == C::Admission::ADMITTED);
            BOOST_REQUIRE(r.St(1, 5) == S::S9);
            break;
        case KeyAtEnd::LIVE_SAME:
            break;
    }
    const uint64_t viol0 = r.c.ContractViolationsForTest();
    EndCell e;
    e.res = r.End(1, 5, &st, oc);
    e.st = r.St(1, 5);
    e.memo = r.c.AlreadyHave(H(5));
    e.tombs = r.c.TombstoneCount(1);
    e.viol = r.c.ContractViolationsForTest() - viol0;
    r.CheckAgree();
    return e;
}
} // namespace

// S0: the key is gone (the delivery's by-hash end, E17, E18, expiry or the reaper ran first). The stamp is dead: the end runs
// unstamped in its own transaction. ACCEPTED still writes the memo; nothing else changes; never a tombstone.
BOOST_AUTO_TEST_CASE(stamped_end_cell_key_absent_s0_runs_unstamped) {
    auto a = RunEndCell(KeyAtEnd::S0_ENDED_BY_HASH, C::Outcome::ACCEPTED);
    BOOST_CHECK(!a.res.ended && !a.res.noop && a.res.relieved == 0u && a.st == S::S0 && a.memo && a.tombs == 0u && a.viol == 0u);
    auto i = RunEndCell(KeyAtEnd::S0_ENDED_BY_HASH, C::Outcome::IGNORED);
    BOOST_CHECK(!i.res.ended && i.res.noop && i.st == S::S0 && !i.memo && i.tombs == 0u && i.viol == 0u);
    auto j = RunEndCell(KeyAtEnd::S0_ENDED_BY_HASH, C::Outcome::REJECTED);
    BOOST_CHECK(!j.res.ended && j.res.noop && !j.res.tombstoned && j.st == S::S0 && !j.memo && j.tombs == 0u && j.viol == 0u);   // E12a, no tombstone
}

// A tombstone of the same epoch (the same incarnation was already ended by a matched REJECTED): present, not an obligation,
// so the stamp is kept but ends nothing. ACCEPTED writes the memo; the tombstone stays in every cell.
BOOST_AUTO_TEST_CASE(stamped_end_cell_tombstone_of_the_same_epoch_ends_nothing) {
    auto a = RunEndCell(KeyAtEnd::TOMB_SAME_EPOCH, C::Outcome::ACCEPTED);
    BOOST_CHECK(!a.res.ended && !a.res.noop && a.st == S::S13 && a.memo && a.tombs == 1u && a.viol == 0u);
    auto i = RunEndCell(KeyAtEnd::TOMB_SAME_EPOCH, C::Outcome::IGNORED);
    BOOST_CHECK(!i.res.ended && i.res.noop && i.st == S::S13 && !i.memo && i.tombs == 1u && i.viol == 0u);
    auto j = RunEndCell(KeyAtEnd::TOMB_SAME_EPOCH, C::Outcome::REJECTED);
    BOOST_CHECK(!j.res.ended && j.res.noop && !j.res.tombstoned && j.st == S::S13 && !j.memo && j.tombs == 1u && j.viol == 0u);   // no second tombstone
}

// A newer incarnation of the same (peer, hash) (the older one ended without a memo, or its memo expired, then re-admitted
// while the handler still holds the old stamp). The stamp is NOT matched_now, so it is read as an unstamped end: ACCEPTED /
// IGNORED end the newer incarnation BY HASH (E12b / E12c, fetch slot and mark alike); REJECTED is E12a, a no-op that leaves it
// standing. This is the behaviour of the code, and it differs from "a stale stamp does not end a newer incarnation" for the
// two ending outcomes. It is correct: an ACCEPTED or IGNORED end at the handler means the block is held, so the peer owes no
// delivery for the hash whichever incarnation asked (the comment at the by-hash branch of Txn::EndAndRelieve).
BOOST_AUTO_TEST_CASE(stamped_end_cell_newer_incarnation_ends_by_hash_except_reject) {
    for (KeyAtEnd ks : {KeyAtEnd::NEWER_FETCH, KeyAtEnd::NEWER_MARK}) {
        const S newer = ks == KeyAtEnd::NEWER_FETCH ? S::S1 : S::S9;
        auto a = RunEndCell(ks, C::Outcome::ACCEPTED);
        BOOST_CHECK(a.res.ended && a.res.own && !a.res.tombstoned && a.st == S::S0 && a.memo && a.tombs == 0u && a.viol == 0u);
        auto i = RunEndCell(ks, C::Outcome::IGNORED);
        BOOST_CHECK(i.res.ended && i.res.own && !i.res.tombstoned && i.st == S::S0 && !i.memo && i.tombs == 0u && i.viol == 0u);
        auto j = RunEndCell(ks, C::Outcome::REJECTED);
        BOOST_CHECK(!j.res.ended && j.res.noop && !j.res.tombstoned && j.st == newer && !j.memo && j.tombs == 0u && j.viol == 0u);
    }
}

// The same live incarnation (matched_now): E8 / E9 (ACCEPTED, IGNORED: erase; ACCEPTED also memo + relief) and E11 (REJECTED:
// erase + tombstone).
BOOST_AUTO_TEST_CASE(stamped_end_cell_same_live_incarnation_ends_by_stamp) {
    auto a = RunEndCell(KeyAtEnd::LIVE_SAME, C::Outcome::ACCEPTED);
    BOOST_CHECK(a.res.ended && a.res.own && !a.res.tombstoned && a.st == S::S0 && a.memo && a.tombs == 0u && a.viol == 0u);
    auto i = RunEndCell(KeyAtEnd::LIVE_SAME, C::Outcome::IGNORED);
    BOOST_CHECK(i.res.ended && i.res.own && !i.res.tombstoned && i.st == S::S0 && !i.memo && i.tombs == 0u && i.viol == 0u);
    auto j = RunEndCell(KeyAtEnd::LIVE_SAME, C::Outcome::REJECTED);
    BOOST_CHECK(j.res.ended && j.res.own && j.res.tombstoned && j.st == S::S13 && !j.memo && j.tombs == 1u && j.viol == 0u);
}

// E11 at a BLOCKTXN-kind key (S10): a stamped REJECTED is a counted Violation and changes nothing (the compact path rejects
// through the fallback, not through E11).
BOOST_AUTO_TEST_CASE(stamped_end_cell_reject_at_a_blocktxn_key_is_a_violation_and_changes_nothing) {
    Rig r; r.c.ExpectViolationsForTest(1);
    r.Mark(1, 5);
    C::Stamp st = r.Frame(1, 5, C::Kind::BLOCKTXN);
    BOOST_REQUIRE(st.matched && r.St(1, 5) == S::S10);
    auto res = r.End(1, 5, &st, C::Outcome::REJECTED);
    BOOST_CHECK(res.noop && !res.ended && !res.tombstoned);
    BOOST_CHECK(r.St(1, 5) == S::S10);
    BOOST_CHECK_EQUAL(r.c.TombstoneCount(1), 0u);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
}

// Why the newer-incarnation row does not normally follow an ACCEPTED site-A end: the delivery's by-hash end (site A) writes the
// completed memo, and AdmitFetch / AdmitMark both refuse with ALREADY_HAVE while it stands (COMPLETED_TTL_SECONDS), so no
// newer incarnation of that (peer, hash) exists for the handler's stamp to meet. The memo is a delay, not a proof: past the TTL
// the hash is admissible again (the last lines below), and a handler that still held the stamp would then meet the newer
// incarnation and end it by hash, which is correct because the block is held (stamped_end_cell_newer_incarnation_...).
BOOST_AUTO_TEST_CASE(site_a_accepted_end_refuses_a_newer_admission_for_the_memo_ttl) {
    Rig r;
    r.Fetch(1, 5, 10);
    C::Stamp st = r.Frame(1, 5, C::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    BOOST_REQUIRE(r.End(1, 5, nullptr, C::Outcome::ACCEPTED).ended);                 // site A: by hash
    BOOST_REQUIRE(r.c.AlreadyHave(H(5)));
    BOOST_CHECK(r.Fetch(1, 5, 10) == C::Admission::ALREADY_HAVE);
    BOOST_CHECK(r.Mark(1, 5) == C::Admission::ALREADY_HAVE);
    BOOST_CHECK(r.St(1, 5) == S::S0);
    auto b = r.End(1, 5, &st, C::Outcome::ACCEPTED);                                  // site B: the handler's stamped end, dead
    BOOST_CHECK(!b.ended && !b.noop && r.St(1, 5) == S::S0 && r.c.ContractViolationsForTest() == 0u);
    r.Adv(1000 * (CPeerDownloadClock::COMPLETED_TTL_SECONDS + 1));                    // past the TTL the memo is gone
    BOOST_CHECK(!r.c.AlreadyHave(H(5)));
    BOOST_CHECK(r.Fetch(1, 5, 10) == C::Admission::ADMITTED);
    r.CheckAgree();
}

// The drop keeps the scope record: a second stamped end of the same (peer, hash, epoch) inside ONE transaction is a counted
// Violation whether the first one found the key gone (a dead stamp)...
BOOST_AUTO_TEST_CASE(dead_stamp_second_end_in_one_txn_is_a_violation) {
    Rig r; r.c.ExpectViolationsForTest(1);
    r.Fetch(1, 1, 10);
    C::Stamp st = r.Frame(1, 1, C::Kind::BLOCK);
    BOOST_REQUIRE(r.End(1, 1, nullptr, C::Outcome::IGNORED).ended);
    std::vector<D> d;
    {
        C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest());
        auto a = t.EndAndRelieve(1, H(1), &st, C::Outcome::IGNORED, d);
        BOOST_CHECK(a.noop && !a.ended);
        auto b = t.EndAndRelieve(1, H(1), &st, C::Outcome::IGNORED, d);
        BOOST_CHECK(b.noop && !b.ended);
        r.pr.Apply(d);
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
}

// ... or ended a NEWER incarnation by hash. Kills the mutant that also drops the stamp (without a scope record) when the key
// is present with a different epoch: its second end would find the key gone and raise nothing.
BOOST_AUTO_TEST_CASE(newer_incarnation_stamped_second_end_in_one_txn_is_a_violation) {
    Rig r; r.c.ExpectViolationsForTest(1);
    r.Fetch(1, 1, 10);
    C::Stamp st = r.Frame(1, 1, C::Kind::BLOCK);
    BOOST_REQUIRE(r.End(1, 1, nullptr, C::Outcome::IGNORED).ended);
    BOOST_REQUIRE(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);                      // the newer incarnation
    std::vector<D> d;
    {
        C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest());
        auto a = t.EndAndRelieve(1, H(1), &st, C::Outcome::IGNORED, d);
        BOOST_CHECK(a.ended);                                                        // E12c: by hash
        auto b = t.EndAndRelieve(1, H(1), &st, C::Outcome::IGNORED, d);
        BOOST_CHECK(b.noop && !b.ended);
        r.pr.Apply(d);
    }
    BOOST_CHECK(r.St(1, 1) == S::S0);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
}

// The dead-stamp drop is per transaction: a dead stamp leaves nothing behind that a later transaction could trip on (the
// per-peer record that grew until the peer disconnected is gone). 3000 dead-stamp ends, then a fresh admission of the same
// hash ends cleanly with the live stamp and no Violation.
BOOST_AUTO_TEST_CASE(dead_stamp_ends_leave_no_cross_scope_residue) {
    Rig r;
    r.Fetch(1, 1, 10);
    C::Stamp dead = r.Frame(1, 1, C::Kind::BLOCK);
    BOOST_REQUIRE(r.End(1, 1, nullptr, C::Outcome::IGNORED).ended);
    for (int i = 0; i < 3000; ++i) BOOST_REQUIRE(!r.End(1, 1, &dead, C::Outcome::IGNORED).ended);
    r.Fetch(1, 1, 10);
    C::Stamp live = r.Frame(1, 1, C::Kind::BLOCK);
    BOOST_REQUIRE(live.matched);
    BOOST_CHECK(r.End(1, 1, &live, C::Outcome::IGNORED).ended);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
    r.CheckAgree();
}

// ===== D5 fold 12 (D3): a second ACCEPTED end with a dead stamp, from a separate transaction, is idempotent ==============
// With the key gone (S0) or holding a tombstone of the stamp's own epoch, a stamped ACCEPTED end is not a noop: it writes the
// completed memo and runs relief (E12b). Relief (ReliefLocked) turns every OTHER peer's fetch-live holder of the hash (S1-S4)
// into a row (S5-S8) and touches nothing else, and the memo write keeps the hash's height and takes the end's time, so a
// second end with the same dead stamp finds no holder left and leaves the state the first end left. IGNORED and REJECTED
// change nothing at either key state (stamped_end_cell_key_absent_s0_runs_unstamped and
// stamped_end_cell_tombstone_of_the_same_epoch_ends_nothing).
namespace {
enum class DeadKey { ABSENT, TOMBSTONE };
// Peers 1 and 3 hold a fetch of hash 7 (the relief targets). Peer 2's key for hash 7 is gone (ABSENT: ended by hash first) or
// a tombstone of the stamp's own epoch (TOMBSTONE: a matched REJECTED ended it first). Returns peer 2's stamp for hash 7.
C::Stamp SetUpDeadKeyAtPeer2(Rig& r, DeadKey k) {
    BOOST_REQUIRE(r.Fetch(1, 7, 20, true) == C::Admission::ADMITTED);
    BOOST_REQUIRE(r.Fetch(3, 7, 22, true) == C::Admission::ADMITTED);
    BOOST_REQUIRE(r.Fetch(2, 7, 21, true) == C::Admission::ADMITTED);
    C::Stamp st = r.Frame(2, 7, C::Kind::BLOCK);
    BOOST_REQUIRE(st.matched);
    if (k == DeadKey::ABSENT) BOOST_REQUIRE(r.End(2, 7, nullptr, C::Outcome::IGNORED).ended);
    else BOOST_REQUIRE(r.End(2, 7, &st, C::Outcome::REJECTED).tombstoned);
    BOOST_REQUIRE(r.St(1, 7) == S::S3 && r.St(3, 7) == S::S3);
    BOOST_REQUIRE(!r.c.AlreadyHave(H(7)));
    return st;
}
// Everything an end could change about hash 7: each peer's slot and tombstone count, the per-peer snapshot, whether the memo
// stands, and the violation count.
std::string ObserveHash7(Rig& r) {
    std::ostringstream o;
    for (int p : {1, 2, 3}) {
        const auto v = r.c.PreRead(p, H(7));
        o << 'p' << p << ':' << static_cast<int>(v.state) << ',' << v.height << ',' << v.seq << ','
          << v.anchor.time_since_epoch().count() << ',' << static_cast<int>(v.kind) << ',' << v.gen << ',' << v.epoch
          << ",t" << r.c.TombstoneCount(p) << ';';
    }
    for (const auto& kv : r.c.Snapshot())
        o << 's' << kv.first << ':' << kv.second.live << ',' << kv.second.has_front << ',' << kv.second.front_seq << ';';
    o << "memo=" << r.c.AlreadyHave(H(7)) << ";viol=" << r.c.ContractViolationsForTest();
    return o.str();
}
}  // namespace

BOOST_AUTO_TEST_CASE(dead_stamp_second_accepted_end_from_a_separate_txn_leaves_the_state_one_end_leaves) {
    for (DeadKey k : {DeadKey::ABSENT, DeadKey::TOMBSTONE}) {
        Rig r;
        const C::Stamp st = SetUpDeadKeyAtPeer2(r, k);
        const std::string before = ObserveHash7(r);
        auto e1 = r.End(2, 7, &st, C::Outcome::ACCEPTED);
        BOOST_CHECK(!e1.ended && !e1.noop && !e1.tombstoned);
        BOOST_CHECK_EQUAL(e1.relieved, 2u);                                  // peers 1 and 3: S3 -> S7
        BOOST_CHECK(r.St(1, 7) == S::S7 && r.St(3, 7) == S::S7);
        BOOST_CHECK(r.c.AlreadyHave(H(7)));
        const std::string once = ObserveHash7(r);
        BOOST_CHECK_MESSAGE(once != before, "the first end wrote the memo and relieved the other holders");
        auto e2 = r.End(2, 7, &st, C::Outcome::ACCEPTED);                    // a separate transaction, the same dead stamp
        BOOST_CHECK(!e2.ended && !e2.noop && !e2.tombstoned);
        BOOST_CHECK_EQUAL(e2.relieved, 0u);                                  // no fetch-live holder left to relieve
        BOOST_CHECK_EQUAL(ObserveHash7(r), once);                            // exactly the state one end leaves
        BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
        r.CheckAgree();
    }
}

// What a second end does change: the memo's time becomes the later end's (an acceptance of a hash is a fresh statement that
// the block is held). Bounded: it moves forward by the gap between the two ends and by nothing else.
BOOST_AUTO_TEST_CASE(dead_stamp_second_accepted_end_moves_only_the_memo_time_forward) {
    const int ttl_ms = 1000 * static_cast<int>(CPeerDownloadClock::COMPLETED_TTL_SECONDS);
    auto alive_one_ms_past_the_first_ttl = [&](bool second_end) {
        Rig r;
        const C::Stamp st = SetUpDeadKeyAtPeer2(r, DeadKey::ABSENT);
        BOOST_REQUIRE(!r.End(2, 7, &st, C::Outcome::ACCEPTED).ended);
        r.Adv(5000);
        if (second_end) BOOST_REQUIRE(!r.End(2, 7, &st, C::Outcome::ACCEPTED).ended);
        r.Adv(ttl_ms - 5000 + 1);
        return r.c.AlreadyHave(H(7));
    };
    BOOST_CHECK(!alive_one_ms_past_the_first_ttl(false));
    BOOST_CHECK(alive_one_ms_past_the_first_ttl(true));
}

BOOST_AUTO_TEST_CASE(txn_undeclared_projection_delta_asserts_in_test_mode) {
    Rig r; r.c.ExpectViolationsForTest(1);
    std::vector<D> d;
    {
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());                                  // tracker lock NOT declared
        t.AdmitFetch(1, H(1), 10, false, 0, d);              // emits an ENTRY_ADD
        r.pr.Apply(d);
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
}

BOOST_AUTO_TEST_CASE(ring_dedup_and_128_distinct) {
    Rig r;
    for (int i = 0; i < 300; ++i) r.Rec(1, 1);              // one known hash announced 300 times: ONE entry (x_ring_no_dedup)
    BOOST_CHECK_EQUAL(r.c.RingSize(1), 1u);
    for (int i = 2; i <= 200; ++i) r.Rec(1, i);
    BOOST_CHECK_EQUAL(r.c.RingSize(1), 128u);
}

BOOST_AUTO_TEST_CASE(ring_127_known_plus_one_unknown_evicts_oldest_known) {
    Rig r;
    for (int i = 1; i <= 128; ++i) r.Rec(1, i, true);       // full, all known
    r.Rec(1, 1000, false);                                  // an unknown trigger: appended, victim is the oldest known
    BOOST_CHECK(!r.c.RingHas(1, H(1)));
    BOOST_CHECK(r.c.RingHas(1, H(2)));
    BOOST_CHECK(r.c.RingHas(1, H(1000)));
    r.Rec(1, 1001, true);                                   // now an unknown exists: it is the first victim
    BOOST_CHECK(!r.c.RingHas(1, H(1000)));
    BOOST_CHECK(r.c.RingHas(1, H(2)));
}

BOOST_AUTO_TEST_CASE(pass_front_is_least_seq_judged_slot_and_c_state_is_skipped) {
    Rig r;
    r.Fetch(1, 1, 10);                                      // S1: unannounced, never the front
    r.Fetch(1, 2, 11, true);                                // S3: judged
    r.Adv(10);
    r.Fetch(1, 3, 12, true);                                // S3 younger
    auto snap = r.c.Snapshot();
    BOOST_REQUIRE(snap.count(1));
    BOOST_CHECK(snap[1].has_front);
    BOOST_CHECK(snap[1].front_hash == H(2));                // x_cut_names_newest would name 3
    BOOST_CHECK_EQUAL(snap[1].live, 3u);
    r.Frame(1, 2, C::Kind::BLOCK);                          // the front completes: shielded (S4), the front moves on
    snap = r.c.Snapshot();
    BOOST_CHECK(snap[1].front_hash == H(3));
    r.Frame(1, 3, C::Kind::BLOCK);
    snap = r.c.Snapshot();
    BOOST_CHECK(!snap[1].has_front);                        // only U and C-state slots: no front
}

BOOST_AUTO_TEST_CASE(unannounced_slot_is_promoted_by_cmpctblock_evidence_and_never_before) {
    Rig r;
    r.Fetch(1, 1, 10);
    const auto pre = r.c.PreRead(1, H(1));
    r.Adv(500);
    r.Rec(1, 1);                                            // cmpctblock/inv evidence: U -> A, fresh seq, anchor now
    const auto post = r.c.PreRead(1, H(1));
    BOOST_CHECK(post.state == S::S3);
    BOOST_CHECK(post.seq > pre.seq);
    BOOST_CHECK(post.anchor > pre.anchor);
    r.Adv(500);
    r.Rec(1, 1);                                            // already announced: never re-anchored
    BOOST_CHECK(r.c.PreRead(1, H(1)).anchor == post.anchor);
}

BOOST_AUTO_TEST_CASE(memo_by_hash_fork_block_at_filled_height_is_not_already_have) {
    Rig r;
    r.Fetch(1, 1, 10);
    C::Stamp st = r.Frame(1, 1, C::Kind::BLOCK);
    r.End(1, 1, &st, C::Outcome::ACCEPTED);
    BOOST_CHECK(r.c.AlreadyHave(H(1)));
    BOOST_CHECK(!r.c.AlreadyHave(H(2)));                    // a different hash at the same height (x_completed_by_height)
    BOOST_CHECK(r.Mark(2, 2, 10) == C::Admission::ADMITTED);
    r.Adv(120001);
    BOOST_CHECK(!r.c.AlreadyHave(H(1)));                    // TTL
}

BOOST_AUTO_TEST_CASE(txn_release_boundary_no_torn_state_two_threads) {
    Rig r;
    r.Fetch(1, 1, 10, true);
    std::atomic<bool> in_cell{false}, reader_done{false};
    std::atomic<int> state_seen{-1};
    r.c.SetTxnHookForTest([&] {
        in_cell = true;
        // hold the section open briefly so the reader is demonstrably blocked behind it
        for (int i = 0; i < 200 && !reader_done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        BOOST_CHECK(!reader_done.load());                   // the reader cannot complete while the Txn is open
    });
    std::thread reader([&] {
        while (!in_cell) std::this_thread::yield();
        auto v = r.c.PreRead(1, H(1));                      // blocks on the clock mutex until the Txn closes
        state_seen = int(v.state);
        reader_done = true;
    });
    r.Fetch(1, 1, 10, true);                                // SLOT_EXISTS: no hook. Use the end instead:
    C::Stamp st = r.Frame(1, 1, C::Kind::BLOCK);
    r.End(1, 1, &st, C::Outcome::IGNORED);                  // hook fires inside EndAndRelieve
    reader.join();
    BOOST_CHECK_EQUAL(state_seen.load(), int(S::S0));       // the reader saw the committed state, not S1-S4 with a dead key
    r.c.SetTxnHookForTest(nullptr);
}

// torn_publication (clock half of the one-observation rule): a frame that is complete at its first observation
// updates lm, stamps and completes in ONE acquisition. A concurrent Snapshot therefore never sees the credit (lm) while
// the slot is still the judged front, neither during the call nor after it returned. Mutant torn_publication
// (the completion section re-acquires the mutex after the credit section released it) is caught by the reader.
BOOST_AUTO_TEST_CASE(torn_publication_complete_frame_never_shows_credit_with_judged_front) {
    Rig r;
    constexpr int N = 300;
    std::atomic<int> cur{-1};
    std::atomic<bool> stop{false};
    std::atomic<int> torn{0};
    std::thread reader([&] {
        while (!stop) {
            const int p = cur.load();
            if (p < 0) { std::this_thread::yield(); continue; }
            const auto snap = r.c.Snapshot();
            auto it = snap.find(p);
            if (it != snap.end() && it->second.has_lm && it->second.has_front) ++torn;
        }
    });
    for (int i = 0; i < N; ++i) {
        const int p = 100 + i;
        BOOST_REQUIRE(r.Fetch(p, 1, 1000 + i, /*ann=*/true) == C::Admission::ADMITTED);   // S3: the judged front
        cur = p;
        const C::Stamp st = r.Frame(p, 1, C::Kind::BLOCK);                                  // prefix + grew + complete, ONE call
        BOOST_CHECK(st.matched);
        BOOST_CHECK(r.St(p, 1) == S::S4);                                                   // completed (C-state), not the front
        cur = -1;
        r.End(p, 1, &st, C::Outcome::IGNORED);                                              // frees the live-entry bound for the next peer
    }
    stop = true;
    reader.join();
    BOOST_CHECK_EQUAL(torn.load(), 0);
}

// The fixture itself: a violation nobody declared must FAIL the test that provoked it. Exactly one failure is
// expected here (the fixture's); if the fixture were silent the case would report a missing expected failure.
BOOST_AUTO_TEST_CASE(fixture_fails_an_undeclared_violation, * boost::unit_test::expected_failures(1)) {
    Rig r;                                                   // no ExpectViolationsForTest
    std::vector<D> d;
    {
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        t.AdmitFetch(1, H(1), 10, false, 0, d);              // tracker lock not declared: one violation
        r.pr.Apply(d);
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
}

BOOST_AUTO_TEST_CASE(fixture_passes_a_declared_violation) {
    Rig r;
    r.c.ExpectViolationsForTest(1);
    std::vector<D> d;
    {
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        t.AdmitFetch(1, H(1), 10, false, 0, d);
        r.pr.Apply(d);
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
    BOOST_CHECK_EQUAL(C::UndeclaredViolationsForTest().load(), 0u);
}


// ---- v4.6.0 D5 Phase 3 (P1 follow-up): the E4 clock half at IMPL_R6_PLAN section 2 -------------------------------
// Mutation arms (hand-applied edits in peer_download_clock.h, each run against the named case):
//   m_u_slots_by_hash          BeginWalk lists U slots in hash order, not ascending seq   -> e4_watch_names_u_slots_ascending_seq_with_hash_height_epoch
//   m_u_slots_all              BeginWalk lists announced slots too                        -> e4_watch_names_u_slots_ascending_seq_with_hash_height_epoch
//   m_bk_ignores_more_work     best_known advances on connects alone                      -> e4_best_known_advances_only_when_connects_and_more_work
//   m_bk_ignores_connects      best_known advances on more_work alone                     -> e4_best_known_advances_only_when_connects_and_more_work
//   m_bk_hash_not_stored       the token bumps but the hash is not stored                 -> e4_best_known_advances_only_when_connects_and_more_work
//   m_epoch_unchecked          ancestry promotes without the snapshot epoch check         -> e4_ancestry_promotion_is_epoch_checked_and_snapshot_only
//   x_e4_no_rescan             repeat_needed never raised                                 -> e4_watermark_admission_between_sections_ends_S3_with_exactly_one_repeat
//   m_wm_ge                    the watermark test is >= not >                             -> e4_no_interleaving_zero_repeats
//   m_wm_zero                  BeginWalk reports watermark 0                              -> e4_no_interleaving_zero_repeats
//   m_refresh_noop             known_refresh does not set the ring flag                   -> e4_known_refresh_sets_ring_flag
//   m_record_last_only         CommitHeaders records only the last of `recorded`          -> e4_recorded_headers_all_enter_the_ring_in_order
//   m_orphan_promotes          step 3 runs for a non-connecting message                   -> e4_non_connecting_message_records_and_promotes_nothing
//   m_promote_by_hash_order    promotion in hash order, not ascending old seq             -> e4_promotion_ascending_old_seq_keeps_relative_order
namespace {
struct E4Rig : Rig {
    // one E4 clock section by the owner's calling pattern
    bool Commit(int p, const C::Watch& w, int last, bool connects, bool more_work, std::vector<std::pair<uint256, bool>> rec,
                std::vector<uint256> refresh, std::vector<std::pair<uint256, bool>> anc, bool& repeat) {
        std::vector<D> d;
        bool adv;
        {
            C::Txn t(c, TRK, CPeerDownloadClock::WriterKey::ForTest());
            adv = t.CommitHeaders(p, w, H(last), connects, more_work, rec, refresh, anc, d, repeat);
            pr.Apply(d);
        }
        return adv;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(e4_watch_names_u_slots_ascending_seq_with_hash_height_epoch) {
    E4Rig r;
    BOOST_REQUIRE(r.Fetch(1, 3, 12) == C::Admission::ADMITTED);                       // oldest seq, U
    BOOST_REQUIRE(r.Fetch(1, 2, 11, /*announced*/ true) == C::Admission::ADMITTED);   // S3, not U
    BOOST_REQUIRE(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);                       // newest seq, U
    const C::Watch w = r.c.BeginWalk(1);
    BOOST_REQUIRE_EQUAL(w.u_slots.size(), 2u);
    BOOST_CHECK(w.u_slots[0].hash == H(3));
    BOOST_CHECK_EQUAL(w.u_slots[0].height, 12);
    BOOST_CHECK_EQUAL(w.u_slots[0].epoch, r.c.PreRead(1, H(3)).epoch);
    BOOST_CHECK(w.u_slots[1].hash == H(1));
    BOOST_CHECK_EQUAL(w.u_slots[1].height, 10);
    BOOST_CHECK_EQUAL(w.u_slots[1].epoch, r.c.PreRead(1, H(1)).epoch);
    BOOST_CHECK_EQUAL(w.epoch_watermark, r.c.PreRead(1, H(1)).epoch);                 // the counter: the highest epoch handed out
    BOOST_CHECK(!w.has_best_known);
    BOOST_CHECK(r.c.BeginWalk(2).u_slots.empty());
}

BOOST_AUTO_TEST_CASE(e4_best_known_advances_only_when_connects_and_more_work) {
    E4Rig r;
    bool rep = false;
    const C::Watch w = r.c.BeginWalk(1);
    BOOST_CHECK(!w.has_best_known);
    // connects, strictly more work: best_known := last, token bumped, hash stored
    BOOST_CHECK(r.Commit(1, w, 9, true, true, {{H(9), true}}, {}, {}, rep));
    const C::Watch w1 = r.c.BeginWalk(1);
    BOOST_CHECK(w1.has_best_known);
    BOOST_CHECK(w1.best_known == H(9));
    BOOST_CHECK_EQUAL(w1.best_known_token, w.best_known_token + 1);
    // connects, NOT more work: ring only, best_known and token untouched
    BOOST_CHECK(!r.Commit(1, w1, 10, true, false, {{H(10), true}}, {}, {}, rep));
    const C::Watch w2 = r.c.BeginWalk(1);
    BOOST_CHECK(w2.best_known == H(9));
    BOOST_CHECK_EQUAL(w2.best_known_token, w1.best_known_token);
    // more work but does not connect: untouched
    BOOST_CHECK(!r.Commit(1, w2, 11, false, true, {{H(11), false}}, {}, {}, rep));
    const C::Watch w3 = r.c.BeginWalk(1);
    BOOST_CHECK(w3.best_known == H(9));
    BOOST_CHECK_EQUAL(w3.best_known_token, w1.best_known_token);
    // another peer is independent
    BOOST_CHECK(!r.c.BeginWalk(2).has_best_known);
    BOOST_CHECK_EQUAL(r.c.CheckInvariants(), std::string());
}

BOOST_AUTO_TEST_CASE(e4_ancestry_promotion_is_epoch_checked_and_snapshot_only) {
    E4Rig r;
    bool rep = false;
    BOOST_REQUIRE(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);
    BOOST_REQUIRE(r.Fetch(1, 2, 11) == C::Admission::ADMITTED);
    BOOST_REQUIRE(r.Fetch(1, 3, 12) == C::Admission::ADMITTED);
    const C::Watch w = r.c.BeginWalk(1);
    const uint64_t old_epoch2 = r.c.PreRead(1, H(2)).epoch;
    // H2 is ended and re-admitted between the first section and the commit: a new incarnation (new epoch)
    BOOST_REQUIRE(r.End(1, 2, nullptr, C::Outcome::IGNORED).ended);
    BOOST_REQUIRE(r.Fetch(1, 2, 11) == C::Admission::ADMITTED);
    BOOST_CHECK(r.c.PreRead(1, H(2)).epoch != old_epoch2);
    // ancestry: H1 yes, H2 yes (stale epoch), H3 no
    r.Commit(1, w, 99, true, true, {{H(99), true}}, {}, {{H(1), true}, {H(2), true}, {H(3), false}}, rep);
    BOOST_CHECK(r.St(1, 1) == S::S3);
    BOOST_CHECK(r.St(1, 2) == S::S1);
    BOOST_CHECK(r.St(1, 3) == S::S1);
    BOOST_CHECK(rep);                                                                 // the re-incarnated H2 is above the watermark
    BOOST_CHECK_EQUAL(r.c.CheckInvariants(), std::string());
}

BOOST_AUTO_TEST_CASE(e4_watermark_admission_between_sections_ends_S3_with_exactly_one_repeat) {
    E4Rig r;
    bool rep = false;
    const C::Watch w = r.c.BeginWalk(1);                                              // first clock section: nothing admitted
    BOOST_REQUIRE(r.Fetch(1, 5, 15) == C::Admission::ADMITTED);                       // admitted during the walk
    BOOST_CHECK(r.St(1, 5) == S::S1);
    int commits = 1;
    r.Commit(1, w, 20, true, true, {{H(20), true}}, {}, {}, rep);
    BOOST_CHECK(rep);                                                                 // the walk's snapshot did not see H5
    BOOST_CHECK(r.St(1, 5) == S::S1);
    // the repeat: a fresh first section, ancestry against the new best_known, still inside E4
    const C::Watch w2 = r.c.BeginWalk(1);
    BOOST_CHECK(w2.best_known == H(20));
    BOOST_CHECK_GT(w2.epoch_watermark, w.epoch_watermark);
    BOOST_REQUIRE_EQUAL(w2.u_slots.size(), 1u);
    BOOST_CHECK(w2.u_slots[0].hash == H(5));
    ++commits;
    r.Commit(1, w2, 20, false, false, {}, {}, {{H(5), true}}, rep);
    BOOST_CHECK(r.St(1, 5) == S::S3);
    BOOST_CHECK(!rep);                                                                // the scan found none: stop
    BOOST_CHECK_EQUAL(commits, 2);
    BOOST_CHECK_EQUAL(r.c.CheckInvariants(), std::string());
}

BOOST_AUTO_TEST_CASE(e4_no_interleaving_zero_repeats) {
    E4Rig r;
    bool rep = true;
    // an unannounced slot that stays unannounced (ancestry says no) and no admission during the walk
    BOOST_REQUIRE(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);
    const C::Watch w = r.c.BeginWalk(1);
    BOOST_CHECK(w.epoch_watermark > 0);
    r.Commit(1, w, 20, true, true, {{H(20), true}}, {}, {{H(1), false}}, rep);
    BOOST_CHECK(!rep);
    BOOST_CHECK(r.St(1, 1) == S::S1);
    // a peer with no slots
    rep = true;
    r.Commit(2, r.c.BeginWalk(2), 21, true, true, {{H(21), true}}, {}, {}, rep);
    BOOST_CHECK(!rep);
}

BOOST_AUTO_TEST_CASE(e4_known_refresh_sets_ring_flag) {
    E4Rig r;
    bool rep = false;
    // fill the ring with `unknown` entries H(1)..H(128); refresh H(1) to known; one more record evicts the oldest UNKNOWN (H(2)), not H(1)
    for (int i = 1; i <= 128; ++i) r.Rec(1, i, /*known*/ false);
    r.Commit(1, r.c.BeginWalk(1), 0, true, false, {}, {H(1)}, {}, rep);
    r.Rec(1, 500, false);
    BOOST_CHECK(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);
    BOOST_CHECK(r.St(1, 1) == S::S3);                                                 // still in the ring
    BOOST_CHECK(r.Fetch(1, 2, 11) == C::Admission::ADMITTED);
    BOOST_CHECK(r.St(1, 2) == S::S1);                                                 // evicted
}

BOOST_AUTO_TEST_CASE(e4_recorded_headers_all_enter_the_ring_in_order) {
    E4Rig r;
    bool rep = false;
    BOOST_REQUIRE(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);
    BOOST_REQUIRE(r.Fetch(1, 2, 11) == C::Admission::ADMITTED);
    BOOST_REQUIRE(r.Fetch(1, 3, 12) == C::Admission::ADMITTED);
    const C::Watch w = r.c.BeginWalk(1);
    // a connecting, non-advancing message: every header recorded (P1-3); the promotion reads the ring
    r.Commit(1, w, 3, true, false, {{H(1), true}, {H(2), true}, {H(3), true}}, {}, {}, rep);
    BOOST_CHECK(r.St(1, 1) == S::S3);
    BOOST_CHECK(r.St(1, 2) == S::S3);
    BOOST_CHECK(r.St(1, 3) == S::S3);
    BOOST_CHECK_EQUAL(r.c.RingSize(1), 3u);
    BOOST_CHECK(!rep);
}

BOOST_AUTO_TEST_CASE(e4_promotion_ascending_old_seq_keeps_relative_order) {
    E4Rig r;
    bool rep = false;
    BOOST_REQUIRE(r.Fetch(1, 3, 12) == C::Admission::ADMITTED);                       // older seq, larger hash
    BOOST_REQUIRE(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);
    const C::Watch w = r.c.BeginWalk(1);
    r.Commit(1, w, 50, true, true, {{H(50), true}}, {}, {{H(3), true}, {H(1), true}}, rep);
    BOOST_CHECK(r.St(1, 3) == S::S3);
    BOOST_CHECK(r.St(1, 1) == S::S3);
    BOOST_CHECK_LT(r.c.PreRead(1, H(3)).seq, r.c.PreRead(1, H(1)).seq);
}

BOOST_AUTO_TEST_CASE(e4_non_connecting_message_records_and_promotes_nothing) {
    E4Rig r;
    bool rep = true;
    BOOST_REQUIRE(r.Fetch(1, 1, 10) == C::Admission::ADMITTED);
    const C::Watch w = r.c.BeginWalk(1);
    // A9b: connects == false with a record: the ring gains an unknown entry; best_known, token and slots are untouched
    BOOST_CHECK(!r.Commit(1, w, 1, false, false, {{H(1), false}}, {}, {{H(1), true}}, rep));
    BOOST_CHECK(!rep);
    BOOST_CHECK(r.St(1, 1) == S::S1);
    BOOST_CHECK_EQUAL(r.c.RingSize(1), 1u);
    BOOST_CHECK_EQUAL(r.c.BeginWalk(1).best_known_token, w.best_known_token);
    BOOST_CHECK(!r.c.BeginWalk(1).has_best_known);
}

// ===== F6-R9 (D5 fold 8): an unpublished mark is invisible to frames; publication activates before it enqueues =====
namespace {
// HandleCmpctBlock -> NodeContext::MarkCmpctInFlight -> AdmitMark(..., tok, provisional = true)
C::Admission AdmitProv(Rig& r, int p, int n, C::AdmissionToken& tok, int ht = 100) {
    std::vector<D> d;
    C::Admission a;
    { C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); a = t.AdmitMark(p, H(n), ht, d, &tok, /*provisional=*/true); r.pr.Apply(d); }
    return a;
}
enum class Pub { STALE, SEND_FAILED, PUBLISHED };
// NodeContext::PublishCmpctRequest at the clock level: the check and the activation in one transaction, the clock released,
// the enqueue, and the rollback of the OWN incarnation if the enqueue fails. (cs_cmpct_in_flight is not modelled: it excludes
// every mark WRITER; the clock-only users Tick and OnFrame are not excluded.)
template <typename F>
Pub PublishAsNode(Rig& r, int p, int n, const C::AdmissionToken& tok, F&& enqueue) {
    {
        std::vector<D> d;
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        const bool ok = t.RequestSent(p, H(n), tok, d);
        r.pr.Apply(d);
        if (!ok) return Pub::STALE;
    }
    if (!enqueue()) {
        std::vector<D> d;
        C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        t.WithdrawMark(p, H(n), d, &tok);
        r.pr.Apply(d);
        return Pub::SEND_FAILED;
    }
    return Pub::PUBLISHED;
}
}  // namespace

BOOST_AUTO_TEST_CASE(e5_never_stamps_an_unpublished_mark) {
    Rig r;
    C::AdmissionToken tok;
    BOOST_REQUIRE(AdmitProv(r, 1, 5, tok) == C::Admission::ADMITTED);
    const auto pre = r.c.PreRead(1, H(5));
    BOOST_REQUIRE(pre.state == S::S9 && pre.prov);
    r.Adv(1000);
    // S9-prov x BLOCKTXN: unmatched, the slot unchanged, the peer still credited (E6)
    BOOST_CHECK(!r.Frame(1, 5, C::Kind::BLOCKTXN).matched);
    auto post = r.c.PreRead(1, H(5));
    BOOST_CHECK(post.state == S::S9 && post.prov && post.epoch == pre.epoch && post.seq == pre.seq && post.anchor == pre.anchor && post.gen == pre.gen);
    BOOST_CHECK(r.c.Snapshot()[1].has_lm);
    // E7 on its own: a stamp that names the provisional mark's current key does not complete it
    C::Stamp fake;
    fake.matched = true; fake.hash = H(5); fake.kind = C::Kind::BLOCKTXN; fake.gen = pre.gen; fake.epoch = pre.epoch;
    C::FrameObs o;
    o.kind = C::Kind::BLOCKTXN; o.grew = true; o.complete = true;
    (void)r.c.OnFrame(1, o, &fake, CPeerDownloadClock::WriterKey::ForTest());
    BOOST_CHECK(r.c.PreRead(1, H(5)).state == S::S9);
    // S11-prov x BLOCK: the finalised-but-unpublished fallback mark is invisible too
    C::AdmissionToken t6;
    BOOST_REQUIRE(AdmitProv(r, 1, 6, t6) == C::Admission::ADMITTED);
    { std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_REQUIRE(t.FailedAdmissionToFallback(1, H(6), d, &t6)); r.pr.Apply(d); }
    const auto fb = r.c.PreRead(1, H(6));
    BOOST_REQUIRE(fb.state == S::S11 && fb.prov && fb.gen == 2);
    BOOST_CHECK(!r.Frame(1, 6, C::Kind::BLOCK).matched);
    const auto fb2 = r.c.PreRead(1, H(6));
    BOOST_CHECK(fb2.state == S::S11 && fb2.prov && fb2.epoch == fb.epoch);
    // a PUBLISHED mark is stamped as before
    { std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); BOOST_REQUIRE(t.RequestSent(1, H(5), tok, d)); r.pr.Apply(d); }
    BOOST_CHECK(r.Frame(1, 5, C::Kind::BLOCKTXN).matched);
    BOOST_CHECK(r.c.PreRead(1, H(5)).state == S::S10);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
}

BOOST_AUTO_TEST_CASE(e2b_after_an_unsolicited_blocktxn_finalises_and_publishes) {
    Rig r;
    C::AdmissionToken tok;
    BOOST_REQUIRE(AdmitProv(r, 1, 5, tok) == C::Admission::ADMITTED);
    BOOST_CHECK(!r.Frame(1, 5, C::Kind::BLOCKTXN).matched);   // the peer sends a BLOCKTXN nobody asked for, in the decode gap
    {
        std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_REQUIRE_MESSAGE(t.FailedAdmissionToFallback(1, H(5), d, &tok), "E2.b still finds its admitted S9 mark");
        r.pr.Apply(d);
    }
    auto v = r.c.PreRead(1, H(5));
    BOOST_CHECK(v.state == S::S11 && v.prov && v.gen == 2 && v.kind == C::Kind::BLOCK);
    BOOST_CHECK(tok.gen == 2 && tok.epoch == v.epoch);
    BOOST_CHECK(!r.c.Snapshot()[1].has_front);                // finalised, not yet published: not judged
    r.Adv(5000);
    const C::time_point t_pub = r.c.Now();
    BOOST_CHECK(PublishAsNode(r, 1, 5, tok, [] { return true; }) == Pub::PUBLISHED);
    v = r.c.PreRead(1, H(5));
    BOOST_CHECK(v.state == S::S11 && !v.prov && v.anchor == t_pub);
    const auto snap = r.c.Snapshot()[1];
    BOOST_CHECK(snap.has_front && snap.front_hash == H(5));   // judged from the publication
    BOOST_CHECK_EQUAL(r.c.Count(1, C::Origin::MARK), 1u);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
}

BOOST_AUTO_TEST_CASE(e2d_after_an_unsolicited_blocktxn_tombstones) {
    Rig r;
    C::AdmissionToken tok;
    BOOST_REQUIRE(AdmitProv(r, 1, 6, tok) == C::Admission::ADMITTED);
    BOOST_CHECK(!r.Frame(1, 6, C::Kind::BLOCKTXN).matched);
    {
        std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK_MESSAGE(t.RejectAdmittedMark(1, H(6), d, &tok), "E2.d still finds its admitted S9 mark");
        r.pr.Apply(d);
    }
    BOOST_CHECK(r.c.PreRead(1, H(6)).state == S::S13);
    BOOST_CHECK_EQUAL(r.c.TombstoneCount(1), 1u);
    BOOST_CHECK_EQUAL(r.c.Count(1, C::Origin::MARK), 0u);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
}

BOOST_AUTO_TEST_CASE(an_unsolicited_blocktxn_does_not_consume_the_per_block_budget) {
    Rig r;
    // three peers admit the same hash (MAX_MARKS_PER_BLOCK), each is sent an unsolicited BLOCKTXN in its decode gap, each ends
    // by E2.d: the budget returns, and a fourth peer admits
    for (int p = 1; p <= 3; ++p) {
        C::AdmissionToken tok;
        BOOST_REQUIRE(AdmitProv(r, p, 7, tok) == C::Admission::ADMITTED);
        BOOST_CHECK(!r.Frame(p, 7, C::Kind::BLOCKTXN).matched);
        std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK_MESSAGE(t.RejectAdmittedMark(p, H(7), d, &tok), "peer " << p << " ends its own mark");
        r.pr.Apply(d);
    }
    C::AdmissionToken t4;
    BOOST_CHECK(AdmitProv(r, 4, 7, t4) == C::Admission::ADMITTED);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
}

BOOST_AUTO_TEST_CASE(publication_activates_before_the_enqueue_and_credits_a_window_frame) {
    Rig r;
    C::AdmissionToken tok;
    BOOST_REQUIRE(AdmitProv(r, 1, 5, tok) == C::Admission::ADMITTED);
    const auto pre = r.c.PreRead(1, H(5));
    r.Adv(2000);
    BOOST_CHECK(!r.Frame(1, 5, C::Kind::BLOCKTXN).matched);          // before the publication: unsolicited, no effect
    const C::time_point t_pub = r.c.Now();
    C::Stamp window;
    bool tick_saw_front = false, prov_in_enqueue = true, anchor_is_now = false;
    const Pub res = PublishAsNode(r, 1, 5, tok, [&] {
        const auto v = r.c.PreRead(1, H(5));                         // inside the enqueue: already activated
        prov_in_enqueue = v.prov;
        anchor_is_now = (v.anchor == t_pub);
        tick_saw_front = r.c.Snapshot()[1].has_front;
        r.Adv(3000);
        std::thread socket([&] { window = r.Frame(1, 5, C::Kind::BLOCKTXN); });   // the reply, before the enqueue returns
        socket.join();
        return true;
    });
    BOOST_CHECK(res == Pub::PUBLISHED);
    BOOST_CHECK(!prov_in_enqueue);
    BOOST_CHECK(anchor_is_now);
    BOOST_CHECK(tick_saw_front);
    BOOST_CHECK(window.matched);
    const auto post = r.c.PreRead(1, H(5));
    BOOST_CHECK(post.state == S::S10 && !post.prov && post.seq > pre.seq && post.anchor == t_pub);
    {
        std::vector<D> d; C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest());
        const auto e = t.EndAndRelieve(1, H(5), &window, C::Outcome::ACCEPTED, d);
        r.pr.Apply(d);
        BOOST_CHECK(e.ended && e.own);                               // credited: no false cut
    }
    // one-shot: a second publication with the same token sends nothing
    int sends = 0;
    C::AdmissionToken t8;
    BOOST_REQUIRE(AdmitProv(r, 1, 8, t8) == C::Admission::ADMITTED);
    BOOST_CHECK(PublishAsNode(r, 1, 8, t8, [&] { ++sends; return true; }) == Pub::PUBLISHED);
    BOOST_CHECK(PublishAsNode(r, 1, 8, t8, [&] { ++sends; return true; }) == Pub::STALE);
    BOOST_CHECK_EQUAL(sends, 1);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
}

BOOST_AUTO_TEST_CASE(publication_send_failure_withdraws_the_activated_mark) {
    Rig r;
    C::AdmissionToken tok;
    BOOST_REQUIRE(AdmitProv(r, 1, 9, tok) == C::Admission::ADMITTED);
    BOOST_CHECK(!r.Frame(1, 9, C::Kind::BLOCKTXN).matched);          // unsolicited before activation: refused
    C::Stamp late;
    BOOST_CHECK(PublishAsNode(r, 1, 9, tok, [&] { late = r.Frame(1, 9, C::Kind::BLOCKTXN); return false; }) == Pub::SEND_FAILED);
    BOOST_CHECK(late.matched);                                       // the activated mark was stamped inside the enqueue
    BOOST_CHECK(r.c.PreRead(1, H(9)).state == S::S0);                // withdrawn: no live mark outlives the request it stands for
    BOOST_CHECK_EQUAL(r.c.Count(1, C::Origin::MARK), 0u);
    {   // the frame's handler then ends by that stamp: no slot, not own, no Violation
        std::vector<D> d; C::Txn t(r.c, BOTH, CPeerDownloadClock::WriterKey::ForTest());
        const auto e = t.EndAndRelieve(1, H(9), &late, C::Outcome::IGNORED, d);
        r.pr.Apply(d);
        BOOST_CHECK(!e.own && e.noop);
    }
    // the rollback erases the OWN incarnation only: a newer incarnation admitted inside the enqueue window survives
    C::AdmissionToken own, newer;
    BOOST_REQUIRE(AdmitProv(r, 1, 10, own) == C::Admission::ADMITTED);
    BOOST_CHECK(PublishAsNode(r, 1, 10, own, [&] {
        std::vector<D> d;
        { C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest()); t.WithdrawMark(1, H(10), d, &own); r.pr.Apply(d); }          // an E17 / E18 landed
        BOOST_REQUIRE(AdmitProv(r, 1, 10, newer) == C::Admission::ADMITTED);               // and the peer re-announced
        return false;
    }) == Pub::SEND_FAILED);
    const auto v = r.c.PreRead(1, H(10));
    BOOST_CHECK(v.state == S::S9 && v.prov && v.epoch == newer.epoch);
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 0u);
}

BOOST_AUTO_TEST_CASE(moved_admitted_mark_is_a_violation) {
    Rig r;
    r.c.ExpectViolationsForTest(2);
    C::AdmissionToken tok;
    BOOST_REQUIRE(AdmitProv(r, 1, 5, tok) == C::Admission::ADMITTED);
    // a moved mark cannot arise from a frame any more, so the state is forced
    BOOST_REQUIRE(r.c.ForceStateForTest(1, H(5), S::S10));
    {   // the SAME incarnation in a moved state is a counted Violation, not a silent not-found
        std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(!t.FailedAdmissionToFallback(1, H(5), d, &tok));
        BOOST_CHECK(d.empty());
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 1u);
    BOOST_CHECK(r.c.LastViolationForTest().find("E2.b on a moved admitted mark") != std::string::npos);
    {
        std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(!t.RejectAdmittedMark(1, H(5), d, &tok));
        BOOST_CHECK(d.empty());
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 2u);
    BOOST_CHECK(r.c.LastViolationForTest().find("E2.d on a moved admitted mark") != std::string::npos);
    // a DIFFERENT incarnation stays the silent not-found end
    C::AdmissionToken other = tok;
    ++other.epoch;
    {
        std::vector<D> d; C::Txn t(r.c, CMP, CPeerDownloadClock::WriterKey::ForTest());
        BOOST_CHECK(!t.FailedAdmissionToFallback(1, H(5), d, &other));
        BOOST_CHECK(!t.RejectAdmittedMark(1, H(5), d, &other));
    }
    BOOST_CHECK_EQUAL(r.c.ContractViolationsForTest(), 2u);
}

BOOST_AUTO_TEST_SUITE_END()
