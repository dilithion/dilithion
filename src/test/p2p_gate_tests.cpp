// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license.
//
// Two P2P gates.
//
//  1. VerificationManager::OnChallengeReceived (the target side of a DNA VDF challenge):
//     - a node with no identity of its own refuses (my_mik_ is all zeros until SetMyMIK, so a
//       challenge naming 20 zero bytes used to match it);
//     - one challenge is answered per peer per window; an extra one is refused WITHOUT computing
//       (no response is sent, and the VDF work is not started);
//     - a different peer is answered.
//  2. CNetMessageProcessor::ProcessVerackMessage promotes a peer's address to the tried table
//     only for OUTBOUND peers.
#include <digital_dna/dna_verification.h>
#include <digital_dna/verification_manager.h>
#include <net/net.h>
#include <net/node.h>
#include <net/peers.h>
#include <net/port/addrman_v2.h>
#include <net/protocol.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

using namespace digital_dna;
using namespace digital_dna::verification;

namespace {

constexpr uint64_t kSmallIters = 1000;  // far below the 200,000 cap: the tests are about WHO is answered

std::array<uint8_t, 20> Mik(uint8_t b)
{
    std::array<uint8_t, 20> m{};
    m.fill(b);
    return m;
}

std::vector<uint8_t> Challenge(const std::array<uint8_t, 20>& target, uint64_t nonce, uint64_t iters = kSmallIters)
{
    VerificationChallenge c;
    c.target_mik = target;
    c.verifier_mik = Mik(0x77);
    c.registration_height = 1;
    c.vdf_seed.fill(0x42);
    c.vdf_iterations = iters;
    c.nonce = nonce;
    return c.serialize();
}

struct Harness {
    VerificationManager vm{nullptr, nullptr};
    int responses = 0;
    int computes = 0;   // delay-function computations started (counted by the before-compute hook)
    std::vector<int> responded_to;
    Harness(size_t burst = 1000)
    {
        // The burst limit is tested on its own below; the other tests are about who is answered.
        vm.SetNodeChallengeBurstForTest(burst);
        vm.SetBeforeComputeHookForTest([this]() { ++computes; });
        vm.SetChallengeItersForTest(kSmallIters);   // cheap answers; the default is tested on its own below
        vm.SetSendResponse([this](int peer, const std::vector<uint8_t>&) {
            ++responses;
            responded_to.push_back(peer);
        });
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(p2p_gate_tests)

BOOST_AUTO_TEST_CASE(challenge_with_no_identity_is_refused_even_for_a_zero_target)
{
    Harness h;  // SetMyMIK never called: my_mik_ is all zeros
    h.vm.OnChallengeReceived(1, Challenge(Mik(0x00), 1));
    BOOST_CHECK_EQUAL(h.responses, 0);
}

BOOST_AUTO_TEST_CASE(challenge_with_identity_is_answered)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 1));
    BOOST_CHECK_EQUAL(h.responses, 1);
}

BOOST_AUTO_TEST_CASE(second_challenge_from_same_peer_in_window_is_refused_without_computing)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 1));
    BOOST_REQUIRE_EQUAL(h.responses, 1);
    BOOST_REQUIRE_EQUAL(h.computes, 1);

    // The extra challenge is refused before any delay-function work starts: the compute count (not a
    // wall-clock bound) is what shows it.
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 2));
    BOOST_CHECK_EQUAL(h.responses, 1);
    BOOST_CHECK_EQUAL(h.computes, 1);
}

BOOST_AUTO_TEST_CASE(burst_limit_bounds_one_stall_to_the_honest_verifier_set)
{
    // Default burst and budget. Twenty distinct peer ids (a host that reconnects) ask at once: only
    // VERIFIER_COUNT computations start, so one stall is at most about 7 x 1.3 s, not the whole budget.
    static_assert(VerificationManager::DefaultNodeChallengeBurstForTest() == VERIFIER_COUNT,
                  "the burst admits one honest verifier set");
    Harness h(VerificationManager::DefaultNodeChallengeBurstForTest());
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    for (int p = 1; p <= 20; ++p) h.vm.OnChallengeReceived(p, Challenge(Mik(0x11), p));
    BOOST_CHECK_EQUAL(h.computes, static_cast<int>(VERIFIER_COUNT));
    BOOST_CHECK_EQUAL(h.responses, static_cast<int>(VERIFIER_COUNT));
    // The refused ones took no slot.
    BOOST_CHECK_EQUAL(h.vm.ChallengePeerCountForTest(), VERIFIER_COUNT);
}

BOOST_AUTO_TEST_CASE(a_failure_before_the_work_starts_gives_the_slot_back)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    bool first = true;
    h.vm.SetBeforeComputeHookForTest([&]() {
        ++h.computes;
        if (first) { first = false; throw std::runtime_error("compute failed"); }
    });
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 1));
    BOOST_CHECK_EQUAL(h.responses, 0);
    BOOST_CHECK_EQUAL(h.vm.ChallengePeerCountForTest(), 0u);   // slot rolled back
    // The same peer asks again and is answered: the failed attempt did not use up its window.
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 2));
    BOOST_CHECK_EQUAL(h.responses, 1);
    BOOST_CHECK_EQUAL(h.computes, 2);
}

BOOST_AUTO_TEST_CASE(a_failure_before_the_work_gives_back_the_burst_and_budget_slots_too)
{
    Harness h(1);   // burst of one
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.SetNodeChallengeBudgetForTest(1);
    bool first = true;
    h.vm.SetBeforeComputeHookForTest([&]() {
        ++h.computes;
        if (first) { first = false; throw 7; }
    });
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 1));   // throws, releases
    h.vm.OnChallengeReceived(6, Challenge(Mik(0x11), 2));   // a different peer: burst and budget are free again
    BOOST_CHECK_EQUAL(h.responses, 1);
}

BOOST_AUTO_TEST_CASE(a_throw_after_the_work_started_keeps_the_slot_and_refuses_the_next_peer)
{
    // Burst of one: peer 5's work throws; the work was done, so peer 6 is refused without computing.
    Harness h(1);
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.SetComputeFnForTest([](const std::array<uint8_t, 32>&, uint64_t, const vdf::VDFConfig&) -> vdf::VDFResult {
        throw std::runtime_error("work failed");
    });
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 1));
    BOOST_CHECK_EQUAL(h.responses, 0);
    BOOST_CHECK_EQUAL(h.vm.ChallengePeerCountForTest(), 1u);   // peer record kept
    h.vm.OnChallengeReceived(6, Challenge(Mik(0x11), 2));      // burst record kept: refused
    BOOST_CHECK_EQUAL(h.computes, 1);
    BOOST_CHECK_EQUAL(h.vm.ChallengePeerCountForTest(), 1u);
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 3));      // the same peer too
    BOOST_CHECK_EQUAL(h.computes, 1);
}

BOOST_AUTO_TEST_CASE(a_non_std_throw_after_the_work_started_keeps_budget_and_peer_slots)
{
    Harness h;   // burst out of the way: the budget and the peer window are what is tested
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.SetNodeChallengeBudgetForTest(1);
    h.vm.SetComputeFnForTest([](const std::array<uint8_t, 32>&, uint64_t, const vdf::VDFConfig&) -> vdf::VDFResult {
        throw 7;
    });
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 1));
    BOOST_CHECK_EQUAL(h.vm.ChallengePeerCountForTest(), 1u);
    h.vm.OnChallengeReceived(6, Challenge(Mik(0x11), 2));      // budget of one is spent by the failed work
    BOOST_CHECK_EQUAL(h.computes, 1);
}

BOOST_AUTO_TEST_CASE(an_empty_proof_keeps_the_slot)
{
    Harness h(1);
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.SetComputeFnForTest([](const std::array<uint8_t, 32>&, uint64_t, const vdf::VDFConfig&) {
        return vdf::VDFResult{};   // no proof
    });
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 1));
    BOOST_CHECK_EQUAL(h.responses, 0);
    BOOST_CHECK_EQUAL(h.vm.ChallengePeerCountForTest(), 1u);
    h.vm.OnChallengeReceived(6, Challenge(Mik(0x11), 2));
    BOOST_CHECK_EQUAL(h.computes, 1);
}

BOOST_AUTO_TEST_CASE(empty_proof_and_throw_lines_are_throttled_each_with_its_own_reason)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    std::vector<std::string> lines;
    h.vm.SetRefusalLogSinkForTest([&](const std::string& l) { lines.push_back(l); });
    int mode = 0;   // 0 = empty proof, 1 = std throw, 2 = non-std throw
    h.vm.SetComputeFnForTest([&](const std::array<uint8_t, 32>&, uint64_t, const vdf::VDFConfig&) -> vdf::VDFResult {
        if (mode == 1) throw std::runtime_error("x");
        if (mode == 2) throw 7;
        return vdf::VDFResult{};
    });
    int peer = 1;
    for (mode = 0; mode <= 2; ++mode)
        for (int i = 0; i < 5; ++i, ++peer) h.vm.OnChallengeReceived(peer, Challenge(Mik(0x11), peer));
    // 15 failures, three reasons: one line each, the rest counted.
    BOOST_CHECK_EQUAL(h.computes, 15);
    BOOST_CHECK_EQUAL(lines.size(), 3u);
}

BOOST_AUTO_TEST_CASE(slots_come_back_after_the_burst_window_and_the_budget_window)
{
    int64_t t = 1000000;
    {
        // Burst window: burst of one, budget out of the way.
        Harness h(1);
        h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
        h.vm.SetSlotClockForTest([&]() { return t; });
        h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 1));
        BOOST_REQUIRE_EQUAL(h.responses, 1);
        t += VerificationManager::BurstWindowSecForTest() - 1;
        h.vm.OnChallengeReceived(2, Challenge(Mik(0x11), 2));   // still inside the window
        BOOST_CHECK_EQUAL(h.responses, 1);
        t += 1;
        h.vm.OnChallengeReceived(2, Challenge(Mik(0x11), 3));   // window over: a different peer is answered
        BOOST_CHECK_EQUAL(h.responses, 2);
    }
    {
        // Budget and per-peer window: budget of one, burst out of the way.
        Harness h;
        h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
        h.vm.SetNodeChallengeBudgetForTest(1);
        h.vm.SetSlotClockForTest([&]() { return t; });
        h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 1));
        BOOST_REQUIRE_EQUAL(h.responses, 1);
        t += VerificationManager::AnswerWindowSecForTest() - 1;
        h.vm.OnChallengeReceived(2, Challenge(Mik(0x11), 2));   // budget still spent
        BOOST_CHECK_EQUAL(h.responses, 1);
        t += 1;
        h.vm.OnChallengeReceived(2, Challenge(Mik(0x11), 3));   // budget window over
        BOOST_CHECK_EQUAL(h.responses, 2);
    }
    {
        // Per-peer window: the same peer is refused until its window is over.
        Harness h;
        h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
        h.vm.SetSlotClockForTest([&]() { return t; });
        h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 1));
        t += VerificationManager::AnswerWindowSecForTest() - 1;
        h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 2));
        BOOST_CHECK_EQUAL(h.responses, 1);
        t += 1;
        h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 3));
        BOOST_CHECK_EQUAL(h.responses, 2);
    }
}

BOOST_AUTO_TEST_CASE(refusal_log_is_throttled_per_reason)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    std::vector<std::string> lines;
    h.vm.SetRefusalLogSinkForTest([&](const std::string& l) { lines.push_back(l); });
    // 100 wrong-size challenges, 100 for someone else, 100 garbage: one line each, not 300.
    for (int i = 0; i < 100; ++i) {
        h.vm.OnChallengeReceived(i, Challenge(Mik(0x11), i + 1, kSmallIters + 1));
        h.vm.OnChallengeReceived(i, Challenge(Mik(0x99), i + 1));
        h.vm.OnChallengeReceived(i, std::vector<uint8_t>{1, 2, 3});
    }
    BOOST_CHECK_EQUAL(lines.size(), 3u);
    // Per-peer window refusals are throttled the same way.
    h.vm.OnChallengeReceived(500, Challenge(Mik(0x11), 1));   // answered
    for (int i = 0; i < 100; ++i) h.vm.OnChallengeReceived(500, Challenge(Mik(0x11), i + 2));
    BOOST_CHECK_EQUAL(lines.size(), 4u);
    BOOST_CHECK_EQUAL(h.responses, 1);
}

BOOST_AUTO_TEST_CASE(answer_window_is_shorter_than_the_verifier_limit)
{
    static_assert(VerificationManager::AnswerWindowSecForTest() < VERIFICATION_RATE_LIMIT_SEC,
                  "the target's window must have a margin under the verifier's limit");
    BOOST_CHECK_LT(VerificationManager::AnswerWindowSecForTest(), VERIFICATION_RATE_LIMIT_SEC);
    BOOST_CHECK_GT(VerificationManager::AnswerWindowSecForTest(), 0);
}

BOOST_AUTO_TEST_CASE(different_peer_is_answered)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 1));
    h.vm.OnChallengeReceived(6, Challenge(Mik(0x11), 2));
    BOOST_REQUIRE_EQUAL(h.responses, 2);
    BOOST_CHECK_EQUAL(h.responded_to[0], 5);
    BOOST_CHECK_EQUAL(h.responded_to[1], 6);
}

BOOST_AUTO_TEST_CASE(a_challenge_for_someone_else_does_not_use_up_the_slot)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x99), 1));   // not for us
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 2));   // for us
    BOOST_CHECK_EQUAL(h.responses, 1);
}

BOOST_AUTO_TEST_CASE(challenge_peer_map_stays_bounded)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.SetMaxChallengePeersForTest(4);
    // More distinct peers than the cap: every first challenge is answered, the map never exceeds the cap,
    // and the oldest peer is the one forgotten (so it can be answered again).
    for (int p = 0; p < 10; ++p) {
        h.vm.OnChallengeReceived(p, Challenge(Mik(0x11), p + 1));
        BOOST_CHECK_LE(h.vm.ChallengePeerCountForTest(), 4u);
    }
    BOOST_CHECK_EQUAL(h.responses, 10);
    h.vm.OnChallengeReceived(9, Challenge(Mik(0x11), 100));   // newest: still in the window, refused
    BOOST_CHECK_EQUAL(h.responses, 10);
    h.vm.OnChallengeReceived(0, Challenge(Mik(0x11), 101));   // oldest was evicted: answered again
    BOOST_CHECK_EQUAL(h.responses, 11);
}

BOOST_AUTO_TEST_CASE(a_wrong_iteration_count_is_refused_and_does_not_use_the_slot)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 1, kSmallIters + 1));
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 2, kSmallIters - 1));
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 3, 200000));
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 4, 0));
    BOOST_CHECK_EQUAL(h.responses, 0);
    BOOST_CHECK_EQUAL(h.vm.ChallengePeerCountForTest(), 0u);   // no slot taken
    h.vm.OnChallengeReceived(5, Challenge(Mik(0x11), 5, kSmallIters));   // the right size, same peer: answered
    BOOST_CHECK_EQUAL(h.responses, 1);
}

BOOST_AUTO_TEST_CASE(production_default_accepts_only_the_honest_iteration_count)
{
    VerificationManager vm(nullptr, nullptr);   // no test seam: the real required count
    int responses = 0;
    vm.SetSendResponse([&](int, const std::vector<uint8_t>&) { ++responses; });
    vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    vm.OnChallengeReceived(1, Challenge(Mik(0x11), 1, 200000));
    vm.OnChallengeReceived(2, Challenge(Mik(0x11), 2, VDF_CHALLENGE_ITERS + 1));
    vm.OnChallengeReceived(3, Challenge(Mik(0x11), 3, VDF_CHALLENGE_ITERS - 1));
    BOOST_CHECK_EQUAL(responses, 0);
    vm.OnChallengeReceived(4, Challenge(Mik(0x11), 4, VDF_CHALLENGE_ITERS));
    BOOST_CHECK_EQUAL(responses, 1);
}

BOOST_AUTO_TEST_CASE(node_wide_budget_caps_answers_whatever_the_peer_ids)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.SetNodeChallengeBudgetForTest(3);
    // Ten distinct peer ids (a host that reconnects each time): only the budget is answered.
    for (int p = 1; p <= 10; ++p) h.vm.OnChallengeReceived(p, Challenge(Mik(0x11), p));
    BOOST_CHECK_EQUAL(h.responses, 3);
    BOOST_CHECK_EQUAL(h.responded_to.size(), 3u);
    // A refusal is not recorded as an answer: still only three peers hold a slot.
    BOOST_CHECK_EQUAL(h.vm.ChallengePeerCountForTest(), 3u);
}

BOOST_AUTO_TEST_CASE(a_per_peer_refusal_does_not_spend_the_node_budget)
{
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    h.vm.SetNodeChallengeBudgetForTest(3);
    h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 1));
    h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 2));   // same peer: refused, budget untouched
    h.vm.OnChallengeReceived(1, Challenge(Mik(0x11), 3));
    h.vm.OnChallengeReceived(2, Challenge(Mik(0x11), 4));
    h.vm.OnChallengeReceived(3, Challenge(Mik(0x11), 5));
    BOOST_CHECK_EQUAL(h.responses, 3);                       // peers 1, 2, 3
    h.vm.OnChallengeReceived(4, Challenge(Mik(0x11), 6));   // budget now spent
    BOOST_CHECK_EQUAL(h.responses, 3);
}

BOOST_AUTO_TEST_CASE(default_node_budget_covers_the_honest_verifier_set)
{
    // Honest load is one challenge per verifier per window, VERIFIER_COUNT verifiers.
    static_assert(VerificationManager::DefaultNodeChallengeBudgetForTest() >= VERIFIER_COUNT,
                  "the budget must not refuse an honest verifier set");
    BOOST_CHECK_EQUAL(VerificationManager::DefaultNodeChallengeBudgetForTest(), 4 * VERIFIER_COUNT);
    // Seven distinct honest verifiers, default budget: all answered.
    Harness h;
    h.vm.SetMyMIK(Mik(0x11), std::vector<uint8_t>(8, 1), nullptr);
    for (int p = 1; p <= static_cast<int>(VERIFIER_COUNT); ++p)
        h.vm.OnChallengeReceived(p, Challenge(Mik(0x11), p));
    BOOST_CHECK_EQUAL(h.responses, static_cast<int>(VERIFIER_COUNT));
}

namespace {

NetProtocol::CAddress V4(uint32_t ip, uint16_t port)
{
    NetProtocol::CAddress a;
    a.SetIPv4(ip);
    a.port = port;
    a.services = NetProtocol::NODE_NETWORK;
    a.time = 1700000000;
    return a;
}

size_t TriedCount(CPeerManager& pm)
{
    auto* v2 = dynamic_cast<dilithion::net::port::CAddrMan_v2*>(pm.GetAddrManagerForTest());
    BOOST_REQUIRE(v2 != nullptr);
    size_t n = 0;
    for (const auto& kv : v2->GetNetworkCountsForTest()) n += kv.second.n_tried;
    return n;
}

// Registers a peer, puts its address in the new table (as an addr message would), completes the
// handshake with a verack, and returns the tried count afterwards.
size_t TriedAfterVerack(bool inbound)
{
    CPeerManager pm;
    CNetMessageProcessor proc(pm);
    const auto addr = V4(0x09080706, 8444);
    NetProtocol::CAddress src;
    BOOST_REQUIRE(pm.GetAddrManagerForTest()->Add(addr, src));
    BOOST_REQUIRE_EQUAL(TriedCount(pm), 0u);

    CNode node(7, addr, inbound);
    BOOST_REQUIRE(pm.RegisterNode(7, &node, addr, inbound));
    auto peer = pm.GetPeer(7);
    BOOST_REQUIRE(peer != nullptr);
    peer->state = CPeer::STATE_VERSION_SENT;

    BOOST_REQUIRE(proc.ProcessMessage(7, proc.CreateVerackMessage()));
    BOOST_REQUIRE(peer->state == CPeer::STATE_HANDSHAKE_COMPLETE);
    return TriedCount(pm);
}

} // namespace

BOOST_AUTO_TEST_CASE(inbound_verack_does_not_mark_address_good)
{
    BOOST_CHECK_EQUAL(TriedAfterVerack(true), 0u);
}

BOOST_AUTO_TEST_CASE(outbound_verack_marks_address_good)
{
    BOOST_CHECK_EQUAL(TriedAfterVerack(false), 1u);
}

BOOST_AUTO_TEST_SUITE_END()
