// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// header_nbits_canonical_tests — pins the header-layer nBits door check added
// on 2026-09-02 (audit P2P-1 / CON-3).
//
// WHAT THIS PINS. CHeadersManager::QuickValidateHeader rejects a header whose
// nBits is not a valid PoW target. The compact encoding 0x01000000 is non-zero
// as a 32-bit word but has a ZERO mantissa, which is not a valid target.
// QuickValidateHeader defers to IsValidPoWTarget, the same rule consensus
// applies to every block, so the header layer and the block layer agree by
// construction.
//
// MUTATION CONTRACT (run these by hand; a test that cannot go red is not evidence):
//   M1  In QuickValidateHeader, replace the IsValidPoWTarget call with the old
//       `if (header.nBits == 0) return false;`      -> test_zero_mantissa must go RED.
//   M2  Delete the IsValidPoWTarget call entirely    -> test_zero_mantissa, test_size_zero,
//                                                      test_size_overflow, test_over_easy RED.
//   M3  Make QuickValidateHeader `return false;`     -> test_canonical_accepted RED
//                                                      (the non-vacuity control).
//   M4  In IsValidPoWTarget, drop the powLimit term  -> test_over_easy RED.
//   M5  Delete the VDF `nBits != genesisNBits` arm     -> test_vdf_wrong_nbits_rejected RED.
//   M6  Delete the PoW hardest-allowed arm              -> test_too_hard_canonical_rejected,
//                                                          test_f3_spelling_rejected RED.
//
// Review F-3 (2026-09-02): canonical encoding alone is not enough — `0x03000001` is
// canonical (target = 1) yet implies an implausible work value per header. The door
// therefore also bounds the WORK a header may claim:
// VDF headers must carry the chain's fixed genesisNBits; PoW headers may not be
// harder than the retarget clamp floor MIN_DIFFICULTY_BITS.
//
// Standalone exe (not Boost) in the style of header_proof_checker_tests.cpp.

#include <net/headers_manager.h>
#include <consensus/pow.h>
#include <consensus/chain_work.h>
#include <core/chainparams.h>
#include <primitives/block.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>

namespace {

int g_failures = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (cond) {                                                               \
            std::printf("  PASS  %s\n", msg);                                     \
        } else {                                                                  \
            std::printf("  FAIL  %s   (%s:%d)\n", msg, __FILE__, __LINE__);       \
            ++g_failures;                                                         \
        }                                                                         \
    } while (0)

CBlockHeader MakeHeader(uint32_t nBits)
{
    CBlockHeader h;
    h.nVersion = 1;
    h.nBits = nBits;
    h.nTime = 1700000000;
    h.nNonce = 0;
    return h;
}

// All cases go through the same public entry point the network path uses.
// pprev == nullptr skips the timestamp arm so the ONLY thing under test is nBits.
bool Quick(CHeadersManager& hm, uint32_t nBits)
{
    return hm.QuickValidateHeader(MakeHeader(nBits), /*pprev=*/nullptr, /*height=*/-1);
}

} // namespace

int main()
{
    std::printf("=== header_nbits_canonical_tests ===\n");

    if (!Dilithion::g_chainParams) {
        Dilithion::g_chainParams = new Dilithion::ChainParams();
    }
    CHeadersManager hm;

    // ---- non-vacuity control FIRST: a canonical encoding must be ACCEPTED ----
    // MAX_DIFFICULTY_BITS is the network's easiest allowed target (powLimit
    // itself). target == powLimit is not "> powLimit", so it must pass.
    CHECK(Quick(hm, MAX_DIFFICULTY_BITS),
          "test_canonical_accepted: powLimit encoding is accepted (non-vacuity control)");

    // ---- the exact primitive from the audit ----
    // 0x01000000: non-zero as a word, ZERO mantissa. The old `nBits != 0` check
    // admitted it; ComputeChainWork saturates it to maximum work.
    CHECK(!Quick(hm, 0x01000000u),
          "test_zero_mantissa: 0x01000000 (zero mantissa) is REJECTED at the door");
    {
        // Document WHY it matters: this is what the work calculation does with it.
        uint256 w = dilithion::consensus::ComputeChainWork(0x01000000u);
        bool saturated = true;
        for (int i = 0; i < 32; ++i) if (w.data[i] != 0xFF) { saturated = false; break; }
        CHECK(saturated,
              "context: ComputeChainWork(0x01000000) is SATURATED to max — which is why "
              "the door check is load-bearing");
    }

    // ---- the other non-canonical shapes IsValidPoWTarget rejects ----
    CHECK(!Quick(hm, 0x00ffffffu),
          "test_size_zero: size byte 0 (expands to a zero target) is rejected");
    CHECK(!Quick(hm, 0x21ffffffu),
          "test_size_overflow: size byte 0x21 (> 32, overflow) is rejected");
    CHECK(!Quick(hm, 0x20ffffffu),
          "test_over_easy: target above powLimit is rejected");
    CHECK(!Quick(hm, 0u),
          "test_literal_zero: nBits == 0 is still rejected (the old check is a subset)");

    // ---- F-3: bound the WORK, not just the easiness (PoW chain) ----
    // The default-constructed params above are a PoW chain; be explicit so the
    // branch under test does not depend on a constructor default.
    {
        Dilithion::ChainParams* saved = Dilithion::g_chainParams;
        Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
        Dilithion::g_chainParams = &dil;

        CHECK(Quick(hm, MIN_DIFFICULTY_BITS),
              "test_hardest_allowed_accepted: MIN_DIFFICULTY_BITS itself (the clamp floor) is "
              "accepted (non-vacuity control for the new bound)");
        CHECK(Quick(hm, dil.genesisNBits),
              "test_dil_genesis_accepted: DIL mainnet genesisNBits passes the door (genesis control)");
        CHECK(!Quick(hm, 0x1c00ffffu),
              "test_too_hard_canonical_rejected: canonical nBits HARDER than the clamp floor is rejected");
        CHECK(!Quick(hm, 0x03000001u),
              "test_f3_spelling_rejected: 0x03000001 (canonical, target=1, ~2^253 work) is rejected");
        {
            // Review R2-2: on a PoW chain the VDF arm must be selected by CHAIN, not
            // by the header's version byte — a header claiming nVersion>=4 on DIL
            // must still be held to the PoW work bound. Mutation M7: revert the arm
            // selector to `if (header.IsVDFBlock())` and this goes RED.
            CBlockHeader h = MakeHeader(0x03000001u);
            h.nVersion = CBlockHeader::VDF_VERSION;
            CHECK(!hm.QuickValidateHeader(h, nullptr, -1),
                  "test_dil_version4_header_still_work_bounded: nVersion>=4 on a PoW chain does "
                  "not exempt 0x03000001 from the hardest-allowed bound");
        }
        {
            uint256 t;
            CHECK(IsValidPoWTarget(0x03000001u, t),
                  "context: 0x03000001 IS canonical to IsValidPoWTarget — which is why the door "
                  "needs the work bound and the block rule alone was not enough");
        }
        Dilithion::g_chainParams = saved;
    }

    // ---- G9 (v4.6.0 activation discipline, D-DIL-2026-09-24-7): the PoW floor
    //      above is judged at the header's height. The arms above pass height -1,
    //      which on DIL (activation above genesis) is UNKNOWN: fail closed.
    //      Below the activation height the floor is not judged (v4.5.x parity),
    //      and with DIL's own nMinimumChainWork the single-header work bound (U5,
    //      ungated) still refuses the F-3 spelling there.
    {
        Dilithion::ChainParams* saved = Dilithion::g_chainParams;
        Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
        Dilithion::g_chainParams = &dil;
        const int hAct = dil.v460ActivationHeight;
        auto at = [&](CHeadersManager& m, uint32_t nBits, int height) {
            return m.QuickValidateHeader(MakeHeader(nBits), nullptr, height);
        };
        CHECK(!at(hm, 0x1c00ffffu, hAct),
              "test_g9_active_floor: over-hard nBits is refused at the activation height");
        CHECK(!at(hm, 0x1c00ffffu, -1),
              "test_g9_unknown_fails_closed: over-hard nBits is refused at an unknown height");
        CHECK(at(hm, 0x1c00ffffu, hAct - 1),
              "test_g9_inactive_not_judged: over-hard nBits passes the door one block below activation");
        CHECK(at(hm, MIN_DIFFICULTY_BITS, hAct - 1) && at(hm, MIN_DIFFICULTY_BITS, hAct),
              "test_g9_floor_control: MIN_DIFFICULTY_BITS passes on both sides of activation");
        {
            CHeadersManager hmDil;   // constructed under DIL: DIL's nMinimumChainWork
            CHECK(!at(hmDil, 0x03000001u, hAct - 1),
                  "test_g9_inactive_u5_still_bounds_f3: below activation, U5 refuses 0x03000001 on DIL");
            CHECK(at(hmDil, 0x1c00ffffu, hAct - 1),
                  "test_g9_inactive_u5_control: U5 does not refuse a modestly hard header below activation");
        }
        Dilithion::g_chainParams = saved;
    }

    // ---- F-3: VDF headers must carry the chain's FIXED genesisNBits ----
    {
        Dilithion::ChainParams* saved = Dilithion::g_chainParams;
        Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
        Dilithion::g_chainParams = &dilv;

        auto vdf = [&](uint32_t nBits) {
            CBlockHeader h = MakeHeader(nBits);
            h.nVersion = CBlockHeader::VDF_VERSION;
            return hm.QuickValidateHeader(h, nullptr, -1);
        };
        CHECK(vdf(dilv.genesisNBits),
              "test_vdf_genesis_nbits_accepted: a VDF header carrying genesisNBits passes (genesis control)");
        CHECK(!vdf(0x1d00fffeu),
              "test_vdf_wrong_nbits_rejected: a canonical VDF nBits that is NOT genesisNBits is rejected");
        CHECK(!vdf(0x03000001u),
              "test_vdf_f3_spelling_rejected: 0x03000001 on a VDF header is rejected (class closed on DilV)");
        Dilithion::g_chainParams = saved;
    }

    // ---- consistency: header door == block rule, on the canonical-SHAPE cases ----
    // (Deliberately NOT on the work-bound cases: there the door is stricter than
    // IsValidPoWTarget by design — that is the point of F-3.)
    // If IsValidPoWTarget and QuickValidateHeader ever disagree, the header layer
    // is admitting something the block layer would refuse — the original defect.
    const uint32_t cases[] = { MAX_DIFFICULTY_BITS, 0x01000000u, 0x00ffffffu,
                               0x21ffffffu, 0x20ffffffu, 0u };
    bool consistent = true;
    for (uint32_t nb : cases) {
        uint256 t;
        if (Quick(hm, nb) != IsValidPoWTarget(nb, t)) { consistent = false; break; }
    }
    CHECK(consistent,
          "test_door_equals_block_rule: QuickValidateHeader agrees with IsValidPoWTarget "
          "on every case");

    std::printf("=== %s: %d failure(s) ===\n",
                g_failures == 0 ? "PASSED" : "FAILED", g_failures);
    return g_failures == 0 ? 0 : 1;
}
