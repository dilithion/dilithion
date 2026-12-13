// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// legacy_validateheader_pow_tests — pins the proof arm of the LEGACY header path
// CHeadersManager::ProcessHeaders -> ValidateHeader.
//
// RULE. The RandomX proof may be skipped for an nVersion >= 4 header only when
// the VDF arm is actually active for that chain AND height (on DIL the
// activation height is 999999999, so it is never active). The door
// (QuickValidateHeader / FullValidateHeader) selects its arm by chain AND
// height; ValidateHeader applies the same rule:
//     vdfActive = params && vdfActivationHeight >= 0 && height >= vdfActivationHeight
//     VDF header && !vdfActive           -> false (version rule)
//     !VDF header || !vdfActive          -> CheckProofOfWork(hash, nBits) must hold
//
// INVARIANT: on DIL every header that survives ValidateHeader satisfies
// CheckProofOfWork(hash, nBits), whatever its version byte. On DilV a VDF header
// at/after activation skips RandomX (its proof is checked at block validation).
//
// MUTATION CONTRACT (run by hand; a test that cannot go red is not evidence):
//   M1  In ValidateHeader, drop the `height >= vdfActivationHeight` term (i.e.
//       drop the height term from the gate, leaving `vdfActivationHeight >= 0`)
//                                        -> test_dil_v4_no_work_rejected RED,
//                                           test_dil_v4_under_target_rejected RED,
//                                           test_dilv_v4_before_activation_rejected RED.
//   M2  Make ValidateHeader `return false;` -> test_dil_v1_under_target_accepted RED,
//                                           test_dilv_v4_after_activation_accepted RED
//                                           (the non-vacuity controls).
//   M3  Delete the CheckProofOfWork call    -> test_dil_v1_no_work_rejected RED.
//
// Standalone exe (not Boost) in the style of header_nbits_canonical_tests.cpp.
// Cost: one LIGHT-mode RandomX cache (~256 MB, ~1-2 s) for the two v1 cases;
// the v4 cases hash with SHA3 and pay nothing.

#include <net/headers_manager.h>
#include <consensus/pow.h>
#include <core/chainparams.h>
#include <crypto/randomx_hash.h>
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

CBlockHeader MakeHeader(int32_t nVersion, uint32_t nBits, uint32_t nNonce = 0)
{
    CBlockHeader h;
    h.nVersion = nVersion;
    h.nBits = nBits;
    h.nTime = 1700000000;
    h.nNonce = nNonce;
    return h;
}

// A canonical compact target of exactly 1: no hash can be below it, so a header
// carrying it has provably NO valid work, whatever it hashes to. IsValidPoWTarget
// accepts it (header_nbits_canonical_tests pins that), so the ONLY conjunct that
// can reject it is hash < target.
constexpr uint32_t kNoWorkPossible = 0x03000001u;

// Find a nonce whose RandomX hash is under the powLimit target (MAX_DIFFICULTY_BITS,
// 0x1f0fffff): about 15/256 of hashes qualify, so this is a few dozen light-mode
// hashes. Returns false if none found in the budget (would fail the control).
// A fresh header per nonce sidesteps the GetHash() result cache.
bool MineV1UnderTarget(CBlockHeader& out)
{
    for (uint32_t nonce = 0; nonce < 20000; ++nonce) {
        CBlockHeader h = MakeHeader(out.nVersion, out.nBits, nonce);
        if (::CheckProofOfWork(h.GetHash(), h.nBits)) {
            out = h;
            return true;
        }
    }
    return false;
}

// All cases go through the public entry point the network path uses.
// pprev == nullptr skips the parent/timestamp arms so the ONLY thing under test
// is the proof arm.
bool Validate(CHeadersManager& hm, const CBlockHeader& h, int height)
{
    return hm.ValidateHeader(h, /*pprev=*/nullptr, height);
}

} // namespace

int main()
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);   // keep PASS/FAIL lines ahead of any abort
    std::printf("=== legacy_validateheader_pow_tests ===\n");

    // RandomX first: CHeadersManager's constructor hashes the (v1) DIL genesis
    // header, and the two v1 cases below need real RandomX hashes. This is the
    // global-VM path CBlockHeader::GetHash -> randomx_hash_fast consults (the same
    // call mining_test.cpp makes); LIGHT mode, ~256 MB, ~1-2 s, one-off. The key
    // only needs to be SOME key: the cases compare hash vs target, not vs a KAT.
    const char* kKey = "Dilithion-RandomX-v1";
    randomx_init_for_hashing(kKey, std::strlen(kKey), /*light_mode=*/1);

    // CHeadersManager's constructor reads g_chainParams (throws if unset), so
    // install DIL params BEFORE constructing it; later blocks swap params in/out.
    Dilithion::ChainParams dil = Dilithion::ChainParams::Mainnet();
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    Dilithion::g_chainParams = &dil;
    CHeadersManager hm;

    // ------------------------------------------------------------------
    // DIL (Mainnet): vdfActivationHeight = 999999999. Every header must carry
    // RandomX work, whatever its version byte.
    // ------------------------------------------------------------------
    {
        Dilithion::g_chainParams = &dil;
        CHECK(dil.vdfActivationHeight >= 0 && dil.vdfActivationHeight > 1000,
              "precondition: DIL vdfActivationHeight is non-negative AND far above any test height "
              "(exactly the shape the old `>= 0` gate mis-read as VDF-active)");

        // THE DEFECT: nVersion=4, a target nothing can satisfy, height well below
        // activation. Old code: fell through with no proof -> stored. Now: rejected.
        {
            CBlockHeader h = MakeHeader(CBlockHeader::VDF_VERSION, kNoWorkPossible);
            CHECK(!Validate(hm, h, /*height=*/100),
                  "test_dil_v4_no_work_rejected: DIL, nVersion=4, hash above target -> ValidateHeader false");
        }

        // Version rule, same verdict as FullValidateHeader / IsBlockVersionValidAtHeight:
        // on DIL a VDF-version header is invalid below activation even with an easy
        // target. Rejected on the version rule before any hashing.
        {
            CBlockHeader h = MakeHeader(CBlockHeader::VDF_VERSION, MAX_DIFFICULTY_BITS);
            CHECK(!Validate(hm, h, /*height=*/100),
                  "test_dil_v4_under_target_rejected: DIL, nVersion=4 below activation is rejected "
                  "on the version rule regardless of nBits");
        }

        // Non-vacuity control: a v1 header WITH work is accepted.
        {
            CBlockHeader h = MakeHeader(1, MAX_DIFFICULTY_BITS);
            bool mined = MineV1UnderTarget(h);
            CHECK(mined, "precondition: found a nonce whose RandomX hash is under the powLimit target");
            CHECK(mined && Validate(hm, h, /*height=*/100),
                  "test_dil_v1_under_target_accepted: DIL, nVersion=1, hash under target -> true "
                  "(non-vacuity control)");
        }

        // The PoW conjunct is really consulted for v1 (pre-existing behaviour, pinned
        // so mutation M3 has a witness).
        {
            CBlockHeader h = MakeHeader(1, kNoWorkPossible);
            CHECK(!Validate(hm, h, /*height=*/100),
                  "test_dil_v1_no_work_rejected: DIL, nVersion=1, hash above target -> false");
        }
        Dilithion::g_chainParams = saved;
    }

    // ------------------------------------------------------------------
    // DilV: vdfActivationHeight = 0. A VDF header at/after activation skips
    // RandomX (positive control for the arm the fix must NOT close).
    // ------------------------------------------------------------------
    {
        Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
        Dilithion::g_chainParams = &dilv;
        CHECK(dilv.vdfActivationHeight == 0,
              "precondition: DilV vdfActivationHeight == 0");

        {
            // genesisNBits on DilV is the fixed 0x1d00ffff; a v4 header's SHA3 hash is
            // essentially never under it, so if PoW were (wrongly) applied this would
            // be false. It must be true: VDF is active at height 100.
            CBlockHeader h = MakeHeader(CBlockHeader::VDF_VERSION, dilv.genesisNBits);
            CHECK(!::CheckProofOfWork(h.GetHash(), h.nBits),
                  "context: the DilV v4 header's SHA3 hash is NOT under genesisNBits, so "
                  "acceptance below can only come from the VDF arm (skip), not from luck");
            CHECK(Validate(hm, h, /*height=*/100),
                  "test_dilv_v4_after_activation_accepted: DilV, nVersion=4, height >= activation "
                  "-> true (RandomX skipped; positive control)");
        }
        Dilithion::g_chainParams = saved;
    }

    // ------------------------------------------------------------------
    // "Before activation" on a VDF chain: DilV activates at 0, so use DilV params
    // with the activation moved to 500 (the same struct, one field), then a v4
    // header at 499 must be rejected and at 500 accepted. This pins the HEIGHT
    // term of the gate independently of the chain term.
    // ------------------------------------------------------------------
    {
        Dilithion::ChainParams late = Dilithion::ChainParams::DilV();
        late.vdfActivationHeight = 500;
        Dilithion::g_chainParams = &late;

        CBlockHeader h = MakeHeader(CBlockHeader::VDF_VERSION, late.genesisNBits);
        CHECK(!Validate(hm, h, /*height=*/499),
              "test_dilv_v4_before_activation_rejected: VDF chain, nVersion=4, height < activation "
              "-> false");
        CHECK(Validate(hm, h, /*height=*/500),
              "test_dilv_v4_at_activation_accepted: same header at height == activation -> true");
        Dilithion::g_chainParams = saved;
    }

    Dilithion::g_chainParams = saved;
    std::printf("=== %s: %d failure(s) ===\n",
                g_failures == 0 ? "PASSED" : "FAILED", g_failures);
    return g_failures == 0 ? 0 : 1;
}
