// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// LP-10 — a peer-supplied nBits with a ZERO MANTISSA must not be usable for
// chain-work accounting, on the LIVE header path.
//
// ⚠️ THIS SUITE IS IN-TREE ON PURPOSE. The previous round of this fix was
// verified by harnesses that lived outside the repository, needed hooks the
// committed code did not have, and therefore NEVER RAN against committed code —
// so no in-tree test could fail if any fix regressed. That was a fair review
// finding and this file is the response to it: the arms below run in the fast
// tier, against production code, with no test-only hooks.
//
// ---------------------------------------------------------------------------
// THE RULE
// ---------------------------------------------------------------------------
// ComputeChainWork SATURATES to 0xFF..FF when the MANTISSA is zero
// (chain_work.h). A zero mantissa is NOT a zero word — 0x1e000000 has a
// non-zero nBits — so an `nBits == 0` check alone does not cover it. VDF
// headers skip CheckProofOfWork, so CHeadersManager::ValidateHeader and
// ::QuickValidateHeader must constrain nBits themselves, and chain-work
// accounting must never see a saturated value from a header. Block-level
// consensus is a separate, additional backstop.
//
// ---------------------------------------------------------------------------
// WHAT EACH ARM PROVES, and why the honest arms are not padding
// ---------------------------------------------------------------------------
// A guard that rejects everything would pass a "poison rejected" test. So every
// poison arm here is paired with an HONEST arm that must still be ACCEPTED, on
// both chains' real difficulty values. Without those, "reject all nBits" would
// look identical to the correct fix.

#include <consensus/chain_work.h>
#include <core/chainparams.h>
#include <net/headers_manager.h>
#include <node/genesis.h>
#include <primitives/block.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

// Not assert(): a release build with -DNDEBUG would compile these away and the
// suite would print ALL PASS while checking nothing.
int g_failures = 0;
void Check(const char* what, bool ok)
{
    if (!ok) {
        std::cerr << "  FAIL " << what << std::endl;
        ++g_failures;
    }
}

bool IsSaturated(const uint256& w)
{
    for (int i = 0; i < 32; ++i) {
        if (w.data[i] != 0xFF) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Arm 1 — the saturation itself still exists, and the predicate sees it.
// If ComputeChainWork ever stops saturating, the guard becomes unnecessary and
// this suite should be revisited rather than silently passing for a new reason.
// ---------------------------------------------------------------------------
void test_zero_mantissa_saturates_and_is_rejected()
{
    std::cout << "  test_zero_mantissa_saturates_and_is_rejected..." << std::flush;
    using namespace dilithion::consensus;

    // Several zero-mantissa forms, all with a NON-ZERO word: the old
    // `nBits == 0` guard accepted every one of these.
    const uint32_t poison[] = {0x1e000000u, 0x1d000000u, 0x01000000u, 0xff000000u};
    for (uint32_t nb : poison) {
        Check("zero-mantissa nBits saturates ComputeChainWork",
              IsSaturated(ComputeChainWork(nb)));
        Check("zero-mantissa nBits is REJECTED by NBitsUsableForWork",
              !NBitsUsableForWork(nb));
        // The property that made it slip through: it is not zero.
        Check("poison nBits is NOT zero (so `nBits == 0` would have passed it)",
              nb != 0);
    }
    std::cout << " done" << std::endl;
}

// ---------------------------------------------------------------------------
// Arm 2 — THE DISCRIMINATING ARM. Non-zero-mantissa ENCODINGS must be ACCEPTED by the
// predicate and must not saturate. This is what distinguishes the fix from "reject
// everything". These are encodings, NOT a list of honest difficulties — see per vector.
// ---------------------------------------------------------------------------
void test_nonzero_mantissa_encodings_do_not_saturate()
{
    std::cout << "  test_nonzero_mantissa_encodings_do_not_saturate..." << std::flush;
    using namespace dilithion::consensus;

    // Encodings that must not saturate. Every vector is kept: this arm pins
    // NBitsUsableForWork / ComputeChainWork arithmetic, not reachability.
    //   0x1d00ffff  PRODUCIBLE on testnet, regtest and DilV (genesisNBits there; DilV and
    //               regtest VDF headers must carry exactly it) — and the clamp floor
    //               MIN_DIFFICULTY_BITS on DIL.
    //   0x1e01fffe  PRODUCIBLE on DIL MAINNET ONLY (mainnet genesisNBits).
    //   0x1c00ffff  NOT PRODUCIBLE: harder than MIN_DIFFICULTY_BITS 0x1d00ffff, and every
    //               retarget clamp raises it to the floor (consensus/pow.cpp).
    //   0x207fffff  NOT PRODUCIBLE: easier than MAX_DIFFICULTY_BITS 0x1f0fffff (pow.h),
    //               and every retarget clamp lowers it to that cap.
    const uint32_t mustNotSaturate[] = {0x1d00ffffu, 0x1e01fffeu, 0x1c00ffffu, 0x207fffffu};
    for (uint32_t nb : mustNotSaturate) {
        Check("non-zero-mantissa encoding accepted by NBitsUsableForWork", NBitsUsableForWork(nb));
        Check("non-zero-mantissa encoding does NOT saturate", !IsSaturated(ComputeChainWork(nb)));
    }

    // And the live chainparams values, so the arm tracks the chain rather than a
    // hardcoded list that could drift away from it.
    Check("g_chainParams genesisNBits is usable",
          NBitsUsableForWork(Dilithion::g_chainParams->genesisNBits));
    Check("g_chainParams genesisNBits does not saturate",
          !IsSaturated(ComputeChainWork(Dilithion::g_chainParams->genesisNBits)));

    std::cout << " done" << std::endl;
}

// ---------------------------------------------------------------------------
// Arm 3 — the boundary. Mantissa 1 is the smallest usable value; it must be
// ACCEPTED (it is legitimate, if absurdly hard) while mantissa 0 is rejected.
// A guard written as `<= 1` or `< 2` would pass arms 1-2 and fail here.
// ---------------------------------------------------------------------------
void test_mantissa_one_is_accepted_zero_is_not()
{
    std::cout << "  test_mantissa_one_is_accepted_zero_is_not..." << std::flush;
    using namespace dilithion::consensus;

    Check("mantissa 1 is USABLE (legitimate, merely very hard)",
          NBitsUsableForWork(0x1d000001u));
    Check("mantissa 0 at the same exponent is NOT usable",
          !NBitsUsableForWork(0x1d000000u));

    // Only the low 24 bits matter: the exponent must not affect the verdict.
    Check("exponent does not change the mantissa verdict (0x01000001 usable)",
          NBitsUsableForWork(0x01000001u));
    Check("exponent does not change the mantissa verdict (0x01000000 unusable)",
          !NBitsUsableForWork(0x01000000u));

    std::cout << " done" << std::endl;
}

}  // namespace

// ---------------------------------------------------------------------------
// ⛔ ARM 4 — THE PRODUCTION PATH. Every arm above calls the predicates DIRECTLY,
// and review found all three of them insufficient for the same reason,
// independently: *"removing both production validator changes while retaining the
// helper would leave these tests passing."* That is true, and it was the defect
// this whole change exists to fix, one level up — #196 guarded a predicate on a
// path nothing called, and a suite that proves a predicate while leaving the
// WIRING unverified is the same mistake with the pieces rearranged.
//
// So this arm drives headers through the REAL public validators —
// CHeadersManager::ValidateHeader and ::QuickValidateHeader — and asserts on their
// verdicts and on the manager's ACCUMULATED BEST-HEADER WORK, never on the
// predicates.
//
// IT COVERS BOTH CLASSES, because they are two different predicates:
//   * SATURATION  — 0x1e000000, zero mantissa, ComputeChainWork returns 0xFF..FF
//   * INFLATION   — 0x01000001 / 0x00000001 / 0x03000001, mantissa 1 with a small
//                   `size`, which passes the saturation guard and still yields
//                   ~2^248. An arm covering only saturation would leave the newer
//                   finding untested, which is how the first round of this fix
//                   shipped with a hole.
// ---------------------------------------------------------------------------

// A threshold BETWEEN an honest header's work and the inflation class's work, so
// the bound is live without rejecting honest values:
//   honest 0x1d00ffff -> top set byte 9   (~2^72; exactly 0x1000100010001000000)
//   inflation         -> top set byte 31  (~2^248)
// 2^200 sits between them. Chosen by measurement, not by taste, and both sides are
// asserted below so a wrong choice cannot pass quietly.
uint256 ThresholdBetweenHonestAndInflated()
{
    uint256 t;
    std::memset(t.data, 0, 32);
    t.data[25] = 0x01;  // 2^200, little-endian
    return t;
}

CBlockHeader HeaderWithNBits(uint32_t nBits)
{
    CBlockHeader h;
    h.nVersion      = CBlockHeader::VDF_VERSION;  // the path that skips CheckProofOfWork
    h.nBits         = nBits;
    h.nTime         = 1700000000;
    h.nNonce        = 0;
    for (int i = 0; i < 32; ++i) h.vdfProofHash.data[i] = 0x42;
    for (int i = 0; i < 32; ++i) h.vdfOutput.data[i]    = 0x37;
    return h;
}

void test_production_validators_reject_both_classes()
{
    std::cout << "  test_production_validators_reject_both_classes..." << std::flush;

    CHeadersManager mgr(ThresholdBetweenHonestAndInflated());

    // Genesis is the one parent a fresh manager knows (the constructor inserts it into
    // mapHeaders), so it is how any arm reaches the post-parent-resolution branch.
    const CBlock genesisBlock = Genesis::CreateGenesisBlockForChain();
    const CBlockHeader genesisHeader = genesisBlock;
    auto ChildOf = [&](uint32_t nBits) {
        CBlockHeader c = HeaderWithNBits(nBits);
        c.hashPrevBlock = genesisHeader.GetHash();
        c.nTime = genesisHeader.nTime + 100;
        return c;
    };

    // ---- QuickValidateHeader: checks nBits UNCONDITIONALLY ------------------
    // Its two nBits guards precede any pprev handling, so it is the validator that
    // covers a header whose parent we do not have.

    // NON-VACUITY FIRST: honest nBits must still be ACCEPTED with the bound live.
    // Without this, "reject everything" passes every assertion below, and a badly
    // chosen threshold would pass quietly.
    const CBlockHeader honest = HeaderWithNBits(0x1d00ffffu);
    Check("PROD/Quick: honest nBits accepted",
          mgr.QuickValidateHeader(honest, nullptr));

    // SATURATION class.
    Check("PROD/Quick: zero-mantissa REJECTED",
          !mgr.QuickValidateHeader(HeaderWithNBits(0x1e000000u), nullptr));

    // INFLATION class — the half the saturation guard passes. Three encodings,
    // because one exponent could be a special case.
    for (uint32_t nBits : {0x01000001u, 0x00000001u, 0x03000001u}) {
        // Stated for the reader: this DOES pass the saturation predicate, so the
        // rejection below can only come from the magnitude bound.
        Check("PROD/Quick: inflation encoding passes the SATURATION predicate, so "
              "the rejection is the BOUND and not the mask",
              ::dilithion::consensus::NBitsUsableForWork(nBits));
        Check("PROD/Quick: inflated single-header work REJECTED",
              !mgr.QuickValidateHeader(HeaderWithNBits(nBits), nullptr));
    }

    // ---- ⛔ ValidateHeader: GUARD ORDERING PIN -------------------------------
    // ValidateHeader's nBits guards sit below its two early returns (no known
    // parent). This arm pins the current ordering on chains without the
    // fixed-nBits rule. It does not establish that an unknown-parent header
    // reaches CalculateChainWork in production, or that work is accumulated
    // for it; that reachability is untraced.
    //
    // ⛔ THIS PIN ASSERTS CURRENT BEHAVIOUR, NOT DESIRED BEHAVIOUR.
    // Two things must stay attached to it:
    //
    //   1. It is a PIN, not a fix. Moving the guards above those early returns
    //      changes WHICH HEADERS ARE ACCEPTED on a live path, so it is a behaviour
    //      change that needs its own contract and its own review.
    //   2. The two validators DISAGREE about when nBits is checked at all —
    //      QuickValidateHeader unconditionally, ValidateHeader only after the parent
    //      resolves. Two paths, one predicate, different reachability. That asymmetry
    //      is the shape to recognise, not this one instance of it.
    //
    // If this assertion ever FAILS, the behaviour changed and that is good news — but
    // update the row and the reasoning rather than deleting the arm.
    //
    // UPDATED IN PLACE (v4.5.3 parity port): the behaviour changed on the fixed-nBits
    // chains. ValidateHeader's FIRST statement is now the fixed-nBits header rule
    // (DilV / regtest: nBits must equal genesisNBits), ahead of both early returns, so
    // on this fixture's chain (regtest) the same unknown-parent header is
    // REFUSED. On a chain without that rule the ordering pinned above still holds
    // exactly as written, so it stays pinned there (testnet: VDF from genesis, not a
    // fixed-nBits chain).
    Check("PROD/Validate: fixed-nBits chain (regtest) — an out-of-range-nBits header with an UNKNOWN "
          "parent is REFUSED, because the fixed-nBits rule runs before the pprev/parent "
          "early returns",
          !mgr.ValidateHeader(HeaderWithNBits(0x1e000000u), nullptr, /*height=*/0));
    {
        // Only the rule dispatch is switched to testnet, around the one call; the
        // manager is built under this fixture's params, so its genesis entry is the
        // fixture's (the genesis hash is cached process-wide).
        Dilithion::ChainParams* savedParams = Dilithion::g_chainParams;
        Dilithion::ChainParams testnetParams = Dilithion::ChainParams::Testnet();
        {
            CHeadersManager tmgr(ThresholdBetweenHonestAndInflated());
            Dilithion::g_chainParams = &testnetParams;
            const bool accepted = tmgr.ValidateHeader(HeaderWithNBits(0x1e000000u), nullptr, /*height=*/0);
            Dilithion::g_chainParams = savedParams;
            Check("PROD/Validate: PINNED ORDERING (non-fixed-nBits chain, testnet) — a "
                  "header with an UNKNOWN parent is accepted, because both nBits "
                  "guards sit below the pprev/parent early returns", accepted);
        }
        Dilithion::g_chainParams = savedParams;
    }

    // And with a KNOWN parent the guards ARE reached, which is what makes the fix
    // load-bearing on the path that resolves parents.
    //
    // ⚠️ HOW TO REACH THIS PATH AT ALL, recorded so the next arm does not burn the
    // same hour. The lookup is `mapHeaders.find(pprev->GetHash())` — it keys on the
    // PARENT'S OWN HASH in the manager's map, not on header.hashPrevBlock and not on
    // the pointer. So passing a stack-allocated header as `pprev` is NOT enough: it
    // is not in mapHeaders, the `parentIt == mapHeaders.end()` early return fires, and
    // ValidateHeader returns true without checking anything. The first version of this
    // arm did exactly that and its four failures looked like a broken fix.
    //
    // GENESIS is the one parent a FRESH manager genuinely knows, because the
    // constructor inserts it into mapHeaders. That makes it the cheapest — and
    // currently the only cheap — way to exercise the post-parent-resolution branch.
    Check("PROD/Validate: honest nBits accepted with a KNOWN parent",
          mgr.ValidateHeader(ChildOf(0x1d00ffffu), &genesisHeader, /*height=*/1));
    Check("PROD/Validate: zero-mantissa REJECTED with a KNOWN parent",
          !mgr.ValidateHeader(ChildOf(0x1e000000u), &genesisHeader, /*height=*/1));
    Check("PROD/Validate: inflated work REJECTED with a KNOWN parent",
          !mgr.ValidateHeader(ChildOf(0x01000001u), &genesisHeader, /*height=*/1));

    // ---- ACCUMULATED WORK, the observable rather than a verdict --------------
    //
    // ⛔ THE FIRST VERSION OF THIS BLOCK COULD PASS FOR THE WRONG REASON, and review
    // caught it. Its test headers were PARENTLESS — hashPrevBlock was never set —
    // so they were liable to be dropped as unknown-parent orphans BEFORE any nBits
    // guard ran. "work did not advance" is then true because nothing was processed,
    // which is indistinguishable from "the guard rejected it".
    //
    // Two changes make the arm discriminate:
    //   1. the test headers are PARENTED TO GENESIS, so they transit the guarded
    //      path rather than being discarded upstream of it;
    //   2. an HONEST control must make best-header work ADVANCE. Without it, a build
    //      in which ProcessHeaders silently did nothing at all would pass every
    //      assertion here.
    // (The hand-picked zero-bound block that stood here is SUPERSEDED by
    //  test_property_saturation_guard_is_wired_with_inert_bound, which drives every
    //  zero-mantissa case in the space through both validators instead of one vector.)

    {
        // The control FIRST: if this does not advance, every "did not advance" below
        // proves nothing, and the arm says so by failing here rather than passing
        // quietly further down.
        CHeadersManager ctrl(ThresholdBetweenHonestAndInflated());
        const uint256 ctrl_before = ctrl.GetBestHeaderChainWork();
        ctrl.ProcessHeaders(7, std::vector<CBlockHeader>{ChildOf(0x1d00ffffu)});
        const uint256 ctrl_after = ctrl.GetBestHeaderChainWork();
        // ADVANCED, not merely CHANGED. `memcmp != 0` would also be satisfied by work
        // going DOWN, which is not the property being relied on below.
        Check("PROD/Process CONTROL: an HONEST parented header ADVANCES best-header "
              "work (without this, the 'did not advance' arms below are vacuous)",
              ::dilithion::consensus::ChainWorkGreaterOrEqual(ctrl_after, ctrl_before) &&
                  std::memcmp(ctrl_before.data, ctrl_after.data, 32) != 0);
    }

    for (uint32_t nBits : {0x1e000000u, 0x01000001u}) {
        CHeadersManager fresh(ThresholdBetweenHonestAndInflated());
        const uint256 before = fresh.GetBestHeaderChainWork();
        fresh.ProcessHeaders(7, std::vector<CBlockHeader>{ChildOf(nBits)});
        const uint256 after = fresh.GetBestHeaderChainWork();
        Check("PROD/Process: best-header work is not SATURATED after a poison header",
              !IsSaturated(after));
        Check("PROD/Process: best-header work did not advance on a rejected header",
              std::memcmp(before.data, after.data, 32) == 0);
    }

    std::cout << " OK" << std::endl;
}


// ===========================================================================
// GENERATORS — the nBits input space, and the bound space.
//
// ⛔ WHY THESE EXIST. Four separate review findings shared ONE shape: a hand-picked
// input that could not distinguish the case it claimed to cover. A live 2^200 bound
// masked a missing saturation guard; honest work could not separate a scanned byte 31
// from a bound wrongly read as zero; a Regtest parameter exercised only the inert
// path; two mask vectors could not refute a third mask. Three rounds fixed four
// instances without touching what produced them.
//
// ⚠️ AND PROPERTY GENERATION HAS ITS OWN CHARACTERISTIC FAILURE: a WEAK property
// passes over the whole space and proves nothing. So every property arm below is
// still required to DIE to a specific mutant — the same mutants the hand-picked arms
// caught. A property that survives a mutation its predecessor caught is weaker than
// what it replaced, which is a regression wearing a methodology upgrade's clothes.
// ===========================================================================

// Every isolated mantissa bit, the zero mantissa, and a few composites, crossed with
// the full exponent byte. Includes BOTH classes by construction — zero-mantissa
// (saturating) and small-exponent (inflating) — so no arm over this space can be
// vacuous for want of a case.
std::vector<uint32_t> NBitsSpace()
{
    std::vector<uint32_t> mantissas;
    mantissas.push_back(0x000000u);                       // the saturation trigger
    for (int b = 0; b < 24; ++b) mantissas.push_back(1u << b);
    mantissas.push_back(0x00ffffu);                       // honest DIL/DilV
    mantissas.push_back(0x7fffffu);
    mantissas.push_back(0xffffffu);
    std::vector<uint32_t> out;
    for (uint32_t e = 0; e < 256; ++e)
        for (uint32_t m : mantissas) out.push_back((e << 24) | m);
    return out;
}

struct NamedBound { const char* name; uint256 value; };

// The bounds that matter, including the two that hand-picked arms got wrong: a bound
// non-zero ONLY in byte 0, and one non-zero ONLY in byte 31 (the zero-scan off-by-one),
// plus a REAL production parameter so no test-chosen constant can stand in for it.
std::vector<NamedBound> BoundSpace()
{
    std::vector<NamedBound> out;
    uint256 z; std::memset(z.data, 0, 32);
    out.push_back({"zero (regtest/testnet: inert by design)", z});
    uint256 b0; std::memset(b0.data, 0, 32); b0.data[0] = 0x01;
    out.push_back({"non-zero in byte 0 only", b0});
    uint256 b31; std::memset(b31.data, 0, 32); b31.data[31] = 0x01;
    out.push_back({"non-zero in byte 31 only (the zero-scan off-by-one)", b31});
    uint256 mid; std::memset(mid.data, 0, 32); mid.data[25] = 0x01;
    out.push_back({"2^200", mid});
    out.push_back({"the REAL DilV nMinimumChainWork", Dilithion::ChainParams::DilV().nMinimumChainWork});
    return out;
}

bool BoundIsZero(const uint256& b)
{
    for (int i = 0; i < 32; ++i) if (b.data[i] != 0) return false;
    return true;
}

// ⛔ TEST-LOCAL AND INDEPENDENT OF `ChainWorkGreaterOrEqual` ON PURPOSE.
//
// Property 2 previously computed its oracle with the very function it was checking, so
// a mutation of that function moved BOTH SIDES of the iff together and the property
// passed over all 35840 pairs (measured: MUTANT G, which only the hand-picked equality
// arm caught). A property is only as strong as an ORACLE INDEPENDENT OF ITS SUBJECT;
// generation multiplies the INPUTS, never the oracle.
//
// Re-derived rather than copied: one compare per byte instead of the production two,
// so a transcription-level defect does not reproduce identically here.
bool LocalWorkGE(const uint256& a, const uint256& b)
{
    for (int i = 31; i >= 0; --i) {
        if (a.data[i] != b.data[i]) return a.data[i] > b.data[i];
    }
    return true;  // exactly equal counts as "reaches"
}

// ⛔ AND THE OTHER SHARED DEPENDENCY: NOTHING IN THE TREE PINNED `ComputeChainWork`'s
// ABSOLUTE OUTPUT. Property 2 calls it on both sides too, so a uniform scaling of the
// normal path would pass all 35840 pairs — honest work sits near 2^72 and the inflation
// class near 2^255, leaving ~180 bits of headroom around any bound in the space, and the
// saturation output is unaffected by a magnitude bug.
//
// These vectors were derived from the DOCUMENTED algorithm in an independent
// implementation (Python big-integers, written from the header's spec comment), not read
// off this function's output. ⚠️ STATED PLAINLY: that pins TRANSCRIPTION — byte order,
// the byte position, the clamp, the quotient — and it shares the SPEC. It is not
// independent evidence that the specified formula is the right one to use.
struct WorkKAT { uint32_t nBits; const char* what; unsigned char expect[32]; };


// ---------------------------------------------------------------------------
// KAT — `ComputeChainWork`'s ABSOLUTE OUTPUT, which no other arm in the tree pins.
// ---------------------------------------------------------------------------
void test_compute_chain_work_kats()
{
    std::cout << "  test_compute_chain_work_kats..." << std::flush;
    using ::dilithion::consensus::ComputeChainWork;

    static const WorkKAT kats[] = {
        // Genesis nBits on DilV, testnet and regtest (chainparams.cpp Testnet()/DilV();
        // regtest inherits Testnet). NOT DIL mainnet's genesis, which is 0x1e01fffe
        // (the vector below); on DIL mainnet 0x1d00ffff is the MIN_DIFFICULTY_BITS clamp floor.
        {0x1d00ffffu, "DilV/testnet/regtest genesis nBits (DIL mainnet clamp floor)",
         {0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        // ⚠️ A SYNTHETIC MAGNITUDE VECTOR, NOT A REACHABLE DIFFICULTY: no Dilithion
        // network can produce it. Every retarget clamp raises a compact below
        // MIN_DIFFICULTY_BITS (0x1d00ffff) to it (consensus/pow.cpp, the
        // `< MIN_DIFFICULTY_BITS` clamps), and VDF chains fix nBits at genesisNBits.
        // Kept because it pins the ARITHMETIC: a second exponent and a non-0xffff
        // mantissa for the quotient.
        {0x1b0404cbu, "a synthetic magnitude vector (not a reachable difficulty)",
         {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x76, 0xab, 0xb3, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {0x1e01fffeu, "an easy honest target",
         {0x00, 0x00, 0x00, 0x80, 0x00, 0x80, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {0x1d800000u, "mantissa bit 23 only (the mask boundary)",
         {0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {0x01000001u, "the exponent-inflation class",
         {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff}},
        {0x03000001u, "same class, different exponent",
         {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff}},
    };

    for (const WorkKAT& k : kats) {
        const uint256 got = ComputeChainWork(k.nBits);
        const bool ok = std::memcmp(got.data, k.expect, 32) == 0;
        if (!ok) {
            // Print the delta rather than only failing, so a mismatch is diagnosable in
            // one run instead of costing a rebuild to inspect.
            std::cout << "\n    [KAT MISMATCH] nBits=0x" << std::hex << k.nBits << std::dec
                      << " (" << k.what << ")\n      expect:";
            for (int i = 31; i >= 0; --i) std::cout << " " << std::hex << (int)k.expect[i];
            std::cout << "\n      got   :";
            for (int i = 31; i >= 0; --i) std::cout << " " << std::hex << (int)(unsigned char)got.data[i];
            std::cout << std::dec << std::flush;
        }
        Check("KAT: ComputeChainWork matches the independently derived value", ok);
    }

    // ⛔ THE INTENDED PRODUCTION CONFIGURATION, PINNED SEPARATELY FROM ANY ARM THAT USES IT.
    //
    // The bound space carries the real DilV nMinimumChainWork, and Property 2 skips the
    // non-vacuity assertion for an inert bound — so if DilV's parameter were ever reset to
    // zero, that entry would go quietly inert and the arm would still pass. The parameter
    // is USED as an input and USED as the decision about what to expect, which means it
    // cannot police itself. This assertion is about the CONFIGURATION, not the predicate.
    Check("CONFIG: the DilV parameters carry a NON-ZERO nMinimumChainWork (if this fails, "
          "every arm that uses it silently exercises the inert path)",
          !BoundIsZero(Dilithion::ChainParams::DilV().nMinimumChainWork));

    // The saturation output is a KAT too, and it is the one the guard exists for.
    uint256 sat = ComputeChainWork(0x1e000000u);
    bool allFF = true;
    for (int i = 0; i < 32; ++i) if ((unsigned char)sat.data[i] != 0xFF) { allFF = false; break; }
    Check("KAT: a zero mantissa saturates to exactly 0xFF..FF", allFF);

    std::cout << " OK (" << (sizeof(kats) / sizeof(kats[0])) + 1 << " vectors)" << std::endl;
}

// ---------------------------------------------------------------------------
// PROPERTY 1 — SATURATION IFF ZERO MANTISSA, over the whole space.
// Replaces nothing; it is the invariant the saturation predicate is defined by, and
// it states in one assertion what three hand-picked arms approximated.
// ---------------------------------------------------------------------------
void test_property_saturation_iff_zero_mantissa()
{
    std::cout << "  test_property_saturation_iff_zero_mantissa..." << std::flush;
    const auto space = NBitsSpace();
    int sat = 0, unsat = 0;
    for (uint32_t nBits : space) {
        const bool zeroMantissa = (nBits & 0x00FFFFFFu) == 0;
        const bool saturates = IsSaturated(::dilithion::consensus::ComputeChainWork(nBits));
        if (saturates) ++sat; else ++unsat;
        Check("PROPERTY: ComputeChainWork saturates IFF the mantissa is zero",
              saturates == zeroMantissa);
        Check("PROPERTY: NBitsUsableForWork rejects IFF it saturates",
              ::dilithion::consensus::NBitsUsableForWork(nBits) == !saturates);
    }
    // NON-VACUITY: the space must contain BOTH outcomes, or the iff is untested on one
    // side and the arm would pass over a space of one kind.
    Check("PROPERTY: the space contains saturating cases", sat > 0);
    Check("PROPERTY: the space contains non-saturating cases", unsat > 0);
    std::cout << " OK (" << space.size() << " cases, " << sat << " saturating)" << std::endl;
}

// ---------------------------------------------------------------------------
// PROPERTY 2 — REJECTION IFF WORK >= BOUND, and INERT IFF BOUND ZERO.
// ⛔ REPLACES the byte-31 zero-scan arm and the production-parameter arm. Both failed
// the same way: one hand-picked (nBits, bound) pair whose verdict was the same whether
// the implementation was right or wrong. Crossing the whole nBits space with the bound
// space removes the possibility of choosing a non-discriminating pair.
// ---------------------------------------------------------------------------
void test_property_bound_rejects_iff_work_reaches_it()
{
    std::cout << "  test_property_bound_rejects_iff_work_reaches_it..." << std::flush;
    using ::dilithion::consensus::ComputeChainWork;
    using ::dilithion::consensus::ChainWorkGreaterOrEqual;
    using ::dilithion::consensus::SingleHeaderWorkIsWithinBound;

    const auto space = NBitsSpace();
    long checked = 0, rejected = 0;
    for (const NamedBound& b : BoundSpace()) {
        const bool inert = BoundIsZero(b.value);
        int rejHere = 0;
        for (uint32_t nBits : space) {
            const bool within = SingleHeaderWorkIsWithinBound(nBits, b.value);
            if (inert) {
                // INERT IFF ZERO: a zero bound must accept everything, including the
                // saturating and inflating classes. Production depends on this —
                // regtest and testnet run a zero bound and would otherwise reject
                // every header.
                Check("PROPERTY: a zero bound is inert for EVERY nBits", within);
            } else {
                // ⛔ LocalWorkGE, NOT ChainWorkGreaterOrEqual. See its comment: the
                // previous version computed this oracle with the subject's own
                // comparator, so a mutation moved both sides together.
                const bool reaches = LocalWorkGE(ComputeChainWork(nBits), b.value);
                Check("PROPERTY: rejection IFF single-header work reaches the bound",
                      within == !reaches);
                if (!within) { ++rejHere; ++rejected; }
            }
            ++checked;
        }
        // NON-VACUITY PER BOUND: a non-zero bound must reject SOMETHING over this
        // space, or that bound contributes no evidence and the arm is padding.
        if (!inert) {
            Check("PROPERTY: each non-zero bound rejects at least one case "
                  "(otherwise that bound proves nothing)", rejHere > 0);
        }
    }

    // ⛔ AN EQUALITY PAIR CONSTRUCTED ON PURPOSE, FOR EVERY nBits IN THE SPACE.
    //
    // The mantissa x exponent x bound grid does NOT guarantee a case where work is
    // EXACTLY equal to the bound, so even with an independent oracle the property could
    // not separate `>=` from `>`. Building the bound FROM each nBits's own work
    // guarantees the equality case exists for all 7168 of them, rather than relying on
    // one hand-picked vector to carry the boundary.
    long eq = 0;
    for (uint32_t nBits : space) {
        const uint256 own = ComputeChainWork(nBits);
        if (BoundIsZero(own)) continue;  // cannot build an equality bound from zero work
        Check("PROPERTY: work EXACTLY equal to the bound is REJECTED (>= not >), "
              "for every nBits in the space",
              !SingleHeaderWorkIsWithinBound(nBits, own));
        ++eq;
    }
    Check("PROPERTY: the equality sweep actually ran (non-vacuity)", eq > 0);

    std::cout << " OK (" << checked << " pairs, " << rejected << " rejections, "
              << eq << " equality cases)" << std::endl;
}

// ---------------------------------------------------------------------------
// PROPERTY 3 — THE SATURATION GUARD IS WIRED, measured where NOTHING ELSE CAN HIDE IT.
// ⛔ REPLACES the hand-picked zero-bound arm. Its predecessor's defect: with a live
// 2^200 bound, saturated work was rejected BY THE BOUND, so the whole suite passed
// with the saturation guard deleted from both validators (measured: MUTANT E).
//
// A ZERO bound makes the magnitude predicate inert BY DESIGN, so the saturation guard
// is the only thing that can reject — which is also exactly the regtest/testnet
// configuration. Every zero-mantissa case in the space is driven through BOTH real
// validators.
// ---------------------------------------------------------------------------
void test_property_saturation_guard_is_wired_with_inert_bound()
{
    std::cout << "  test_property_saturation_guard_is_wired_with_inert_bound..." << std::flush;
    uint256 zeroBound; std::memset(zeroBound.data, 0, 32);
    CHeadersManager z(zeroBound);

    const CBlock genesisBlock = Genesis::CreateGenesisBlockForChain();
    const CBlockHeader genesisHeader = genesisBlock;

    // Testnet leg (added with the v4.5.3 parity port): on regtest ValidateHeader's
    // first statement is now the fixed-nBits header rule, which refuses every
    // zero-mantissa nBits before the saturation guard is reached, so the regtest
    // assertion below no longer proves ValidateHeader's saturation guard. Testnet is
    // not a fixed-nBits chain, so the same header reaches that guard there.
    Dilithion::ChainParams testnetParams = Dilithion::ChainParams::Testnet();
    CHeadersManager zt(zeroBound);

    int zeroMantissaCases = 0, honestCases = 0;
    for (uint32_t nBits : NBitsSpace()) {
        const bool zeroMantissa = (nBits & 0x00FFFFFFu) == 0;
        CBlockHeader h = HeaderWithNBits(nBits);
        if (zeroMantissa) {
            ++zeroMantissaCases;
            Check("PROPERTY/WIRED: every zero-mantissa nBits is REJECTED by "
                  "QuickValidateHeader with an INERT bound",
                  !z.QuickValidateHeader(h, nullptr));
            CBlockHeader c = h;
            c.hashPrevBlock = genesisHeader.GetHash();
            c.nTime = genesisHeader.nTime + 100;
            Check("PROPERTY/WIRED: every zero-mantissa nBits is REJECTED by "
                  "ValidateHeader with a KNOWN parent and an INERT bound",
                  !z.ValidateHeader(c, &genesisHeader, /*height=*/1));
            {
                Dilithion::ChainParams* savedParams = Dilithion::g_chainParams;
                Dilithion::g_chainParams = &testnetParams;
                const bool refused = !zt.ValidateHeader(c, &genesisHeader, /*height=*/1);
                Dilithion::g_chainParams = savedParams;
                Check("PROPERTY/WIRED: every zero-mantissa nBits is REJECTED by "
                      "ValidateHeader on a non-fixed-nBits chain (testnet), where only the "
                      "saturation guard can refuse it", refused);
            }
        }
    }
    // ⛔ THE ARM MUST PROVE ITS OWN SETUP, OR MUTANT E RE-ENTERS THROUGH IT.
    //
    // Everything above rejects zero-mantissa headers. If the manager IGNORED or
    // SUBSTITUTED the injected bound, they would still be rejected — BY THE BOUND — and
    // this arm would pass with the saturation guard deleted from both validators, which
    // is the exact masking it was written to remove (MUTANT E; MUTANT H was the
    // substitution). What the assertions below prove, and no more:
    //   * the manager HOLDS the bound it was given (the getter check in Drive(): a
    //     CONSTRUCTOR substitution);
    //   * ValidateHeader's use site treats that zero bound as inert (an inflated nBits
    //     is accepted under it: a USE-SITE substitution on ValidateHeader);
    //   * a non-zero injected bound moves the verdict on Quick, Validate and Process
    //     (the three-bound sweep).
    // NOT proven: that QuickValidateHeader's use site honours a ZERO bound. The inflated
    // probe below is rejected by Quick's rule 2 before its bound check (80281423), and
    // no other header here has work above a live bound.
    //
    // ⛔ RE-TECHNIQUED 2026-09-13 (rewritten using real nbits).
    // The previous technique drove an INFLATED nBits (0x01000001) and expected it
    // ACCEPTED under the zero bound. Under the reconciled door no such header exists:
    // rule 2 (IsValidPoWTarget) rejects it, and rule 2b pins a VDF header's nBits to
    // genesisNBits on regtest/DilV. An arm whose premise no rule-conformant header can
    // satisfy proves nothing either way. The PURPOSE is unchanged; only the input is.
    //
    // THE NEW TECHNIQUE uses ONLY the nBits this fixture can produce — regtest's
    // genesisNBits — and MOVES THE VERDICT BY MOVING ONLY THE INJECTED BOUND. Same header,
    // same parent, same height, three managers:
    //   bound = 0                    -> ACCEPTED  (inert, the configuration above)
    //   bound = work(genesisNBits)+1 -> ACCEPTED  (work strictly below the bound)
    //   bound = work(genesisNBits)   -> REJECTED  (chain_work.h: rejection is
    //                                              `work >= bound`, so EQUALITY rejects)
    // The only input that differs between the second and third is the bound, so the
    // third rejection is attributable to the bound and to nothing else. On
    // QuickValidateHeader the reason is also asserted from its log line; ValidateHeader's
    // bound rejection (headers_manager.cpp, step 3b) logs nothing, so there attribution
    // rests on the differential alone, and MUTATION M1 below is what proves it.
    //
    // Driven through CHeadersManager::ProcessHeaders — the production entry reached from
    // ProcessHeadersWithDoSProtection and QueueHeadersForValidation — which calls
    // ValidateHeader, where a VDF header skips CheckProofOfWork and the bound is reached.
    {
        using ::dilithion::consensus::ComputeChainWork;
        const uint32_t realNBits = Dilithion::g_chainParams->genesisNBits;

        // PIN THE CONSTANTS, so a changed fixture fails loudly instead of re-meaning the arm.
        // regtest inherits Testnet's genesisNBits (chainparams.cpp, Testnet(): 0x1d00ffff).
        Check("PROPERTY/WIRED SETUP: regtest genesisNBits is 0x1d00ffff (the only nBits a "
              "VDF header can carry in this fixture)", realNBits == 0x1d00ffffu);
        // work(0x1d00ffff) = (0xFFFFFFFFFFFFFFFF / 0xFFFF) << 24
        //                  = 0x1000100010001000000 = 2^72 + 2^56 + 2^40 + 2^24
        //                  = 4722438541563211546624
        uint256 pinned; std::memset(pinned.data, 0, 32);
        pinned.data[3] = 0x01; pinned.data[5] = 0x01; pinned.data[7] = 0x01; pinned.data[9] = 0x01;
        const uint256 oneHeader = ComputeChainWork(realNBits);
        Check("PROPERTY/WIRED SETUP: work(genesisNBits) is exactly 0x1000100010001000000",
              std::memcmp(oneHeader.data, pinned.data, 32) == 0);

        uint256 above = oneHeader;                      // 0x1000100010001000001
        for (int i = 0; i < 32; ++i) { if (++above.data[i] != 0) break; }
        const uint256& atBound = oneHeader;             // 0x1000100010001000000

        CBlockHeader child = HeaderWithNBits(realNBits);
        child.hashPrevBlock = genesisHeader.GetHash();
        child.nTime = genesisHeader.nTime + 100;

        struct Verdict { bool quick; bool quickNamesBound; bool validate; bool processed; bool advanced; };
        auto Drive = [&](const uint256& bound) {
            Verdict v{};
            {
                CHeadersManager m(bound);
                // The manager must hold the bound it was given (MUTANT H's constructor
                // substitution is caught here even where no verdict could move).
                Check("PROPERTY/WIRED SETUP: the manager reports the bound it was given",
                      std::memcmp(m.GetMinimumChainWork().data, bound.data, 32) == 0);
                std::ostringstream captured;
                std::streambuf* old = std::cerr.rdbuf(captured.rdbuf());
                v.quick = m.QuickValidateHeader(child, nullptr);
                std::cerr.rdbuf(old);
                v.quickNamesBound = captured.str().find(
                    "single-header work reaches nMinimumChainWork") != std::string::npos;
                v.validate = m.ValidateHeader(child, &genesisHeader, /*height=*/1);
            }
            {
                // A fresh manager, so ProcessHeaders sees the header for the first time.
                CHeadersManager m(bound);
                const uint256 before = m.GetBestHeaderChainWork();
                v.processed = m.ProcessHeaders(7, std::vector<CBlockHeader>{child});
                const uint256 after = m.GetBestHeaderChainWork();
                v.advanced = ::dilithion::consensus::ChainWorkGreaterOrEqual(after, before) &&
                             std::memcmp(before.data, after.data, 32) != 0;
            }
            return v;
        };

        // ⛔ THE USE-SITE HALF OF MUTANT H. The getter check inside Drive() proves the
        // manager HOLDS the injected bound; it cannot see a manager that holds zero and
        // SUBSTITUTES a live bound where ValidateHeader READS it
        // (`bound == 0 ? LIVE : bound`). Under that mutant every verdict above still
        // passes: one genesisNBits header's work (2^72) sits below any live bound, and
        // the zero-mantissa loop is rejected by the substituted bound. Combined with
        // MUTANT E the arm went green with the saturation guard deleted.
        //
        // Only a header whose work exceeds every live bound can separate "inert" from
        // "substituted". 0x01000001 has mantissa 1, so NBitsUsableForWork passes it, and
        // its work is ~2^248. MEASURED: ValidateHeader ACCEPTS it under the zero bound
        // with the genesis parent. ValidateHeader carries neither IsValidPoWTarget nor
        // the nBits == genesisNBits rule, and CheckTimestamp reads no nBits. The parent
        // hash and nTime are set as in every other known-parent case: with
        // HeaderWithNBits' own nTime (below genesis) the header is rejected by the
        // median-time-past check instead, which would make this assertion unable to
        // fail for the right reason.
        //
        // NOT a producible nBits and not claimed as one: it is a synthetic probe whose
        // only job is to sit above every live bound. It does not reach QuickValidateHeader,
        // whose rule 2 rejects it before the bound (so Quick's use site is not covered here).
        //
        // UPDATED IN PLACE (v4.5.3 parity port): MOVED TO A NON-FIXED-nBits CHAIN. On
        // regtest (and DilV) ValidateHeader's first statement is now the fixed-nBits
        // header rule, which refuses 0x01000001 before the bound use site is reached, so
        // on regtest this row could no longer tell "inert" from "substituted". Testnet is
        // VDF from genesis (a VDF header skips CheckProofOfWork there too) and is not a
        // fixed-nBits chain, so the question is still askable there. Only the rule
        // dispatch is switched to testnet, around the one call: the manager is built
        // under this fixture's params, so its genesis entry is this fixture's genesis
        // (the genesis hash is cached process-wide), and the setup proves it holds it.
        {
            Dilithion::ChainParams* savedParams = Dilithion::g_chainParams;
            Dilithion::ChainParams testnetParams = Dilithion::ChainParams::Testnet();
            CHeadersManager zv(zeroBound);
            Check("PROPERTY/WIRED SETUP: the manager holds this fixture's genesis header "
                  "(the known parent below)", zv.HaveHeader(genesisHeader.GetHash()));
            Check("PROPERTY/WIRED SETUP: testnet is not a fixed-nBits chain",
                  !testnetParams.IsDilV() && !testnetParams.IsRegtest());
            CBlockHeader inflatedChild = HeaderWithNBits(0x01000001u);
            inflatedChild.hashPrevBlock = genesisHeader.GetHash();
            inflatedChild.nTime = genesisHeader.nTime + 100;
            Dilithion::g_chainParams = &testnetParams;
            const bool accepted = zv.ValidateHeader(inflatedChild, &genesisHeader, /*height=*/1);
            Dilithion::g_chainParams = savedParams;
            Check("PROPERTY/WIRED: an INFLATED (~2^248) nBits is ACCEPTED by ValidateHeader "
                  "under the injected zero bound on a non-fixed-nBits chain (testnet) -- "
                  "ValidateHeader's bound use site is inert, not substituted", accepted);
        }

        const Verdict vZero  = Drive(zeroBound);
        const Verdict vAbove = Drive(above);
        const Verdict vAt    = Drive(atBound);

        // bound = 0: inert. Also the honest control for the zero-mantissa loop above, on
        // BOTH validators — a mutation rejecting every known-parent header under a zero
        // bound would otherwise pass that loop.
        Check("PROPERTY/WIRED: real nBits ACCEPTED by QuickValidateHeader under the zero bound", vZero.quick);
        Check("PROPERTY/WIRED: real nBits ACCEPTED by ValidateHeader under the zero bound", vZero.validate);
        Check("PROPERTY/WIRED: real nBits ACCEPTED by ProcessHeaders under the zero bound, "
              "and best-header work ADVANCED", vZero.processed && vZero.advanced);

        // bound = work + 1: live, and one header does not reach it.
        Check("PROPERTY/WIRED: bound = work+1 -> ACCEPTED by QuickValidateHeader", vAbove.quick);
        Check("PROPERTY/WIRED: bound = work+1 -> ACCEPTED by ValidateHeader", vAbove.validate);
        Check("PROPERTY/WIRED: bound = work+1 -> ACCEPTED by ProcessHeaders, work ADVANCED",
              vAbove.processed && vAbove.advanced);

        // bound = work: one header reaches it exactly, and equality REJECTS.
        Check("PROPERTY/WIRED: bound = work -> REJECTED by QuickValidateHeader", !vAt.quick);
        Check("PROPERTY/WIRED: bound = work -> QuickValidateHeader's rejection names the "
              "single-header work bound", vAt.quickNamesBound);
        Check("PROPERTY/WIRED: bound = work -> REJECTED by ValidateHeader (the bound is "
              "CONSULTED on the production validator)", !vAt.validate);
        Check("PROPERTY/WIRED: bound = work -> REJECTED by ProcessHeaders, best-header work "
              "did NOT advance", !vAt.processed && !vAt.advanced);

        // The accepted runs must not have logged the bound reason: otherwise the string
        // match above is not discriminating.
        Check("PROPERTY/WIRED SETUP: accepted runs do NOT log the bound reason",
              !vZero.quickNamesBound && !vAbove.quickNamesBound);
        ++honestCases;
    }
    Check("PROPERTY/WIRED: the space contained zero-mantissa cases to drive",
          zeroMantissaCases > 0);
    std::cout << " OK (" << zeroMantissaCases << " saturating, "
              << honestCases << " real-nBits bound sweep)" << std::endl;
}

// ---------------------------------------------------------------------------
// ⛔ ARM 5 — PIN THE MASK. Review found that the refuted 0x007FFFFF mask, and also
// 0x0000FFFF and 0x000000FF, would pass every arm in this file: every honest arm
// has low mantissa bytes set and every poison arm has a zero mantissa, so a
// NARROWER mask accepts everything the honest arms accept and rejects everything
// the poison arms reject. The suite could not tell the masks apart.
//
// These arms fail for any mask narrower than the producer's 0x00FFFFFF, which also
// converts the settled-by-measurement sign-bit question into a test so it cannot be
// re-raised as a finding.
// ---------------------------------------------------------------------------
void test_mask_matches_the_producer_and_is_pinned()
{
    std::cout << "  test_mask_matches_the_producer_and_is_pinned..." << std::flush;
    using ::dilithion::consensus::NBitsUsableForWork;
    using ::dilithion::consensus::ComputeChainWork;

    // ⛔ EVERY ONE OF THE 24 MANTISSA BITS, not four hand-picked vectors.
    //
    // The previous version tested bit 23 and bit 16 only, and review found that
    // 0x0081FFFF passes both while still wrongly rejecting mantissas of bits 17-22.
    // Hand-picked vectors can only refute the masks someone thought of; this loop
    // refutes EVERY mask narrower than the producer's, because a narrower mask must
    // drop at least one bit and that bit's arm then fails.
    //
    // This is the whole input space for the property, so it is exhaustive rather than
    // sampled — the point review made about hand-picked vectors, taken to its end.
    for (int bit = 0; bit < 24; ++bit) {
        const uint32_t nBits = 0x1d000000u | (1u << bit);
        Check("MASK: every isolated mantissa bit is accepted (a narrower mask fails here)",
              NBitsUsableForWork(nBits));
        Check("MASK: an isolated mantissa bit does not saturate",
              !IsSaturated(ComputeChainWork(nBits)));
    }

    // And the boundary the mask exists for is still rejected.
    Check("MASK: 0x1e000000 (zero mantissa) is still rejected",
          !NBitsUsableForWork(0x1e000000u));

    std::cout << " OK" << std::endl;
}

// ---------------------------------------------------------------------------
// ⛔ ARM 6 — DIRECT ARMS FOR THE BOUND. Review found it had none, so four distinct
// mutations went uncaught: deleting the zero-bound early return; weakening >= to >;
// an off-by-one in the 32-byte zero scan; and substituting a hardcoded 2^200 cap for
// the parameter, which arm 4 could not detect because arm 4 injects exactly 2^200.
// ---------------------------------------------------------------------------
void test_single_header_bound_direct()
{
    std::cout << "  test_single_header_bound_direct..." << std::flush;
    using ::dilithion::consensus::SingleHeaderWorkIsWithinBound;
    using ::dilithion::consensus::ComputeChainWork;

    // ZERO BOUND is inert — and this is load-bearing in production, not a nicety:
    // regtest and testnet run nMinimumChainWork = 0, and without the early return
    // every header on those networks would be REJECTED.
    uint256 zero; std::memset(zero.data, 0, 32);
    Check("BOUND: a zero bound is inert (honest)", SingleHeaderWorkIsWithinBound(0x1d00ffffu, zero));
    Check("BOUND: a zero bound is inert (inflated)", SingleHeaderWorkIsWithinBound(0x01000001u, zero));

    // Off-by-one in the 32-byte zero scan: a bound that is non-zero ONLY in the first
    // or ONLY in the last byte must NOT be treated as zero.
    uint256 lowByte; std::memset(lowByte.data, 0, 32); lowByte.data[0] = 0x01;
    Check("BOUND: non-zero in byte 0 is not treated as a zero bound",
          !SingleHeaderWorkIsWithinBound(0x1d00ffffu, lowByte));
    // (The byte-31 zero-scan arm that stood here is SUPERSEDED by
    //  test_property_bound_rejects_iff_work_reaches_it, whose bound space includes a
    //  bound non-zero only in byte 31 crossed with every nBits.)

    // ⛔ DO NOT CONVERT THIS ARM TO A PROPERTY. MEASURED, 2026-09-12 (MUTANT G:
    // ChainWorkGreaterOrEqual returns FALSE on equality instead of TRUE):
    //
    //   nbits_work_saturation_tests        1 FAILURE  <- THIS assertion, and only it
    //   minimum_chain_work_kat_tests       PASS
    //   headerssync_gate_arming_tests      PASS
    //   vdf_checker_nbits_equality_tests   PASS
    //
    // This one hand-picked assertion is the ONLY thing in the tree that pins the
    // comparator's equality sense. Two reasons it cannot be replaced by the property
    // arm, and both are structural rather than a matter of adding cases:
    //
    //   1. test_property_bound_rejects_iff_work_reaches_it computes its ORACLE with
    //      ChainWorkGreaterOrEqual — the same function. Mutate the comparator and both
    //      sides of the iff move together, so the property passes over all 35840 pairs.
    //      A property is only as strong as an oracle that is INDEPENDENT of the subject.
    //   2. minimum_chain_work_kat_tests calls the comparator four times but only ever on
    //      STRICTLY UNEQUAL values (a bound vs 1, a bound vs a derived tip), so it uses
    //      the comparator as an instrument and cannot observe its equality sense at all.
    //      Four references looked like coverage and were not — that was an inference, and
    //      MUTANT G measured it false.
    //
    // EQUALITY: single work EXACTLY equal to the bound must be REJECTED (>= not >).
    const uint256 honestWork = ComputeChainWork(0x1d00ffffu);
    Check("BOUND: work exactly EQUAL to the bound is rejected (>= not >)",
          !SingleHeaderWorkIsWithinBound(0x1d00ffffu, honestWork));

    // JUST BELOW: a bound one unit above that work must accept it.
    uint256 justAbove = honestWork;
    for (int i = 0; i < 32; ++i) { if (++justAbove.data[i] != 0) break; }
    Check("BOUND: work just BELOW the bound is accepted",
          SingleHeaderWorkIsWithinBound(0x1d00ffffu, justAbove));

    // ⛔ THE RUNNING NETWORK'S OWN PARAMETERS. The cross-network coverage moved out of
    // here: the single-pair DilV arm that stood below is SUPERSEDED by
    // test_property_bound_rejects_iff_work_reaches_it, whose bound space carries the
    // REAL DilV nMinimumChainWork crossed with every nBits and a per-bound non-vacuity
    // assertion, so a bound that rejects nothing fails loudly.
    //
    // What remains here is narrower and still worth its lines: whatever network THIS
    // binary is linked against must not reject its own genesis header. main() runs
    // Regtest, whose bound is zero, so this passes via the INERT path — and the arm
    // PRINTS that rather than implying a reject direction it never exercised.

    if (Dilithion::g_chainParams != nullptr) {
        const uint256 prodBound = Dilithion::g_chainParams->nMinimumChainWork;
        const uint32_t prodNBits = Dilithion::g_chainParams->genesisNBits;
        bool boundIsZero = true;
        for (int i = 0; i < 32; ++i) if (prodBound.data[i] != 0) { boundIsZero = false; break; }
        // An honest genesis header must never be rejected by this bound on any network.
        Check("BOUND: real genesisNBits is within the real nMinimumChainWork",
              SingleHeaderWorkIsWithinBound(prodNBits, prodBound));
        // Stated rather than asserted: on this network the bound may be zero, in which
        // case the check above passed via the inert path. That is recorded, not hidden.
        if (boundIsZero) {
            std::cout << "\n    [note] this network's nMinimumChainWork is ZERO, so the "
                         "production arm above exercised the INERT path" << std::flush;
        }
    }

    std::cout << " OK" << std::endl;
}

int main()
{
    Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::Regtest());
    std::cout << "nbits_work_saturation_tests" << std::endl;

    test_zero_mantissa_saturates_and_is_rejected();
    test_nonzero_mantissa_encodings_do_not_saturate();
    test_mantissa_one_is_accepted_zero_is_not();
    test_production_validators_reject_both_classes();
    test_mask_matches_the_producer_and_is_pinned();
    test_single_header_bound_direct();
    test_compute_chain_work_kats();
    test_property_saturation_iff_zero_mantissa();
    test_property_bound_rejects_iff_work_reaches_it();
    test_property_saturation_guard_is_wired_with_inert_bound();

    if (g_failures != 0) {
        std::cerr << "nbits_work_saturation_tests: " << g_failures << " FAILURE(S)" << std::endl;
        return 1;
    }
    std::cout << "nbits_work_saturation_tests: ALL PASS" << std::endl;
    return 0;
}
