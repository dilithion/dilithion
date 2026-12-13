/**
 * VDF Consensus Validation unit tests.
 *
 * Tests: ComputeVDFChallenge determinism, CheckVDFProof with real chiavdf,
 *        rejection of missing/invalid proofs, proof hash commitment.
 */
#include <consensus/vdf_validation.h>
#include <vdf/vdf.h>
#include <vdf/coinbase_vdf.h>
#include <crypto/sha3.h>
#include <core/chainparams.h>
#include <dfmp/mik.h>
#include <dfmp/dfmp.h>
#include <consensus/chain.h>
#include <consensus/validation.h>
#include <core/node_context.h>
#include <net/port/sync_coordinator.h>
#include <node/block_index.h>
#include <node/utxo_set.h>
#include <memory>
#include <filesystem>
#include <chrono>
#include <random>
#include <sstream>
#include <iostream>
#include <cassert>
#include <cstring>

static int passed = 0;
static int failed = 0;

#define TEST(name) do { std::cout << "  " << #name << "... " << std::flush; } while(0)
#define PASS()     do { std::cout << "PASS\n"; ++passed; } while(0)
#define CHECK(c)   do { if (!(c)) { std::cout << "FAIL (" << #c << ")\n"; ++failed; return; } } while(0)

// Helper: create a minimal VDF block with valid proof.
// Uses a small iteration count for fast testing.
static CBlock MakeVDFBlock(
    const uint256& prevHash,
    int height,
    const std::array<uint8_t, 20>& minerAddr,
    uint64_t iterations)
{
    CBlock block;
    block.nVersion = CBlockHeader::VDF_VERSION;  // version 4
    block.hashPrevBlock = prevHash;
    block.nBits = 0x1d00ffff;
    block.nTime = 1700000000;
    block.nNonce = 0;

    // 1. Compute VDF challenge and result.
    auto challenge = ComputeVDFChallenge(prevHash, height, minerAddr);

    vdf::VDFConfig cfg;
    cfg.target_iterations = iterations;
    vdf::VDFResult result = vdf::compute(challenge, iterations, cfg);

    // 2. Set header fields.
    std::memcpy(block.vdfOutput.data, result.output.data(), 32);
    block.vdfProofHash = CoinbaseVDF::ComputeProofHash(result.proof);

    // 3. Build coinbase transaction with VDF proof and miner address.
    //    Format: [version(4)][vin_count(1)][prevout(36)][scriptSig_len(varint)][scriptSig][seq(4)]
    //            [vout_count(1)][value(8)][scriptPubKey_len(varint)][scriptPubKey][locktime(4)]
    std::vector<uint8_t> vtxData;

    // Transaction count = 1 (compact size)
    vtxData.push_back(1);

    // --- Coinbase transaction ---
    // nVersion = 1
    int32_t txVersion = 1;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&txVersion),
                   reinterpret_cast<uint8_t*>(&txVersion) + 4);

    // vin count = 1
    vtxData.push_back(1);

    // prevout: null hash (32 zeros) + index 0xFFFFFFFF (coinbase)
    for (int i = 0; i < 32; i++) vtxData.push_back(0);
    uint32_t coinbaseIndex = 0xFFFFFFFF;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&coinbaseIndex),
                   reinterpret_cast<uint8_t*>(&coinbaseIndex) + 4);

    // scriptSig: height bytes + VDF proof
    std::vector<uint8_t> scriptSig;
    // BIP34 height encoding: [push_size] [height_le_bytes]
    scriptSig.push_back(0x03);  // push 3 bytes
    uint32_t h = static_cast<uint32_t>(height);
    scriptSig.push_back(static_cast<uint8_t>(h & 0xFF));
    scriptSig.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    scriptSig.push_back(static_cast<uint8_t>((h >> 16) & 0xFF));

    // Embed VDF proof using CoinbaseVDF helper
    CTxIn tempIn;
    tempIn.scriptSig = scriptSig;
    CoinbaseVDF::EmbedProof(tempIn, result.proof);
    scriptSig = tempIn.scriptSig;

    // Write scriptSig length (varint) + data
    if (scriptSig.size() < 253) {
        vtxData.push_back(static_cast<uint8_t>(scriptSig.size()));
    } else {
        vtxData.push_back(253);
        uint16_t len16 = static_cast<uint16_t>(scriptSig.size());
        vtxData.push_back(static_cast<uint8_t>(len16 & 0xFF));
        vtxData.push_back(static_cast<uint8_t>((len16 >> 8) & 0xFF));
    }
    vtxData.insert(vtxData.end(), scriptSig.begin(), scriptSig.end());

    // nSequence
    uint32_t seq = 0xFFFFFFFF;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&seq),
                   reinterpret_cast<uint8_t*>(&seq) + 4);

    // vout count = 1
    vtxData.push_back(1);

    // value = 50 DIL (5000000000 ions)
    uint64_t value = 50ULL * 100000000ULL;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&value),
                   reinterpret_cast<uint8_t*>(&value) + 8);

    // scriptPubKey: P2PKH = OP_DUP(76) OP_HASH160(a9) OP_PUSH20(14) [20 bytes addr] OP_EQUALVERIFY(88) OP_CHECKSIG(ac)
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), minerAddr.begin(), minerAddr.end());
    spk.push_back(0x88);
    spk.push_back(0xac);
    vtxData.push_back(static_cast<uint8_t>(spk.size()));  // scriptPubKey length
    vtxData.insert(vtxData.end(), spk.begin(), spk.end());

    // locktime = 0
    uint32_t locktime = 0;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&locktime),
                   reinterpret_cast<uint8_t*>(&locktime) + 4);

    block.vtx = vtxData;

    // 4. Build merkle root (SHA3-256 of the single coinbase tx).
    //    The coinbase tx starts at vtxData[1] (after the tx count byte).
    SHA3_256(vtxData.data() + 1, vtxData.size() - 1, block.hashMerkleRoot.data);

    return block;
}

// ---------------------------------------------------------------------------
// LP-10 helper: build a VDF block whose coinbase carries a REAL Dilithium
// registration-MIK signature, plus a real Wesolowski proof. Used to test the
// connect-path MIK-signature wiring (CheckVDFBlockMIKSignature).
// ---------------------------------------------------------------------------
static CBlock MakeVDFBlockWithSignedMIK(
    const uint256& prevHash,
    int height,
    DFMP::CMiningIdentityKey& mik,   // already Generate()'d by caller
    uint64_t iterations)
{
    CBlock block;
    block.nVersion = CBlockHeader::VDF_VERSION;
    block.hashPrevBlock = prevHash;
    block.nBits = 0x1d00ffff;
    block.nTime = 1700000000;
    block.nNonce = 0;

    // Miner payout address = MIK identity bytes (any 20 bytes work for the proof).
    std::array<uint8_t, 20> minerAddr{};
    std::memcpy(minerAddr.data(), mik.identity.data, 20);

    // Real VDF proof.
    auto challenge = ComputeVDFChallenge(prevHash, height, minerAddr);
    vdf::VDFConfig cfg;
    cfg.target_iterations = iterations;
    vdf::VDFResult result = vdf::compute(challenge, iterations, cfg);

    std::memcpy(block.vdfOutput.data, result.output.data(), 32);
    block.vdfProofHash = CoinbaseVDF::ComputeProofHash(result.proof);

    // Real MIK signature over (prevHash, height, nTime).
    std::vector<uint8_t> mikSig;
    bool signedOk = mik.Sign(prevHash, height, block.nTime, mikSig);
    if (!signedOk) {
        // Surface as an obviously-invalid block; the test will fail loudly.
        block.vtx.clear();
        return block;
    }

    // Registration MIK scriptSig data: [0xDF][0x01][pubkey][signature]
    std::vector<uint8_t> mikScriptData;
    DFMP::BuildMIKScriptSigRegistration(mik.pubkey, mikSig, mikScriptData);

    // --- Build coinbase manually (same layout as MakeVDFBlock). ---
    std::vector<uint8_t> vtxData;
    vtxData.push_back(1);  // tx count

    int32_t txVersion = 1;
    vtxData.insert(vtxData.end(), reinterpret_cast<uint8_t*>(&txVersion),
                   reinterpret_cast<uint8_t*>(&txVersion) + 4);
    vtxData.push_back(1);  // vin count
    for (int i = 0; i < 32; i++) vtxData.push_back(0);
    uint32_t coinbaseIndex = 0xFFFFFFFF;
    vtxData.insert(vtxData.end(), reinterpret_cast<uint8_t*>(&coinbaseIndex),
                   reinterpret_cast<uint8_t*>(&coinbaseIndex) + 4);

    // scriptSig: BIP34 height(3) + MIK registration data + VDF proof.
    std::vector<uint8_t> scriptSig;
    scriptSig.push_back(0x03);
    uint32_t h = static_cast<uint32_t>(height);
    scriptSig.push_back(static_cast<uint8_t>(h & 0xFF));
    scriptSig.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    scriptSig.push_back(static_cast<uint8_t>((h >> 16) & 0xFF));
    scriptSig.insert(scriptSig.end(), mikScriptData.begin(), mikScriptData.end());

    CTxIn tempIn;
    tempIn.scriptSig = scriptSig;
    CoinbaseVDF::EmbedProof(tempIn, result.proof);
    scriptSig = tempIn.scriptSig;

    // scriptSig length (varint — this is > 253, so 0xFD + 2 LE bytes).
    if (scriptSig.size() < 253) {
        vtxData.push_back(static_cast<uint8_t>(scriptSig.size()));
    } else {
        vtxData.push_back(253);
        uint16_t len16 = static_cast<uint16_t>(scriptSig.size());
        vtxData.push_back(static_cast<uint8_t>(len16 & 0xFF));
        vtxData.push_back(static_cast<uint8_t>((len16 >> 8) & 0xFF));
    }
    vtxData.insert(vtxData.end(), scriptSig.begin(), scriptSig.end());

    uint32_t seq = 0xFFFFFFFF;
    vtxData.insert(vtxData.end(), reinterpret_cast<uint8_t*>(&seq),
                   reinterpret_cast<uint8_t*>(&seq) + 4);

    // RECONCILIATION 2026-09-13: the coinbase carries the CONSENSUS-REQUIRED
    // layout — miner + Dev Fund + Dev Reward, total == subsidy(height). It was
    // a single 50-DIL output, which CheckCoinbase rejects at connect ("Coinbase
    // must have at least 3 outputs"). That rejection was invisible while every
    // ConnectTip case ran with no UTXO set (the connect-path validator was
    // skipped); r8's CON-11 fail-closed now refuses a UTXO-less connect, so the
    // fixture attaches a real UTXO set and must therefore present a block the
    // validator accepts, or every positive control dies before the VDF seam and
    // every negative case passes for the wrong reason. Same repair idiom as
    // df62add1 (connect_checks_tests). Outputs sit AFTER the scriptSig, so the
    // layout offset ForgeMIKSignatureInPlace derives is unchanged.
    const uint64_t subsidy = CBlockValidator::CalculateBlockSubsidy(static_cast<uint32_t>(height));
    uint64_t devFund = 0, devReward = 0;
    CBlockValidator::RequiredDevTax(static_cast<uint32_t>(height), devFund, devReward);
    std::vector<uint8_t> minerSpk = {0x76, 0xa9, 0x14};
    minerSpk.insert(minerSpk.end(), minerAddr.begin(), minerAddr.end());
    minerSpk.push_back(0x88);
    minerSpk.push_back(0xac);
    const std::vector<std::pair<uint64_t, std::vector<uint8_t>>> outs = {
        { subsidy - devFund - devReward, minerSpk },
        { devFund,   CBlockValidator::PinnedDevFundScript() },
        { devReward, CBlockValidator::PinnedDevRewardScript() },
    };
    vtxData.push_back(static_cast<uint8_t>(outs.size()));  // vout count
    for (const auto& o : outs) {
        const uint64_t value = o.first;
        vtxData.insert(vtxData.end(), reinterpret_cast<const uint8_t*>(&value),
                       reinterpret_cast<const uint8_t*>(&value) + 8);
        vtxData.push_back(static_cast<uint8_t>(o.second.size()));
        vtxData.insert(vtxData.end(), o.second.begin(), o.second.end());
    }

    uint32_t locktime = 0;
    vtxData.insert(vtxData.end(), reinterpret_cast<uint8_t*>(&locktime),
                   reinterpret_cast<uint8_t*>(&locktime) + 4);

    block.vtx = vtxData;
    SHA3_256(vtxData.data() + 1, vtxData.size() - 1, block.hashMerkleRoot.data);
    return block;
}

// LP-10: install a DilV-like chainparams with a known VDF iteration count and
// a controllable MIK-SIGNATURE enforcement height. Since D-DIL-2026-09-10-1 the
// `enforcementHeight` argument moves vdfMIKSigEnforcementHeight only; the proof
// seam ignores it (it reads vdfAssumeValidHeight, pinned to 0 here).
static void InstallLP10ChainParams(uint64_t vdfIters, int enforcementHeight)
{
    if (!Dilithion::g_chainParams) {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
    }
    Dilithion::g_chainParams->vdfIterations = vdfIters;
    Dilithion::g_chainParams->vdfMIKSigEnforcementHeight = enforcementHeight;
    // The proof seam is gated by vdfAssumeValidHeight (skip at/below, and only
    // during IBD); these cases judge every block, so they pass
    // fInitialBlockDownload=false rather than moving that knob.
    Dilithion::g_chainParams->vdfAssumeValidHeight = 0;
}

// ---------------------------------------------------------------------------

static void test_challenge_deterministic()
{
    TEST(challenge_deterministic);
    uint256 prevHash;
    prevHash.data[0] = 0xAB;
    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;

    auto c1 = ComputeVDFChallenge(prevHash, 100, addr);
    auto c2 = ComputeVDFChallenge(prevHash, 100, addr);
    CHECK(c1 == c2);
    PASS();
}

static void test_challenge_varies_with_height()
{
    TEST(challenge_varies_with_height);
    uint256 prevHash;
    prevHash.data[0] = 0xAB;
    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;

    auto c1 = ComputeVDFChallenge(prevHash, 100, addr);
    auto c2 = ComputeVDFChallenge(prevHash, 101, addr);
    CHECK(c1 != c2);
    PASS();
}

static void test_challenge_varies_with_address()
{
    TEST(challenge_varies_with_address);
    uint256 prevHash;
    prevHash.data[0] = 0xAB;
    std::array<uint8_t, 20> a1{}, a2{};
    a1[0] = 0x01;
    a2[0] = 0x02;

    auto c1 = ComputeVDFChallenge(prevHash, 100, a1);
    auto c2 = ComputeVDFChallenge(prevHash, 100, a2);
    CHECK(c1 != c2);
    PASS();
}

static void test_valid_vdf_block_accepted()
{
    TEST(valid_vdf_block_accepted);
    uint256 prevHash;
    prevHash.data[0] = 0xDE;
    prevHash.data[1] = 0xAD;
    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;

    // Use small iteration count for fast test.
    uint64_t iters = 1000;
    CBlock block = MakeVDFBlock(prevHash, 500, addr, iters);

    std::string error;
    bool ok = CheckVDFProof(block, 500, prevHash, iters, error);
    if (!ok) {
        std::cout << "FAIL: " << error << "\n";
        ++failed;
        return;
    }
    CHECK(ok);
    PASS();
}

static void test_wrong_iterations_rejected()
{
    TEST(wrong_iterations_rejected);
    uint256 prevHash;
    prevHash.data[0] = 0xDE;
    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;

    uint64_t iters = 1000;
    CBlock block = MakeVDFBlock(prevHash, 500, addr, iters);

    // Verify with wrong iteration count.
    std::string error;
    bool ok = CheckVDFProof(block, 500, prevHash, iters + 1000, error);
    CHECK(!ok);
    PASS();
}

static void test_missing_proof_rejected()
{
    TEST(missing_proof_rejected);
    CBlock block;
    block.nVersion = CBlockHeader::VDF_VERSION;
    block.nBits = 0x1d00ffff;
    block.vdfOutput.data[0] = 0xFF;
    block.vdfProofHash.data[0] = 0xFF;
    // Empty vtx — no coinbase
    block.vtx.clear();

    std::string error;
    bool ok = CheckVDFProof(block, 100, uint256(), 1000, error);
    CHECK(!ok);
    PASS();
}

static void test_null_vdf_output_rejected()
{
    TEST(null_vdf_output_rejected);
    CBlock block;
    block.nVersion = CBlockHeader::VDF_VERSION;
    block.nBits = 0x1d00ffff;
    // vdfOutput is null

    std::string error;
    bool ok = CheckVDFProof(block, 100, uint256(), 1000, error);
    CHECK(!ok);
    PASS();
}

static void test_tampered_proof_hash_rejected()
{
    TEST(tampered_proof_hash_rejected);
    uint256 prevHash;
    prevHash.data[0] = 0xDE;
    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;

    CBlock block = MakeVDFBlock(prevHash, 500, addr, 1000);

    // Tamper with proof hash
    block.vdfProofHash.data[0] ^= 0xFF;

    std::string error;
    bool ok = CheckVDFProof(block, 500, prevHash, 1000, error);
    CHECK(!ok);
    PASS();
}

// ===========================================================================
// LP-10 connect-path wiring tests
// ===========================================================================

// POSITIVE (load-bearing): an honestly-mined VDF block PASSES the gated
// connect-path proof check at a height AT/ABOVE the activation height.
// This proves the new wiring does NOT reject honest blocks.
// NAME KEPT: "activation" now means the MIK-sig enforcement height, which the proof seam ignores.
static void test_lp10_honest_block_accepted_above_activation()
{
    TEST(lp10_honest_block_accepted_above_activation);
    const uint64_t iters = 1000;
    const int activation = 100;
    const int height = 200;   // >= activation
    InstallLP10ChainParams(iters, activation);

    uint256 prevHash; prevHash.data[0] = 0xDE; prevHash.data[1] = 0xAD;
    std::array<uint8_t, 20> addr{}; addr[0] = 0x42;
    CBlock block = MakeVDFBlock(prevHash, height, addr, iters);

    std::string error;
    bool ok = (ConnectPathCheckVDF(block, height, prevHash, /*fInitialBlockDownload=*/false, error) == ConnectGateVerdict::PASS);
    if (!ok) { std::cout << "FAIL: honest block rejected: " << error << "\n"; ++failed; return; }
    CHECK(ok);
    PASS();
}

// NEGATIVE: a forged (corrupted output) VDF block is REJECTED at/above activation.
// NAME KEPT: "activation" now means the MIK-sig enforcement height, which the proof seam ignores.
static void test_lp10_forged_proof_rejected_above_activation()
{
    TEST(lp10_forged_proof_rejected_above_activation);
    const uint64_t iters = 1000;
    const int activation = 100;
    const int height = 200;
    InstallLP10ChainParams(iters, activation);

    uint256 prevHash; prevHash.data[0] = 0xDE; prevHash.data[1] = 0xAD;
    std::array<uint8_t, 20> addr{}; addr[0] = 0x42;
    CBlock block = MakeVDFBlock(prevHash, height, addr, iters);

    // Corrupt one byte of the VDF output (attacker-set lowest-output grind).
    block.vdfOutput.data[0] ^= 0x01;

    std::string error;
    bool ok = (ConnectPathCheckVDF(block, height, prevHash, /*fInitialBlockDownload=*/false, error) == ConnectGateVerdict::PASS);
    CHECK(!ok);   // must be rejected
    PASS();
}

// GRANDFATHER: the SAME forged block is ACCEPTED at/below the grandfather line.
//
// RE-POINTED 2026-09-13 under D-DIL-2026-09-10-1 — formerly
// `lp10_forged_proof_accepted_below_activation` (86859873). What it proved:
// "1-byte-corrupted proof REJECTED above / ACCEPTED below" the activation
// height, i.e. existing history is grandfathered, never retroactively
// re-verified. That purpose SURVIVES: the grandfather line is now r8's
// vdfAssumeValidHeight, and the skip also requires IBD. LP-10's activation
// height (vdfProofEnforcementHeight) gates nothing in this tree. The post-IBD
// half makes the case discriminating: only the IBD flag moves between halves.
static void test_lp10_forged_proof_grandfathered_at_or_below_assume_valid_in_ibd()
{
    TEST(lp10_forged_proof_grandfathered_at_or_below_assume_valid_in_ibd);
    const uint64_t iters = 1000;
    const int height = 200;
    InstallLP10ChainParams(iters, 999999999);
    Dilithion::g_chainParams->vdfAssumeValidHeight = 1000;   // height <= 1000

    uint256 prevHash; prevHash.data[0] = 0xDE; prevHash.data[1] = 0xAD;
    std::array<uint8_t, 20> addr{}; addr[0] = 0x42;
    CBlock block = MakeVDFBlock(prevHash, height, addr, iters);
    block.vdfOutput.data[0] ^= 0x01;   // forged

    std::string error;
    bool okIBD = (ConnectPathCheckVDF(block, height, prevHash, /*fInitialBlockDownload=*/true, error) == ConnectGateVerdict::PASS);
    CHECK(okIBD);    // at/below the line, in IBD: grandfathered, accepted
    bool okTip = (ConnectPathCheckVDF(block, height, prevHash, /*fInitialBlockDownload=*/false, error) == ConnectGateVerdict::PASS);
    CHECK(!okTip);   // same block post-IBD: verified, rejected
    Dilithion::g_chainParams->vdfAssumeValidHeight = 0;
    PASS();
}

// SHIPPED STATE, AT THE SEAM.
//
// RE-POINTED 2026-09-13 under D-DIL-2026-09-10-1 — formerly
// `lp10_disabled_sentinel_accepts_forged` (86859873). What it proved:
// "SENTINEL: enforcement OFF accepts forged (build-safe default)" — it pinned
// the SHIPPED proof-gate configuration. That purpose SURVIVES; the shipped
// configuration it pins is what changed. The ruling ships r8's rule: DilV
// vdfAssumeValidHeight = 218800, checkpoint-anchored; at/below it a block is
// skipped ONLY in IBD, above it every block verifies. So this pins the exact
// shipped edge: 218800 grandfathered (IBD) / 218801 enforced, with an honest
// block at 218801 as the control that the rejection is the forgery, not the
// fixture's iteration count (the one field overridden).
static void test_lp10_shipped_dilv_proof_boundary_is_218800()
{
    TEST(lp10_shipped_dilv_proof_boundary_is_218800);
    const uint64_t iters = 1000;
    const int kShippedAVH = Dilithion::ChainParams::DilV().vdfAssumeValidHeight;
    CHECK(kShippedAVH == 218800);
    InstallLP10ChainParams(iters, 999999999);
    Dilithion::g_chainParams->vdfAssumeValidHeight = kShippedAVH;

    uint256 prevHash; prevHash.data[0] = 0xDE; prevHash.data[1] = 0xAD;
    std::array<uint8_t, 20> addr{}; addr[0] = 0x42;
    const int atLine = kShippedAVH, above = kShippedAVH + 1;

    CBlock forgedAt = MakeVDFBlock(prevHash, atLine, addr, iters);
    forgedAt.vdfOutput.data[0] ^= 0x01;
    CBlock honestAbove = MakeVDFBlock(prevHash, above, addr, iters);
    CBlock forgedAbove = honestAbove;
    forgedAbove.vdfOutput.data[0] ^= 0x01;

    std::string e;
    // 218800, IBD: grandfathered (`<=` — the line itself is skipped).
    bool v1 = (ConnectPathCheckVDF(forgedAt, atLine, prevHash, true, e) == ConnectGateVerdict::PASS);
    // 218800, post-IBD: verified.
    bool v2 = (ConnectPathCheckVDF(forgedAt, atLine, prevHash, false, e) == ConnectGateVerdict::PASS);
    // 218801, IBD: verified — honest passes, forged fails.
    bool v3 = (ConnectPathCheckVDF(honestAbove, above, prevHash, true, e) == ConnectGateVerdict::PASS);
    bool v4 = (ConnectPathCheckVDF(forgedAbove, above, prevHash, true, e) == ConnectGateVerdict::PASS);
    Dilithion::g_chainParams->vdfAssumeValidHeight = 0;
    if (!v1) { std::cout << "FAIL: forged block AT 218800 in IBD was verified -- the line is no longer inclusive (`<=` may have become `<`)\n"; ++failed; return; }
    if (v2)  { std::cout << "FAIL: forged block AT 218800 POST-IBD was accepted -- the IBD conjunct is gone\n"; ++failed; return; }
    if (!v3) { std::cout << "FAIL: honest block at 218801 rejected -- the control is broken, v4 proves nothing\n"; ++failed; return; }
    if (v4)  { std::cout << "FAIL: forged block at 218801 in IBD was accepted -- the grandfather window extends past 218800\n"; ++failed; return; }
    PASS();
}

// POSITIVE (MIK): an honestly-signed registration-MIK VDF block PASSES the
// gated connect-path MIK-signature check at/above activation.
static void test_lp10_honest_mik_signature_accepted_above_activation()
{
    TEST(lp10_honest_mik_signature_accepted_above_activation);
    const uint64_t iters = 1000;
    const int activation = 100;
    const int height = 200;
    InstallLP10ChainParams(iters, activation);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }

    uint256 prevHash; prevHash.data[0] = 0xBE; prevHash.data[1] = 0xEF;
    CBlock block = MakeVDFBlockWithSignedMIK(prevHash, height, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    std::string error;
    bool ok = (ConnectPathCheckVDFMIKSig(block, height, error) == ConnectGateVerdict::PASS);
    if (!ok) { std::cout << "FAIL: honest MIK sig rejected: " << error << "\n"; ++failed; return; }
    CHECK(ok);
    PASS();
}

// NEGATIVE (MIK): a corrupted MIK signature is REJECTED at/above activation,
// and the same block is ACCEPTED below activation (grandfathered).
static void test_lp10_forged_mik_signature_rejected_above_accepted_below()
{
    TEST(lp10_forged_mik_signature_rejected_above_accepted_below);
    const uint64_t iters = 1000;

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }

    uint256 prevHash; prevHash.data[0] = 0xBE; prevHash.data[1] = 0xEF;
    const int height = 200;
    CBlock block = MakeVDFBlockWithSignedMIK(prevHash, height, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    // Corrupt one byte of the MIK signature inside the coinbase scriptSig.
    // The signature is the last 3309 bytes before the VDF-proof marker; flip a
    // byte well inside the MIK data region. Robust approach: re-parse, flip in
    // the raw vtx by locating the MIK marker.
    bool flipped = false;
    for (size_t i = 0; i + 1 < block.vtx.size(); ++i) {
        if (block.vtx[i] == DFMP::MIK_MARKER &&
            block.vtx[i + 1] == DFMP::MIK_TYPE_REGISTRATION) {
            // pubkey(1952) starts at i+2; signature(3309) starts at i+2+1952.
            size_t sigStart = i + 2 + DFMP::MIK_PUBKEY_SIZE;
            if (sigStart + 100 < block.vtx.size()) {
                block.vtx[sigStart + 50] ^= 0xFF;  // corrupt the signature
                flipped = true;
            }
            break;
        }
    }
    if (!flipped) { std::cout << "FAIL: could not locate MIK sig to corrupt\n"; ++failed; return; }
    // Merkle root no longer matters for this isolated check.

    // Above activation: rejected.
    InstallLP10ChainParams(iters, 100);
    std::string error;
    bool okAbove = (ConnectPathCheckVDFMIKSig(block, height, error) == ConnectGateVerdict::PASS);
    if (okAbove) { std::cout << "FAIL: forged MIK sig accepted above activation\n"; ++failed; return; }

    // Below activation: grandfathered, accepted.
    InstallLP10ChainParams(iters, 1000);
    std::string error2;
    bool okBelow = (ConnectPathCheckVDFMIKSig(block, height, error2) == ConnectGateVerdict::PASS);
    if (!okBelow) { std::cout << "FAIL: forged MIK sig rejected below activation: " << error2 << "\n"; ++failed; return; }

    PASS();
}

// ===========================================================================
// LP-10 ConnectTip INTEGRATION tests
//
// WHY THESE EXIST, stated precisely. The six LP-10 tests above call
// CheckVDFProofConnect / CheckVDFBlockMIKSignature DIRECTLY. They prove the
// CHECKERS work. They do not prove that anything CALLS them -- and that gap is
// the exact shape of the defect LP-10 was written to fix. Before LP-10 the VDF
// verifier existed and was correct; several comments on the production connect
// path deferred to it; and its only caller was CBlockValidator::CheckBlock,
// which the source itself labels dead code with zero callers. A correct
// checker that nothing invokes is, from the chain's point of view,
// indistinguishable from no checker at all.
//
// So these tests call the REAL production CChainState::ConnectTip and assert
// on its return value -- on BOTH the normal path and the skipValidation=true
// reorg-reconnect path that ConnectTip's LP-10 comment claims to cover. That
// comment is treated here as an unverified claim, not as documentation.
//
// ATTRIBUTION -- how these avoid passing for the wrong reason. ConnectTip runs
// roughly ten other rejection sites before it reaches the LP-10 block, so a
// test that merely asserted "forged block rejected" would be over-determined:
// any of them could be the one rejecting, and the test would stay green if the
// LP-10 wiring were deleted tomorrow. Three devices close that:
//
//   (a) A DISCRIMINATING control (connecttip_forged_proof_accepted_at_or_below_
//       assume_valid_in_ibd; formerly ..._accepted_below_enforcement). The SAME
//       forged block runs through the SAME fixture, at the SAME height, on the
//       SAME path, in the SAME IBD state, with ONLY vdfAssumeValidHeight moved
//       across the block -- accepted on one side, rejected on the other. In
//       ConnectTip only the VDF seam reads that field. (Until 2026-09-13 the
//       moved knob was LP-10's vdfProofEnforcementHeight; D-DIL-2026-09-10-1
//       replaced that gate with r8's assume-valid rule, see below.)
//   (b) A POSITIVE control (connecttip_honest_vdf_block_accepted_both_paths):
//       an honest block must be ACCEPTED through the whole of ConnectTip,
//       proving the forged cases reach the LP-10 block rather than dying early.
//   (c) BLOCK_FAILED_VALID, asserted set on rejection and clear on acceptance.
//
// EVERY case uses MakeVDFBlockWithSignedMIK, never MakeVDFBlock. ConnectTip
// runs BOTH LP-10 checks, and a MakeVDFBlock coinbase carries no MIK data at
// all, so it fails CheckVDFBlockMIKSignature's parse whenever enforcement is
// active. Building the proof cases on the bare helper would have made the
// honest positive control fail and every negative case pass for the wrong
// reason.
// ===========================================================================

// Height used by every ConnectTip case. 200 sits below DilV's
// seedAttestationActivationHeight (2000), so CheckMIKAttestations is inert.
static const int kCTHeight = 200;

// Install DilV-shaped chainparams for the ConnectTip cases.
//
// Deliberately NOT a neutralised fixture: dfmpActivationHeight defaults to
// DilV's shipped 0, so CheckProofOfWorkDFMP really does run on the
// !skipValidation path (it early-returns true for VDF blocks at/above
// vdfActivationHeight, which DilV also ships as 0). The only cases that move
// it are the ones that must present a NON-VDF block, where that early return
// no longer applies. Every field this fixture depends on is set explicitly on
// every call, so no case can inherit another case's overrides.
//
// RECONCILIATION 2026-09-13 (D-DIL-2026-09-10-1): `enforcementHeight` now sets
// ONLY vdfMIKSigEnforcementHeight. The PROOF gate is no longer an enforcement
// height: it is r8's assume-valid rule, skip iff vdfAssumeValidHeight > 0 &&
// nHeight <= vdfAssumeValidHeight && fInitialBlockDownload
// (connect_checks.cpp ConnectPathMaySkipVDFVerify). `vdfAssumeValidHeight`
// moves that knob; the IBD conjunct is driven per call via RunConnectTip(fIBD).
// `vdfExclusiveHeight` is moved only by the non-VDF case (DilV ships 0, which
// makes any legacy block fail r8's unconditional version rule first).
static void InstallConnectTipChainParams(uint64_t vdfIters, int enforcementHeight,
                                         int assumeValidHeight, int dfmpActivationHeight = 0,
                                         int vdfExclusiveHeight = 0,
                                         int vdfAssumeValidHeight = 0)
{
    if (!Dilithion::g_chainParams) {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
    }
    Dilithion::g_chainParams->vdfIterations             = vdfIters;
    Dilithion::g_chainParams->vdfMIKSigEnforcementHeight = enforcementHeight;
    Dilithion::g_chainParams->vdfAssumeValidHeight      = vdfAssumeValidHeight;
    Dilithion::g_chainParams->dfmpAssumeValidHeight     = assumeValidHeight;
    Dilithion::g_chainParams->dfmpActivationHeight      = dfmpActivationHeight;
    Dilithion::g_chainParams->vdfExclusiveHeight        = vdfExclusiveHeight;
    // DilV window rules (D-DIL-2026-09-24-4). These ConnectTip cases use a
    // synthetic index hash and no parent chain; the chain-derived window rule
    // would refuse them (STATE_UNAVAILABLE) before the VDF / MIK-signature /
    // merkle gates they pin. They never ran the window rules: the tracker-based
    // checks were skipped because no tracker is installed here. Lookback 0
    // keeps exactly that (legacy path, no tracker). The rules' own ConnectTip
    // arms live in vdf_window_rules_tests.
    Dilithion::g_chainParams->vdfWindowCapLookback      = 0;
}

// A real CUTXOSet on a unique temp directory, closed and removed on scope exit.
//
// RECONCILIATION 2026-09-13: r8's CON-11 fail-closed makes ConnectTip REFUSE a
// connect with no UTXO set attached ("no UTXO set attached ... failing
// closed"), before any rule is consulted. Every ConnectTip case here used to
// run UTXO-less, so after the merge all of them died at that refusal: the
// positive controls failed loudly and the negative cases would have passed for
// the wrong reason. The test-only escape (SetTestAllowConnectWithoutUTXOSet)
// is NOT used: it also skips ConnectBlockChecks, i.e. it would test a connect
// path production never runs.
struct TempUTXOSet {
    std::filesystem::path dir;
    CUTXOSet set;
    bool ok = false;
    TempUTXOSet() {
        // steady_clock + random_device + a process counter: random_device is a
        // deterministic fallback on some MinGW builds (see the UTXO case below).
        static unsigned long long counter = 0;
        std::random_device rd;
        std::ostringstream oss;
        oss << "dilithion-vdfct-utxo-"
            << static_cast<unsigned long long>(
                   std::chrono::steady_clock::now().time_since_epoch().count())
            << "-" << rd() << "-" << ++counter;
        dir = std::filesystem::temp_directory_path() / oss.str();
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        ok = set.Open(dir.string(), true);
    }
    ~TempUTXOSet() {
        set.Close();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

// A sync coordinator that reports a FIXED IBD state. ConnectTip reads IBD only
// through g_node_context.sync_coordinator; with none installed it is false.
// Used by the cases that must drive r8's assume-valid proof gate, whose skip
// requires fInitialBlockDownload (connect_checks.cpp ConnectPathMaySkipVDFVerify).
class FixedIBDSyncCoordinator : public dilithion::net::port::ISyncCoordinator {
public:
    explicit FixedIBDSyncCoordinator(bool ibd) : m_ibd(ibd) {}
    bool IsInitialBlockDownload() const override { return m_ibd; }
    bool IsSynced() const override { return !m_ibd; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
private:
    bool m_ibd;
};

struct ScopedIBD {
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> saved;
    explicit ScopedIBD(bool ibd) {
        saved = std::move(g_node_context.sync_coordinator);
        g_node_context.sync_coordinator = std::make_unique<FixedIBDSyncCoordinator>(ibd);
    }
    ~ScopedIBD() { g_node_context.sync_coordinator = std::move(saved); }
};

// Run the REAL production CChainState::ConnectTip, with a real UTXO set
// attached (a fresh temp one per call unless the caller supplies its own) and
// the connect path's IBD state fixed to `fIBD`.
static bool RunConnectTip(const CBlock& block, int height, bool skipValidation,
                          bool* outMarkedFailedValid, CUTXOSet* utxo = nullptr,
                          bool fIBD = false)
{
    ScopedIBD ibd(fIBD);
    std::unique_ptr<TempUTXOSet> temp;
    if (utxo == nullptr) {
        temp = std::make_unique<TempUTXOSet>();
        if (!temp->ok) {
            std::cout << "(could not open a temp UTXO set) ";
            if (outMarkedFailedValid != nullptr) *outMarkedFailedValid = false;
            return false;
        }
        utxo = &temp->set;
    }
    CChainState chain;
    chain.SetUTXOSet(utxo);
    CBlockIndex idx;
    idx.nHeight  = height;
    idx.nTime    = block.nTime;
    idx.nBits    = block.nBits;
    // nVersion is set for realism only. ConnectTip branches on
    // block.IsVDFBlock(), never on pindex->nVersion -- do not read this field
    // as the mechanism under test in the non-VDF case below.
    idx.nVersion = block.nVersion;
    // GetBlockHash() does not compute -- it logs an error and returns a null
    // hash unless phashBlock was set explicitly. ConnectTip calls it on entry.
    // RECONCILIATION 2026-09-13: data[31] (the MOST significant byte for
    // HashLessThan) is 0x00, not 0x01, so this synthetic hash sits under every
    // valid target. r8's connect-time hash-under-target rule (legacy blocks
    // only) would otherwise reject the non-VDF case for a reason unrelated to
    // the VDF seam. VDF blocks are not subject to that rule, so no VDF case
    // is affected. data[0] keeps the hash non-null.
    idx.phashBlock.data[0]  = 0xC0;
    idx.phashBlock.data[1]  = static_cast<uint8_t>(height & 0xFF);
    idx.phashBlock.data[31] = 0x00;

    bool ok = chain.ConnectTip(&idx, block, skipValidation);
    if (outMarkedFailedValid != nullptr) {
        *outMarkedFailedValid = (idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
    }
    return ok;
}

static uint256 CTPrevHash()
{
    uint256 h;
    h.data[0] = 0xBE;
    h.data[1] = 0xEF;
    return h;
}

// NOTE, load-bearing: every ConnectTip case here uses a REGISTRATION MIK.
// ⚠️ CHANGED 2026-09-13 (reconciliation): the ported seam returns
// STATE_UNAVAILABLE for this case instead of failing OPEN — a node-side gap is
// no longer reported as a passing block. The note below describes the OLD
// behaviour and is kept because the coverage gap it names is still real.
// CheckVDFBlockMIKSignature fails OPEN for a REFERENCE MIK whose pubkey cannot
// be resolved (vdf_validation.cpp:309-315 -- g_identityDb is always null in
// this binary), so a reference-MIK block would be ACCEPTED however corrupt its
// signature. If you add a ConnectTip case built on a reference MIK, the
// forged-signature assertions below go vacuous rather than failing loudly.
// That fail-open branch is the one that runs during multi-block reorg undo and
// it has NO coverage here -- see the scope note at the bottom of this file.
//
// Corrupt the Dilithium signature inside the coinbase registration-MIK blob,
// then RE-COMMIT the merkle root. With a UTXO set attached (every case here),
// ConnectTip runs ConnectBlockChecks' merkle recompute (connect_checks.cpp:77,
// CHECK 1) before it reaches LP-10 -- and LP-4's own recompute also sits above
// the VDF gate -- so a forgery that left the header root stale would be
// rejected by a merkle check and the test would pass for the wrong reason. A real attacker forging a signature would re-commit too -- the
// header root is theirs to set.
static bool ForgeMIKSignatureInPlace(CBlock& block)
{
    // Locate the MIK blob by LAYOUT, not by scanning for a byte pair.
    //
    // A scan was tried and measured FLAKY at ~10% (4 failures in 40 runs): the
    // 1952-byte Dilithium pubkey and 3309-byte signature are effectively random,
    // so a second [0xDF][0x01] pair occurs inside them with probability
    // ~5261/65536 per block. Requiring exactly one occurrence therefore failed
    // at random across keypairs; taking the first occurrence is correct but
    // rests on an unstated assumption. Deriving the offset from the coinbase
    // layout is both deterministic and a stronger assertion -- it pins the
    // layout itself, so a change to the coinbase shape fails here loudly rather
    // than silently moving the byte this function corrupts.
    //
    // vtx layout, from MakeVDFBlockWithSignedMIK above:
    //   [0]      transaction count      (1)
    //   [1..4]   nVersion               (4)
    //   [5]      vin count              (1)
    //   [6..37]  prevout hash           (32)
    //   [38..41] prevout index          (4)
    //   [42..44] scriptSig length       (3: 0xFD + u16, the proof makes it >253)
    //   [45..48] BIP34 height push      (4: 0x03 + 3 height bytes)
    //   [49]     MIK marker             <- here
    const size_t at = 1 + 4 + 1 + 32 + 4 + 3 + 4;
    if (at + 1 >= block.vtx.size() ||
        block.vtx[at] != DFMP::MIK_MARKER ||
        block.vtx[at + 1] != DFMP::MIK_TYPE_REGISTRATION) {
        std::cout << "(no MIK registration marker at the layout offset " << at
                  << " -- the coinbase layout changed) ";
        return false;
    }
    // Layout: [0xDF][0x01][pubkey MIK_PUBKEY_SIZE][signature MIK_SIGNATURE_SIZE].
    const size_t sigStart = at + 2 + DFMP::MIK_PUBKEY_SIZE;
    const size_t flipAt   = sigStart + 50;
    if (sigStart + DFMP::MIK_SIGNATURE_SIZE > block.vtx.size()) {
        std::cout << "(MIK signature does not fit where the layout says) ";
        return false;
    }
    block.vtx[flipAt] ^= 0xFF;
    // Re-commit: ConnectBlockChecks' merkle recompute (connect_checks.cpp:77)
    // runs BEFORE LP-10 in ConnectTip, so a forgery that left the header root
    // stale would be rejected by the merkle check and the test would pass for
    // entirely the wrong reason. A real
    // attacker re-commits too -- the header root is theirs to set.
    SHA3_256(block.vtx.data() + 1, block.vtx.size() - 1, block.hashMerkleRoot.data);
    return true;
}

// POSITIVE CONTROL. An honest VDF block must be ACCEPTED through the entire of
// ConnectTip, on both paths, at a height at/above the enforcement height.
// Without this, every negative case below could be green merely because
// ConnectTip rejects everything handed to it.
static void test_connecttip_honest_vdf_block_accepted_both_paths()
{
    TEST(connecttip_honest_vdf_block_accepted_both_paths);
    const uint64_t iters = 1000;
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    CBlock block = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    bool flagged = true;
    if (!RunConnectTip(block, kCTHeight, /*skipValidation=*/false, &flagged)) {
        std::cout << "FAIL: honest block REJECTED by ConnectTip (skipValidation=false)\n";
        ++failed; return;
    }
    CHECK(!flagged);

    flagged = true;
    if (!RunConnectTip(block, kCTHeight, /*skipValidation=*/true, &flagged)) {
        std::cout << "FAIL: honest block REJECTED by ConnectTip (skipValidation=true)\n";
        ++failed; return;
    }
    CHECK(!flagged);
    PASS();
}

// THE REGRESSION TEST. A forged VDF proof must be rejected BY ConnectTip
// itself on the normal connect path, and the block marked BLOCK_FAILED_VALID.
static void test_connecttip_forged_proof_rejected_normal_path()
{
    TEST(connecttip_forged_proof_rejected_normal_path);
    const uint64_t iters = 1000;
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    CBlock block = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    // Attacker-ground output: the header no longer matches the proof. A header
    // field, so the merkle commitment is untouched and LP-4 cannot be the one
    // rejecting this block.
    block.vdfOutput.data[0] ^= 0x01;

    bool flagged = false;
    bool ok = RunConnectTip(block, kCTHeight, /*skipValidation=*/false, &flagged);
    CHECK(!ok);
    CHECK(flagged);   // the LP-10 branch marks the index BLOCK_FAILED_VALID
    PASS();
}

// THE CLAIM THE COMMENT MAKES AND NOTHING TESTED. ConnectTip's LP-10 comment
// states the checks "run for ALL connect paths INCLUDING skipValidation=true
// reorg reconnects", on the reasoning that VDF block selection is effectively
// a reorg every block. FOUR of ConnectTip's production call sites pass
// skipValidation=true. If the LP-10 block were ever moved inside the
// !skipValidation gate -- where the attestation and DNA checks used to live,
// and from which BUG #281 had to rescue them -- a forged block would reach the
// UTXO set through the reorg path. This is the test for that.
static void test_connecttip_forged_proof_rejected_on_reorg_path()
{
    TEST(connecttip_forged_proof_rejected_on_reorg_path);
    const uint64_t iters = 1000;
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    CBlock block = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }
    block.vdfOutput.data[0] ^= 0x01;

    bool flagged = false;
    bool ok = RunConnectTip(block, kCTHeight, /*skipValidation=*/true, &flagged);
    CHECK(!ok);
    CHECK(flagged);
    PASS();
}

// THE DISCRIMINATING CONTROL. Byte-for-byte the same forged block, the same
// height, both the same paths, the same IBD state -- with ONLY
// vdfAssumeValidHeight moved across the block. Accepted with the block at/below
// the line; rejected and flagged with the line one block below it. In
// ConnectTip only the VDF seam reads that field, so this is what makes the
// rejections above attributable to the VDF wiring rather than to any of the
// ~10 earlier rejection sites.
//
// RE-POINTED 2026-09-13 under D-DIL-2026-09-10-1 — formerly
// `connecttip_forged_proof_accepted_below_enforcement` (1aba7857). What it
// proved: attribution — "the same forged block ... with ONLY
// vdfProofEnforcementHeight moved above it, which must be ACCEPTED. No other
// check in ConnectTip reads that field." The PURPOSE survives; the knob it
// moved is gone (LP-10's proof gate left main under the ruling), so the
// technique moves to the one knob the surviving gate reads. Both halves now
// sit inside the case, because the post-IBD cases above can no longer be
// paired with an "accepted" side by moving any knob.
static void test_connecttip_forged_proof_accepted_at_or_below_assume_valid_in_ibd()
{
    TEST(connecttip_forged_proof_accepted_at_or_below_assume_valid_in_ibd);
    const uint64_t iters = 1000;

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0);
    CBlock block = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }
    block.vdfOutput.data[0] ^= 0x01;   // identical forgery to the two cases above

    // Line ABOVE the block, IBD: skipped -> accepted on both paths.
    InstallConnectTipChainParams(iters, 100, 0, 0, 0, /*vdfAssumeValidHeight=*/1000);
    bool flagged = true;
    if (!RunConnectTip(block, kCTHeight, /*skipValidation=*/false, &flagged, nullptr, /*fIBD=*/true)) {
        std::cout << "FAIL: forged block rejected at/below the assume-valid line in IBD -- "
                     "the rejections above are NOT attributable to the VDF gate\n";
        ++failed; return;
    }
    CHECK(!flagged);

    flagged = true;
    if (!RunConnectTip(block, kCTHeight, /*skipValidation=*/true, &flagged, nullptr, /*fIBD=*/true)) {
        std::cout << "FAIL: forged block rejected at/below the assume-valid line in IBD on reorg path\n";
        ++failed; return;
    }
    CHECK(!flagged);

    // SAME block, SAME IBD state, line moved BELOW the block: verified -> rejected.
    InstallConnectTipChainParams(iters, 100, 0, 0, 0, /*vdfAssumeValidHeight=*/kCTHeight - 1);
    flagged = false;
    bool ok = RunConnectTip(block, kCTHeight, false, &flagged, nullptr, /*fIBD=*/true);
    CHECK(!ok);
    CHECK(flagged);
    InstallConnectTipChainParams(iters, 100, 0);
    PASS();
}

// TODAY'S PRODUCTION STATE for the MIK-signature half. With the shipped
// sentinel (vdfMIKSigEnforcementHeight = 999999999) a forged coinbase MIK
// signature is not enforced on either path. This pins the deployed behaviour,
// so that the day someone sets a real height, the diff to this test is the
// visible record of what changed.
//
// RE-POINTED 2026-09-13 under D-DIL-2026-09-10-1 — formerly
// `connecttip_sentinel_accepts_forged_both_paths` (1aba7857), which forged the
// PROOF. What it proved: the shipped sentinel enforces nothing, "so that the
// day someone sets a real height, the diff to this test is the visible
// record". For the PROOF that day came: the ruling ships r8's always-verify
// rule, and connecttip_shipped_defaults_enforce_proof_not_mik_signature below
// is that visible record. The sentinel itself SURVIVES on the MIK-signature
// gate (CON-24: "MIK signature verified by nothing in this release"), so the
// purpose is re-pointed there: honest proof, forged MIK signature.
static void test_connecttip_mik_sentinel_accepts_forged_mik_signature_both_paths()
{
    TEST(connecttip_mik_sentinel_accepts_forged_mik_signature_both_paths);
    const uint64_t iters = 1000;
    InstallConnectTipChainParams(iters, /*enforcement=*/999999999, /*assumeValid=*/0);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    CBlock block = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }
    if (!ForgeMIKSignatureInPlace(block)) {
        std::cout << "FAIL: could not locate the MIK signature to corrupt\n";
        ++failed; return;
    }

    bool flagged = true;
    if (!RunConnectTip(block, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: sentinel build rejected a forged MIK signature (normal path)\n";
        ++failed; return;
    }
    CHECK(!flagged);

    flagged = true;
    if (!RunConnectTip(block, kCTHeight, true, &flagged)) {
        std::cout << "FAIL: sentinel build rejected a forged MIK signature (reorg path)\n";
        ++failed; return;
    }
    CHECK(!flagged);
    PASS();
}

// NO ASSUME-VALID EXEMPTION. The LP-10 block sits below ConnectTip's
// assumeValid computation and deliberately does not consult it -- unlike
// attestation, DNA and the cooldown checks, which all skip when assumeValid is
// true. DilV ships dfmpAssumeValidHeight = 44233, so a block at height 200 is
// assume-valid in production shape. A forged proof must STILL be rejected.
static void test_connecttip_forged_proof_rejected_despite_assume_valid()
{
    TEST(connecttip_forged_proof_rejected_despite_assume_valid);
    const uint64_t iters = 1000;
    // 44233 is DilV's shipped dfmpAssumeValidHeight; kCTHeight (200) is at or
    // below it, so assumeValid is TRUE for this block.
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/44233);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    CBlock honest = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (honest.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    // Positive control under the SAME assume-valid fixture.
    bool flagged = true;
    if (!RunConnectTip(honest, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: honest block rejected under the assume-valid fixture\n";
        ++failed; return;
    }

    CBlock forged = honest;
    forged.vdfOutput.data[0] ^= 0x01;

    flagged = false;
    bool ok = RunConnectTip(forged, kCTHeight, false, &flagged);
    CHECK(!ok);
    CHECK(flagged);

    flagged = false;
    ok = RunConnectTip(forged, kCTHeight, true, &flagged);
    CHECK(!ok);
    CHECK(flagged);
    PASS();
}

// The MIK-signature half of the LP-10 wiring, through ConnectTip, on both
// paths, with its own discriminating control.
static void test_connecttip_forged_mik_signature_rejected_both_paths()
{
    TEST(connecttip_forged_mik_signature_rejected_both_paths);
    const uint64_t iters = 1000;
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    CBlock block = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    // Positive control: the honestly-signed block must connect.
    bool flagged = true;
    if (!RunConnectTip(block, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: honestly-signed MIK block rejected by ConnectTip\n";
        ++failed; return;
    }

    if (!ForgeMIKSignatureInPlace(block)) {
        std::cout << "FAIL: could not locate the MIK signature to corrupt\n";
        ++failed; return;
    }

    flagged = false;
    bool ok = RunConnectTip(block, kCTHeight, false, &flagged);
    CHECK(!ok);
    CHECK(flagged);

    flagged = false;
    ok = RunConnectTip(block, kCTHeight, true, &flagged);
    CHECK(!ok);
    CHECK(flagged);

    // Discriminating control: same corrupted block, enforcement moved above it.
    // If the merkle re-commit above were wrong, or any earlier check were the
    // one rejecting, this would fail rather than silently validating nothing.
    InstallConnectTipChainParams(iters, /*enforcement=*/1000, /*assumeValid=*/0);
    flagged = true;
    if (!RunConnectTip(block, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: corrupted-MIK block rejected BELOW enforcement -- the "
                     "rejection is not attributable to the LP-10 gate\n";
        ++failed; return;
    }
    CHECK(!flagged);
    PASS();
}

// LP-4 ORDER, UNDER THE NULL-UTXO TEST FLAG.
//
// WHY: LP-4's merkle block in ConnectTip is the ONLY merkle guard when no UTXO
// set is attached (ConnectBlockChecks sits inside `if (pUTXOSet != nullptr)`).
// Its purpose is a merkle guard independent of the UTXO layer, and it belongs
// ABOVE the ~44 ms VDF verify. Until 2026-09-13 it sat BELOW the VDF gate while
// comments on both sides claimed the opposite, and nothing could see it: every
// other ConnectTip case attaches a UTXO set, so ConnectBlockChecks' merkle
// check (connect_checks.cpp:77) always ran first and masked the order.
//
// HOW IT DISCRIMINATES: both rejections return false and set
// BLOCK_FAILED_VALID, so neither the return value nor the flag can say WHICH
// check fired. The rejection reason is read from ConnectTip's std::cerr log.
//   arm A (control): bad VDF proof, GOOD merkle -> VDF reason. Proves the VDF
//                    gate is reachable under the flag and the capture works.
//   arm B (control): bad merkle, GOOD VDF proof -> merkle reason.
//   arm C (the pin): bad merkle AND bad VDF proof -> merkle reason, and the VDF
//                    reason must NOT appear. Red if LP-4's compare is disabled
//                    or if LP-4 is moved back below the VDF gate.
// The merkle root is not an input to the VDF challenge or the MIK signature,
// so flipping hashMerkleRoot leaves the VDF/MIK checks' own inputs untouched;
// arm B is the measured check of that.
struct ScopedCerrCapture {
    std::ostringstream buf;
    std::streambuf* saved;
    ScopedCerrCapture() : saved(std::cerr.rdbuf(buf.rdbuf())) {}
    ~ScopedCerrCapture() { std::cerr.rdbuf(saved); }
};

struct ScopedAllowNoUTXO {
    bool saved;
    ScopedAllowNoUTXO() : saved(CChainState::TestAllowConnectWithoutUTXOSet()) {
        CChainState::SetTestAllowConnectWithoutUTXOSet(true);
    }
    ~ScopedAllowNoUTXO() { CChainState::SetTestAllowConnectWithoutUTXOSet(saved); }
};

// ConnectTip with NO UTXO set, under the test-only opt-in. Returns ConnectTip's
// result and the captured std::cerr text.
static bool RunConnectTipNoUTXO(const CBlock& block, int height, bool skipValidation,
                                bool* outMarkedFailedValid, std::string& outLog)
{
    ScopedIBD ibd(false);
    ScopedAllowNoUTXO allow;
    CChainState chain;   // no SetUTXOSet: pUTXOSet stays null
    CBlockIndex idx;
    idx.nHeight  = height;
    idx.nTime    = block.nTime;
    idx.nBits    = block.nBits;
    idx.nVersion = block.nVersion;
    idx.phashBlock.data[0]  = 0xC0;
    idx.phashBlock.data[1]  = static_cast<uint8_t>(height & 0xFF);
    idx.phashBlock.data[31] = 0x00;

    bool ok;
    {
        ScopedCerrCapture cap;
        ok = chain.ConnectTip(&idx, block, skipValidation);
        outLog = cap.buf.str();
    }
    if (outMarkedFailedValid != nullptr) {
        *outMarkedFailedValid = (idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
    }
    return ok;
}

static void test_connecttip_null_utxo_merkle_rejects_before_vdf()
{
    TEST(connecttip_null_utxo_merkle_rejects_before_vdf);
    const uint64_t iters = 1000;
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    const CBlock honest = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (honest.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    static const char* const kMerkleReason = "REJECTED: merkle root mismatch (CVE-2012-2459 defense)";
    static const char* const kVDFReason    = "REJECTED: VDF proof verification failed";

    CBlock badVDF = honest;
    badVDF.vdfOutput.data[0] ^= 0x01;          // header field; merkle untouched
    CBlock badMerkle = honest;
    badMerkle.hashMerkleRoot.data[0] ^= 0x01;  // commitment only; vtx untouched
    CBlock badBoth = badVDF;
    badBoth.hashMerkleRoot.data[0] ^= 0x01;

    // Every arm runs on both paths and reports its OWN failures, labelled, with
    // no early return: a mutation's red must say WHICH arm went red, and one
    // arm failing must not hide whether another would have.
    int armFailures = 0;
    auto expect = [&](bool cond, const char* arm, bool skip, const char* what) {
        if (!cond) {
            std::cout << "\n    FAIL [" << arm << ", skipValidation="
                      << (skip ? "true" : "false") << "] (" << what << ")";
            ++armFailures;
        }
    };
    struct Arm {
        const char* name;
        const CBlock* block;
        bool merkleMustWin;   // true: MERKLE reason present, VDF absent; false: the reverse
    };
    const Arm arms[] = {
        {"arm A: bad VDF, good merkle (control)",  &badVDF,    false},
        {"arm B: bad merkle, good VDF (control)",  &badMerkle, true},
        {"arm C: bad merkle AND bad VDF (the pin)", &badBoth,  true},
    };
    for (bool skipValidation : {false, true}) {
        for (const Arm& a : arms) {
            std::string log;
            bool flagged = false;
            const bool ok = RunConnectTipNoUTXO(*a.block, kCTHeight, skipValidation, &flagged, log);
            const bool hasMerkle = log.find(kMerkleReason) != std::string::npos;
            const bool hasVDF    = log.find(kVDFReason)    != std::string::npos;
            expect(!ok,     a.name, skipValidation, "!ok -- ConnectTip must reject");
            expect(flagged, a.name, skipValidation, "flagged -- BLOCK_FAILED_VALID must be set");
            if (a.merkleMustWin) {
                expect(hasMerkle, a.name, skipValidation, "log carries the MERKLE rejection reason");
                expect(!hasVDF,   a.name, skipValidation, "log does NOT carry the VDF rejection reason");
            } else {
                expect(hasVDF,     a.name, skipValidation, "log carries the VDF rejection reason");
                expect(!hasMerkle, a.name, skipValidation, "log does NOT carry the MERKLE rejection reason");
            }
        }
    }
    if (armFailures > 0) {
        std::cout << "\n";
        ++failed;
        return;
    }
    PASS();
}

// A non-VDF block (nVersion < VDF_VERSION) must not be subjected to the VDF
// checks at all, however broken its VDF header fields are -- otherwise a chain
// of legacy blocks would be rejected wholesale.
//
// ⚠️ WHAT THIS CASE DOES **NOT** DO, corrected after review: it does not pin
// IsVDFBlock() as the entry condition of any single gate. ConnectTip has NO
// caller-side gate: it calls ConnectPathCheckVDF and ConnectPathCheckVDFMIKSig
// unconditionally (re-measured 2026-09-13; the earlier chain.cpp:1834 citation
// is stale). The exemption lives in the two callees, each
// `if (!block.IsVDFBlock()) return ConnectGateVerdict::PASS;` --
// vdf_validation.cpp:217 (proof) and :292 (MIK signature). This case asserts the
// OUTCOME of both together. Which of the two, removed alone, turns it red is
// NOT measured; do not cite it as mutation coverage of either gate.
//
// FIXTURE: DIL MAINNET params, not DilV. Changed 2026-09-13. The earlier setup
// ran under DilV with vdfExclusiveHeight moved to 1000000, a configuration no
// network ships. Nothing else reads vdfExclusiveHeight in a way this path sees
// (pow.cpp IsBlockVersionValidAtHeight, and chainparams.h's VDF-only helper,
// which IsDilV() short-circuits), so that override only switched DilV's version
// rule off. Mainnet is the real population for this exemption: every DIL
// mainnet block is non-VDF (vdfExclusiveHeight 999999999 there) and reaches
// ConnectPathCheckVDF. The whole params object is swapped and RESTORED on scope
// exit, because every later case edits named fields of the shared object in
// place and would otherwise inherit Mainnet.
//
// Still overridden, stated: vdfIterations = 1000 (so if the exemption were
// removed, the verify would fail on the corrupted output, not on an iteration
// mismatch) and dfmpActivationHeight moved out of range. Mainnet ships that at
// 0, and CheckProofOfWorkDFMP has no VDF early return for a legacy block, so
// it would reject this fixture's block for a reason unrelated to the exemption
// under test. vdfExclusiveHeight is Mainnet's own shipped value.
static void test_connecttip_non_vdf_block_not_subject_to_vdf_checks()
{
    TEST(connecttip_non_vdf_block_not_subject_to_vdf_checks);
    const uint64_t iters = 1000;
    if (!Dilithion::g_chainParams) {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
    }
    struct RestoreParams {
        const Dilithion::ChainParams saved;
        RestoreParams() : saved(*Dilithion::g_chainParams) {}
        ~RestoreParams() { *Dilithion::g_chainParams = saved; }
    } restoreParams;
    const Dilithion::ChainParams mainnet = Dilithion::ChainParams::Mainnet();
    *Dilithion::g_chainParams = mainnet;
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0,
                                 /*dfmpActivationHeight=*/1000000,
                                 /*vdfExclusiveHeight=*/mainnet.vdfExclusiveHeight);
    // Pin the fixture, so a changed default fails here instead of re-meaning the case.
    CHECK(!Dilithion::g_chainParams->IsDilV());
    CHECK(Dilithion::g_chainParams->genesisNBits == 0x1e01fffeu);
    CHECK(Dilithion::g_chainParams->vdfExclusiveHeight > kCTHeight);

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    CBlock block = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (block.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    block.vdfOutput.data[0] ^= 0x01;                    // would fail if checked
    block.nVersion = CBlockHeader::VDF_VERSION - 1;     // ...but it is not a VDF block

    bool flagged = true;
    if (!RunConnectTip(block, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: non-VDF block rejected by the VDF wiring\n";
        ++failed; return;
    }
    CHECK(!flagged);
    PASS();
}

// ⛔ MEDIUM-3 (red-team, folded): THE ACTIVATION BOUNDARY ITSELF.
//
// AS WRITTEN (d68614fd), for LP-10's gates: each checker's gate was
// `if (height < enforcementHeight) return true;`, and every other case sat
// STRICTLY above or STRICTLY below the enforcement height, so the exact fork
// edge was untested on both checkers: flipping `<` to `<=` is a ONE-BLOCK
// consensus split between upgraded and non-upgraded nodes, and it left this
// entire suite green. LP-10's proof enforcement height was then a planned hard
// fork with no height chosen, and an off-by-one at an activation edge is
// exactly the class of defect that cannot be found once it is live. Each half
// uses ONE block with only the gating height moved across it, so the verdicts
// differ in nothing but the comparison under test.
//
// THE GATES NOW (re-measured 2026-09-13). The proof gate is no longer an
// enforcement height: it is r8's assume-valid skip,
// `vdfAssumeValidHeight > 0 && nHeight <= vdfAssumeValidHeight &&
// fInitialBlockDownload` (connect_checks.cpp:464-466). The MIK-signature gate is
// `nHeight < vdfMIKSigEnforcementHeight` (vdf_validation.cpp:309): present, but
// OFF (999999999 on every network) pending a history replay.
//
// RE-POINTED 2026-09-13 under D-DIL-2026-09-10-1 (PROOF half only). What it
// proved (d68614fd): "flipping `<` to `<=` is a one-block consensus split ...
// ONE block at height == enforcement-1 (must connect) and height ==
// enforcement (must not), for both checkers, on both paths." The purpose
// SURVIVES — an off-by-one at the grandfather line is the same fork-edge
// defect — but the proof checker's comparison is no longer LP-10's
// `height < vdfProofEnforcementHeight`: it is r8's
// `nHeight <= vdfAssumeValidHeight && fInitialBlockDownload`
// (connect_checks.cpp ConnectPathMaySkipVDFVerify). So the proof half now pins
// THAT edge, through ConnectTip, in IBD: line == height -> skipped (accepted);
// line == height-1 -> verified (rejected, both paths); and line == height
// post-IBD -> verified (the IBD conjunct). The MIK half is unchanged: its gate
// is still `nHeight < vdfMIKSigEnforcementHeight` (vdf_validation.cpp).
static void test_connecttip_enforcement_boundary_is_exact()
{
    TEST(connecttip_enforcement_boundary_is_exact);
    const uint64_t iters = 1000;

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0);
    CBlock forged = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (forged.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }
    forged.vdfOutput.data[0] ^= 0x01;

    // height == vdfAssumeValidHeight, IBD  ->  ON the line  ->  GRANDFATHERED.
    InstallConnectTipChainParams(iters, 100, 0, 0, 0, /*vdfAssumeValidHeight=*/kCTHeight);
    bool flagged = true;
    if (!RunConnectTip(forged, kCTHeight, false, &flagged, nullptr, /*fIBD=*/true)) {
        std::cout << "FAIL: rejected at height == vdfAssumeValidHeight in IBD; the line is "
                     "no longer inclusive (`<=` may have become `<`)\n";
        ++failed; return;
    }
    CHECK(!flagged);

    // height == vdfAssumeValidHeight + 1, IBD  ->  the FIRST verified block  ->  REJECTED.
    InstallConnectTipChainParams(iters, 100, 0, 0, 0, /*vdfAssumeValidHeight=*/kCTHeight - 1);
    flagged = false;
    bool ok = RunConnectTip(forged, kCTHeight, false, &flagged, nullptr, /*fIBD=*/true);
    if (ok) {
        std::cout << "FAIL: accepted at height == vdfAssumeValidHeight+1 in IBD; the first "
                     "block above the line is unverified (the skip window extends one block too far)\n";
        ++failed; return;
    }
    CHECK(!ok);
    CHECK(flagged);

    // Same boundary, same block, on the reorg path.
    flagged = false;
    ok = RunConnectTip(forged, kCTHeight, true, &flagged, nullptr, /*fIBD=*/true);
    CHECK(!ok);
    CHECK(flagged);

    // ON the line but POST-IBD -> verified -> REJECTED (the third conjunct).
    InstallConnectTipChainParams(iters, 100, 0, 0, 0, /*vdfAssumeValidHeight=*/kCTHeight);
    flagged = false;
    ok = RunConnectTip(forged, kCTHeight, false, &flagged, nullptr, /*fIBD=*/false);
    if (ok) {
        std::cout << "FAIL: forged block ON the line accepted POST-IBD; the IBD conjunct is gone\n";
        ++failed; return;
    }
    CHECK(flagged);

    // And the MIK-signature checker has its own, different comparison
    // (`nHeight < vdfMIKSigEnforcementHeight`, vdf_validation.cpp:309), so it
    // needs its own boundary case.
    CBlock mikForged = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
    if (mikForged.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }
    if (!ForgeMIKSignatureInPlace(mikForged)) {
        std::cout << "FAIL: could not locate the MIK signature to corrupt\n";
        ++failed; return;
    }

    InstallConnectTipChainParams(iters, /*enforcement=*/kCTHeight + 1, /*assumeValid=*/0);
    flagged = true;
    if (!RunConnectTip(mikForged, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: MIK gate rejected at height == enforcement-1\n";
        ++failed; return;
    }
    CHECK(!flagged);

    InstallConnectTipChainParams(iters, /*enforcement=*/kCTHeight, /*assumeValid=*/0);
    flagged = false;
    ok = RunConnectTip(mikForged, kCTHeight, false, &flagged);
    if (ok) {
        std::cout << "FAIL: MIK gate accepted at height == enforcement\n";
        ++failed; return;
    }
    CHECK(!ok);
    CHECK(flagged);
    PASS();
}

// ⛔ MEDIUM-2 (red-team, folded): "Runs BEFORE ApplyBlock so a forged block
// never mutates the UTXO set" -- quoted from LP-10's ConnectTip comment (the
// chain.cpp:1832-1833 citation is stale).
//
// That ordering IS the security content of where LP-10 sits. Rejecting late
// still returns false, but a forged block would already have hit the UTXO set.
// AS WRITTEN, every other case here ran with pUTXOSet == nullptr, so ApplyBlock
// was a no-op and the ordering was invisible through a return value. That is
// no longer so: since the 2026-09-13 reconciliation (4781cb04) RunConnectTip
// attaches a real temp CUTXOSet to every case, and the only UTXO-less case is
// connecttip_null_utxo_merkle_rejects_before_vdf. This case is still the one
// that asserts on the UTXO set itself, which is what makes ApplyBlock ordering
// observable.
//
// This case gives the harness a REAL CUTXOSet on a temp directory so the
// ordering becomes observable. The honest half is not decoration -- it is what
// stops the forged assertion being vacuous: if ApplyBlock never worked in this
// harness at all, "the UTXO set did not grow" would be trivially true and
// would prove nothing.
static void test_connecttip_forged_block_never_reaches_the_utxo_set()
{
    TEST(connecttip_forged_block_never_reaches_the_utxo_set);
    const uint64_t iters = 1000;
    InstallConnectTipChainParams(iters, /*enforcement=*/100, /*assumeValid=*/0);

    // A monotonic clock component as well as random_device, because
    // std::random_device is a DETERMINISTIC fallback on some MinGW builds --
    // which alone would make sequential runs reuse one directory and
    // concurrent runs collide on the leveldb LOCK. steady_clock is used only
    // for distinctness, never as a time; its epoch is unspecified.
    std::random_device rd;
    std::ostringstream oss;
    oss << "dilithion-lp10-connecttip-utxo-"
        << static_cast<unsigned long long>(
               std::chrono::steady_clock::now().time_since_epoch().count())
        << "-" << rd();
    std::filesystem::path dir = std::filesystem::temp_directory_path() / oss.str();
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    {
        CUTXOSet utxo;
        if (!utxo.Open(dir.string(), true)) {
            std::cout << "FAIL: could not open a temp UTXO set\n";
            ++failed;
            std::filesystem::remove_all(dir, ec);
            return;
        }

        DFMP::CMiningIdentityKey mik;
        if (!mik.Generate()) {
            std::cout << "FAIL: MIK generate\n"; ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }

        // POSITIVE CONTROL -- proves the observable actually moves.
        CBlock honest = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
        if (honest.vtx.empty()) {
            std::cout << "FAIL: block build/sign\n"; ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }
        const uint64_t before = utxo.GetUTXOCount();
        if (!RunConnectTip(honest, kCTHeight, false, nullptr, &utxo)) {
            std::cout << "FAIL: honest block rejected with a real UTXO set attached\n";
            ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }
        const uint64_t afterHonest = utxo.GetUTXOCount();
        if (afterHonest <= before) {
            std::cout << "FAIL: the honest block did not grow the UTXO set -- this "
                         "observable is inert, so the forged assertion below would be "
                         "vacuous\n";
            ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }

        // THE ASSERTION: a forged block is rejected AND leaves the set untouched.
        CBlock forged = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, iters);
        if (forged.vtx.empty()) {
            std::cout << "FAIL: block build/sign\n"; ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }
        forged.vdfOutput.data[0] ^= 0x01;

        bool flagged = false;
        bool ok = RunConnectTip(forged, kCTHeight, false, &flagged, &utxo);
        if (!ok && !flagged) {
            std::cout << "FAIL: forged block rejected but NOT marked BLOCK_FAILED_VALID -- "
                         "the rejection did not come from the LP-10 branch\n";
            ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }
        if (ok) {
            std::cout << "FAIL: forged block accepted with a real UTXO set attached\n";
            ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }
        if (utxo.GetUTXOCount() != afterHonest) {
            std::cout << "FAIL: a REJECTED forged block still mutated the UTXO set -- "
                         "the LP-10 checks are running AFTER ApplyBlock\n";
            ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }

        // Same, on the reorg path.
        ok = RunConnectTip(forged, kCTHeight, true, &flagged, &utxo);
        if (ok || utxo.GetUTXOCount() != afterHonest) {
            std::cout << "FAIL: forged block mutated the UTXO set on the reorg path\n";
            ++failed;
            utxo.Close(); std::filesystem::remove_all(dir, ec); return;
        }

        utxo.Close();
    }
    std::filesystem::remove_all(dir, ec);
    PASS();
}

// MERGE GUARD — the fail-open hazard, made loud.
//
// Two lineages currently carry two DIFFERENT implementations of this same
// consensus check, with OPPOSITE defaults:
//
//   * this one (LP-10, on main): the checks are wired into ConnectTip but
//     gated by vdfProofEnforcementHeight, shipped OFF at the 999999999
//     sentinel on all four networks — so nothing is enforced today;
//   * an earlier one (cb38afa7, shipped in v4.5.1/v4.5.2, and NOT an ancestor
//     of main): verifies unconditionally by default — so it IS enforcing on
//     the branches that carry it.
//
// Reconciling those two branches means choosing which gate survives. If the
// sentinel wins, a live CRITICAL fix is silently disabled: the merge is
// textually clean, the semantics invert, and it fails OPEN. Neither lineage's
// own suite can catch that, because each is written to its own gate's
// contract — main's tests assert that a forged block IS accepted below the
// activation height, which is precisely the assertion that would keep passing
// while enforcement disappeared.
//
// This case pins the SHIPPED default on every network, and the runtime
// behaviour that follows from it, so that the enforcement state of the chain
// is something a test asserts rather than a constant nobody reads.
//
// ⚠️ AS WRITTEN (f39522c0) IT WAS ONE-DIRECTIONAL -- SUPERSEDED. The RE-POINTED
// case below now also asserts the fail-open direction: a forged DilV v4 proof
// must not connect at shipped defaults, post-IBD, on both paths. The original
// note follows in the past tense, kept because it is why the re-point was
// needed. It went RED when enforcement APPEARED. It did NOT catch the
// fail-open direction named above: had the sentinel won the merge and
// cb38afa7's always-on verification been dropped, the resulting state would
// have been identical to the pre-merge one, and this case would have stayed
// GREEN -- as would the whole suite, which was written to main's gate. **The
// fail-open direction was covered by human review at merge time and by nothing
// else in this file.** Catching it mechanically needed the assertion run
// against the MERGED tree, and that is what the re-pointed case asserts.
//
// ⚠️ IF THIS TEST GOES RED: you have changed DilV consensus enforcement. That
// may be exactly right — activating it is a planned hard fork — but it must be
// a STATED decision in your PR, not a side-effect of a merge. Do not "fix" it
// by restoring the sentinel without first checking whether you have just
// disabled the always-on path inherited from cb38afa7.
static void InstallShippedDilVChainParams()
{
    Dilithion::ChainParams shipped = Dilithion::ChainParams::DilV();
    if (!Dilithion::g_chainParams) {
        Dilithion::g_chainParams = new Dilithion::ChainParams(shipped);
    }
    // Wholesale restore, deliberately NOT a list of named fields: an
    // enumerated restore silently goes stale the day a case overrides a fifth
    // field, and this case's whole point is that it runs against SHIPPED
    // parameters rather than a previous case's leftovers.
    *Dilithion::g_chainParams = shipped;
}

// ===========================================================================
// RE-POINTED 2026-09-13 — THE MERGE THIS GUARD WAS WRITTEN FOR HAS HAPPENED.
//
// Formerly `connecttip_shipped_defaults_are_not_enforcing` (f39522c0). What it
// proved: "It pins the shipped sentinel on all four networks AND the runtime
// behaviour that follows from it ... so the enforcement state of the chain
// becomes something a test asserts rather than a constant nobody reads." Its
// own instruction for going red: a change in DilV enforcement "must be a
// STATED decision in your PR, not a side-effect of a merge".
//
// It went red in the reconciliation, and the change IS a stated decision:
// D-DIL-2026-09-10-1 ships r8's rule (DilV vdfAssumeValidHeight = 218800,
// checkpoint-anchored; post-IBD every VDF block verifies at every height) and
// removes LP-10's enforcement-height gate. So the PURPOSE survives and is
// re-pointed at the ruled state. This also closes the hole the note above
// admitted ("the fail-open direction is covered by human review at merge time
// and by nothing else in this file"): the assertion now IS "a forged DilV v4
// block must not connect at shipped defaults", run against the merged tree,
// so it goes red if proof enforcement silently disappears — and still goes red
// if MIK-signature enforcement silently appears.
//
// DROPPED FROM (1), deliberately: the four `vdfProofEnforcementHeight ==
// 999999999` checks. That field has since been REMOVED from ChainParams (see
// `git log -S vdfProofEnforcementHeight`). Formerly it was read by NO consensus
// code (grep src/, 2026-09-13: chainparams.* and one tool comment only), so
// asserting its value pinned nothing — a control that could only pass. Replaced
// by the constants the shipped gates actually read. With the field gone, a
// branch still carrying LP-10's readers fails to compile instead of merging.
// ===========================================================================
static void test_connecttip_shipped_defaults_enforce_proof_not_mik_signature()
{
    TEST(connecttip_shipped_defaults_enforce_proof_not_mik_signature);
    const int kSentinel = 999999999;

    // (1) The constants the shipped gates read.
    const Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    if (dilv.vdfAssumeValidHeight != 218800) {
        std::cout << "FAIL: DilV vdfAssumeValidHeight is no longer 218800 -- the proof "
                     "grandfather line has MOVED (D-DIL-2026-09-10-1)\n";
        ++failed; return;
    }
    if (!dilv.HasCheckpointAtHeight(dilv.vdfAssumeValidHeight)) {
        std::cout << "FAIL: DilV vdfAssumeValidHeight is not checkpoint-anchored\n";
        ++failed; return;
    }
    if (Dilithion::ChainParams::Mainnet().vdfMIKSigEnforcementHeight != kSentinel ||
        Dilithion::ChainParams::Testnet().vdfMIKSigEnforcementHeight != kSentinel ||
        dilv.vdfMIKSigEnforcementHeight != kSentinel ||
        Dilithion::ChainParams::Regtest().vdfMIKSigEnforcementHeight != kSentinel) {
        std::cout << "FAIL: a network's vdfMIKSigEnforcementHeight is no longer the sentinel -- "
                     "VDF MIK-signature enforcement state has CHANGED (CON-24)\n";
        ++failed; return;
    }

    // (2) The behaviour, through the real ConnectTip, at SHIPPED DilV
    //     parameters. TWO overrides, stated: vdfIterations = 1000, the count the
    //     fixture's proofs are computed at. Without it an honest block would
    //     fail too and every rejection below would be vacuous — which is why
    //     the honest positive control comes first. And vdfWindowCapLookback = 0
    //     (D-DIL-2026-09-24-4): this harness's index has a synthetic hash and no
    //     parent chain, which the chain-derived window rule refuses
    //     (STATE_UNAVAILABLE) before the proof and MIK-signature gates pinned
    //     here; the tracker checks it replaced never ran in this harness (no
    //     tracker installed), so lookback 0 keeps the coverage identical. The
    //     window rules at shipped params are pinned in vdf_window_rules_tests.
    InstallShippedDilVChainParams();
    Dilithion::g_chainParams->vdfIterations = 1000;
    Dilithion::g_chainParams->vdfWindowCapLookback = 0;

    DFMP::CMiningIdentityKey mik;
    if (!mik.Generate()) { std::cout << "FAIL: MIK generate\n"; ++failed; return; }
    CBlock honest = MakeVDFBlockWithSignedMIK(CTPrevHash(), kCTHeight, mik, 1000);
    if (honest.vtx.empty()) { std::cout << "FAIL: block build/sign\n"; ++failed; return; }

    bool flagged = true;
    if (!RunConnectTip(honest, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: honest block rejected at shipped DilV defaults -- control broken\n";
        ++failed; return;
    }
    CHECK(!flagged);

    // Forged PROOF, post-IBD: enforced on both paths.
    CBlock forgedProof = honest;
    forgedProof.vdfOutput.data[0] ^= 0x01;
    flagged = false;
    if (RunConnectTip(forgedProof, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: a forged VDF proof CONNECTED at shipped DilV defaults (post-IBD) -- "
                     "proof enforcement has DISAPPEARED. See the note above this test.\n";
        ++failed; return;
    }
    CHECK(flagged);
    flagged = false;
    if (RunConnectTip(forgedProof, kCTHeight, true, &flagged)) {
        std::cout << "FAIL: a forged VDF proof CONNECTED at shipped DilV defaults on the reorg path\n";
        ++failed; return;
    }
    CHECK(flagged);

    // Forged PROOF at 200 (<= 218800) IN IBD: grandfathered, as ruled.
    flagged = true;
    if (!RunConnectTip(forgedProof, kCTHeight, false, &flagged, nullptr, /*fIBD=*/true)) {
        std::cout << "FAIL: buried-history forged proof rejected in IBD at shipped defaults -- "
                     "the 218800 grandfather window is gone (fresh-sync halt at 53,870)\n";
        ++failed; return;
    }
    CHECK(!flagged);

    // Forged MIK SIGNATURE (honest proof): NOT enforced on either path.
    CBlock forgedMIK = honest;
    if (!ForgeMIKSignatureInPlace(forgedMIK)) {
        std::cout << "FAIL: could not locate the MIK signature to corrupt\n";
        ++failed; return;
    }
    flagged = true;
    if (!RunConnectTip(forgedMIK, kCTHeight, false, &flagged)) {
        std::cout << "FAIL: a forged MIK signature was REJECTED at shipped DilV defaults -- "
                     "MIK-signature enforcement has APPEARED (CON-24)\n";
        ++failed; return;
    }
    CHECK(!flagged);
    flagged = true;
    if (!RunConnectTip(forgedMIK, kCTHeight, true, &flagged)) {
        std::cout << "FAIL: a forged MIK signature was REJECTED at shipped DilV defaults on the reorg path\n";
        ++failed; return;
    }
    CHECK(!flagged);
    PASS();
}

// ===========================================================================
// SCOPE OF THE ConnectTip CASES — what they do NOT cover
//
// Written down rather than left implied, because prose that claims more than
// the assertions deliver is the defect this whole file exists to catch.
//
// 1. THE CALLERS. These drive ConnectTip DIRECTLY. They say nothing about
//    ActivateBestChain's SEVEN call sites (chain.cpp:672, 700, 761, 1096,
//    1182, 1206, 1255) or the port path's ActivateBestChainStep (:3352). A
//    change that stopped calling ConnectTip, or called it with the wrong
//    block, is invisible here.
// 2. THE REFERENCE-MIK FAIL-OPEN BRANCH. CheckVDFBlockMIKSignature returns
//    TRUE for a REFERENCE MIK whose pubkey cannot be resolved
//    (vdf_validation.cpp:309-315). DFMP::g_identityDb is always null in this
//    binary and every fixture is a REGISTRATION MIK, so that branch is never
//    entered -- and it is precisely the branch that runs during multi-block
//    reorg undo, which is the stated justification for running LP-10 on the
//    skipValidation=true path. The pass-on-missing posture is UNVERIFIED.
// 3. LOCK DISCIPLINE. ConnectTip takes no lock of its own and relies on
//    callers holding cs_main. Single-threaded here by construction, so a
//    lock-ordering regression on that path cannot be seen.
// 4. THE FAIL-OPEN MERGE DIRECTION. CLOSED 2026-09-13 for the PROOF: the
//    re-pointed merge guard asserts a forged proof does NOT connect at shipped
//    DilV defaults post-IBD, so silent disappearance now goes red. For the MIK
//    signature the guard still trips only when enforcement APPEARS (there is
//    none to disappear: CON-24).
// 6. THE IBD FLAG. The IBD cases install a fixed-answer ISyncCoordinator; they
//    say nothing about whether the production coordinator reports IBD
//    correctly, which is what the 218800 window's safety rests on.
// 5. REAL BLOCKS. Every block here is synthetic and coinbase-only, built at
//    1000 VDF iterations. Nothing here says whether blocks being mined on
//    DilV today would pass enforcement -- that needs a history replay over
//    stored mainnet blocks, which is a separate, still-unbuilt tool.
// ===========================================================================

int main()
{
    std::cout << "\nVDF Consensus Validation Tests\n";
    std::cout << "==============================\n\n";

    // Initialize VDF library.
    if (!vdf::init()) {
        std::cerr << "ERROR: Failed to initialize VDF library\n";
        return 1;
    }

    test_challenge_deterministic();
    test_challenge_varies_with_height();
    test_challenge_varies_with_address();
    test_valid_vdf_block_accepted();
    test_wrong_iterations_rejected();
    test_missing_proof_rejected();
    test_null_vdf_output_rejected();
    test_tampered_proof_hash_rejected();

    // LP-10 connect-path wiring tests (proof + MIK signature, activation-gated)
    test_lp10_honest_block_accepted_above_activation();
    test_lp10_forged_proof_rejected_above_activation();
    test_lp10_forged_proof_grandfathered_at_or_below_assume_valid_in_ibd();
    test_lp10_shipped_dilv_proof_boundary_is_218800();
    test_lp10_honest_mik_signature_accepted_above_activation();
    test_lp10_forged_mik_signature_rejected_above_accepted_below();

    // LP-10 ConnectTip INTEGRATION tests (the checks above go through the REAL
    // CChainState::ConnectTip, on both the normal and the reorg-reconnect path)
    test_connecttip_honest_vdf_block_accepted_both_paths();
    test_connecttip_forged_proof_rejected_normal_path();
    test_connecttip_forged_proof_rejected_on_reorg_path();
    test_connecttip_forged_proof_accepted_at_or_below_assume_valid_in_ibd();
    test_connecttip_mik_sentinel_accepts_forged_mik_signature_both_paths();
    test_connecttip_forged_proof_rejected_despite_assume_valid();
    test_connecttip_forged_mik_signature_rejected_both_paths();
    test_connecttip_null_utxo_merkle_rejects_before_vdf();
    test_connecttip_non_vdf_block_not_subject_to_vdf_checks();
    test_connecttip_enforcement_boundary_is_exact();
    test_connecttip_forged_block_never_reaches_the_utxo_set();
    test_connecttip_shipped_defaults_enforce_proof_not_mik_signature();

    vdf::shutdown();

    std::cout << "\n" << passed << " passed, " << failed << " failed\n";
    if (failed > 0) {
        std::cout << "\n=== TESTS FAILED ===\n";
        return 1;
    }
    std::cout << "\n=== ALL TESTS PASSED ===\n";
    return 0;
}
