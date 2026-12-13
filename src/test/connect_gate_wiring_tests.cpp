// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * CONNECT-GATE WIRING REGRESSION LOCK.
 *
 * connect_checks_tests.cpp proves ConnectBlockChecks() (the C-R3 connect-path
 * validator: spend signatures, value conservation, coinbase <= subsidy+fees,
 * merkle, double-spend, maturity) is correct — but it calls the function
 * DIRECTLY (38x) and never drives a block through the real
 * CChainState::ConnectTip. So if the ConnectBlockChecks call site in
 * src/consensus/chain.cpp were deleted, commented out, or slid back inside an
 * `if (!skipValidation)` guard, that whole suite would stay GREEN while the
 * theft fix silently stopped being enforced on the live connect path.
 *
 * This suite closes that gap the same way vdf_connect_tests.cpp closes it for
 * the VDF gate: it builds a block that is valid on every OTHER connect gate
 * (PoW / MIK / VDF / attestation / cooldown) and pushes it through the REAL
 * ConnectTip, on BOTH the normal path (skipValidation=false) AND the reorg /
 * fork-activation path (skipValidation=true), with a live CUTXOSet attached.
 *
 * Isolation of the gate under test (mirrors the vdf_connect_tests harness):
 *  - Mainnet (DIL) params, nVersion=1 (non-VDF) block at height 100:
 *      * DFMP is put out of range (dfmpActivationHeight raised on the fixture's
 *        params copy — see DILParamsFixture) so CheckProofOfWorkDFMP is not
 *        called; tracker-based checks are neutralised via g_node_context; the
 *        CON-13(a) belt still enforces hash < target on every path, and the
 *        test pins a tiny pindex hash so it passes;
 *      * non-VDF block => ConnectPathCheckVDF is a no-op pass;
 *      * g_node_context tracker/DNA/sync neutralised (IBD=false => scripts verify);
 *      * pdb / mempool null => the ONLY remaining gate before ApplyBlock is
 *        ConnectBlockChecks.
 *  - Non-vacuity control: a fully-valid block (real ML-DSA signature, exact
 *    subsidy, in<=out) CONNECTS on both paths and mutates the UTXO set — so a
 *    rejection in the negative cases is attributable to the gate, not to some
 *    other check tripping.
 *
 * MUTATION CONTRACT: disable the `if (!ConnectBlockChecks(...))` call site in
 * ConnectTip => every negative case here flips to CONNECT (block accepted, UTXO
 * set mutated) => this suite goes RED on both paths. Restore => green.
 */

#include <boost/test/unit_test.hpp>

#include <consensus/chain.h>          // CChainState / ConnectTip
#include <consensus/pow.h>            // GetNextWorkRequired (CON-13(a) cases pin the real retarget call)
#include <consensus/connect_checks.h>
#include <consensus/pow.h>            // CheckMinTimestampGap (Rule 3 predicate cases)
#include <consensus/vdf_validation.h> // LegacyTrackerCheckConsecutiveMiner tri-state (DC-U1 cases)
#include <vdf/cooldown_tracker.h>
#include <node/blockchain_storage.h>  // CBlockchainDB (DC-U1 unreadable-parent case)
#include <consensus/validation.h>     // CBlockValidator (merkle, subsidy)
#include <consensus/params.h>         // Consensus::DEV_FUND_PUBKEY_HASH / MINING_TAX_PERCENT / DEV_FUND_SHARE
#include <consensus/sighash_preimage.h>
#include <node/block_index.h>
#include <node/utxo_set.h>
#include <core/node_context.h>
#include <core/chainparams.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <crypto/sha3.h>
#include <amount.h>
#include <algorithm>
#include <uint256.h>

extern "C" {
    #include <api.h>   // pqcrystals_dilithium3_ref_{keypair,signature}
}

#include <filesystem>
#include <memory>
#include <string>
#include <vector>
#include <cstring>
#include <ctime>

BOOST_AUTO_TEST_SUITE(connect_gate_wiring_tests)

namespace {

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

// Deterministic DIL params (subsidy / maturity / chainID) restored on teardown.
struct DILParamsFixture {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    DILParamsFixture() {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        // v4.6.0 integration (round-2b fold c3206b40): CheckProofOfWorkDFMP's
        // assume-valid skip is no longer height-only — it is the shared
        // ConnectPathMaySkipDFMPChecks predicate, height <= AVH AND (IBD OR
        // checkpoint-anchored). This harness is a synced node BY DESIGN
        // (IBD=false so scripts verify) and its block index is a lone stack
        // object at H=100 that no shipped checkpoint can be walked to (the
        // anchor proof needs an indexed chain, and AddBlockIndex's invariant
        // forbids a parentless non-genesis entry), so the skip can no longer
        // fire here. Without this, ConnectTip judges the MIK-less coinbase for
        // real and DFMP — not the gate under test — rejects (INDETERMINATE,
        // unbranded). Put DFMP out of range for the harness height instead:
        // the ConnectTip DFMP call is height-gated on dfmpActivationHeight.
        // hash < target for the legacy block is still enforced on every path
        // by the CON-13(a) belt (iii), so PoW coverage is unchanged.
        owned->dfmpActivationHeight = 999999999;
        Dilithion::g_chainParams = owned;
    }
    ~DILParamsFixture() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// Neutralise the g_node_context consensus deps ConnectTip consults, exactly as
// vdf_connect_tests does: null tracker => cooldown/consec/cap skipped; DNA
// registry + sync coordinator moved out => DNA check skipped and
// fInitialBlockDownload=false (=> ConnectPathVerifyScripts returns true).
struct NodeContextGuard {
    CCooldownTracker* tracker;
    std::unique_ptr<digital_dna::DNARegistryDB> dna;
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync;
    NodeContextGuard() {
        tracker = g_node_context.cooldown_tracker;
        dna = std::move(g_node_context.dna_registry);
        sync = std::move(g_node_context.sync_coordinator);
        g_node_context.cooldown_tracker = nullptr;
    }
    ~NodeContextGuard() {
        g_node_context.cooldown_tracker = tracker;
        g_node_context.dna_registry = std::move(dna);
        g_node_context.sync_coordinator = std::move(sync);
    }
};

// ---------------------------------------------------------------------------
// UTXO test-set lifecycle
// ---------------------------------------------------------------------------
std::string OpenTempUTXO(CUTXOSet& utxo) {
    static unsigned long long counter = 0;
    std::string p = std::filesystem::temp_directory_path().string() +
                    "/cgw_test_" + std::to_string((unsigned long long)time(nullptr)) +
                    "_" + std::to_string(counter++);
    std::filesystem::create_directories(p);
    BOOST_REQUIRE(utxo.Open(p, true));
    BOOST_REQUIRE(utxo.IsOpen());
    return p;
}
void CleanupUTXO(const std::string& p) {
    try { std::filesystem::remove_all(p); } catch (...) {}
}

uint256 MakeHash(uint8_t seed) { uint256 h; std::memset(h.data, seed, 32); return h; }

// A block hash far below the 0x1d00ffff target under EITHER byte-order
// interpretation, so CheckProofOfWorkDFMP's hash<target step (normal path,
// pre-MIK assume-valid branch) passes and PoW is not the gate that rejects.
uint256 TinyPoWHash(uint8_t tag) {
    uint256 h; std::memset(h.data, 0, 32);
    h.data[16] = 1;
    h.data[17] = tag;   // distinct per test so nothing collides
    return h;
}

// ---------------------------------------------------------------------------
// Block / tx builders (mirror connect_checks_tests helpers)
// ---------------------------------------------------------------------------
void WriteCompactSize(std::vector<uint8_t>& d, uint64_t s) {
    if (s < 253) { d.push_back((uint8_t)s); }
    else if (s <= 0xFFFF) { d.push_back(253); d.push_back(s & 0xFF); d.push_back((s >> 8) & 0xFF); }
    else { d.push_back(254); for (int i = 0; i < 4; i++) d.push_back((s >> (i * 8)) & 0xFF); }
}

CBlock MakeBlock(const std::vector<CTransactionRef>& txs) {
    CBlock block;
    block.nVersion = 1;                 // non-VDF: VDF/MIK-expiration gates are no-ops
    block.nTime = 1700000000;
    // ConnectTip now enforces nBits == GetNextWorkRequired(pprev) on every path
    // (audit CON-13(a)); on the synthetic pre-ASERT chain these tests build, the
    // rule yields the params' genesis nBits. The MakeHash() values are far below
    // either target, so this changes nothing about what the tests exercise.
    block.nBits = Dilithion::g_chainParams ? Dilithion::g_chainParams->genesisNBits : 0x1d00ffff;
    block.nNonce = 0;
    block.hashPrevBlock = MakeHash(0x77);

    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, txs.size());
    for (const auto& tx : txs) {
        std::vector<uint8_t> td = tx->Serialize();
        vtx.insert(vtx.end(), td.begin(), td.end());
    }
    block.vtx = vtx;

    CBlockValidator v;
    block.hashMerkleRoot = v.BuildMerkleRoot(txs);
    return block;
}

std::vector<uint8_t> P2PKH(const uint8_t hash20[20]) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), hash20, hash20 + 20);
    spk.push_back(0x88); spk.push_back(0xac);
    return spk;
}
std::vector<uint8_t> DummyP2PKH(uint8_t fill) {
    uint8_t h[20]; std::memset(h, fill, 20);
    return P2PKH(h);
}

struct Key {
    std::vector<uint8_t> pk, sk, spk;
};
Key MakeKey() {
    Key k;
    k.pk.resize(pqcrystals_dilithium3_ref_PUBLICKEYBYTES);
    k.sk.resize(pqcrystals_dilithium3_ref_SECRETKEYBYTES);
    BOOST_REQUIRE_EQUAL(pqcrystals_dilithium3_ref_keypair(k.pk.data(), k.sk.data()), 0);
    uint8_t h1[32], h2[32];
    SHA3_256(k.pk.data(), k.pk.size(), h1);
    SHA3_256(h1, 32, h2);
    k.spk = P2PKH(h2);
    return k;
}

std::vector<uint8_t> SignInputLegacy(const CTransaction& tx, size_t idx, const Key& k) {
    uint32_t chain_id = Dilithion::g_chainParams ? Dilithion::g_chainParams->chainID : 1;
    uint256 txhash = tx.GetSigningHash();
    uint8_t msg[32];
    Consensus::ComputeSighash(txhash, (uint32_t)idx, (uint32_t)tx.nVersion, chain_id, msg);
    std::vector<uint8_t> sig(pqcrystals_dilithium3_ref_BYTES);
    size_t siglen = 0;
    BOOST_REQUIRE_EQUAL(
        pqcrystals_dilithium3_ref_signature(sig.data(), &siglen, msg, 32, nullptr, 0, k.sk.data()), 0);
    BOOST_REQUIRE_EQUAL(siglen, (size_t)pqcrystals_dilithium3_ref_BYTES);
    std::vector<uint8_t> ss;
    ss.push_back((uint8_t)(siglen & 0xFF)); ss.push_back((uint8_t)((siglen >> 8) & 0xFF));
    ss.insert(ss.end(), sig.begin(), sig.end());
    uint16_t pklen = (uint16_t)k.pk.size();
    ss.push_back((uint8_t)(pklen & 0xFF)); ss.push_back((uint8_t)((pklen >> 8) & 0xFF));
    ss.insert(ss.end(), k.pk.begin(), k.pk.end());
    return ss;
}

// Canonical-LAYOUT garbage scriptSig (passes the malleability layout gate, fails
// ML-DSA verify) — so a garbage-sig rejection is attributable to the SIGNATURE
// step of ConnectBlockChecks, not the layout gate.
std::vector<uint8_t> CanonicalLayoutSig(uint8_t fill = 0xAA) {
    const size_t SIG = 3309, PK = 1952;
    std::vector<uint8_t> s;
    s.push_back((uint8_t)(SIG & 0xFF)); s.push_back((uint8_t)((SIG >> 8) & 0xFF));
    s.insert(s.end(), SIG, fill);
    s.push_back((uint8_t)(PK & 0xFF));  s.push_back((uint8_t)((PK >> 8) & 0xFF));
    s.insert(s.end(), PK, fill);
    return s;
}

// The mainnet Dev-Fund / Dev-Reward amounts CheckCoinbase requires at height H
// (MINING_TAX_PERCENT of subsidy, split DEV_FUND_SHARE/remainder).
uint64_t RequiredDevFund(uint32_t H) {
    uint64_t tax = (CBlockValidator::CalculateBlockSubsidy(H) * Consensus::MINING_TAX_PERCENT) / 100;
    return (tax * Consensus::DEV_FUND_SHARE) / 100;
}
uint64_t RequiredDevReward(uint32_t H) {
    uint64_t tax = (CBlockValidator::CalculateBlockSubsidy(H) * Consensus::MINING_TAX_PERCENT) / 100;
    return tax - RequiredDevFund(H);
}

// Coinbase paying `value` in TOTAL across the mainnet-required layout
// (miner + Dev Fund + Dev Reward, tax sized for height `data`).
//
// v4.6.0: the round-2 fold (35c17fcd) replaced this seam's value-ONLY coinbase
// cap with the full CBlockValidator::CheckCoinbase — structure + tax + value —
// at connect, on BOTH the normal and reorg paths (connect_checks.cpp CHECK 3).
// The single-output coinbase this helper used to build was therefore never a
// valid MAINNET block: the arrival gate has enforced the dev tax since genesis,
// and only the old narrow connect seam admitted it. The positive control was
// asserting "fully-valid block connects" about a block that was not valid, so
// it began failing on "Coinbase must have at least 3 outputs" the moment the
// seam was single-sourced. The fixture is what was stale, not the check — the
// correct repair is to make the control block genuinely valid, NOT to relax the
// consensus rule. Mirrors connect_checks_tests.cpp's Coinbase() deliberately;
// keep the two in step.
//
// The negative cases keep their attribution: cgw_a still rejects at the
// SIGNATURE step (the per-input script loop precedes CHECK 3), cgw_b at the
// value cap (total is still `value`, since the miner output absorbs
// value - tax), cgw_c at value conservation.
CTransactionRef Coinbase(uint64_t value, uint32_t data) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    std::vector<uint8_t> ss = {0x04,
        (uint8_t)(data & 0xFF), (uint8_t)((data >> 8) & 0xFF),
        (uint8_t)((data >> 16) & 0xFF), (uint8_t)((data >> 24) & 0xFF)};
    tx.vin.push_back(CTxIn(COutPoint(), ss));
    const uint64_t df = RequiredDevFund(data), dr = RequiredDevReward(data);
    const uint64_t miner = (value >= df + dr) ? (value - df - dr) : 0;
    tx.vout.push_back(CTxOut(miner, DummyP2PKH(0x01)));
    tx.vout.push_back(CTxOut(df, P2PKH(Consensus::DEV_FUND_PUBKEY_HASH)));
    tx.vout.push_back(CTxOut(dr, P2PKH(Consensus::DEV_REWARD_PUBKEY_HASH)));
    return MakeTransactionRef(tx);
}

CTransactionRef Spend(const COutPoint& prevout, uint64_t outVal,
                      const std::vector<uint8_t>& outSpk, const Key* signer) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(prevout, CanonicalLayoutSig(0xAA), CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(outVal, outSpk));
    if (signer) tx.vin[0].scriptSig = SignInputLegacy(tx, 0, *signer);
    return MakeTransactionRef(tx);
}

uint64_t Subsidy(uint32_t h) { return CBlockValidator::CalculateBlockSubsidy(h); }

// ---------------------------------------------------------------------------
// The harness: one live UTXO set holding a confirmed 100-DIL coin owned by
// `owner`, one CChainState wired to it, and a helper that drives a block
// through the REAL ConnectTip on a chosen path and reports the verdict.
// ---------------------------------------------------------------------------
constexpr int H = 100;   // <= DIL dfmpAssumeValidHeight (44000): DFMP/MIK/
                         // attestation/cooldown skipped; PoW reduces to
                         // hash<target; scripts verify (IBD=false).

struct Harness {
    CUTXOSet utxo;
    std::string path;
    Key owner;
    COutPoint prev;
    CChainState cs;

    Harness() : prev(MakeHash(0x80), 0) {
        path = OpenTempUTXO(utxo);
        owner = MakeKey();
        BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        cs.SetUTXOSet(&utxo);      // the gate under test requires pUTXOSet != nullptr
        // Pin: every verdict this harness reports comes from the REAL
        // ConnectTip. CChainState carries a test-only ConnectTip override slot
        // (chain.h, DILITHION_TEST_HOOKS) that, when set, returns the injected
        // verdict and skips every gate; it must be EMPTY here.
        BOOST_REQUIRE_MESSAGE(!cs.HasTestOverrides(),
            "harness CChainState must have no test override set");
    }
    ~Harness() { utxo.Close(); CleanupUTXO(path); }

    // Drive `block` through ConnectTip. Returns ConnectTip's verdict; fills
    // `idx` so callers can inspect nStatus.
    // Optional parent index for the block under test (default: none, as every
    // pre-existing case expects). The CON-13(a) cases attach one so the
    // connect-time nBits rule is judged through the REAL
    // GetNextWorkRequired(pprev, ...) call and not its null-parent fallback
    // (review r4 E: with pprev == nullptr the mutant "expected = block.nBits"
    // survived).
    CBlockIndex parent;
    CBlockIndex* pprevForConnect{nullptr};

    bool Connect(const CBlock& block, bool skipValidation, CBlockIndex& idx, uint8_t tag) {
        idx.nHeight = H;
        idx.nVersion = block.nVersion;
        idx.nStatus = 0;
        idx.pprev = pprevForConnect;
        idx.phashBlock = TinyPoWHash(tag);
        return cs.ConnectTip(&idx, block, skipValidation);
    }

    uint64_t Count() const { return utxo.GetUTXOCount(); }
};

// Assert the block was REJECTED by ConnectTip on `path` and the UTXO set is
// byte-for-byte where it started (coin still unspent, no new outputs, count same).
void ExpectRejected(Harness& h, const CBlock& block, bool skipValidation,
                    const char* what, uint8_t tag) {
    const uint64_t before = h.Count();
    BOOST_REQUIRE(h.utxo.HaveUTXO(h.prev));

    // txids of every tx in the block: none of their outputs may appear afterwards.
    CBlockValidator v; std::vector<CTransactionRef> txs; std::string derr;
    BOOST_REQUIRE(v.DeserializeBlockTransactions(block, txs, derr));

    CBlockIndex idx;
    const bool connected = h.Connect(block, skipValidation, idx, tag);
    const char* pathName = skipValidation ? "reorg/skipValidation=true" : "normal/skipValidation=false";

    BOOST_CHECK_MESSAGE(!connected,
        what << " MUST be rejected by the real ConnectTip on the " << pathName << " path");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0,
        what << " must be marked BLOCK_FAILED_VALID (" << pathName << ")");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0,
        what << " must NOT be marked connected (" << pathName << ")");

    // UTXO set unchanged.
    BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(h.prev),
        what << ": the spent-in-block coin must still be unspent (" << pathName << ")");
    for (const auto& tx : txs) {
        for (uint32_t i = 0; i < tx->vout.size(); ++i) {
            BOOST_CHECK_MESSAGE(!h.utxo.HaveUTXO(COutPoint(tx->GetHash(), i)),
                what << ": no output of the rejected block may enter the UTXO set (" << pathName << ")");
        }
    }
    BOOST_CHECK_EQUAL(h.Count(), before);
}

}  // namespace

// ============================================================================
// (a) GARBAGE-SIGNATURE SPEND — the theft primitive. Value-valid, mature,
// existent single-spend of a coin the signer does NOT own (junk ML-DSA sig).
// ============================================================================
BOOST_FIXTURE_TEST_CASE(cgw_a_garbage_sig_rejected_normal_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    CBlock b = MakeBlock({ Coinbase(Subsidy(H), H),
                           Spend(h.prev, 90 * COIN, DummyP2PKH(0x02), nullptr) });
    ExpectRejected(h, b, /*skipValidation=*/false, "garbage-signature spend", 0xA1);
}
BOOST_FIXTURE_TEST_CASE(cgw_a_garbage_sig_rejected_reorg_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    CBlock b = MakeBlock({ Coinbase(Subsidy(H), H),
                           Spend(h.prev, 90 * COIN, DummyP2PKH(0x02), nullptr) });
    ExpectRejected(h, b, /*skipValidation=*/true, "garbage-signature spend", 0xA2);
}

// ============================================================================
// (b) OVER-MINT COINBASE — coinbase claims subsidy + 1 with zero fees.
// ============================================================================
BOOST_FIXTURE_TEST_CASE(cgw_b_overmint_coinbase_rejected_normal_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    CBlock b = MakeBlock({ Coinbase(Subsidy(H) + 1, H) });
    ExpectRejected(h, b, /*skipValidation=*/false, "over-mint coinbase", 0xB1);
}
BOOST_FIXTURE_TEST_CASE(cgw_b_overmint_coinbase_rejected_reorg_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    CBlock b = MakeBlock({ Coinbase(Subsidy(H) + 1, H) });
    ExpectRejected(h, b, /*skipValidation=*/true, "over-mint coinbase", 0xB2);
}

// ============================================================================
// (c) OUTPUTS > INPUTS — a CORRECTLY-SIGNED spend of the 100-DIL coin paying
// out 150 DIL. Signature passes; only value conservation can reject.
// ============================================================================
BOOST_FIXTURE_TEST_CASE(cgw_c_outputs_exceed_inputs_rejected_normal_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    CBlock b = MakeBlock({ Coinbase(Subsidy(H), H),
                           Spend(h.prev, 150 * COIN, DummyP2PKH(0x02), &h.owner) });
    ExpectRejected(h, b, /*skipValidation=*/false, "outputs>inputs spend", 0xC1);
}
BOOST_FIXTURE_TEST_CASE(cgw_c_outputs_exceed_inputs_rejected_reorg_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    CBlock b = MakeBlock({ Coinbase(Subsidy(H), H),
                           Spend(h.prev, 150 * COIN, DummyP2PKH(0x02), &h.owner) });
    ExpectRejected(h, b, /*skipValidation=*/true, "outputs>inputs spend", 0xC2);
}

// ============================================================================
// NON-VACUITY CONTROL — a fully-valid block (real signature by the coin owner,
// coinbase == subsidy + 10-DIL fee, in >= out) CONNECTS on both paths and
// mutates the UTXO set. Proves the harness reaches ApplyBlock when the gate
// passes, so the rejections above are the gate's doing and not some other
// check tripping on the harness itself.
// ============================================================================
namespace {
void ExpectConnected(Harness& h, bool skipValidation, uint8_t tag) {
    CTransactionRef cb = Coinbase(Subsidy(H) + 10 * COIN, H);              // subsidy + fee
    CTransactionRef sp = Spend(h.prev, 90 * COIN, DummyP2PKH(0x02), &h.owner);
    CBlock b = MakeBlock({ cb, sp });
    const char* pathName = skipValidation ? "reorg/skipValidation=true" : "normal/skipValidation=false";

    CBlockIndex idx;
    const bool connected = h.Connect(b, skipValidation, idx, tag);
    BOOST_CHECK_MESSAGE(connected,
        "fully-valid block MUST connect through the real ConnectTip on the " << pathName << " path");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0,
        "connected block must be marked BLOCK_VALID_CHAIN (" << pathName << ")");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
        "connected block must not be marked failed (" << pathName << ")");
    // UTXO set mutated: coin spent, new outputs present.
    BOOST_CHECK_MESSAGE(!h.utxo.HaveUTXO(h.prev), "spent coin must be gone (" << pathName << ")");
    BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(COutPoint(cb->GetHash(), 0)), "coinbase output must exist (" << pathName << ")");
    BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(COutPoint(sp->GetHash(), 0)), "spend output must exist (" << pathName << ")");
}
}  // namespace

BOOST_FIXTURE_TEST_CASE(cgw_control_valid_block_connects_normal_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    ExpectConnected(h, /*skipValidation=*/false, 0xD1);
}
BOOST_FIXTURE_TEST_CASE(cgw_control_valid_block_connects_reorg_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    ExpectConnected(h, /*skipValidation=*/true, 0xD2);
}

// ============================================================================
// (d) WORK RULE ON EVERY PATH (audit CON-13(a), 2026-09-02). The SAME
// fully-valid block as the control, with nBits one step off the value the
// retarget rule demands. The hash still satisfies that (equally easy) target,
// so ONLY the nBits equality can reject it. Until this belt existed, nBits
// equality was an arrival-time rule gated on the parent being on the active
// chain — a reorg-path block (skipValidation=true) was connected with NO work
// check at all, so a free block (nBits = powLimit) could break a work tie
// between sibling branches and split honest nodes by arrival order.
// Mutation control: make the belt's condition `false` in ConnectTip and BOTH
// of these REDDEN while every other case in this suite stays green (measured
// 2026-09-02: no other suite notices the belt's absence).
// ============================================================================
namespace {
CBlock MakeValidBlockWithWrongNBits(Harness& h) {
    CTransactionRef cb = Coinbase(Subsidy(H) + 10 * COIN, H);
    CTransactionRef sp = Spend(h.prev, 90 * COIN, DummyP2PKH(0x02), &h.owner);
    CBlock b = MakeBlock({ cb, sp });
    BOOST_REQUIRE(Dilithion::g_chainParams != nullptr);
    b.nBits = Dilithion::g_chainParams->genesisNBits + 1;   // valid, satisfiable, NOT the required one
    return b;
}

// Give the block under test a REAL parent index (height H-1, the block's
// hashPrevBlock, genesis nBits, normal spacing) and pin, as a fixture
// precondition, what the retarget rule returns for it — so the case below is
// about GetNextWorkRequired(pprev, nTime) itself, not the null-parent arm.
void AttachParent(Harness& h, const CBlock& b) {
    h.parent.nHeight = H - 1;
    h.parent.pprev = nullptr;
    h.parent.phashBlock = b.hashPrevBlock;
    h.parent.nVersion = 1;
    h.parent.header.nBits = Dilithion::g_chainParams->genesisNBits;
    h.parent.header.nTime = b.nTime - 60;
    h.parent.nTime = b.nTime - 60;
    h.pprevForConnect = &h.parent;
    const uint32_t required = GetNextWorkRequired(&h.parent, static_cast<int64_t>(b.nTime));
    BOOST_REQUIRE_MESSAGE(required == Dilithion::g_chainParams->genesisNBits,
        "fixture: GetNextWorkRequired(parent) must be genesisNBits here (got 0x" << std::hex << required
        << ") — otherwise the 'wrong' nBits below is not wrong for the reason the case claims");
    BOOST_REQUIRE(b.nBits != required);
}
}  // namespace
// The equality is ACTIVATION-GATED at nBitsConnectInvariantHeight (DIL mainnet
// 24,500: a seed re-walk found 25 canonical blocks below it that the shipped
// retarget function does not reproduce). The harness height H=100 is below
// the mainnet gate, so these two cases switch the gate on for the harness;
// the third case pins that below the gate the equality is NOT judged (the
// block connects) - the gate's existence is load-bearing, not decoration.
BOOST_FIXTURE_TEST_CASE(cgw_d_wrong_nbits_rejected_normal_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    Dilithion::g_chainParams->nBitsConnectInvariantHeight = 1;
    CBlock b = MakeValidBlockWithWrongNBits(h);
    AttachParent(h, b);
    ExpectRejected(h, b, /*skipValidation=*/false, "wrong nBits (work rule)", 0xF1);
}
BOOST_FIXTURE_TEST_CASE(cgw_d_wrong_nbits_rejected_reorg_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    Dilithion::g_chainParams->nBitsConnectInvariantHeight = 1;
    CBlock b = MakeValidBlockWithWrongNBits(h);
    AttachParent(h, b);
    ExpectRejected(h, b, /*skipValidation=*/true, "wrong nBits (work rule)", 0xF2);
}
// Positive control through the SAME parent: the required nBits connects.
BOOST_FIXTURE_TEST_CASE(cgw_d_required_nbits_connects_through_a_real_parent, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    Dilithion::g_chainParams->nBitsConnectInvariantHeight = 1;
    CBlock b = MakeValidBlockWithWrongNBits(h);
    AttachParent(h, b);
    b.nBits = Dilithion::g_chainParams->genesisNBits;   // now the required one
    CBlockIndex idx;
    BOOST_CHECK_MESSAGE(h.Connect(b, /*skipValidation=*/true, idx, 0xF4),
        "the required nBits, judged through a real parent, must connect on the reorg path");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0, "nothing stamped");
}
// Panel LF-4 (2026-10-07): with the equality in force, a retarget anchor the
// index cannot reach is STATE UNAVAILABLE. It must neither connect the block
// unjudged (the old fail-open) nor stamp it: refused, nothing persisted,
// retryable. The parent's ancestry stops at itself (pprev null at height 99),
// so the ASERT-v2 anchor at timestampValidationHeight-1 = 49 is unreachable and
// GetNextWorkRequired falls back to the parent's nBits, which the block carries:
// the fallback's own answer, so ONLY the anchor guard can refuse it.
BOOST_FIXTURE_TEST_CASE(cgw_d_anchor_missing_refuses_retryably_on_both_paths, DILParamsFixture) {
    for (const bool reorgPath : {false, true}) {
        NodeContextGuard nc; Harness h;
        Dilithion::g_chainParams->nBitsConnectInvariantHeight = 1;
        Dilithion::g_chainParams->timestampValidationHeight = 50;
        CBlock b = MakeValidBlockWithWrongNBits(h);
        h.parent.nHeight = H - 1;
        h.parent.pprev = nullptr;
        h.parent.phashBlock = b.hashPrevBlock;
        h.parent.nVersion = 1;
        h.parent.header.nBits = Dilithion::g_chainParams->genesisNBits;
        h.parent.header.nTime = b.nTime - 60;
        h.parent.nTime = b.nTime - 60;
        h.pprevForConnect = &h.parent;
        b.nBits = Dilithion::g_chainParams->genesisNBits;
        bool anchorMissing = false;
        const uint32_t fallback = GetNextWorkRequired(&h.parent, static_cast<int64_t>(b.nTime), &anchorMissing);
        BOOST_REQUIRE_MESSAGE(anchorMissing, "fixture: the ASERT anchor must be unreachable");
        BOOST_REQUIRE_MESSAGE(fallback == b.nBits, "fixture: the block carries the fallback's own answer");
        CBlockIndex idx;
        const bool connected = h.Connect(b, reorgPath, idx, reorgPath ? 0xF6 : 0xF5);
        BOOST_CHECK_MESSAGE(!connected, "anchor unavailable: the connect is refused (reorgPath=" << reorgPath << ")");
        BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
            "anchor unavailable is not a verdict: nothing stamped (reorgPath=" << reorgPath << ")");
    }
}
BOOST_FIXTURE_TEST_CASE(cgw_d_wrong_nbits_connects_below_the_activation_gate, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    BOOST_REQUIRE_MESSAGE(Dilithion::g_chainParams->nBitsConnectInvariantHeight > H,
        "fixture: mainnet gate (" << Dilithion::g_chainParams->nBitsConnectInvariantHeight
        << ") must be above the harness height " << H << " for this case to mean anything");
    CBlock b = MakeValidBlockWithWrongNBits(h);
    CBlockIndex idx;
    const bool connected = h.Connect(b, /*skipValidation=*/true, idx, 0xF3);
    BOOST_CHECK_MESSAGE(connected,
        "below nBitsConnectInvariantHeight the equality is not judged: the 25 known historical "
        "mismatches must keep connecting (mutation: drop the gate and this REDDENS)");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
        "below the gate nothing may be stamped");
}

// ============================================================================
// SEQUENCE CONTROL — same harness: the theft block is rejected FIRST, then the
// valid block still connects afterwards. Guards against a harness where the
// UTXO set / chainstate is left unusable by a rejection (which would let a
// mutant that rejects everything look "correct" in the negative cases).
// ============================================================================
BOOST_FIXTURE_TEST_CASE(cgw_sequence_reject_then_connect, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    CBlock theft = MakeBlock({ Coinbase(Subsidy(H), H),
                               Spend(h.prev, 90 * COIN, DummyP2PKH(0x02), nullptr) });
    ExpectRejected(h, theft, /*skipValidation=*/false, "garbage-signature spend", 0xE1);
    ExpectRejected(h, theft, /*skipValidation=*/true,  "garbage-signature spend", 0xE2);
    ExpectConnected(h, /*skipValidation=*/false, 0xE3);
}

// ============================================================================
// OVERRIDE-SLOT PIN. CChainState carries a TEST-ONLY ConnectTip override
// (chain.h, DILITHION_TEST_HOOKS). test_dilithion links the hooks-enabled
// chain_testhooks.o, so THIS binary can set it; the shipped dilithion-node /
// dilv-node link the hook-free chain.o, where the setter symbol does not exist
// and the consult site is compiled out (`make check-no-test-hooks` proves it on
// the linked binary; the tag-build workflows run that before packaging).
//
// This case (1) pins that the harness slot is EMPTY, so the verdicts above are
// the real path's; (2) demonstrates concretely what the slot does when set:
// the theft block "CONNECTS" with ZERO UTXO mutation — no gate ran at all —
// which is exactly why the consult site must not exist in a shipped binary;
// (3) clears it and shows the theft is rejected again by the real path.
// ============================================================================
BOOST_FIXTURE_TEST_CASE(cgw_test_override_slot_empty_and_full_bypass_when_set, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    BOOST_REQUIRE(!h.cs.HasTestOverrides());
    CBlock theft = MakeBlock({ Coinbase(Subsidy(H), H),
                               Spend(h.prev, 90 * COIN, DummyP2PKH(0x02), nullptr) });

    // (1) Baseline: slot empty, real path rejects the theft.
    ExpectRejected(h, theft, /*skipValidation=*/false, "garbage-signature spend (override unset)", 0xF1);

    // (2) Slot set: ConnectTip returns the injected verdict; nothing is applied.
    int calls = 0;
    h.cs.SetTestConnectTipOverride([&calls](CBlockIndex*, const CBlock&) { ++calls; return true; });
    BOOST_REQUIRE(h.cs.HasTestOverrides());
    const uint64_t before = h.Count();
    CBlockIndex idx;
    BOOST_CHECK_MESSAGE(h.Connect(theft, /*skipValidation=*/false, idx, 0xF2),
        "with the override set, ConnectTip returns the injected verdict (the bypass)");
    BOOST_CHECK_EQUAL(calls, 1);
    BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(h.prev), "override path applies nothing: coin still unspent");
    BOOST_CHECK_EQUAL(h.Count(), before);

    // (3) Slot cleared: the real path is back and the theft is rejected again.
    h.cs.SetTestConnectTipOverride(nullptr);
    BOOST_REQUIRE(!h.cs.HasTestOverrides());
    ExpectRejected(h, theft, /*skipValidation=*/false, "garbage-signature spend (override cleared)", 0xF3);
}

// ============================================================================
// (e) RULE 3 — MINIMUM TIMESTAMP GAP ON EVERY CONNECT PATH (TS-3, 2026-09-03).
//
// Until this belt existed the gap rule was checked ONLY at arrival
// (ProcessNewBlock -> CheckBlockTimestamp), and only when the parent was
// already indexed — `if (pindexPrev != nullptr && ...)` PASSED a block whose
// parent was unknown. The connect site, where pprev is always known, never
// re-checked. These cases push the SAME fully-valid block as the control
// (real signature, exact subsidy + fee) through the REAL ConnectTip with a
// REAL parent index whose nTime is `gap` seconds earlier, on BOTH paths.
//
// The DIL mainnet fixture ships with the rule DISABLED (minBlockTimestampGap
// = 0); the cases arm it on the fixture's params copy so the harness's other
// gates (which are tuned for DIL at H=100) are untouched.
//
// MUTATION CONTRACT: delete the
// ConnectPathCheckTimestampGap call in ConnectTip => the two violation cases
// flip to CONNECT (RED) on both paths, while the arrival-time site in pow.cpp
// is untouched — proving the CONNECT site is the load-bearing one.
// ============================================================================
namespace {
constexpr int GAP = 45;   // DilV's minBlockTimestampGap

// The SAME fully-valid block as the non-vacuity control.
CBlock MakeControlBlock(Harness& h, CTransactionRef* cbOut = nullptr, CTransactionRef* spOut = nullptr) {
    CTransactionRef cb = Coinbase(Subsidy(H) + 10 * COIN, H);
    CTransactionRef sp = Spend(h.prev, 90 * COIN, DummyP2PKH(0x02), &h.owner);
    if (cbOut) *cbOut = cb;
    if (spOut) *spOut = sp;
    return MakeBlock({ cb, sp });
}

// Give the block under test a REAL parent index (height H-1, the block's
// hashPrevBlock) whose timestamp is `gapSeconds` before the block's own.
void AttachParentWithGap(Harness& h, const CBlock& b, int64_t gapSeconds) {
    h.parent.nHeight = H - 1;
    h.parent.pprev = nullptr;
    h.parent.phashBlock = b.hashPrevBlock;
    h.parent.nVersion = 1;
    h.parent.header.nTime = static_cast<uint32_t>(static_cast<int64_t>(b.nTime) - gapSeconds);
    h.parent.nTime = h.parent.header.nTime;
    h.pprevForConnect = &h.parent;
}

// Arm the gap rule on the fixture's params copy. Pins, as a precondition, that
// the shipped DIL params have it DISABLED — so every pre-existing case in this
// suite (which attaches no parent) is unaffected by the new belt.
void ArmGapRule(int activationHeight) {
    BOOST_REQUIRE(Dilithion::g_chainParams != nullptr);
    BOOST_REQUIRE_MESSAGE(Dilithion::g_chainParams->minBlockTimestampGap == 0,
        "fixture: DIL mainnet must ship with minBlockTimestampGap == 0 (got "
        << Dilithion::g_chainParams->minBlockTimestampGap << ")");
    Dilithion::g_chainParams->minBlockTimestampGap = GAP;
    Dilithion::g_chainParams->minBlockTimestampGapHeight = activationHeight;
}

// Positive control through a REAL parent: the gap-satisfying block CONNECTS
// and mutates the UTXO set (so a rejection in the negative cases is the
// gate's doing, not the parent attachment tripping something else).
void ExpectConnectedWithGap(Harness& h, int64_t gapSeconds, bool skipValidation, uint8_t tag) {
    CTransactionRef cb, sp;
    CBlock b = MakeControlBlock(h, &cb, &sp);
    AttachParentWithGap(h, b, gapSeconds);
    const char* pathName = skipValidation ? "reorg/skipValidation=true" : "normal/skipValidation=false";
    CBlockIndex idx;
    const bool connected = h.Connect(b, skipValidation, idx, tag);
    BOOST_CHECK_MESSAGE(connected,
        "gap " << gapSeconds << "s block with a real parent MUST connect on the " << pathName << " path");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0,
        "connected block must be marked BLOCK_VALID_CHAIN (" << pathName << ")");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
        "connected block must not be marked failed (" << pathName << ")");
    BOOST_CHECK_MESSAGE(!h.utxo.HaveUTXO(h.prev), "spent coin must be gone (" << pathName << ")");
    BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(COutPoint(cb->GetHash(), 0)), "coinbase output must exist (" << pathName << ")");
    BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(COutPoint(sp->GetHash(), 0)), "spend output must exist (" << pathName << ")");
}

// Assert ConnectTip REFUSED WITHOUT A VERDICT (CON-6 tri-state): not
// connected, NOT stamped BLOCK_FAILED_VALID, UTXO set untouched.
void ExpectRefusedNoVerdict(Harness& h, const CBlock& b, bool skipValidation,
                            const char* what, uint8_t tag) {
    const uint64_t before = h.Count();
    const char* pathName = skipValidation ? "reorg/skipValidation=true" : "normal/skipValidation=false";
    CBlockIndex idx;
    const bool connected = h.Connect(b, skipValidation, idx, tag);
    BOOST_CHECK_MESSAGE(!connected, what << ": must NOT connect (" << pathName << ")");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
        what << ": state-unavailable is NOT a verdict — nothing may be stamped (" << pathName << ")");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0,
        what << ": must not be marked connected (" << pathName << ")");
    BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(h.prev), what << ": coin must still be unspent (" << pathName << ")");
    BOOST_CHECK_EQUAL(h.Count(), before);
}
}  // namespace

// (1) A gap-VIOLATING block (44s < 45s) through the normal path: rejected,
//     BLOCK_FAILED_VALID stamped by ConnectTip.
BOOST_FIXTURE_TEST_CASE(cgw_e_timestamp_gap_violation_rejected_normal_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    ArmGapRule(/*activationHeight=*/1);
    CBlock b = MakeControlBlock(h);
    AttachParentWithGap(h, b, GAP - 1);
    ExpectRejected(h, b, /*skipValidation=*/false, "timestamp gap 44s < 45s (Rule 3)", 0xE5);
}
// (2) The same block through the reorg / fork-activation path
//     (skipValidation=true): rejected there too.
BOOST_FIXTURE_TEST_CASE(cgw_e_timestamp_gap_violation_rejected_reorg_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    ArmGapRule(/*activationHeight=*/1);
    CBlock b = MakeControlBlock(h);
    AttachParentWithGap(h, b, GAP - 1);
    ExpectRejected(h, b, /*skipValidation=*/true, "timestamp gap 44s < 45s (Rule 3)", 0xE6);
}
// (3) Positive controls: the EXACT boundary (gap == 45s) connects on both paths.
BOOST_FIXTURE_TEST_CASE(cgw_e_timestamp_gap_satisfied_connects_normal_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    ArmGapRule(/*activationHeight=*/1);
    ExpectConnectedWithGap(h, GAP, /*skipValidation=*/false, 0xE7);
}
BOOST_FIXTURE_TEST_CASE(cgw_e_timestamp_gap_satisfied_connects_reorg_path, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    ArmGapRule(/*activationHeight=*/1);
    ExpectConnectedWithGap(h, GAP, /*skipValidation=*/true, 0xE8);
}
// Activation gate is load-bearing: below minBlockTimestampGapHeight the rule
// is not in force and a 1-second gap connects (DilV's pre-37,000 history has
// gaps < 45s; un-gated, a from-genesis sync would exile it).
BOOST_FIXTURE_TEST_CASE(cgw_e_gap_rule_below_activation_is_not_judged, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    ArmGapRule(/*activationHeight=*/H + 1);
    ExpectConnectedWithGap(h, 1, /*skipValidation=*/true, 0xE9);
}
// Tri-state: rule in force but NO parent index => refused WITHOUT a verdict
// (not stamped, retryable). Production never reaches this (AddBlockIndex
// refuses a parentless non-genesis entry); the point is that the arm is not
// "pass".
BOOST_FIXTURE_TEST_CASE(cgw_e_gap_rule_in_force_without_parent_refuses_without_verdict, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    ArmGapRule(/*activationHeight=*/1);
    CBlock b = MakeControlBlock(h);
    BOOST_REQUIRE(h.pprevForConnect == nullptr);
    ExpectRefusedNoVerdict(h, b, /*skipValidation=*/false, "gap rule in force, parent index missing", 0xEA);
    ExpectRefusedNoVerdict(h, b, /*skipValidation=*/true,  "gap rule in force, parent index missing", 0xEB);
}
// Tri-state (DC-U2): NO chain params loaded => the rule cannot be READ =>
// refused without a verdict on both paths; with params restored the same
// block connects (non-vacuity: the refusal was the params arm, nothing else).
BOOST_FIXTURE_TEST_CASE(cgw_e_null_chainparams_refuses_without_verdict, DILParamsFixture) {
    NodeContextGuard nc; Harness h;
    CBlock b = MakeControlBlock(h);          // built while params are live
    AttachParentWithGap(h, b, 600);
    Dilithion::ChainParams* live = Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;
    ExpectRefusedNoVerdict(h, b, /*skipValidation=*/false, "null g_chainParams (DC-U2)", 0xEC);
    ExpectRefusedNoVerdict(h, b, /*skipValidation=*/true,  "null g_chainParams (DC-U2)", 0xED);
    Dilithion::g_chainParams = live;
    ExpectConnectedWithGap(h, 600, /*skipValidation=*/false, 0xEE);
}

// Predicate KATs — the ONE shared rule (arrival + connect).
BOOST_AUTO_TEST_CASE(cgw_e_check_min_timestamp_gap_predicate_kat) {
    BOOST_CHECK( CheckMinTimestampGap(1045, 1000, 100, 45, 1));       // exact boundary passes
    BOOST_CHECK(!CheckMinTimestampGap(1044, 1000, 100, 45, 1));       // one second short fails
    BOOST_CHECK(!CheckMinTimestampGap( 999, 1000, 100, 45, 1));       // backwards fails
    BOOST_CHECK( CheckMinTimestampGap(1000, 1000, 100,  0, 1));       // minGap 0 => disabled
    BOOST_CHECK( CheckMinTimestampGap(1000, 1000, 100, -1, 1));       // negative => disabled
    BOOST_CHECK( CheckMinTimestampGap(1001, 1000,  99, 45, 100));     // below activation: not judged
    BOOST_CHECK(!CheckMinTimestampGap(1001, 1000, 100, 45, 100));     // at activation: judged
    BOOST_CHECK( CheckMinTimestampGap(4294967295LL, 4294967250LL, 100, 45, 0));  // uint32 max: no overflow
    BOOST_CHECK(!CheckMinTimestampGap(4294967294LL, 4294967250LL, 100, 45, 0));
}

// Connect-gate tri-state KATs (pure function; the wiring cases above prove
// ConnectTip honours each verdict).
BOOST_AUTO_TEST_CASE(cgw_e_connect_gate_tristate_kat) {
    Dilithion::ChainParams p = Dilithion::ChainParams::Mainnet();
    p.minBlockTimestampGap = 45;
    p.minBlockTimestampGapHeight = 10;
    CBlockIndex parent; parent.nHeight = 99; parent.nTime = 1000; parent.pprev = nullptr;
    CBlockIndex idx;    idx.nHeight = 100;   idx.pprev = &parent;
    std::string err;
    BOOST_CHECK(ConnectPathCheckTimestampGap(&p, &idx, 1045, err) == ConnectGateVerdict::PASS);
    BOOST_CHECK(ConnectPathCheckTimestampGap(&p, &idx, 1044, err) == ConnectGateVerdict::REJECT);
    BOOST_CHECK(!err.empty());
    idx.pprev = nullptr;
    BOOST_CHECK(ConnectPathCheckTimestampGap(&p, &idx, 1045, err) == ConnectGateVerdict::STATE_UNAVAILABLE);
    idx.pprev = &parent;
    BOOST_CHECK(ConnectPathCheckTimestampGap(nullptr, &idx, 1045, err) == ConnectGateVerdict::STATE_UNAVAILABLE);
    BOOST_CHECK(ConnectPathCheckTimestampGap(&p, nullptr, 1045, err) == ConnectGateVerdict::STATE_UNAVAILABLE);
    // Genesis: PASS regardless of params / parent.
    CBlockIndex gen; gen.nHeight = 0; gen.pprev = nullptr;
    BOOST_CHECK(ConnectPathCheckTimestampGap(nullptr, &gen, 0, err) == ConnectGateVerdict::PASS);
    // Rule not in force is judged BEFORE the parent check: never refuses.
    CBlockIndex orphanIdx; orphanIdx.nHeight = 100; orphanIdx.pprev = nullptr;
    Dilithion::ChainParams off = p; off.minBlockTimestampGap = 0;
    BOOST_CHECK(ConnectPathCheckTimestampGap(&off, &orphanIdx, 0, err) == ConnectGateVerdict::PASS);
    CBlockIndex low; low.nHeight = 5; low.pprev = nullptr;   // below activation 10
    BOOST_CHECK(ConnectPathCheckTimestampGap(&p, &low, 0, err) == ConnectGateVerdict::PASS);
}

// ============================================================================
// (f) DC-U1 — LegacyTrackerCheckConsecutiveMiner's state arms are TRI-STATE, never "pass"
// Each of these state arms (null block DB, unreadable ancestor, null chain
// params) must fail closed on a consensus rule. Each refuses WITH the state-unavailable flag set and
// WITHOUT a verdict; a genuine 4-in-a-row is still a verdict (flag clear).
// ============================================================================
namespace {
std::string OpenTempBlockDB(CBlockchainDB& db) {
    static unsigned long long counter = 0;
    std::string p = std::filesystem::temp_directory_path().string() +
                    "/cgw_blockdb_" + std::to_string((unsigned long long)time(nullptr)) +
                    "_" + std::to_string(counter++);
    std::filesystem::create_directories(p);
    BOOST_REQUIRE(db.Open(p, /*create_if_missing=*/true));
    BOOST_REQUIRE(db.IsOpen());
    return p;
}

// A v4 (VDF-version) block whose coinbase pays DummyP2PKH(minerFill) first:
// with no MIK in the scriptSig, ExtractCoinbaseMIKIdentity falls back to that
// payout address, so `minerFill` IS the miner identity the rule sees.
CBlock MakeV4BlockByMiner(uint8_t minerFill, uint32_t nTime, uint8_t prevFill) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, 0x01, 0x02, 0x03, 0x04}));
    tx.vout.push_back(CTxOut(Subsidy(H), DummyP2PKH(minerFill)));
    CBlock b = MakeBlock({ MakeTransactionRef(tx) });
    b.nVersion = CBlockHeader::VDF_VERSION;
    b.nTime = nTime;
    b.hashPrevBlock = MakeHash(prevFill);
    return b;
}

// idx(H, miner 0x01) -> p1(H-1) -> p2(H-2) -> p3(H-3), 60 s apart. The
// ancestors' BLOCKS are written to the DB by each case (or not — that is the
// point). Tracker sees TWO distinct recent winners so the solo-miner exemption
// does not short-circuit the walk.
struct ConsecFixture : DILParamsFixture {
    CCooldownTracker tracker;
    CBlockIndex idx, p1, p2, p3;
    CBlock blk;
    std::string err;
    bool unavailable{true};   // must be explicitly cleared by a verdict
    ConsecFixture() {
        Dilithion::g_chainParams->consecutiveMinerCheckHeight = 0;
        Dilithion::g_chainParams->soloExemptionLifetimeGateHeight = 0;
        Dilithion::g_chainParams->consecutiveMinerStallExemptionRetiredHeight = 0;
        p3.nHeight = H - 3; p3.pprev = nullptr; p3.phashBlock = MakeHash(0x93); p3.nTime = 1700000000 - 180;
        p2.nHeight = H - 2; p2.pprev = &p3;     p2.phashBlock = MakeHash(0x92); p2.nTime = 1700000000 - 120;
        p1.nHeight = H - 1; p1.pprev = &p2;     p1.phashBlock = MakeHash(0x91); p1.nTime = 1700000000 - 60;
        idx.nHeight = H;    idx.pprev = &p1;    idx.phashBlock = MakeHash(0x90); idx.nTime = 1700000000;
        blk = MakeV4BlockByMiner(0x01, 1700000000, 0x91);
        CCooldownTracker::Address a{}; a.fill(0x0A);
        CCooldownTracker::Address b{}; b.fill(0x0B);
        tracker.OnBlockConnected(H - 2, a, 1700000000 - 120);
        tracker.OnBlockConnected(H - 1, b, 1700000000 - 60);
    }
    bool Run(CBlockchainDB* db) {
        err.clear(); unavailable = true;
        return LegacyTrackerCheckConsecutiveMiner(blk, &idx, db, tracker, err, &unavailable);
    }
    void WriteAncestors(CBlockchainDB& db, uint8_t m1, uint8_t m2, uint8_t m3) {
        BOOST_REQUIRE(db.WriteBlock(p1.GetBlockHash(), MakeV4BlockByMiner(m1, p1.nTime, 0x92)));
        BOOST_REQUIRE(db.WriteBlock(p2.GetBlockHash(), MakeV4BlockByMiner(m2, p2.nTime, 0x93)));
        BOOST_REQUIRE(db.WriteBlock(p3.GetBlockHash(), MakeV4BlockByMiner(m3, p3.nTime, 0x94)));
    }
};
}  // namespace

BOOST_FIXTURE_TEST_CASE(cgw_f_consec_null_db_is_state_unavailable_not_pass, ConsecFixture) {
    // Precondition: the rule is armed and the tracker sees 2 miners, so the
    // walk is REACHED (not short-circuited by activation or solo exemption).
    tracker.IsInCooldown(CCooldownTracker::Address{}, H);
    BOOST_REQUIRE_EQUAL(tracker.GetActiveMiners(), 2);
    BOOST_CHECK(!Run(nullptr));
    BOOST_CHECK_MESSAGE(unavailable, "null block DB must be STATE UNAVAILABLE, not a pass and not a verdict: " << err);
    BOOST_CHECK(err.find("state unavailable") != std::string::npos);
    // Legacy call shape (no out-param) is refusal too — the old fail-open is gone.
    std::string e2;
    BOOST_CHECK(!LegacyTrackerCheckConsecutiveMiner(blk, &idx, nullptr, tracker, e2));
}

BOOST_FIXTURE_TEST_CASE(cgw_f_consec_unreadable_parent_is_state_unavailable_not_pass, ConsecFixture) {
    CBlockchainDB db; std::string path = OpenTempBlockDB(db);
    // Nothing written: the parent at H-1 cannot be read.
    BOOST_CHECK(!Run(&db));
    BOOST_CHECK_MESSAGE(unavailable, "unreadable parent must be STATE UNAVAILABLE: " << err);
    BOOST_CHECK(err.find("cannot read parent block") != std::string::npos);
    db.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(cgw_f_consec_null_chainparams_is_state_unavailable_not_pass, ConsecFixture) {
    Dilithion::ChainParams* live = Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;
    const bool ok = Run(nullptr);
    Dilithion::g_chainParams = live;
    BOOST_CHECK(!ok);
    BOOST_CHECK_MESSAGE(unavailable, "null chain params must be STATE UNAVAILABLE (DC-U2): " << err);
}

BOOST_FIXTURE_TEST_CASE(cgw_f_consec_readable_ancestors_pass_and_four_in_a_row_is_a_verdict, ConsecFixture) {
    CBlockchainDB db; std::string path = OpenTempBlockDB(db);
    // (i) Different miner at H-1: passes, flag CLEAR (a real answer).
    WriteAncestors(db, 0x02, 0x01, 0x01);
    BOOST_CHECK_MESSAGE(Run(&db), "different miner at H-1 must pass: " << err);
    BOOST_CHECK(!unavailable);
    // (ii) Same miner at H-1, H-2, H-3 => this block is the 4th in a row:
    //      REJECTED as a VERDICT (flag clear), not as state.
    WriteAncestors(db, 0x01, 0x01, 0x01);
    BOOST_CHECK(!Run(&db));
    BOOST_CHECK_MESSAGE(!unavailable, "4-in-a-row is a verdict, not state unavailable: " << err);
    BOOST_CHECK(err.find("consecutive blocks") != std::string::npos);
    // (iii) Same miner at H-1 and H-2, different at H-3 => 3 in a row: passes.
    WriteAncestors(db, 0x01, 0x01, 0x02);
    BOOST_CHECK_MESSAGE(Run(&db), "3 in a row must pass: " << err);
    BOOST_CHECK(!unavailable);
    db.Close(); CleanupUTXO(path);
}

// ============================================================================
// (g) DC-U1 MIRROR — LegacyTrackerVDFReplacementPreflight's state arms must refuse too
// (D-DIL-2026-09-10-4 fold 1, 2026-09-11).
//
// These mirror the (f) cgw_f_consec_* arms above, one for one, against the
// PREFLIGHT twin. DC-U1 fixed LegacyTrackerCheckConsecutiveMiner and left this mirror
// fail-open; v4.6.0 introduced that asymmetry and the in-code "updated in
// lockstep" comment asserted a parity that had stopped being true. The comment
// is not the guarantee -- these cases are.
//
// NOTE ON WHAT `false` MEANS HERE, because it differs from the twin: for
// LegacyTrackerCheckConsecutiveMiner a bare false is a VERDICT on the block. For the
// preflight it is not -- both production call sites (chain.cpp:1158, :1872)
// read it as "do not perform this optional same-height tip replacement". So
// refusal on unavailable state is the conservative direction and there is no
// out-param to assert; what these cases pin is that the arm REFUSES rather
// than waving the replacement through.
// ============================================================================
namespace {
// Same topology as ConsecFixture: idx(H, miner 0x01) -> p1 -> p2 -> p3, 60 s
// apart, tracker holding TWO distinct recent winners so the solo-miner
// exemption cannot short-circuit the walk before the arm under test is reached.
struct PreflightFixture : DILParamsFixture {
    CCooldownTracker tracker;
    CBlockIndex idx, p1, p2, p3, tip;
    CBlock blk;
    std::string err;
    PreflightFixture() {
        Dilithion::g_chainParams->consecutiveMinerCheckHeight = 0;
        Dilithion::g_chainParams->soloExemptionLifetimeGateHeight = 0;
        Dilithion::g_chainParams->consecutiveMinerStallExemptionRetiredHeight = 0;
        Dilithion::g_chainParams->dfmpCooldownConsensusHeight = 999999999;  // isolate the walk
        Dilithion::g_chainParams->mikWindowCapWindow = 0;                   // isolate the walk
        p3.nHeight = H - 3; p3.pprev = nullptr; p3.phashBlock = MakeHash(0x93); p3.nTime = 1700000000 - 180;
        p2.nHeight = H - 2; p2.pprev = &p3;     p2.phashBlock = MakeHash(0x92); p2.nTime = 1700000000 - 120;
        p1.nHeight = H - 1; p1.pprev = &p2;     p1.phashBlock = MakeHash(0x91); p1.nTime = 1700000000 - 60;
        idx.nHeight = H;    idx.pprev = &p1;    idx.phashBlock = MakeHash(0x90); idx.nTime = 1700000000;
        tip.nHeight = H;    tip.pprev = &p1;    tip.phashBlock = MakeHash(0x8F); tip.nTime = 1700000000;
        blk = MakeV4BlockByMiner(0x01, 1700000000, 0x91);
        CCooldownTracker::Address a{}; a.fill(0x0A);
        CCooldownTracker::Address b{}; b.fill(0x0B);
        tracker.OnBlockConnected(H - 2, a, 1700000000 - 120);
        tracker.OnBlockConnected(H - 1, b, 1700000000 - 60);
    }
    bool Run(CBlockchainDB* db) {
        err.clear();
        return LegacyTrackerVDFReplacementPreflight(blk, &idx, &tip, db, idx.nHeight, tracker, err);
    }
};
}  // namespace

// Non-vacuity control for the whole (g) block: with every ancestor readable and
// a DIFFERENT miner at H-1, the preflight PASSES. If this ever fails, the four
// refusal cases below prove nothing -- they would be refusing for some reason
// other than the arm under test.
BOOST_FIXTURE_TEST_CASE(cgw_g_preflight_readable_ancestors_pass_control, PreflightFixture) {
    CBlockchainDB db; std::string path = OpenTempBlockDB(db);
    BOOST_REQUIRE(db.WriteBlock(p1.GetBlockHash(), MakeV4BlockByMiner(0x02, p1.nTime, 0x92)));
    BOOST_REQUIRE(db.WriteBlock(p2.GetBlockHash(), MakeV4BlockByMiner(0x01, p2.nTime, 0x93)));
    BOOST_REQUIRE(db.WriteBlock(p3.GetBlockHash(), MakeV4BlockByMiner(0x01, p3.nTime, 0x94)));
    tracker.IsInCooldown(CCooldownTracker::Address{}, H);
    BOOST_REQUIRE_EQUAL(tracker.GetActiveMiners(), 2);
    BOOST_CHECK_MESSAGE(Run(&db), "readable ancestors, different miner at H-1 must pass: " << err);
}

// ARM 2 — a null block DB with a parent to read. The walk must not be
// skipped: the preflight refuses (state unavailable), never passes.
BOOST_FIXTURE_TEST_CASE(cgw_g_preflight_null_db_refuses_not_passes, PreflightFixture) {
    tracker.IsInCooldown(CCooldownTracker::Address{}, H);
    BOOST_REQUIRE_EQUAL(tracker.GetActiveMiners(), 2);
    BOOST_CHECK_MESSAGE(!Run(nullptr), "null block DB must REFUSE the replacement, not wave it through");
    BOOST_CHECK(err.find("block database unavailable") != std::string::npos);
    BOOST_CHECK(err.find("state unavailable") != std::string::npos);
}

// ARM 3 — an ancestor of the chain being extended cannot be read. The
// unreadable ancestor must not be counted as "a different miner".
BOOST_FIXTURE_TEST_CASE(cgw_g_preflight_unreadable_ancestor_refuses_not_passes, PreflightFixture) {
    CBlockchainDB db; std::string path = OpenTempBlockDB(db);
    // Nothing written: the parent at H-1 cannot be read.
    tracker.IsInCooldown(CCooldownTracker::Address{}, H);
    BOOST_REQUIRE_EQUAL(tracker.GetActiveMiners(), 2);
    BOOST_CHECK_MESSAGE(!Run(&db), "unreadable ancestor must REFUSE: " << err);
    BOOST_CHECK(err.find("cannot read parent block") != std::string::npos);
    db.Close(); CleanupUTXO(path);
}

// ARM 4 — a stored non-genesis ancestor whose miner identity will not parse.
// This must not read as "a different miner".
BOOST_FIXTURE_TEST_CASE(cgw_g_preflight_unparseable_ancestor_refuses_not_passes, PreflightFixture) {
    CBlockchainDB db; std::string path = OpenTempBlockDB(db);
    // A block with NO outputs and no MIK in the scriptSig: nothing to extract.
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x00}));
    CBlock unparseable = MakeBlock({ MakeTransactionRef(tx) });
    unparseable.nVersion = CBlockHeader::VDF_VERSION;
    unparseable.nTime = p1.nTime;
    unparseable.hashPrevBlock = MakeHash(0x92);
    BOOST_REQUIRE(db.WriteBlock(p1.GetBlockHash(), unparseable));
    tracker.IsInCooldown(CCooldownTracker::Address{}, H);
    BOOST_REQUIRE_EQUAL(tracker.GetActiveMiners(), 2);
    BOOST_CHECK_MESSAGE(!Run(&db), "unparseable non-genesis ancestor must REFUSE: " << err);
    BOOST_CHECK(err.find("cannot extract miner identity") != std::string::npos);
    db.Close(); CleanupUTXO(path);
}

// ARM 1 — null chain params. The preflight must refuse, not be skipped.
BOOST_FIXTURE_TEST_CASE(cgw_g_preflight_null_chainparams_refuses_not_passes, PreflightFixture) {
    Dilithion::ChainParams* live = Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;
    const bool ok = Run(nullptr);
    const std::string captured = err;
    Dilithion::g_chainParams = live;
    BOOST_CHECK_MESSAGE(!ok, "null chain params must REFUSE the replacement, not skip the preflight");
    BOOST_CHECK(captured.find("chain params unavailable") != std::string::npos);
}

// The genesis exception the twin has, mirrored: genesis legitimately yields no
// miner identity, so the walk ENDS there rather than refusing. Without this the
// arm-4 refusal would turn a normal short chain into a permanent decline.
BOOST_FIXTURE_TEST_CASE(cgw_g_preflight_genesis_ancestor_ends_walk_not_refuses, PreflightFixture) {
    CBlockchainDB db; std::string path = OpenTempBlockDB(db);
    p1.nHeight = 0;               // the parent IS genesis
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x00}));
    CBlock genesisish = MakeBlock({ MakeTransactionRef(tx) });
    genesisish.nVersion = CBlockHeader::VDF_VERSION;
    genesisish.nTime = p1.nTime;
    BOOST_REQUIRE(db.WriteBlock(p1.GetBlockHash(), genesisish));
    tracker.IsInCooldown(CCooldownTracker::Address{}, H);
    BOOST_REQUIRE_EQUAL(tracker.GetActiveMiners(), 2);
    BOOST_CHECK_MESSAGE(Run(&db), "an unparseable GENESIS ancestor must end the walk, not refuse: " << err);
    db.Close(); CleanupUTXO(path);
}

BOOST_AUTO_TEST_SUITE_END()
