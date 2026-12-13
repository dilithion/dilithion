// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// COINMAT commit (1): the RED suite for the DilV coinbase-maturity activation
// (D-DIL-2026-11-08-7: raise DilV coinbase maturity from 6 to 100;
//  D-DIL-2026-11-08-9: the maturity a spend is judged under is keyed on the
//  height at which the coin was CREATED;
//  D-DIL-2026-11-08-10: contract v1.2 is the definition of done).
// Contract: the COINMAT acceptance contract v1.2 (internal), section 3
//           (rows U-1 .. U-7, U-12, U-13).
//
// Rig: a Mainnet() base with coinbaseMaturity = 6 and v460ActivationHeight = 1000
// (H = 1000, legacy 6, new 100). These rows reference ONLY fields that exist on
// the base (2084c098) and expect 100 as a literal, so the suite compiles there and
// every post-activation row fails as an executed assertion; after the fix the
// chain defaults make them pass. Every REJECT row sits with an ACCEPT control on
// the same coin and asserts the error contains "mature". "depth" is spend height
// minus coin height. Rows that name symbols absent from the base are in commit (2).

#include <boost/test/unit_test.hpp>

#include <node/utxo_set.h>
#include <primitives/transaction.h>
#include <primitives/block.h>
#include <consensus/validation.h>
#include <consensus/connect_checks.h>
#include <test/connect_checks_test_util.h>  // five-argument ConnectBlockChecks (verdict only)
#include <consensus/tx_validation.h>
#include <consensus/params.h>
#include <consensus/activation.h>
#include <tools/history_r2a.h>
#include <consensus/pow.h>
#include <consensus/sighash_preimage.h>
#include <core/chainparams.h>
#include <crypto/sha3.h>
#include <wallet/wallet.h>
#include <rpc/rest_api.h>
#include <rpc/auth.h>
#include <rpc/permissions.h>
#include <rpc/server.h>
#include <x402/vma.h>
#include <net/net.h>   // net_test_hooks::g_announce_observer
#include <consensus/chain.h>
#include <node/block_index.h>
#include <node/mempool.h>
#include <miner/controller.h>
#include <amount.h>
#include <test/scoped_chain_params.h>
#include <uint256.h>

extern "C" {
    #include <api.h>   // pqcrystals_dilithium3_ref_{keypair,signature} + size constants
}

#include <vector>
#include <memory>
#include <string>
#include <cstring>
#include <filesystem>
#include <ctime>
#include <set>
#include <map>
#include <random>
#include <algorithm>
#include <functional>
#include <iostream>
#include <sstream>

extern CChainState g_chainstate;

BOOST_AUTO_TEST_SUITE(coinbase_maturity_activation_tests)

namespace {

constexpr uint32_t kH = 1000;          // activation height of the fixture
constexpr uint32_t kNewMaturity = 100; // Consensus::COINBASE_MATURITY, as a literal

// Install a ChainParams copy for the duration of a scope; restore on teardown.
struct ParamsGuard {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    explicit ParamsGuard(const Dilithion::ChainParams& p) {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(p);
        Dilithion::g_chainParams = owned;
    }
    ~ParamsGuard() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// The ChainParamsFixture shape of connect_checks_tests.cpp:64-83, with the
// legacy maturity 6 and the activation height H = 1000.
struct ChainParamsFixture {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    ChainParamsFixture() {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        owned->coinbaseMaturity = 6;
        owned->v460ActivationHeight = static_cast<int>(kH);
        Dilithion::g_chainParams = owned;
    }
    ~ChainParamsFixture() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// ---- UTXO test-set lifecycle -------------------------------------------------
std::string OpenTempUTXO(CUTXOSet& utxo) {
    static unsigned long long counter = 0;
    std::string p = std::filesystem::temp_directory_path().string() +
                    "/cmat_test_" + std::to_string((unsigned long long)time(nullptr)) +
                    "_" + std::to_string(counter++);
    std::filesystem::create_directories(p);
    BOOST_REQUIRE(utxo.Open(p, true));
    BOOST_REQUIRE(utxo.IsOpen());
    return p;
}
void CleanupUTXO(const std::string& p) {
    try { std::filesystem::remove_all(p); } catch (...) {}
}

uint256 MakeHash(uint8_t seed) {
    uint256 h; memset(h.data, seed, 32); return h;
}

// ---- compact-size + block builder (mirror of utxo_tests helpers) -------------
void WriteCompactSize(std::vector<uint8_t>& d, uint64_t s) {
    if (s < 253) { d.push_back((uint8_t)s); }
    else if (s <= 0xFFFF) { d.push_back(253); d.push_back(s & 0xFF); d.push_back((s >> 8) & 0xFF); }
    else if (s <= 0xFFFFFFFF) {
        d.push_back(254);
        for (int i = 0; i < 4; i++) d.push_back((s >> (i * 8)) & 0xFF);
    } else {
        d.push_back(255);
        for (int i = 0; i < 8; i++) d.push_back((s >> (i * 8)) & 0xFF);
    }
}

CBlock MakeBlock(const std::vector<CTransactionRef>& txs) {
    CBlock block;
    block.nVersion = 1;
    block.nTime = (uint32_t)time(nullptr);
    block.nBits = 0x1d00ffff;
    block.nNonce = 0;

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

// ---- P2PKH scriptPubKey with a chosen 20-byte hash ---------------------------
std::vector<uint8_t> P2PKH(const uint8_t hash20[20]) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), hash20, hash20 + 20);
    spk.push_back(0x88);
    spk.push_back(0xac);
    return spk;
}

// A Dilithium3 keypair plus the P2PKH scriptPubKey that commits to it.
struct Key {
    std::vector<uint8_t> pk;
    std::vector<uint8_t> sk;
    std::vector<uint8_t> spk;   // committed P2PKH scriptPubKey
};

Key MakeKey() {
    Key k;
    k.pk.resize(pqcrystals_dilithium3_ref_PUBLICKEYBYTES);
    k.sk.resize(pqcrystals_dilithium3_ref_SECRETKEYBYTES);
    BOOST_REQUIRE_EQUAL(pqcrystals_dilithium3_ref_keypair(k.pk.data(), k.sk.data()), 0);
    uint8_t h1[32], h2[32];
    SHA3_256(k.pk.data(), k.pk.size(), h1);
    SHA3_256(h1, 32, h2);          // double SHA3-256; first 20 bytes are the pubkey hash
    k.spk = P2PKH(h2);
    return k;
}

// Build a real legacy-format scriptSig (LE16(3309)|sig|LE16(1952)|pk) signing the
// exact preimage the interpreter checks for input `idx` of `tx`.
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
    ss.push_back((uint8_t)(siglen & 0xFF));
    ss.push_back((uint8_t)((siglen >> 8) & 0xFF));
    ss.insert(ss.end(), sig.begin(), sig.end());
    uint16_t pklen = (uint16_t)k.pk.size();
    ss.push_back((uint8_t)(pklen & 0xFF));
    ss.push_back((uint8_t)((pklen >> 8) & 0xFF));
    ss.insert(ss.end(), k.pk.begin(), k.pk.end());
    return ss;
}

// A canonical-LAYOUT garbage scriptSig: the exact 5265-byte P2PKH shape
// (LE16(3309) | 3309*fill | LE16(1952) | 1952*fill) with junk sig/pk content.
// It PASSES the connect-path canonical-scriptSig gate (CHECK 6) on LAYOUT — so a
// spend that isolates a NON-signature check with fVerifyScripts=false reaches
// that check instead of being culled by the malleability gate — while its junk
// content still FAILS the ML-DSA signature step when fVerifyScripts=true. (The
// placeholder was a 100-byte 0xAA blob before the malleability gate landed; this
// mirrors dd983607's canonicalisation of tx_validation_tests. Malleated-LAYOUT
// scriptSigs — the thing the gate rejects — are constructed explicitly per test.)
std::vector<uint8_t> CanonicalLayoutSig(uint8_t fill = 0xAA) {
    const size_t SIG = 3309, PK = 1952;
    std::vector<uint8_t> s;
    s.reserve(2 + SIG + 2 + PK);
    s.push_back((uint8_t)(SIG & 0xFF)); s.push_back((uint8_t)((SIG >> 8) & 0xFF));
    s.insert(s.end(), SIG, fill);
    s.push_back((uint8_t)(PK & 0xFF));  s.push_back((uint8_t)((PK >> 8) & 0xFF));
    s.insert(s.end(), PK, fill);
    return s;
}

// The mainnet Dev-Fund / Dev-Reward P2PKH outputs CheckCoinbase requires at
// height H (2% of subsidy, split 50/50). Exposed so tests can build a coinbase
// that omits / underpays one of them (round-2 HIGH: tax enforced at connect).
uint64_t RequiredDevFund(uint32_t H) {
    uint64_t tax = (CBlockValidator::CalculateBlockSubsidy(H) * Consensus::MINING_TAX_PERCENT) / 100;
    return (tax * Consensus::DEV_FUND_SHARE) / 100;
}
uint64_t RequiredDevReward(uint32_t H) {
    uint64_t tax = (CBlockValidator::CalculateBlockSubsidy(H) * Consensus::MINING_TAX_PERCENT) / 100;
    return tax - RequiredDevFund(H);
}
std::vector<uint8_t> DevFundSpk()   { return P2PKH(Consensus::DEV_FUND_PUBKEY_HASH); }
std::vector<uint8_t> DevRewardSpk() { return P2PKH(Consensus::DEV_REWARD_PUBKEY_HASH); }

// Coinbase paying `value` in TOTAL across the mainnet-required layout
// (miner + Dev Fund + Dev Reward, tax computed for height `H`); the miner
// output absorbs value - tax. scriptSig carries `data` for uniqueness. Since
// the round-2 fold, ConnectBlockChecks runs the full CheckCoinbase (structure
// + tax + value cap) at connect, so a positive-control coinbase must carry the
// tax outputs. All existing callers pass H as `data`, so tax is sized for H.
CTransactionRef Coinbase(uint64_t value, uint32_t data, const std::vector<uint8_t>* minerSpk = nullptr) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    std::vector<uint8_t> ss = {0x04,
        (uint8_t)(data & 0xFF), (uint8_t)((data >> 8) & 0xFF),
        (uint8_t)((data >> 16) & 0xFF), (uint8_t)((data >> 24) & 0xFF)};
    tx.vin.push_back(CTxIn(COutPoint(), ss));
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), 20, 0x01);
    spk.push_back(0x88); spk.push_back(0xac);
    const uint64_t df = RequiredDevFund(data), dr = RequiredDevReward(data);
    const uint64_t miner = (value >= df + dr) ? (value - df - dr) : 0;
    tx.vout.push_back(CTxOut(miner, minerSpk ? *minerSpk : spk));
    tx.vout.push_back(CTxOut(df, DevFundSpk()));
    tx.vout.push_back(CTxOut(dr, DevRewardSpk()));
    return MakeTransactionRef(tx);
}

// Non-coinbase spend of `prevout` -> single output `outVal`, signed by `signer`
// if provided (else a garbage 0xAA scriptSig).
CTransactionRef Spend(const COutPoint& prevout, uint64_t outVal,
                      const std::vector<uint8_t>& outSpk,
                      const Key* signer) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(prevout, CanonicalLayoutSig(0xAA), CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(outVal, outSpk));
    if (signer) {
        tx.vin[0].scriptSig = SignInputLegacy(tx, 0, *signer);
    }
    return MakeTransactionRef(tx);
}

std::vector<uint8_t> DummyP2PKH(uint8_t fill) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), 20, fill);
    spk.push_back(0x88); spk.push_back(0xac);
    return spk;
}

uint64_t Subsidy(uint32_t h) { return CBlockValidator::CalculateBlockSubsidy(h); }


// ---- verdict helpers ----------------------------------------------------------
// ACCEPT rows are controls on the same coin as the REJECT rows; a REJECT row also
// asserts the error text contains "mature".
void ExpectVerdict(bool ok, bool wantAccept, const std::string& err, const std::string& label) {
    if (wantAccept) {
        BOOST_CHECK_MESSAGE(ok, label << ": must ACCEPT, got: " << err);
    } else {
        BOOST_CHECK_MESSAGE(!ok, label << ": must REJECT (immature coinbase spend), but it was accepted");
        BOOST_CHECK_MESSAGE(err.find("mature") != std::string::npos,
                            label << ": error must contain \"mature\", got: \"" << err << "\"");
    }
}

const COutPoint kCoin(MakeHash(0x95), 0);

void AddCoin(CUTXOSet& utxo, const COutPoint& op, uint32_t c, const std::vector<uint8_t>& spk) {
    BOOST_REQUIRE(utxo.AddUTXO(op, CTxOut(50 * COIN, spk), c, /*coinbase=*/true));
    BOOST_REQUIRE(utxo.Flush());
}

// Connect-seam verdict of a block at height S that spends `op`.
void ConnectRow(CUTXOSet& utxo, const COutPoint& op, uint32_t S, bool wantAccept, const std::string& label) {
    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(S), S),
        Spend(op, 40 * COIN, DummyP2PKH(0x02), nullptr)
    };
    CBlock block = MakeBlock(txs);
    std::string err;
    bool ok = ConnectBlockChecks(block, utxo, static_cast<int>(S), /*fVerifyScripts=*/false, err);
    ExpectVerdict(ok, wantAccept, err, label);
}

// Mempool seam, no script verification: the full input check of a transaction.
void InputsRow(CUTXOSet& utxo, const COutPoint& op, uint32_t S, bool wantAccept, const std::string& label) {
    CTransactionRef tx = Spend(op, 50 * COIN - 1000000, DummyP2PKH(0x02), nullptr);
    CAmount fee = 0; std::string err;
    CTransactionValidator v;
    bool ok = v.CheckTransactionInputs(*tx, utxo, S, fee, err);
    ExpectVerdict(ok, wantAccept, err, label);
}

} // namespace

// ============================================================================
// U-1  connect seam (ConnectBlockChecks)
// ============================================================================
BOOST_FIXTURE_TEST_CASE(u1a_post_h_coin_at_h_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 1000, DummyP2PKH(0xAA));            // c = H
    ConnectRow(utxo, kCoin, 1006, false, "U-1(a) c=1000 S=1006 depth 6");
    ConnectRow(utxo, kCoin, 1059, false, "U-1(a) c=1000 S=1059 depth 59");
    ConnectRow(utxo, kCoin, 1060, false, "U-1(a) c=1000 S=1060 depth 60 (reorg-cap depth, F-08)");
    ConnectRow(utxo, kCoin, 1099, false, "U-1(a) c=1000 S=1099 depth 99");
    ConnectRow(utxo, kCoin, 1000 + kNewMaturity, true, "U-1(a) control c=1000 S=1100 depth 100");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u1b_pre_h_coin_keeps_legacy_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 999, DummyP2PKH(0xAA));             // c = H-1
    ConnectRow(utxo, kCoin, 1005, true,  "U-1(b) c=999 S=1005 depth 6");
    ConnectRow(utxo, kCoin, 1059, true,  "U-1(b) c=999 S=1059 depth 60 (pre-H exposure stated as a row)");
    ConnectRow(utxo, kCoin, 1004, false, "U-1(b) c=999 S=1004 depth 5");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u1c_coin_at_h_plus_1_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 1001, DummyP2PKH(0xAA));            // c = H+1
    ConnectRow(utxo, kCoin, 1100, false, "U-1(c) c=1001 S=1100 depth 99");
    ConnectRow(utxo, kCoin, 1101, true,  "U-1(c) control c=1001 S=1101 depth 100");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u1d_nothing_relocks_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 950, DummyP2PKH(0xAA));
    ConnectRow(utxo, kCoin, 999,  true, "U-1(d) c=950 S=999 depth 49");
    ConnectRow(utxo, kCoin, 1000, true, "U-1(d) c=950 S=1000 depth 50");
    ConnectRow(utxo, kCoin, 1001, true, "U-1(d) c=950 S=1001 depth 51");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u1e_per_coin_not_per_block, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const COutPoint preH(MakeHash(0x96), 0), postH(MakeHash(0x97), 0);
    AddCoin(utxo, preH, 999, DummyP2PKH(0xAA));
    AddCoin(utxo, postH, 1000, DummyP2PKH(0xAA));
    const uint32_t S = 1010;
    {   // control: the pre-H spend alone (depth 11)
        std::vector<CTransactionRef> txs = { Coinbase(Subsidy(S), S),
            Spend(preH, 40 * COIN, DummyP2PKH(0x02), nullptr) };
        std::string err;
        bool ok = ConnectBlockChecks(MakeBlock(txs), utxo, (int)S, false, err);
        ExpectVerdict(ok, true, err, "U-1(e) control: c=999 spend alone, S=1010");
    }
    {   // the same block plus the post-H spend (depth 10)
        std::vector<CTransactionRef> txs = { Coinbase(Subsidy(S), S),
            Spend(preH, 40 * COIN, DummyP2PKH(0x02), nullptr),
            Spend(postH, 40 * COIN, DummyP2PKH(0x03), nullptr) };
        std::string err;
        bool ok = ConnectBlockChecks(MakeBlock(txs), utxo, (int)S, false, err);
        ExpectVerdict(ok, false, err, "U-1(e) c=999 + c=1000 spends in one block, S=1010");
    }
    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// U-2  mempool seam (CheckTransactionInputs / CheckTransaction)
// ============================================================================
BOOST_FIXTURE_TEST_CASE(u2a_post_h_coin_at_h_inputs, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 1000, DummyP2PKH(0xAA));
    InputsRow(utxo, kCoin, 1006, false, "U-2(a) c=1000 S=1006 depth 6");
    InputsRow(utxo, kCoin, 1059, false, "U-2(a) c=1000 S=1059 depth 59");
    InputsRow(utxo, kCoin, 1060, false, "U-2(a) c=1000 S=1060 depth 60");
    InputsRow(utxo, kCoin, 1099, false, "U-2(a) c=1000 S=1099 depth 99");
    InputsRow(utxo, kCoin, 1100, true,  "U-2(a) control c=1000 S=1100 depth 100");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u2b_pre_h_coin_keeps_legacy_inputs, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 999, DummyP2PKH(0xAA));
    InputsRow(utxo, kCoin, 1005, true,  "U-2(b) c=999 S=1005 depth 6");
    InputsRow(utxo, kCoin, 1059, true,  "U-2(b) c=999 S=1059 depth 60");
    InputsRow(utxo, kCoin, 1004, false, "U-2(b) c=999 S=1004 depth 5");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u2c_coin_at_h_plus_1_inputs, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 1001, DummyP2PKH(0xAA));
    InputsRow(utxo, kCoin, 1100, false, "U-2(c) c=1001 S=1100 depth 99");
    InputsRow(utxo, kCoin, 1101, true,  "U-2(c) control c=1001 S=1101 depth 100");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u2d_nothing_relocks_inputs, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 950, DummyP2PKH(0xAA));
    InputsRow(utxo, kCoin, 999,  true, "U-2(d) c=950 S=999 depth 49");
    InputsRow(utxo, kCoin, 1000, true, "U-2(d) c=950 S=1000 depth 50");
    InputsRow(utxo, kCoin, 1001, true, "U-2(d) c=950 S=1001 depth 51");
    utxo.Close(); CleanupUTXO(path);
}

// (f) the reject class of the maturity refusal is PREMATURE_SPEND, never CONSENSUS.
// A real signed spend through CheckTransaction (script verification on); on the
// base it accepts, so the class is never set. The depth-100 control is accepted.
BOOST_FIXTURE_TEST_CASE(u2f_reject_class_is_premature_spend, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    Key owner = MakeKey();
    AddCoin(utxo, kCoin, 1000, owner.spk);
    CTransactionValidator v;
    {
        CTransactionRef tx = Spend(kCoin, 50 * COIN - 1000000, DummyP2PKH(0x02), &owner);
        CAmount fee = 0; std::string err; TxRejectClass cls = TxRejectClass::POLICY_ONLY;
        bool ok = v.CheckTransaction(*tx, utxo, 1099, fee, err, &cls);
        ExpectVerdict(ok, false, err, "U-2(f) c=1000 S=1099 depth 99, signed spend");
        BOOST_CHECK_MESSAGE(cls == TxRejectClass::PREMATURE_SPEND,
                            "U-2(f) the maturity refusal must be classed PREMATURE_SPEND, never CONSENSUS");
    }
    {
        CTransactionRef tx = Spend(kCoin, 50 * COIN - 1000000, DummyP2PKH(0x02), &owner);
        CAmount fee = 0; std::string err;
        bool ok = v.CheckTransaction(*tx, utxo, 1100, fee, err, nullptr);
        ExpectVerdict(ok, true, err, "U-2(f) control c=1000 S=1100 depth 100, signed spend");
    }
    utxo.Close(); CleanupUTXO(path);
}

// (g) the DilV params themselves (activation_gate_tests.cpp:518-531 idiom).
BOOST_AUTO_TEST_CASE(u2g_dilv_params) {
    auto dilv = Dilithion::ChainParams::DilV();
    dilv.v460ActivationHeight = static_cast<int>(kH);
    ParamsGuard g(dilv);
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->coinbaseMaturity, 6);
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    Key owner = MakeKey();
    AddCoin(utxo, kCoin, 1000, owner.spk);
    CTransactionValidator v;
    {   // depth 99: REJECT
        CTransactionRef tx = Spend(kCoin, 50 * COIN - 1000000, DummyP2PKH(0x02), &owner);
        CAmount fee = 0; std::string err;
        bool ok = v.CheckTransaction(*tx, utxo, 1099, fee, err, nullptr);
        ExpectVerdict(ok, false, err, "U-2(g) DilV c=1000 S=1099 depth 99");
    }
    {   // depth 100: ACCEPT (if red, read it first: DilV tx rules beyond maturity)
        CTransactionRef tx = Spend(kCoin, 50 * COIN - 1000000, DummyP2PKH(0x02), &owner);
        CAmount fee = 0; std::string err;
        bool ok = v.CheckTransaction(*tx, utxo, 1100, fee, err, nullptr);
        ExpectVerdict(ok, true, err, "U-2(g) DilV control c=1000 S=1100 depth 100");
    }
    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// U-3  UTXO helper (CUTXOSet::IsCoinBaseMature)
// ============================================================================
BOOST_FIXTURE_TEST_CASE(u3_is_coinbase_mature, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const COutPoint postH(MakeHash(0xA1), 0), preH(MakeHash(0xA2), 0), future(MakeHash(0xA3), 0);
    AddCoin(utxo, postH, 1000, DummyP2PKH(0xAA));
    AddCoin(utxo, preH, 999, DummyP2PKH(0xAA));
    AddCoin(utxo, future, 2000, DummyP2PKH(0xAA));
    BOOST_CHECK_MESSAGE(!utxo.IsCoinBaseMature(postH, 1050), "U-3 post-H coin c=1000 at 1050 (depth 50) must be immature");
    BOOST_CHECK_MESSAGE(utxo.IsCoinBaseMature(postH, 1100), "U-3 control: post-H coin c=1000 at 1100 (depth 100) must be mature");
    BOOST_CHECK_MESSAGE(utxo.IsCoinBaseMature(preH, 1005), "U-3 pre-H coin c=999 at 1005 (depth 6) must be mature");
    BOOST_CHECK_MESSAGE(!utxo.IsCoinBaseMature(future, 1005), "U-3 sanity: recorded height 2000 above query 1005 is immature");
    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// U-7  DIL / testnet / regtest control: verdicts identical (100) [both]
// ============================================================================
namespace {
void ControlParamsRows(const Dilithion::ChainParams& p, uint32_t c, const std::string& name) {
    ParamsGuard g(p);
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, c, DummyP2PKH(0xAA));
    InputsRow(utxo, kCoin, c + 99,  false, "U-7 " + name + " inputs depth 99");
    InputsRow(utxo, kCoin, c + 100, true,  "U-7 " + name + " inputs depth 100");
    ConnectRow(utxo, kCoin, c + 99,  false, "U-7 " + name + " connect depth 99");
    ConnectRow(utxo, kCoin, c + 100, true,  "U-7 " + name + " connect depth 100");
    utxo.Close(); CleanupUTXO(path);
}
} // namespace

BOOST_AUTO_TEST_CASE(u7_dil_control_mainnet) {
    auto m = Dilithion::ChainParams::Mainnet();      // untouched: H = 145000, maturity 100
    ControlParamsRows(m, 144999, "Mainnet c=144999");
    ControlParamsRows(m, 145000, "Mainnet c=145000");
}
BOOST_AUTO_TEST_CASE(u7_control_testnet) {
    ControlParamsRows(Dilithion::ChainParams::Testnet(), 1, "Testnet c=1");
}
BOOST_AUTO_TEST_CASE(u7_control_regtest) {
    ControlParamsRows(Dilithion::ChainParams::Regtest(), 0, "Regtest c=0 (pre-H)");
    ControlParamsRows(Dilithion::ChainParams::Regtest(), 1, "Regtest c=1 (post-H)");
}

// ============================================================================
// U-6  reorg across H (ApplyBlock / UndoBlock): the verdict before and after the
// undo is taken on a view in which the input is present.
// ============================================================================
namespace {

struct BlockRec {
    CBlock block;
    uint256 hash;
    CTransactionRef cb;
};

BlockRec MakeCbBlock(uint32_t h, const std::vector<CTransactionRef>& extra = {},
                     const std::vector<uint8_t>* minerSpk = nullptr) {
    BlockRec r;
    r.cb = Coinbase(Subsidy(h), h, minerSpk);
    std::vector<CTransactionRef> txs = { r.cb };
    for (const auto& t : extra) txs.push_back(t);
    r.block = MakeBlock(txs);
    r.hash = r.block.GetHash();
    return r;
}

COutPoint CoinOf(const BlockRec& r) { return COutPoint(r.cb->GetHash(), 0); }

} // namespace

BOOST_FIXTURE_TEST_CASE(u6i_reorg_pre_h_coin, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    BlockRec b999 = MakeCbBlock(999), b1000 = MakeCbBlock(1000);
    BOOST_REQUIRE(utxo.ApplyBlock(b999.block, 999, b999.hash));
    BOOST_REQUIRE(utxo.ApplyBlock(b1000.block, 1000, b1000.hash));
    const COutPoint pre = CoinOf(b999), post = CoinOf(b1000);

    // before the spend block is applied
    ConnectRow(utxo, pre,  1006, true,  "U-6(i) before: c=999 spend at 1006 (depth 7)");
    ConnectRow(utxo, post, 1006, false, "U-6(i) before: c=1000 spend at 1006 (depth 6)");

    BlockRec b1006 = MakeCbBlock(1006, { Spend(pre, 40 * COIN, DummyP2PKH(0x02), nullptr) });
    BOOST_REQUIRE(utxo.ApplyBlock(b1006.block, 1006, b1006.hash));
    BOOST_REQUIRE(utxo.UndoBlock(b1006.block, b1006.hash));

    CUTXOEntry e;
    BOOST_REQUIRE(utxo.GetUTXO(pre, e));
    BOOST_CHECK_EQUAL(e.nHeight, 999u);
    BOOST_CHECK(e.fCoinBase);

    // after the undo: identical verdicts
    ConnectRow(utxo, pre,  1006, true,  "U-6(i) after undo: c=999 spend at 1006 (depth 7)");
    ConnectRow(utxo, post, 1006, false, "U-6(i) after undo: c=1000 spend at 1006 (depth 6)");

    // undoing block 1000 removes the post-H coin entirely
    BOOST_REQUIRE(utxo.UndoBlock(b1000.block, b1000.hash));
    BOOST_CHECK_MESSAGE(!utxo.HaveUTXO(post), "U-6(i) the c=1000 coin must be gone after UndoBlock(1000)");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u6ii_reorg_spent_post_h_coin, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    BlockRec b1000 = MakeCbBlock(1000);
    BOOST_REQUIRE(utxo.ApplyBlock(b1000.block, 1000, b1000.hash));
    const COutPoint post = CoinOf(b1000);

    ConnectRow(utxo, post, 1100, true,  "U-6(ii) before: c=1000 spend at 1100 (depth 100)");
    ConnectRow(utxo, post, 1050, false, "U-6(ii) before: c=1000 spend at 1050 (depth 50)");

    BlockRec b1100 = MakeCbBlock(1100, { Spend(post, 40 * COIN, DummyP2PKH(0x02), nullptr) });
    BOOST_REQUIRE(utxo.ApplyBlock(b1100.block, 1100, b1100.hash));
    BOOST_REQUIRE(utxo.UndoBlock(b1100.block, b1100.hash));

    CUTXOEntry e;
    BOOST_REQUIRE(utxo.GetUTXO(post, e));
    BOOST_CHECK_EQUAL(e.nHeight, 1000u);
    BOOST_CHECK(e.fCoinBase);

    ConnectRow(utxo, post, 1100, true,  "U-6(ii) after undo: c=1000 spend at 1100 (depth 100)");
    ConnectRow(utxo, post, 1050, false, "U-6(ii) after undo: c=1000 spend at 1050 (depth 50)");
    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// U-4  wallet balance walks and coin selection
// ============================================================================
namespace {

struct WalletRig {
    std::string path;
    CWallet wallet;
    CUTXOSet utxo;
    CAmount value{50000000};
    explicit WalletRig(uint32_t coinHeight) {
        path = OpenTempUTXO(utxo);
        wallet.GenerateNewKey();
        CDilithiumAddress addr = wallet.GetNewAddress();
        std::vector<uint8_t> spk = WalletCrypto::CreateScriptPubKey(wallet.GetPubKeyHash());
        uint256 txid = MakeHash(0xB1);
        BOOST_REQUIRE(wallet.AddTxOut(txid, 0, value, addr, coinHeight, /*fCoinbase=*/true));
        BOOST_REQUIRE(utxo.AddUTXO(COutPoint(txid, 0), CTxOut(value, spk), coinHeight, /*coinbase=*/true));
        BOOST_REQUIRE(utxo.Flush());
    }
    ~WalletRig() { utxo.Close(); CleanupUTXO(path); }
};

void WalletRows(uint32_t coinHeight, uint32_t tip, bool wantAvailable, const std::string& label) {
    WalletRig rig(coinHeight);
    const CAmount avail = rig.wallet.GetAvailableBalance(rig.utxo, tip);
    const CAmount imm = rig.wallet.GetImmatureBalance(rig.utxo, tip);
    const auto listed = rig.wallet.ListUnspentOutputs(rig.utxo, tip);
    std::vector<CWalletTx> sel; CAmount total = 0; std::string serr;
    const bool selected = rig.wallet.SelectCoins(10000000, sel, total, rig.utxo, tip, serr);

    BOOST_CHECK_MESSAGE((avail == rig.value) == wantAvailable,
        label << ": available balance " << avail << (wantAvailable ? " must hold the coin" : " must not hold the coin"));
    BOOST_CHECK_MESSAGE((imm == rig.value) == !wantAvailable,
        label << ": immature balance " << imm << (wantAvailable ? " must be 0" : " must hold the coin"));
    BOOST_CHECK_MESSAGE(listed.empty() != wantAvailable,
        label << ": ListUnspentOutputs returned " << listed.size() << " entries");
    BOOST_CHECK_MESSAGE(selected == wantAvailable,
        label << ": SelectCoins " << (selected ? "selected" : "refused") << " (" << serr << ")");
}

} // namespace

BOOST_FIXTURE_TEST_CASE(u4_wallet_pre_h_coin, ChainParamsFixture) {
    WalletRows(999, 1005, true, "U-4 pre-H coin c=999 at tip 1005");
}
BOOST_FIXTURE_TEST_CASE(u4_wallet_post_h_coin_immature, ChainParamsFixture) {
    WalletRows(1000, 1050, false, "U-4 post-H coin c=1000 at tip 1050");
}
BOOST_FIXTURE_TEST_CASE(u4_wallet_post_h_coin_mature, ChainParamsFixture) {
    WalletRows(1000, 1100, true, "U-4 control: post-H coin c=1000 at tip 1100");
}

// ============================================================================
// U-5  REST balance (streaming path: more than kScanRetainMax matches;
//      retained path: a few). A coin created at 999 viewed at tip 1050 is
//      confirmed; a coin created at 1000 is immature.
// ============================================================================
namespace {

uint256 HashForHeight(int height) {
    uint256 h;
    std::memset(h.data, 0, 32);
    uint32_t hu = static_cast<uint32_t>(height);
    std::memcpy(h.data, &hu, 4);
    h.data[31] = 0xDD;
    return h;
}

// Active chain of n+1 index entries (no block bodies); tip = height n.
struct TipChain {
    std::vector<CBlockIndex*> idx;
    TipChain() { g_chainstate.Cleanup(); }
    ~TipChain() { g_chainstate.Cleanup(); }
    void Push() {
        const int h = static_cast<int>(idx.size());
        const uint256 hash = HashForHeight(h);
        auto p = std::make_unique<CBlockIndex>();
        p->nHeight = h;
        p->phashBlock = hash;
        p->pprev = idx.empty() ? nullptr : idx.back();
        p->nStatus = CBlockIndex::BLOCK_VALID_HEADER | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = p.get();
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hash, std::move(p)));
        if (!idx.empty()) idx.back()->pnext = raw;
        idx.push_back(raw);
        g_chainstate.SetTip(raw);
    }
    void PushTo(int tipHeight) { while (static_cast<int>(idx.size()) <= tipHeight) Push(); }
};

CDilithiumAddress AddressFor(uint32_t n) {
    std::vector<uint8_t> data(21, 0);
    data[0] = 0x1E;
    for (int k = 0; k < 20; ++k) data[1 + k] = static_cast<uint8_t>((n >> ((k % 4) * 8)) + k * 3);
    data[17] = static_cast<uint8_t>(n & 0xFF);
    data[18] = static_cast<uint8_t>((n >> 8) & 0xFF);
    data[19] = static_cast<uint8_t>((n >> 16) & 0xFF);
    data[20] = static_cast<uint8_t>((n >> 24) & 0xFF);
    return CDilithiumAddress::FromData(data);
}

std::vector<uint8_t> P2PKHOf(const CDilithiumAddress& a) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    const auto& d = a.GetData();
    spk.insert(spk.end(), d.begin() + 1, d.begin() + 21);
    spk.push_back(0x88);
    spk.push_back(0xac);
    return spk;
}

bool Contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

void RestBalanceRow(uint32_t c, uint32_t tip, int nExtra, bool wantImmature, const std::string& label) {
    const CAmount kCb = 5000000;
    const CDilithiumAddress a = AddressFor(5);
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    BOOST_REQUIRE(utxo.AddUTXO(COutPoint(MakeHash(0xC1), 0), CTxOut(kCb, P2PKHOf(a)), c, /*coinbase=*/true));
    for (int i = 0; i < nExtra; ++i) {
        uint256 h = MakeHash(0xC2);
        h.data[1] = static_cast<uint8_t>(i & 0xFF);
        h.data[2] = static_cast<uint8_t>((i >> 8) & 0xFF);
        BOOST_REQUIRE(utxo.AddUTXO(COutPoint(h, 0), CTxOut(10, P2PKHOf(a)), 5, false));
    }
    BOOST_REQUIRE(utxo.Flush());
    {
        // The balance view height is the UTXO set's own view, which moves at
        // ApplyBlock: apply one coinbase-only block (paying elsewhere) at the tip.
        CTransaction cbt;
        cbt.nVersion = 1;
        cbt.nLockTime = 0;
        uint256 nullPrev;
        cbt.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, std::vector<uint8_t>{0xCB, 0x5A}, CTxIn::SEQUENCE_FINAL));
        cbt.vout.push_back(CTxOut(5000000000ULL, std::vector<uint8_t>{0x76, 0xa9, 0x14, 0x5A, 0xCB}));
        BOOST_REQUIRE(utxo.ApplyBlock(MakeBlock({MakeTransactionRef(cbt)}), tip, MakeHash(0xC3)));
    }
    {
        TipChain chain; chain.PushTo(static_cast<int>(tip));
        CRestAPI rest;
        rest.RegisterUTXOSet(&utxo);
        rest.RegisterChainState(&g_chainstate);
        const std::string r = rest.HandleRequest("GET", "/api/v1/balance/" + a.ToString(), "", "127.0.0.1");
        const long long conf = 10LL * nExtra + (wantImmature ? 0 : kCb);
        const long long imm = wantImmature ? kCb : 0;
        BOOST_CHECK_MESSAGE(Contains(r, "\"confirmed\":" + std::to_string(conf)),
            label << ": confirmed must be " << conf << ", response: " << r);
        BOOST_CHECK_MESSAGE(Contains(r, "\"immature\":" + std::to_string(imm)),
            label << ": immature must be " << imm << ", response: " << r);
    }
    utxo.Close(); CleanupUTXO(path);
}

} // namespace

BOOST_FIXTURE_TEST_CASE(u5_rest_balance_retained_path, ChainParamsFixture) {
    RestBalanceRow(999, 1050, 3, /*wantImmature=*/false, "U-5 retained path: coin c=999 at tip 1050");
    RestBalanceRow(1000, 1050, 3, /*wantImmature=*/true,  "U-5 retained path: coin c=1000 at tip 1050");
}
BOOST_FIXTURE_TEST_CASE(u5_rest_balance_streaming_path, ChainParamsFixture) {
    const int many = static_cast<int>(CRestAPI::kScanRetainMax) + 100;
    RestBalanceRow(999, 1050, many, /*wantImmature=*/false, "U-5 streaming path: coin c=999 at tip 1050");
    RestBalanceRow(1000, 1050, many, /*wantImmature=*/true,  "U-5 streaming path: coin c=1000 at tip 1050");
}

// ============================================================================
// U-12  REST submission judged at the tip (HandleBroadcast): post-H coin
//       c = 1000; tip 1099 (= c + 99) refuses, tip 1100 accepts.
// ============================================================================
namespace {
std::string ToHex(const std::vector<uint8_t>& v) {
    static const char* d = "0123456789abcdef";
    std::string s; s.reserve(v.size() * 2);
    for (uint8_t b : v) { s.push_back(d[b >> 4]); s.push_back(d[b & 15]); }
    return s;
}

std::string Submit(uint32_t tip, const std::string& label, bool wantAccept) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    Key owner = MakeKey();
    AddCoin(utxo, kCoin, 1000, owner.spk);
    CTransactionRef tx = Spend(kCoin, 50 * COIN - 1000000, DummyP2PKH(0x02), &owner);
    std::string r;
    {
        TipChain chain; chain.PushTo(static_cast<int>(tip));
        CTxMemPool mempool;
        CRestAPI rest;
        rest.RegisterUTXOSet(&utxo);
        rest.RegisterChainState(&g_chainstate);
        rest.RegisterMempool(&mempool);
        r = rest.HandleRequest("POST", "/api/v1/broadcast",
                               "{\"rawtx\":\"" + ToHex(tx->Serialize()) + "\"}", "127.0.0.1");
    }
    if (wantAccept) {
        BOOST_CHECK_MESSAGE(Contains(r, "\"accepted\":true"), label << ": must be accepted, response: " << r);
    } else {
        BOOST_CHECK_MESSAGE(!Contains(r, "\"accepted\":true"), label << ": must be refused, but it was accepted");
        BOOST_CHECK_MESSAGE(Contains(r, "mature"), label << ": error must contain \"mature\", response: " << r);
    }
    utxo.Close(); CleanupUTXO(path);
    return r;
}
} // namespace

BOOST_FIXTURE_TEST_CASE(u12_rest_submission_at_tip, ChainParamsFixture) {
    Submit(1099, "U-12 tip 1099 (= c+99)", false);
    Submit(1100, "U-12 control tip 1100 (= c+100)", true);
}

// ============================================================================
// U-12b  A transaction placed in the pool through a LOCAL submission path (the sendrawtransaction RPC, the REST
//        broadcast, the x402 settle) is announced to peers at once, exactly like a wallet send: one announcement
//        per accepted transaction, none for a refusal, none for a repeat of a transaction already in the pool.
//        Counted at AnnounceTransactionToPeers through net_test_hooks::g_announce_observer (no peers needed).
// ============================================================================
namespace {
std::vector<uint256> g_announced_txids;
std::vector<int64_t> g_announced_excludes;
void CountAnnounce(const uint256& txid, int64_t exclude_peer) {
    g_announced_txids.push_back(txid);
    g_announced_excludes.push_back(exclude_peer);
}
// The local-announce window is process-wide, so each counter starts its own window on a test clock.
int64_t g_fake_now = 1000000;
int64_t FakeNow() { return g_fake_now; }
struct AnnounceCounter {
    AnnounceCounter() {
        g_announced_txids.clear();
        g_announced_excludes.clear();
        g_fake_now += 10;
        net_test_hooks::g_local_announce_clock.store(&FakeNow);
        net_test_hooks::g_announce_observer.store(&CountAnnounce);
    }
    ~AnnounceCounter() {
        net_test_hooks::g_announce_observer.store(nullptr);
        net_test_hooks::g_local_announce_clock.store(nullptr);
    }
};
uint256 NthTxid(uint32_t n) {
    uint256 h;
    std::memset(h.data, 0, 32);
    std::memcpy(h.data, &n, sizeof(n));
    h.data[31] = 0x7a;
    return h;
}

// One signed spend of a post-H coin, a pool, a UTXO set and a chain whose tip is `tip`; the three submission paths
// run against it.
struct LocalSubmitRig {
    CUTXOSet utxo;
    std::string path;
    Key owner;
    CTransactionRef tx;
    TipChain chain;
    CTxMemPool mempool;
    explicit LocalSubmitRig(uint32_t tip) {
        path = OpenTempUTXO(utxo);
        owner = MakeKey();
        AddCoin(utxo, kCoin, 1000, owner.spk);
        tx = Spend(kCoin, 50 * COIN - 1000000, DummyP2PKH(0x02), &owner);
        chain.PushTo(static_cast<int>(tip));
    }
    ~LocalSubmitRig() { utxo.Close(); CleanupUTXO(path); }
    std::string Hex() const { return ToHex(tx->Serialize()); }

    bool ViaRest() {
        CRestAPI rest;
        rest.RegisterUTXOSet(&utxo);
        rest.RegisterChainState(&g_chainstate);
        rest.RegisterMempool(&mempool);
        const std::string r = rest.HandleRequest("POST", "/api/v1/broadcast", "{\"rawtx\":\"" + Hex() + "\"}", "127.0.0.1");
        return Contains(r, "\"accepted\":true");
    }
    bool ViaRpc() {
        BOOST_REQUIRE(RPCAuth::InitializeAuth("rpc", "rpc"));
        CRPCServer server(18999);
        BOOST_REQUIRE(server.InitializePermissions((std::filesystem::temp_directory_path() / "cmat_announce_perms.json").string(),
                                                   "rpc", "rpc"));
        server.RegisterUTXOSet(&utxo);
        server.RegisterChainState(&g_chainstate);
        server.RegisterMempool(&mempool);
        RPCRequest req;
        req.method = "sendrawtransaction";
        req.params = "{\"hex\":\"" + Hex() + "\"}";
        req.id = "1";
        const std::vector<RPCResponse> out =
            server.ExecuteBatchRPCForTest({req}, "127.0.0.1", "rpc", static_cast<uint32_t>(RPCPermission::ROLE_ADMIN));
        BOOST_REQUIRE_EQUAL(out.size(), 1u);
        return out[0].error.empty() && Contains(out[0].result, tx->GetHash().GetHex());
    }
    x402::SettlementResult SettleX402() {
        x402::CVerifiedMempoolAcceptance vma;
        vma.RegisterUTXOSet(&utxo);
        vma.RegisterChainState(&g_chainstate);
        vma.RegisterMempool(&mempool);
        std::vector<uint8_t> data(21, 0x02);
        data[0] = 0x1E;
        const std::string recipient = CDilithiumAddress::FromData(data).ToString();
        x402::SettlementResult result;
        BOOST_REQUIRE(vma.SettlePayment(Hex(), recipient, 50 * COIN - 1000000, result));
        return result;
    }
    bool ViaX402() { return SettleX402().success; }
};

enum class SubmitPath { REST, RPC, X402 };
bool SubmitVia(LocalSubmitRig& rig, SubmitPath p) {
    switch (p) {
    case SubmitPath::REST: return rig.ViaRest();
    case SubmitPath::RPC:  return rig.ViaRpc();
    default:               return rig.ViaX402();
    }
}

// Accepted -> exactly one announcement, of this txid, excluding no peer. A refusal (immature spend, tip 1099) and a
// repeat of a transaction already in the pool add none.
void ExpectAnnouncedOnceOnAccept(SubmitPath p, const std::string& label) {
    {
        AnnounceCounter counter;
        LocalSubmitRig rig(1100);
        BOOST_CHECK_MESSAGE(SubmitVia(rig, p), label << ": the transaction must be accepted");
        BOOST_REQUIRE_MESSAGE(g_announced_txids.size() == 1u,
                              label << ": an accepted transaction must be announced exactly once, announcements: "
                                    << g_announced_txids.size());
        BOOST_CHECK(g_announced_txids[0] == rig.tx->GetHash());
        BOOST_CHECK_EQUAL(g_announced_excludes[0], -1);
        // A repeat: already in the pool, nothing new to announce.
        SubmitVia(rig, p);
        BOOST_CHECK_MESSAGE(g_announced_txids.size() == 1u,
                            label << ": a repeat of a pooled transaction must not announce again, announcements: "
                                  << g_announced_txids.size());
    }
    {
        AnnounceCounter counter;
        LocalSubmitRig rig(1099);
        BOOST_CHECK_MESSAGE(!SubmitVia(rig, p), label << ": an immature spend must be refused");
        BOOST_CHECK_MESSAGE(g_announced_txids.empty(),
                            label << ": a refused transaction must not be announced, announcements: "
                                  << g_announced_txids.size());
    }
}
} // namespace

BOOST_FIXTURE_TEST_CASE(u12b_rest_broadcast_is_announced, ChainParamsFixture) {
    ExpectAnnouncedOnceOnAccept(SubmitPath::REST, "REST /api/v1/broadcast");
}
BOOST_FIXTURE_TEST_CASE(u12b_rpc_sendrawtransaction_is_announced, ChainParamsFixture) {
    ExpectAnnouncedOnceOnAccept(SubmitPath::RPC, "RPC sendrawtransaction");
}
BOOST_FIXTURE_TEST_CASE(u12b_x402_settle_is_announced, ChainParamsFixture) {
    ExpectAnnouncedOnceOnAccept(SubmitPath::X402, "x402 SettlePayment");
}

// A payment client that retries /x402/settle for a transaction that is already in the pool is told it succeeded (the
// "already in the pool" answer), and nothing is announced a second time.
BOOST_FIXTURE_TEST_CASE(u12b_x402_retried_settle_of_a_pooled_payment_is_success_in_pool, ChainParamsFixture) {
    AnnounceCounter counter;
    LocalSubmitRig rig(1100);
    const x402::SettlementResult first = rig.SettleX402();
    BOOST_REQUIRE_MESSAGE(first.success, "the first settle must succeed: " << first.error);
    BOOST_REQUIRE_EQUAL(g_announced_txids.size(), 1u);
    const x402::SettlementResult retry = rig.SettleX402();
    BOOST_CHECK_MESSAGE(retry.success, "a retried settle of a pooled payment must succeed, error: " << retry.error);
    BOOST_CHECK_MESSAGE(retry.error.find("Double-spend") == std::string::npos,
                        "a retried settle must not be answered as a double-spend: " << retry.error);
    BOOST_CHECK_EQUAL(retry.txHash, first.txHash);
    BOOST_CHECK_MESSAGE(g_announced_txids.size() == 1u,
                        "a retried settle must not announce again, announcements: " << g_announced_txids.size());
    // Control: a DIFFERENT transaction spending the same coin is still refused as a double-spend.
    x402::CVerifiedMempoolAcceptance vma;
    vma.RegisterUTXOSet(&rig.utxo);
    vma.RegisterChainState(&g_chainstate);
    vma.RegisterMempool(&rig.mempool);
    std::vector<uint8_t> rdata(21, 0x03);
    rdata[0] = 0x1E;
    CTransactionRef rival = Spend(kCoin, 50 * COIN - 1000000, DummyP2PKH(0x03), &rig.owner);
    BOOST_REQUIRE(rival->GetHash() != rig.tx->GetHash());
    x402::SettlementResult rr;
    BOOST_REQUIRE(vma.SettlePayment(ToHex(rival->Serialize()), CDilithiumAddress::FromData(rdata).ToString(),
                                    50 * COIN - 1000000, rr));
    BOOST_CHECK_MESSAGE(!rr.success && rr.error.find("Double-spend") != std::string::npos,
                        "a conflicting spend must still be refused as a double-spend, got: " << rr.error);
}

// The allowance: at most kMaxLocalAnnouncesPerSecond (50) announcements per one-second window, process-wide.
BOOST_FIXTURE_TEST_CASE(u12b_local_announce_allows_50_per_second_then_none, ChainParamsFixture) {
    AnnounceCounter counter;
    BOOST_REQUIRE_EQUAL(kMaxLocalAnnouncesPerSecond, 50);
    for (uint32_t i = 0; i < 50; ++i) {
        BOOST_CHECK_MESSAGE(AnnounceLocalTransaction(NthTxid(i)), "submission " << i << " is within the allowance");
    }
    BOOST_CHECK_EQUAL(g_announced_txids.size(), 50u);
    // The 51st and every later one in the same second: nothing is announced.
    for (uint32_t i = 50; i < 120; ++i) {
        BOOST_CHECK_MESSAGE(!AnnounceLocalTransaction(NthTxid(i)), "submission " << i << " is over the allowance");
    }
    BOOST_CHECK_MESSAGE(g_announced_txids.size() == 50u,
                        "over the allowance nothing is announced, announcements: " << g_announced_txids.size());
}

BOOST_FIXTURE_TEST_CASE(u12b_local_announce_resumes_when_the_window_moves, ChainParamsFixture) {
    AnnounceCounter counter;
    for (uint32_t i = 0; i < 60; ++i) AnnounceLocalTransaction(NthTxid(i));
    BOOST_REQUIRE_EQUAL(g_announced_txids.size(), 50u);
    // Same second: still refused.
    BOOST_CHECK(!AnnounceLocalTransaction(NthTxid(900)));
    // The next second: a fresh allowance of 50, no more.
    g_fake_now += 1;
    for (uint32_t i = 0; i < 50; ++i) {
        BOOST_CHECK_MESSAGE(AnnounceLocalTransaction(NthTxid(1000 + i)), "new window, submission " << i);
    }
    BOOST_CHECK(!AnnounceLocalTransaction(NthTxid(1100)));
    BOOST_CHECK_EQUAL(g_announced_txids.size(), 100u);
    // A long gap restores the full allowance too.
    g_fake_now += 60;
    BOOST_CHECK(AnnounceLocalTransaction(NthTxid(2000)));
    BOOST_CHECK_EQUAL(g_announced_txids.size(), 101u);
}

// Each of the three submission sites goes through the limiter: with the window already full, an accepted submission
// is pooled but announces nothing; after the window moves, the same kind of submission announces once.
void ExpectSiteUsesTheAllowance(SubmitPath p, const std::string& label) {
    AnnounceCounter counter;
    for (uint32_t i = 0; i < 50; ++i) AnnounceLocalTransaction(NthTxid(i));
    BOOST_REQUIRE_EQUAL(g_announced_txids.size(), 50u);
    {
        LocalSubmitRig rig(1100);
        BOOST_CHECK_MESSAGE(SubmitVia(rig, p), label << ": the transaction must be accepted into the pool");
        BOOST_CHECK_MESSAGE(g_announced_txids.size() == 50u,
                            label << ": with the window full the submission must not be announced, announcements: "
                                  << g_announced_txids.size());
    }
    g_fake_now += 1;
    {
        LocalSubmitRig rig(1100);
        BOOST_CHECK_MESSAGE(SubmitVia(rig, p), label << ": the transaction must be accepted");
        BOOST_CHECK_MESSAGE(g_announced_txids.size() == 51u,
                            label << ": in a new window the submission is announced once, announcements: "
                                  << g_announced_txids.size());
    }
}
BOOST_FIXTURE_TEST_CASE(u12b_rest_broadcast_uses_the_announce_allowance, ChainParamsFixture) {
    ExpectSiteUsesTheAllowance(SubmitPath::REST, "REST /api/v1/broadcast");
}
BOOST_FIXTURE_TEST_CASE(u12b_rpc_sendrawtransaction_uses_the_announce_allowance, ChainParamsFixture) {
    ExpectSiteUsesTheAllowance(SubmitPath::RPC, "RPC sendrawtransaction");
}
BOOST_FIXTURE_TEST_CASE(u12b_x402_settle_uses_the_announce_allowance, ChainParamsFixture) {
    ExpectSiteUsesTheAllowance(SubmitPath::X402, "x402 SettlePayment");
}

// ============================================================================
// Rebroadcast batch selection (SelectRebroadcastBatch). A pure function over a vector, so it is tested here beside
// the announce limiter whose over-allowance leftovers the periodic rebroadcast has to reach: no pool, no peers.
// ============================================================================
namespace {
CTransactionRef DistinctTx(uint32_t n) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = n;
    tx.vin.push_back(CTxIn(COutPoint(NthTxid(n), 0), std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(1000 + n, DummyP2PKH(0x11)));
    return MakeTransactionRef(tx);
}
std::vector<CTransactionRef> DistinctTxs(uint32_t first, uint32_t count) {
    std::vector<CTransactionRef> v;
    for (uint32_t i = 0; i < count; ++i) v.push_back(DistinctTx(first + i));
    return v;
}
// The candidates' txids in ascending order: the reference the batches are checked against.
std::vector<uint256> SortedIds(const std::vector<CTransactionRef>& v) {
    std::vector<uint256> ids;
    for (const auto& t : v) ids.push_back(t->GetHash());
    std::sort(ids.begin(), ids.end());
    return ids;
}
std::vector<uint256> Ids(const std::vector<CTransactionRef>& v) {
    std::vector<uint256> ids;
    for (const auto& t : v) ids.push_back(t->GetHash());
    return ids;
}
std::vector<uint256> Slice(const std::vector<uint256>& s, size_t from, size_t count) {
    std::vector<uint256> r;
    for (size_t i = 0; i < count; ++i) r.push_back(s[(from + i) % s.size()]);
    return r;
}
}

BOOST_AUTO_TEST_CASE(rebroadcast_batch_20_candidates_max_8_cycles_through_all_then_wraps) {
    const auto cands = DistinctTxs(100, 20);
    const auto s = SortedIds(cands);
    BOOST_REQUIRE_EQUAL(s.size(), 20u);
    uint256 cursor;
    const auto b1 = SelectRebroadcastBatch(cands, cursor, 8);
    BOOST_CHECK(Ids(b1) == Slice(s, 0, 8));
    BOOST_CHECK(cursor == s[7]);
    const auto b2 = SelectRebroadcastBatch(cands, cursor, 8);
    BOOST_CHECK(Ids(b2) == Slice(s, 8, 8));
    BOOST_CHECK(cursor == s[15]);
    const auto b3 = SelectRebroadcastBatch(cands, cursor, 8);   // 4 above the cursor, then wrap to the first 4
    BOOST_CHECK(Ids(b3) == Slice(s, 16, 8));
    BOOST_CHECK_EQUAL(b3.size(), 8u);
    BOOST_CHECK(cursor == s[3]);
    // Together the three calls cover all 20; only the first four appear twice, and only after the wrap.
    std::map<uint256, int> seen;
    for (const auto* b : {&b1, &b2, &b3}) for (const auto& t : *b) ++seen[t->GetHash()];
    BOOST_CHECK_EQUAL(seen.size(), 20u);
    for (size_t i = 0; i < 20; ++i) BOOST_CHECK_EQUAL(seen[s[i]], i < 4 ? 2 : 1);
    const auto b4 = SelectRebroadcastBatch(cands, cursor, 8);   // carries on from just after s[3]
    BOOST_CHECK(Ids(b4) == Slice(s, 4, 8));
    BOOST_CHECK(cursor == s[11]);
}

BOOST_AUTO_TEST_CASE(rebroadcast_batch_fewer_candidates_than_max_returns_each_once) {
    const auto cands = DistinctTxs(200, 3);
    const auto s = SortedIds(cands);
    uint256 cursor;
    for (int call = 0; call < 4; ++call) {
        const auto b = SelectRebroadcastBatch(cands, cursor, 8);
        BOOST_CHECK_MESSAGE(b.size() == 3u, "call " << call << " returned " << b.size());
        BOOST_CHECK_MESSAGE(Ids(b) == s, "call " << call << " must return the three once each, in order");
        BOOST_CHECK(cursor == s[2]);
    }
    // A single candidate.
    const auto one = DistinctTxs(300, 1);
    uint256 c1;
    for (int call = 0; call < 3; ++call) {
        const auto b = SelectRebroadcastBatch(one, c1, 8);
        BOOST_CHECK_EQUAL(b.size(), 1u);
        BOOST_CHECK(c1 == one[0]->GetHash());
    }
    // max_count 0 returns nothing and leaves the cursor alone.
    uint256 c0 = s[1];
    BOOST_CHECK(SelectRebroadcastBatch(cands, c0, 0).empty());
    BOOST_CHECK(c0 == s[1]);
}

BOOST_AUTO_TEST_CASE(rebroadcast_batch_empty_returns_empty_and_keeps_the_cursor) {
    const std::vector<CTransactionRef> none;
    uint256 null_cursor;
    BOOST_CHECK(SelectRebroadcastBatch(none, null_cursor, 8).empty());
    BOOST_CHECK(null_cursor.IsNull());
    uint256 cursor = NthTxid(5);
    const uint256 before = cursor;
    BOOST_CHECK(SelectRebroadcastBatch(none, cursor, 8).empty());
    BOOST_CHECK(cursor == before);
}

BOOST_AUTO_TEST_CASE(rebroadcast_batch_does_not_depend_on_input_order) {
    const auto sorted_in = DistinctTxs(400, 20);
    std::vector<CTransactionRef> shuffled = sorted_in;
    std::mt19937 rng(12345);
    std::shuffle(shuffled.begin(), shuffled.end(), rng);
    std::vector<CTransactionRef> reversed(sorted_in.rbegin(), sorted_in.rend());
    const auto s = SortedIds(sorted_in);
    uint256 ca, cb, cc;
    for (int call = 0; call < 6; ++call) {
        const auto a = SelectRebroadcastBatch(sorted_in, ca, 8);
        const auto b = SelectRebroadcastBatch(shuffled, cb, 8);
        const auto c = SelectRebroadcastBatch(reversed, cc, 8);
        BOOST_CHECK_MESSAGE(Ids(a) == Ids(b), "call " << call << ": shuffled input gave a different batch");
        BOOST_CHECK_MESSAGE(Ids(a) == Ids(c), "call " << call << ": reversed input gave a different batch");
        BOOST_CHECK_MESSAGE(Ids(a) == Slice(s, (size_t)call * 8 % 20, 8), "call " << call << ": not the txid-ordered window");
        BOOST_CHECK(ca == cb && ca == cc);
    }
}

// Between calls the transaction the cursor points at leaves the set, and new ones arrive below and above the cursor.
// A transaction that has been present for N = ceil(size/max)+1 consecutive calls must have been sent.
BOOST_AUTO_TEST_CASE(rebroadcast_batch_churn_leaves_no_long_waiting_candidate_unsent) {
    const size_t kMax = 8, kSize = 20;
    const size_t N = (kSize + kMax - 1) / kMax + 1;
    std::vector<CTransactionRef> pool = DistinctTxs(1000, 400);
    std::map<uint256, CTransactionRef> present;
    std::set<uint256> used;
    std::mt19937 rng(777);
    auto add_one = [&](bool above, const uint256& cur) {
        // a random unused pool member on the requested side of the cursor (any unused one if none there)
        std::vector<const CTransactionRef*> side, other;
        for (const auto& t : pool) {
            if (used.count(t->GetHash())) continue;
            const bool on_side = above ? (cur < t->GetHash()) : (t->GetHash() < cur);
            (on_side ? side : other).push_back(&t);
        }
        const auto& from = side.empty() ? other : side;
        BOOST_REQUIRE(!from.empty());
        const CTransactionRef& t = *from[rng() % from.size()];
        used.insert(t->GetHash());
        present[t->GetHash()] = t;
    };
    uint256 cursor;
    for (size_t i = 0; i < kSize; ++i) add_one(true, cursor);
    std::map<uint256, size_t> waited;      // consecutive calls present without having been sent
    for (const auto& kv : present) waited[kv.first] = 0;
    for (int round = 0; round < 60; ++round) {
        std::vector<CTransactionRef> cands;
        for (const auto& kv : present) cands.push_back(kv.second);
        std::shuffle(cands.begin(), cands.end(), rng);
        const auto batch = SelectRebroadcastBatch(cands, cursor, kMax);
        std::set<uint256> sent;
        for (const auto& t : batch) sent.insert(t->GetHash());
        for (auto& w : waited) {
            if (sent.count(w.first)) w.second = SIZE_MAX; else if (w.second != SIZE_MAX) ++w.second;
            BOOST_CHECK_MESSAGE(w.second == SIZE_MAX || w.second < N,
                                "round " << round << ": a candidate waited " << w.second << " calls unsent (limit " << N << ")");
        }
        // churn: drop the transaction the cursor points at and the smallest, add one below and one above the cursor
        present.erase(cursor);
        waited.erase(cursor);
        if (!present.empty()) { waited.erase(present.begin()->first); present.erase(present.begin()); }
        add_one(false, cursor);
        add_one(true, cursor);
        for (const auto& kv : present) if (!waited.count(kv.first)) waited[kv.first] = 0;
        BOOST_REQUIRE_EQUAL(present.size(), kSize);
    }
}

// ============================================================================
// U-13  template exclusion of stale residents: the mempool is fed through
//       AddTx (no input or maturity check, the seam reload and disconnect use)
//       and the template builder re-validates every candidate at template height.
// ============================================================================
namespace {

struct TemplateOut {
    bool built{false};
    std::set<uint256> ids;
    size_t ntx{0};
    std::string err;
};

TemplateOut BuildAt(CTxMemPool& mempool, CUTXOSet& utxo, uint32_t H) {
    TemplateOut o;
    CMiningController miner(1);
    CMIKCoinbaseData mik;
    auto t = miner.CreateBlockTemplate(mempool, utxo, MakeHash(0x77), H,
                                       Dilithion::g_chainParams->genesisNBits, DummyP2PKH(0x44), mik, o.err);
    if (!t.has_value()) return o;
    o.built = true;
    CBlockValidator v; std::vector<CTransactionRef> txs; std::string derr;
    BOOST_REQUIRE(v.DeserializeBlockTransactions(t->block, txs, derr));
    o.ntx = txs.size();
    for (const auto& x : txs) o.ids.insert(x->GetHash());
    return o;
}

void ExpectTemplate(const TemplateOut& o, const CTransactionRef& s1, const CTransactionRef& v,
                    bool wantS1, const std::string& label) {
    BOOST_REQUIRE_MESSAGE(o.built, label << ": template not built: " << o.err);
    BOOST_CHECK_MESSAGE(o.ids.count(v->GetHash()) == 1, label << ": the valid resident V must be included");
    BOOST_CHECK_MESSAGE((o.ids.count(s1->GetHash()) == 1) == wantS1,
        label << ": the premature spend S1 must " << (wantS1 ? "be included" : "be excluded"));
    BOOST_CHECK_MESSAGE(o.ntx > 1, label << ": the template must not be coinbase-only");
}

} // namespace

BOOST_FIXTURE_TEST_CASE(u13a_template_excludes_premature_resident, ChainParamsFixture) {
    g_chainstate.Cleanup();   // no tip: the self-check skips its stale-tip comparison
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    Key owner = MakeKey();
    const COutPoint postCoin(MakeHash(0xD1), 0), vCoin(MakeHash(0xD2), 0);
    AddCoin(utxo, postCoin, 1000, owner.spk);                       // post-H reward
    BOOST_REQUIRE(utxo.AddUTXO(vCoin, CTxOut(50 * COIN, owner.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());
    CTransactionRef s1 = Spend(postCoin, 50 * COIN - 1000000, DummyP2PKH(0x02), &owner);
    CTransactionRef v  = Spend(vCoin,    50 * COIN - 1000000, DummyP2PKH(0x03), &owner);
    CTxMemPool mempool;
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    std::string e;
    BOOST_REQUIRE_MESSAGE(mempool.AddTx(s1, 1000000, now, 1050, &e, /*bypass_fee_check=*/true), e);
    BOOST_REQUIRE_MESSAGE(mempool.AddTx(v, 1000000, now, 1050, &e, /*bypass_fee_check=*/true), e);
    BOOST_REQUIRE(mempool.Exists(s1->GetHash()));
    BOOST_REQUIRE(mempool.Exists(v->GetHash()));
    ExpectTemplate(BuildAt(mempool, utxo, 1051), s1, v, false, "U-13(a) template at 1051");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_FIXTURE_TEST_CASE(u13b_template_after_real_rollback, ChainParamsFixture) {
    g_chainstate.Cleanup();
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    Key owner = MakeKey();
    const COutPoint vCoin(MakeHash(0xD2), 0);
    BOOST_REQUIRE(utxo.AddUTXO(vCoin, CTxOut(50 * COIN, owner.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // blocks 1000..1100; block 1000's miner output pays `owner`; block 1100 mines S1
    std::vector<BlockRec> blk(1101);
    blk[1000] = MakeCbBlock(1000, {}, &owner.spk);
    const COutPoint postCoin = CoinOf(blk[1000]);
    const CAmount cbValue = blk[1000].cb->vout[0].nValue;
    CTransactionRef s1 = Spend(postCoin, cbValue - 1000000, DummyP2PKH(0x02), &owner);
    CTransactionRef v  = Spend(vCoin, 50 * COIN - 1000000, DummyP2PKH(0x03), &owner);
    for (uint32_t h = 1001; h <= 1099; ++h) blk[h] = MakeCbBlock(h);
    blk[1100] = MakeCbBlock(1100, { s1 });
    for (uint32_t h = 1000; h <= 1100; ++h)
        BOOST_REQUIRE_MESSAGE(utxo.ApplyBlock(blk[h].block, h, blk[h].hash), "apply " << h);

    CTxMemPool mempool;
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    std::string e;
    BOOST_REQUIRE_MESSAGE(mempool.AddTx(v, 1000000, now, 1100, &e, true), e);
    // disconnect 1100 down to tip 1050; S1 returns to the pool at the disconnect of 1100
    for (uint32_t h = 1100; h >= 1051; --h) {
        BOOST_REQUIRE_MESSAGE(utxo.UndoBlock(blk[h].block, blk[h].hash), "undo " << h);
        if (h == 1100)
            BOOST_REQUIRE_MESSAGE(mempool.AddTx(s1, 1000000, now, 1099, &e, true), e);
    }
    BOOST_REQUIRE(mempool.Exists(s1->GetHash()));
    BOOST_REQUIRE(mempool.Exists(v->GetHash()));
    BOOST_REQUIRE_MESSAGE(utxo.HaveUTXO(postCoin), "the post-H coin is present in the view");
    ExpectTemplate(BuildAt(mempool, utxo, 1051), s1, v, false, "U-13(b) rollback to tip 1050, template at 1051");

    uint32_t tip = 1050;
    auto reapplyTo = [&](uint32_t target) {
        while (tip < target) { ++tip; BOOST_REQUIRE(utxo.ApplyBlock(blk[tip].block, tip, blk[tip].hash)); }
    };
    reapplyTo(1074);
    ExpectTemplate(BuildAt(mempool, utxo, 1075), s1, v, false, "U-13(b) re-applied to tip 1074, template at 1075");
    reapplyTo(1098);
    ExpectTemplate(BuildAt(mempool, utxo, 1099), s1, v, false, "U-13(b) re-applied to tip 1098, template at 1099");
    reapplyTo(1099);
    ExpectTemplate(BuildAt(mempool, utxo, 1100), s1, v, true, "U-13(b) control: tip 1099, template at 1100 (depth 100)");
    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// Commit (2): rows that name symbols absent from the base.
// ============================================================================

// U-8  params and F-08
BOOST_AUTO_TEST_CASE(u8_params_and_f08) {
    using Dilithion::ChainParams;
    // (a) shipped values
    BOOST_CHECK_EQUAL(ChainParams::DilV().coinbaseMaturity, 6);
    BOOST_CHECK_EQUAL(ChainParams::DilV().coinbaseMaturityV460, 100);
    for (const ChainParams& p : {ChainParams::Mainnet(), ChainParams::Testnet(), ChainParams::Regtest()}) {
        BOOST_CHECK_EQUAL(p.coinbaseMaturity, 100);
        BOOST_CHECK_EQUAL(p.coinbaseMaturityV460, 100);
    }
    // (b) all four factories validate as shipped
    for (const ChainParams& p : {ChainParams::Mainnet(), ChainParams::Testnet(),
                                 ChainParams::DilV(), ChainParams::Regtest()}) {
        std::string err;
        BOOST_CHECK_MESSAGE(p.ValidateActivationHeights(err), "as shipped: " << err);
    }
    // (c) F-08 clause only
    {
        ChainParams p = ChainParams::DilV();
        p.coinbaseMaturityV460 = static_cast<int>(Consensus::MAX_REORG_DEPTH) - 1;
        std::string err;
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("F-08") != std::string::npos &&
                            err.find("MAX_REORG_DEPTH") != std::string::npos, err);
    }
    // (d) never-loosens clause only
    {
        ChainParams p = ChainParams::Regtest();
        p.coinbaseMaturity = 150; p.coinbaseMaturityV460 = 100;
        std::string err;
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("never loosens") != std::string::npos, err);
    }
    // (e) positive-value clause only
    {
        ChainParams p = ChainParams::Regtest();
        p.coinbaseMaturity = 0; p.coinbaseMaturityV460 = 100;
        std::string err;
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("positive") != std::string::npos &&
                            err.find("coinbaseMaturity=0") != std::string::npos, err);
    }
    // (f) the compile-time assert still holds
    static_assert(Consensus::MAX_REORG_DEPTH <= Consensus::COINBASE_MATURITY, "F-08");
    // (g) boundary pass, F-08 clause
    {
        ChainParams p = ChainParams::DilV();
        p.coinbaseMaturityV460 = static_cast<int>(Consensus::MAX_REORG_DEPTH);
        std::string err;
        BOOST_CHECK_MESSAGE(p.ValidateActivationHeights(err), err);
    }
    // (h) boundary pass, positive-value clause
    {
        ChainParams p = ChainParams::Regtest();
        p.coinbaseMaturity = 1; p.coinbaseMaturityV460 = 100;
        std::string err;
        BOOST_CHECK_MESSAGE(p.ValidateActivationHeights(err), err);
    }
}

// U-10  null params and extreme heights
BOOST_AUTO_TEST_CASE(u10a_helper_null_params) {
    for (uint32_t h : {0u, 999u, 1000u, 0xFFFFFFFFu}) {
        BOOST_CHECK_EQUAL(CoinbaseMaturityForCoin(nullptr, h), Consensus::COINBASE_MATURITY);
    }
}

BOOST_AUTO_TEST_CASE(u10b_mempool_seam_null_params) {
    dilithion_test::ScopedChainParams noParams(nullptr);
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    AddCoin(utxo, kCoin, 1000, DummyP2PKH(0xAA));
    InputsRow(utxo, kCoin, 1099, false, "U-10(b) null params depth 99");
    InputsRow(utxo, kCoin, 1100, true,  "U-10(b) null params depth 100");
    utxo.Close(); CleanupUTXO(path);
}

BOOST_AUTO_TEST_CASE(u10c_helper_extreme_heights) {
    Dilithion::ChainParams p = Dilithion::ChainParams::DilV();
    p.v460ActivationHeight = 1000;
    for (uint32_t h : {1000u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu}) {
        BOOST_CHECK_EQUAL(CoinbaseMaturityForCoin(&p, h), 100u);
    }
    BOOST_CHECK_EQUAL(CoinbaseMaturityForCoin(&p, 999), 6u);
}

// U-11  history tool R2a per-input judgement (the function the replay loop calls)
BOOST_AUTO_TEST_CASE(u11_history_tool_r2a) {
    Dilithion::ChainParams p = Dilithion::ChainParams::DilV();
    p.v460ActivationHeight = 1000;
    BOOST_CHECK( R2aCoinbaseMaturityViolation(&p, 1050, 1000));   // post-H, depth 50
    BOOST_CHECK( R2aCoinbaseMaturityViolation(&p, 1099, 1000));   // depth 99
    BOOST_CHECK(!R2aCoinbaseMaturityViolation(&p, 1100, 1000));   // depth 100
    BOOST_CHECK(!R2aCoinbaseMaturityViolation(&p, 1049, 999));    // pre-H coin, depth 50
}

// U-14  M10 counter
namespace {
struct CoutCapture {
    std::ostringstream buf;
    std::streambuf* old;
    CoutCapture() : old(std::cout.rdbuf(buf.rdbuf())) {}
    ~CoutCapture() { std::cout.rdbuf(old); }
    std::string str() const { return buf.str(); }
};
CBlock M10Block(uint32_t S, const std::vector<COutPoint>& spends, uint32_t nTime) {
    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(S), S) };
    uint8_t fill = 0x02;
    for (const auto& op : spends) txs.push_back(Spend(op, 40 * COIN, DummyP2PKH(fill++), nullptr));
    CBlock b = MakeBlock(txs);
    b.nTime = nTime;
    return b;
}
} // namespace

BOOST_FIXTURE_TEST_CASE(u14_m10_counter, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t S = 1010;
    const COutPoint d11(MakeHash(0xA1), 0), d99(MakeHash(0xA2), 0), d100(MakeHash(0xA3), 0),
                    post(MakeHash(0xA4), 0);
    AddCoin(utxo, d11, S - 11, DummyP2PKH(0xAA));     // 999, pre-H, depth 11
    AddCoin(utxo, d99, S - 99, DummyP2PKH(0xAA));     // 911, depth 99
    AddCoin(utxo, d100, S - 100, DummyP2PKH(0xAA));   // 910, depth 100
    AddCoin(utxo, post, 1000, DummyP2PKH(0xAA));      // post-H, depth 10
    const uint32_t T0 = (static_cast<uint32_t>(time(nullptr)) / 86400) * 86400 + 3600;
    std::string err;

    // (a) connect path: depths 11, 99 counted, depth 100 not
    ConnectM10ResetForTest();
    {
        CoutCapture cap;
        CBlock b = M10Block(S, {d11, d99, d100}, T0);
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(b, utxo, (int)S, false, err), err);
        BOOST_CHECK_EQUAL(ConnectM10PendingCount(), 2u);
        BOOST_CHECK(cap.str().find("[M10]") == std::string::npos);
    }
    // (b) template path (pFailedTxIdx non-null): no movement
    ConnectM10ResetForTest();
    {
        int idx = -1;
        CBlock b = M10Block(S, {d11, d99, d100}, T0);
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(b, utxo, (int)S, false, err, nullptr, &idx), err);
        BOOST_CHECK_EQUAL(ConnectM10PendingCount(), 0u);
    }
    // (c) a failing second spend: block rejected, counter does not move
    ConnectM10ResetForTest();
    {
        CBlock b = M10Block(S, {d11, post}, T0);
        BOOST_CHECK(!ConnectBlockChecks(b, utxo, (int)S, false, err));
        BOOST_CHECK_EQUAL(ConnectM10PendingCount(), 0u);
    }
    // (d) a block stamped one day later flushes the previous day's count once
    ConnectM10ResetForTest();
    {
        CoutCapture cap;
        CBlock b1 = M10Block(S, {d11, d99, d100}, T0);
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(b1, utxo, (int)S, false, err), err);
        CBlock b2 = M10Block(S, {d11}, T0 + 86400);
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(b2, utxo, (int)S, false, err), err);
        const std::string out = cap.str();
        const std::string line = "[M10] day=" + std::to_string(T0 / 86400) + " early_legacy_spends=2";
        BOOST_CHECK_MESSAGE(out.find(line) != std::string::npos, "log: " << out);
        BOOST_CHECK_EQUAL(out.find("[M10]"), out.rfind("[M10]"));   // exactly one line
        BOOST_CHECK_EQUAL(ConnectM10PendingCount(), 1u);
    }
    ConnectM10ResetForTest();
    utxo.Close(); CleanupUTXO(path);
}

BOOST_AUTO_TEST_SUITE_END()
