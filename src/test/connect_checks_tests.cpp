// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * Connect-path block validator KATs (C-R3 remediation).
 *
 * Directly exercises ConnectBlockChecks() — the unified read-only gate that
 * CChainState::ConnectTip runs immediately before CUTXOSet::ApplyBlock. These
 * are Tier-A "seam" KATs: they hit the validator as a pure function of
 * (block, utxoSet, height, fVerifyScripts), which is the cleanest way to prove
 * each check is enforced and load-bearing without constructing a full
 * PoW/MIK/VDF/attestation block to reach ConnectTip.
 *
 * Every rejection KAT is paired with a positive control (a well-formed block
 * that is ACCEPTED) so a rejection is attributable to the specific check under
 * test, not to an incidental structural failure (anti-vacuity).
 *
 * The garbage-signature helper CreateTestTransaction attaches a constant 0xAA
 * blob that is not a valid ML-DSA signature; the valid-signature helpers
 * (MakeKey / SignInputLegacy) produce a real Dilithium3 signature over the exact
 * 44-byte preimage the interpreter verifies, so the accepted controls are real.
 */

#include <boost/test/unit_test.hpp>

#include <node/utxo_set.h>
#include <primitives/transaction.h>
#include <primitives/block.h>
#include <consensus/validation.h>
#include <consensus/connect_checks.h>
#include <test/connect_checks_test_util.h>  // five-argument ConnectBlockChecks (verdict only)
#include <test/reserved_range_fixtures.h>
#include <consensus/tx_validation.h>   // TxValidation::MAX_MONEY (MoneyRange edge KATs)
#include <consensus/params.h>          // Consensus::DEV_FUND_PUBKEY_HASH / MINING_TAX_PERCENT / COINBASE_SCRIPTSIG_MAX_SIZE
#include <consensus/chain.h>           // CChainState (null-UTXO fail-closed KAT)
#include <consensus/pow.h>             // CheckProofOfWork / IsValidPoWTarget / MAX_DIFFICULTY_BITS
#include <consensus/vdf_validation.h>  // CheckMIKExpiration (fail-closed KATs)
#include <dfmp/mik.h>                  // round-2c F3: MIK scriptSig wire layout
#include <dfmp/identity_db.h>          // round-2c F3: DFMP::g_identityDb
#include <node/block_index.h>          // CBlockIndex (null-UTXO fail-closed KAT)
#include <consensus/sighash_preimage.h>
#include <core/chainparams.h>
#include <crypto/sha3.h>
#include <rpc/server.h>               // CRPCServer (gettxout)
#include <node/blockchain_storage.h>   // CBlockchainDB (RPC set-up)
#include <test/v452_connect_checks_oracle.h>
#include <test/dilv_params_fixture.h>
#include <sstream>
#include <iostream>
#include <amount.h>
#include <uint256.h>

extern "C" {
    #include <api.h>   // pqcrystals_dilithium3_ref_{keypair,signature} + size constants
}

#include <vector>
#include <memory>
#include <string>
#include <cstring>
#include <filesystem>
#include <leveldb/db.h>
#include <leveldb/options.h>

BOOST_AUTO_TEST_SUITE(connect_checks_tests)

// ============================================================================
// Fixture: install a deterministic ChainParams so subsidy / coinbaseMaturity /
// chainID are stable, and restore the previous pointer on teardown.
// ============================================================================
namespace {

struct ChainParamsFixture {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    ChainParamsFixture() {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        // v4.6.0 activation discipline (D-DIL-2026-09-24-7): the connect-time
        // tightenings this suite pins (tx version, BIP-68, full coinbase check,
        // nLockTime) are consensus from the chain's
        // v460ActivationHeight. This suite tests the RULES, at heights far
        // below DIL's 114,000, so it runs them "as active" from genesis. The
        // below-activation behaviour (v4.5.2's verdicts) and the boundary are
        // pinned in activation_gate_tests.
        owned->v460ActivationHeight = 0;
        Dilithion::g_chainParams = owned;
    }
    ~ChainParamsFixture() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// The same parameters with the activation height above every block height the
// moved rows use: the rule that refuses an input in the undo key range by shape
// is not in force there, so the lookup change decides (rule contract section 18
// item 9). Used by the rows that observe the lookup change through the connect
// seam; every other assertion in those cases is unchanged.
struct ChainParamsBelowReservedHeight {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    ChainParamsBelowReservedHeight() {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        owned->v460ActivationHeight = 1000000;
        Dilithion::g_chainParams = owned;
    }
    ~ChainParamsBelowReservedHeight() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// ---- UTXO test-set lifecycle -------------------------------------------------
std::string OpenTempUTXO(CUTXOSet& utxo) {
    static unsigned long long counter = 0;
    std::string p = std::filesystem::temp_directory_path().string() +
                    "/cc_test_" + std::to_string((unsigned long long)time(nullptr)) +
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
CTransactionRef Coinbase(uint64_t value, uint32_t data) {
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
    tx.vout.push_back(CTxOut(miner, spk));
    tx.vout.push_back(CTxOut(df, DevFundSpk()));
    tx.vout.push_back(CTxOut(dr, DevRewardSpk()));
    return MakeTransactionRef(tx);
}

// A coinbase with an EXPLICIT output list and scriptSig (no tax layout applied):
// the raw builder the round-2 structural KATs use to construct malformed
// coinbases (missing tax output, oversize scriptSig, wrong form, ...).
CTransactionRef CoinbaseRaw(const std::vector<CTxOut>& outs,
                            const std::vector<uint8_t>& scriptSig) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(COutPoint(), scriptSig));
    for (const auto& o : outs) tx.vout.push_back(o);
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

// Non-coinbase spend of `prevout` with MULTIPLE outputs, signed by `signer`
// (input 0). Mirrors Spend() but lets a parent create several outputs so the
// per-output overlay can be exercised by distinct children.
CTransactionRef SpendTo(const COutPoint& prevout,
                        const std::vector<CTxOut>& outs,
                        const Key* signer) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(prevout, CanonicalLayoutSig(0xAA), CTxIn::SEQUENCE_FINAL));
    for (const auto& o : outs) tx.vout.push_back(o);
    if (signer) {
        tx.vin[0].scriptSig = SignInputLegacy(tx, 0, *signer);
    }
    return MakeTransactionRef(tx);
}

// Non-coinbase spend of `prevout` carrying an EXPLICIT raw scriptSig (no signing),
// so a test can inject a malleated-LAYOUT scriptSig the canonical gate must reject.
CTransactionRef SpendRaw(const COutPoint& prevout, uint64_t outVal,
                         const std::vector<uint8_t>& outSpk,
                         const std::vector<uint8_t>& rawScriptSig) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(prevout, rawScriptSig, CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(outVal, outSpk));
    return MakeTransactionRef(tx);
}

std::vector<uint8_t> DummyP2PKH(uint8_t fill) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), 20, fill);
    spk.push_back(0x88); spk.push_back(0xac);
    return spk;
}

uint64_t Subsidy(uint32_t h) { return CBlockValidator::CalculateBlockSubsidy(h); }

// A block whose non-coinbase tx is fully valid EXCEPT for the scriptSig LAYOUT it
// carries: coinbase(subsidy) + a value-valid (in 100 -> out 90, fee 10), mature,
// existent, single-spend of the confirmed P2PKH coin `prev`, with scriptSig `ss`.
// Merkle is recomputed over the actual (possibly malleated) tx. With
// fVerifyScripts=false the ONLY connect-path check that can reject is the
// canonical-scriptSig gate (CHECK 6), so acceptance/rejection is attributable to
// the scriptSig layout alone.
CBlock MallBlock(const COutPoint& prev, const std::vector<uint8_t>& ss, uint32_t H) {
    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        SpendRaw(prev, 90 * COIN, DummyP2PKH(0x02), ss)
    };
    return MakeBlock(txs);
}

} // namespace

// ============================================================================
// CHECK 2 — spend signatures
// ============================================================================

// A1: value-valid garbage-signature spend is REJECTED when fVerifyScripts=true
// (the exact case utxo_tests/utxo_reorg_handling asserts ApplyBlock ACCEPTS).
BOOST_FIXTURE_TEST_CASE(cc_A1_garbage_signature_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    COutPoint prev(MakeHash(0x80), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, DummyP2PKH(0xAA)), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        Spend(prev, 90 * COIN, DummyP2PKH(0x02), nullptr)  // garbage sig, value-valid
    };
    CBlock block = MakeBlock(txs);

    std::string err;
    BOOST_CHECK(!ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/true, err));
    BOOST_CHECK_MESSAGE(err.find("signature") != std::string::npos ||
                        err.find("script") != std::string::npos,
                        "expected signature rejection, got: " << err);

    // With signature verification gated off (below script-assumevalid), the same
    // value-valid block is ACCEPTED — proves ONLY the signature gate rejected A1.
    std::string err2;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/false, err2),
                        "value-valid block should pass with scripts off: " << err2);

    utxo.Close(); CleanupUTXO(path);
}

// A4: positive control — a real ML-DSA signature over a committed coin is ACCEPTED.
BOOST_FIXTURE_TEST_CASE(cc_A4_valid_signature_accepted, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    Key k = MakeKey();
    COutPoint prev(MakeHash(0x81), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k.spk), 1, false));  // committed to k
    BOOST_REQUIRE(utxo.Flush());

    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        Spend(prev, 90 * COIN, DummyP2PKH(0x02), &k)   // valid signature by k
    };
    CBlock block = MakeBlock(txs);

    std::string err;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/true, err),
                        "valid-signature block should be accepted: " << err);

    utxo.Close(); CleanupUTXO(path);
}

// Signature must be bound to the COIN's committed key: a valid signature by the
// WRONG key (correct format, wrong pubkey<->hash binding) is REJECTED.
BOOST_FIXTURE_TEST_CASE(cc_signature_wrong_key_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    Key owner = MakeKey();
    Key attacker = MakeKey();
    COutPoint prev(MakeHash(0x82), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, owner.spk), 1, false)); // committed to owner
    BOOST_REQUIRE(utxo.Flush());

    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        Spend(prev, 90 * COIN, DummyP2PKH(0x02), &attacker)  // signed by the wrong key
    };
    CBlock block = MakeBlock(txs);

    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, true, err),
                        "spend signed by non-owner must be rejected");

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// CHECK 3 — value conservation (coinbase + non-coinbase)
// ============================================================================

// A2: over-subsidy coinbase is REJECTED (scripts off, so only the value check can fire).
BOOST_FIXTURE_TEST_CASE(cc_A2_over_subsidy_coinbase_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 5;

    std::vector<CTransactionRef> over = { Coinbase(Subsidy(H) + 1, H) };   // +1 over subsidy, no fees
    CBlock overBlock = MakeBlock(over);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(overBlock, utxo, H, false, err),
                        "over-subsidy coinbase must be rejected");
    BOOST_CHECK(err.find("subsidy") != std::string::npos);

    // Positive control: coinbase == subsidy is ACCEPTED.
    std::vector<CTransactionRef> ok = { Coinbase(Subsidy(H), H) };
    CBlock okBlock = MakeBlock(ok);
    std::string err2;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(okBlock, utxo, H, false, err2),
                        "coinbase == subsidy should be accepted: " << err2);

    utxo.Close(); CleanupUTXO(path);
}

// A3: non-coinbase mint (Sigma(out) > Sigma(in)) is REJECTED (scripts off).
BOOST_FIXTURE_TEST_CASE(cc_A3_noncoinbase_mint_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    COutPoint prev(MakeHash(0x83), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(50 * COIN, DummyP2PKH(0xAA)), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // out (60) > in (50): value creation.
    std::vector<CTransactionRef> mint = {
        Coinbase(Subsidy(H), H),
        Spend(prev, 60 * COIN, DummyP2PKH(0x02), nullptr)
    };
    CBlock mintBlock = MakeBlock(mint);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(mintBlock, utxo, H, false, err),
                        "non-coinbase mint must be rejected");
    BOOST_CHECK(err.find("less than outputs") != std::string::npos ||
                err.find("mint") != std::string::npos);

    // Positive control: out (40) < in (50) is ACCEPTED (fee = 10).
    std::vector<CTransactionRef> ok = {
        Coinbase(Subsidy(H) + 10 * COIN, H),   // may also claim the fee
        Spend(prev, 40 * COIN, DummyP2PKH(0x02), nullptr)
    };
    CBlock okBlock = MakeBlock(ok);
    std::string err2;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(okBlock, utxo, H, false, err2),
                        "value-valid spend should be accepted: " << err2);

    utxo.Close(); CleanupUTXO(path);
}

// Coinbase may legitimately claim the fees of in-block spends.
BOOST_FIXTURE_TEST_CASE(cc_coinbase_claims_fees_accepted, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    COutPoint prev(MakeHash(0x84), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(50 * COIN, DummyP2PKH(0xAA)), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // fee = 50 - 41 = 9; coinbase = subsidy + 9 is exactly the ceiling -> ACCEPT.
    std::vector<CTransactionRef> ok = {
        Coinbase(Subsidy(H) + 9 * COIN, H),
        Spend(prev, 41 * COIN, DummyP2PKH(0x02), nullptr)
    };
    CBlock okBlock = MakeBlock(ok);
    std::string err;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(okBlock, utxo, H, false, err),
                        "coinbase claiming exact fees should be accepted: " << err);

    // One ion over the fee ceiling -> REJECT.
    std::vector<CTransactionRef> over = {
        Coinbase(Subsidy(H) + 9 * COIN + 1, H),
        Spend(prev, 41 * COIN, DummyP2PKH(0x02), nullptr)
    };
    CBlock overBlock = MakeBlock(over);
    std::string err2;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(overBlock, utxo, H, false, err2),
                        "coinbase claiming more than subsidy+fees must be rejected");

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// CHECK 1 — merkle root commitment
// ============================================================================
BOOST_FIXTURE_TEST_CASE(cc_merkle_mismatch_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H), H) };
    CBlock good = MakeBlock(txs);

    // Sanity: correct merkle passes.
    std::string err0;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(good, utxo, H, false, err0),
                        "correct-merkle coinbase-only block should pass: " << err0);

    // Tamper the header commitment -> vtx no longer matches header -> REJECT.
    CBlock bad = good;
    bad.hashMerkleRoot = MakeHash(0xEE);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(bad, utxo, H, false, err),
                        "merkle mismatch must be rejected");
    BOOST_CHECK(err.find("merkle") != std::string::npos);

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// CHECK 4 — in-block double-spend
// ============================================================================
BOOST_FIXTURE_TEST_CASE(cc_in_block_double_spend_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    COutPoint prev(MakeHash(0x85), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, DummyP2PKH(0xAA)), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // Two non-coinbase txs spend the SAME confirmed outpoint within one block.
    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        Spend(prev, 90 * COIN, DummyP2PKH(0x02), nullptr),
        Spend(prev, 80 * COIN, DummyP2PKH(0x03), nullptr)
    };
    CBlock block = MakeBlock(txs);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, false, err),
                        "in-block double-spend must be rejected");
    BOOST_CHECK(err.find("double-spend") != std::string::npos);

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// CHECK 5 — coinbase maturity
// ============================================================================
BOOST_FIXTURE_TEST_CASE(cc_immature_coinbase_spend_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);

    // Confirmed COINBASE output created at height 1.
    COutPoint cb(MakeHash(0x86), 0);
    BOOST_REQUIRE(utxo.AddUTXO(cb, CTxOut(50 * COIN, DummyP2PKH(0xAA)), 1, /*coinbase=*/true));
    BOOST_REQUIRE(utxo.Flush());

    const unsigned int maturity = (unsigned int)Dilithion::g_chainParams->coinbaseMaturity;

    // Spend at height 5 (< maturity) -> REJECT.
    {
        const uint32_t H = 5;
        std::vector<CTransactionRef> txs = {
            Coinbase(Subsidy(H), H),
            Spend(cb, 40 * COIN, DummyP2PKH(0x02), nullptr)
        };
        CBlock block = MakeBlock(txs);
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, false, err),
                            "immature coinbase spend must be rejected");
        BOOST_CHECK(err.find("immature") != std::string::npos);
    }

    // Spend well past maturity -> ACCEPT.
    {
        const uint32_t H = 1 + maturity + 10;
        std::vector<CTransactionRef> txs = {
            Coinbase(Subsidy(H), H),
            Spend(cb, 40 * COIN, DummyP2PKH(0x02), nullptr)
        };
        CBlock block = MakeBlock(txs);
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, H, false, err),
                            "mature coinbase spend should be accepted: " << err);
    }

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// A5 — in-block chaining overlay (the top consensus-split risk)
// ============================================================================
// A child tx that spends a parent EARLIER IN THE SAME BLOCK must resolve against
// the per-block overlay and be ACCEPTED (valid sigs). If the overlay were absent
// the child would falsely reject with "input not found" — a chain split.
BOOST_FIXTURE_TEST_CASE(cc_A5_in_block_chain_accepted, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    Key k1 = MakeKey();  // owns the confirmed coin
    Key k2 = MakeKey();  // owns the in-block parent's output

    COutPoint prev(MakeHash(0x87), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k1.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // Parent txA: spends confirmed coin (signed by k1) -> output committed to k2.
    CTransactionRef txA = Spend(prev, 99 * COIN, k2.spk, &k1);
    COutPoint aOut(txA->GetHash(), 0);
    // Child txB: spends txA:0 (signed by k2) -> output.
    CTransactionRef txB = Spend(aOut, 98 * COIN, DummyP2PKH(0x05), &k2);

    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H) + 2 * COIN, H), txA, txB };
    CBlock block = MakeBlock(txs);

    std::string err;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/true, err),
                        "valid in-block-chained spend must be accepted (overlay): " << err);

    // Flip the child's signature to garbage -> the overlay-resolved input still
    // runs through the signature gate and REJECTS.
    CTransactionRef txBbad = Spend(aOut, 98 * COIN, DummyP2PKH(0x05), nullptr);
    std::vector<CTransactionRef> txs2 = { Coinbase(Subsidy(H) + 2 * COIN, H), txA, txBbad };
    CBlock block2 = MakeBlock(txs2);
    std::string err2;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block2, utxo, H, true, err2),
                        "garbage-sig child of in-block parent must be rejected");

    utxo.Close(); CleanupUTXO(path);
}

// Spending a non-existent outpoint is a HARD reject (input existence).
BOOST_FIXTURE_TEST_CASE(cc_missing_input_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    COutPoint ghost(MakeHash(0x88), 0);  // never added
    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        Spend(ghost, 10 * COIN, DummyP2PKH(0x02), nullptr)
    };
    CBlock block = MakeBlock(txs);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, false, err),
                        "spend of non-existent output must be rejected");
    BOOST_CHECK(err.find("not found") != std::string::npos);

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// HIGH-1 — assume-valid signature-skip gate (ConnectPathMaySkipScriptVerify)
// ============================================================================
// The connect path may skip the ML-DSA signature step ONLY for a historical
// block (at/below a POSITIVE assume-valid height) while the node is in initial
// block download. A block at the tip, a height above the assume-valid height,
// or a chain with scriptAssumeValidHeight<=0 must ALWAYS verify. This unit test
// pins each of the three AND-clauses (dropping any one reddens a specific case).
BOOST_AUTO_TEST_CASE(cc_high1_script_assumevalid_predicate) {
    // Relaunch/reset chain: scriptAssumeValidHeight<=0 => NEVER skip, ANY height,
    // in or out of IBD. (Verifies every block from height 1 — no dormant window.)
    BOOST_CHECK(!ConnectPathMaySkipScriptVerify(1,     0, /*IBD=*/true));
    BOOST_CHECK(!ConnectPathMaySkipScriptVerify(1,     0, /*IBD=*/false));
    BOOST_CHECK(!ConnectPathMaySkipScriptVerify(50000, 0, /*IBD=*/true));
    BOOST_CHECK(!ConnectPathMaySkipScriptVerify(1,    -1, /*IBD=*/true));
    // Pins the `scriptAssumeValidHeight > 0` clause: genesis height 0 with a
    // 0 assume-valid height must NOT skip (drop the clause => 0<=0 && IBD => true).
    BOOST_CHECK(!ConnectPathMaySkipScriptVerify(0,     0, /*IBD=*/true));

    // Configured assume-valid height (mainnet dfmpAssumeValidHeight=44233), block
    // at/below it: skip ONLY during IBD.
    BOOST_CHECK( ConnectPathMaySkipScriptVerify(100,   44233, /*IBD=*/true));
    BOOST_CHECK( ConnectPathMaySkipScriptVerify(44233, 44233, /*IBD=*/true));   // boundary
    // Pins the IBD clause (the HIGH-1 core): the SAME historical height AT THE TIP
    // (not IBD) must verify — closes the self-mined low-height tip-block vector.
    BOOST_CHECK(!ConnectPathMaySkipScriptVerify(100,   44233, /*IBD=*/false));
    BOOST_CHECK(!ConnectPathMaySkipScriptVerify(44233, 44233, /*IBD=*/false));
    // Pins the `nHeight <= assumeValidHeight` clause: above the height => verify.
    BOOST_CHECK(!ConnectPathMaySkipScriptVerify(44234, 44233, /*IBD=*/true));
}

// HIGH-1 end-to-end: derive fVerifyScripts exactly as ConnectTip does and confirm
// a value-valid GARBAGE-signature spend (the theft primitive) is REJECTED at the
// tip and on a relaunch chain, and legitimately skipped only for a historical IBD
// block (proving the skip is real, not vacuous).
BOOST_FIXTURE_TEST_CASE(cc_high1_tip_and_relaunch_verify_signatures, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);

    Key owner = MakeKey();
    COutPoint prev(MakeHash(0x90), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, owner.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    auto garbageSigBlockAt = [&](uint32_t H) {
        std::vector<CTransactionRef> txs = {
            Coinbase(Subsidy(H), H),
            Spend(prev, 90 * COIN, DummyP2PKH(0x02), nullptr)   // garbage 0xAA sig
        };
        return MakeBlock(txs);
    };

    const int relaunchAVH = 0;       // reset chain: assume-valid disabled
    const int mainnetAVH  = 44233;   // shipped mainnet dfmpAssumeValidHeight

    // (a) Relaunch chain, block 1, DURING IBD: assume-valid disabled => VERIFY =>
    //     the garbage-sig spend is REJECTED (confirms a reset chain with
    //     assumeValidHeight=0 verifies signatures from block 1).
    {
        const uint32_t H = 1;
        const bool fVerify = !ConnectPathMaySkipScriptVerify((int)H, relaunchAVH, /*IBD=*/true);
        BOOST_CHECK(fVerify);
        CBlock b = garbageSigBlockAt(H);
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(b, utxo, (int)H, fVerify, err),
            "relaunch(assumeValidHeight=0) block 1 must verify signatures");
    }

    // (b) Mainnet params, low-height block AT THE TIP (not IBD): VERIFY => REJECT.
    //     This is exactly the freshly-mined low-height tip-block theft HIGH-1 closes.
    {
        const uint32_t H = 100;   // far below 44233
        const bool fVerify = !ConnectPathMaySkipScriptVerify((int)H, mainnetAVH, /*IBD=*/false);
        BOOST_CHECK(fVerify);
        CBlock b = garbageSigBlockAt(H);
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(b, utxo, (int)H, fVerify, err),
            "low-height TIP block must verify signatures (assume-valid must not skip at tip)");
    }

    // (c) Control: mainnet params, low-height block DURING IBD below assume-valid =>
    //     skip is legitimate (Bitcoin Core assumevalid). fVerify=false and the
    //     value-valid block is ACCEPTED — proving the skip actually happens (so the
    //     rejects in (a)/(b) are attributable to the signature gate, not vacuous).
    {
        const uint32_t H = 100;
        const bool fVerify = !ConnectPathMaySkipScriptVerify((int)H, mainnetAVH, /*IBD=*/true);
        BOOST_CHECK(!fVerify);
        CBlock b = garbageSigBlockAt(H);
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(b, utxo, (int)H, fVerify, err),
            "historical IBD block below assume-valid may skip signatures: " << err);
    }

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// HIGH-1 round-2 — scriptAssumeValidHeight decoupled from dfmpAssumeValidHeight
// ============================================================================
// The connect-path signature gate now draws from a DEDICATED
// scriptAssumeValidHeight, NOT dfmpAssumeValidHeight. Both tests go
// end-to-end through ConnectPathVerifyScripts — the single decision point
// ConnectTip calls — so a regression that re-couples the two knobs, or that
// defaults scriptAssumeValidHeight to a nonzero DFMP-style value, reddens them.
//
// PROFILE-AWARE (two shipped profiles must both pass):
//   * RELAUNCH profile: scriptAssumeValidHeight == 0 on every network.
//   * DEPLOY-GRANDFATHER profile (DIL 84931 / DilV 218800): a positive
//     scriptAssumeValidHeight that MUST be pinned by a hash-anchored checkpoint
//     at exactly that height. The tests assert THAT INVARIANT (never a literal
//     0), then model the relaunch profile explicitly on the fixture's owned
//     ChainParams copy where the round-2 "default 0" semantics are exercised.
// Regtest/Testnet stay at 0 by construction (asserted separately below).

namespace {
// The invariant that replaces every `scriptAssumeValidHeight == 0` literal:
// a positive script assume-valid boundary is only legal when a checkpoint
// pins that exact height (unpinned boundary == signature-skip theft window).
void RequireScriptAVHInvariant(const Dilithion::ChainParams& p, const char* who) {
    const int avh = p.scriptAssumeValidHeight;
    if (avh > 0) {
        BOOST_REQUIRE_MESSAGE(p.HasCheckpointAtHeight(avh),
            who << ": scriptAssumeValidHeight=" << avh
                << " is > 0 but has NO hash-anchored checkpoint at that exact height");
    }
    std::string err;
    BOOST_REQUIRE_MESSAGE(p.ValidateAssumeValidCheckpoints(err), who << ": " << err);
}
}  // namespace

// Every shipped network satisfies the invariant; the non-production networks
// (Regtest / Testnet) carry NO script assume-valid boundary at all.
BOOST_AUTO_TEST_CASE(cc_profile_script_avh_invariant_all_networks) {
    RequireScriptAVHInvariant(Dilithion::ChainParams::Mainnet(), "Mainnet");
    RequireScriptAVHInvariant(Dilithion::ChainParams::DilV(),    "DilV");
    RequireScriptAVHInvariant(Dilithion::ChainParams::Testnet(), "Testnet");
    RequireScriptAVHInvariant(Dilithion::ChainParams::Regtest(), "Regtest");
    // Explicit: no grandfather window on the lab / test networks.
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::Regtest().scriptAssumeValidHeight, 0);
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::Testnet().scriptAssumeValidHeight, 0);
    // The invariant is discriminating: an unpinned positive boundary is caught.
    Dilithion::ChainParams bad = Dilithion::ChainParams::Mainnet();
    bad.scriptAssumeValidHeight = 77777;   // no checkpoint at 77777
    BOOST_CHECK(!bad.HasCheckpointAtHeight(77777));
    std::string err;
    BOOST_CHECK(!bad.ValidateAssumeValidCheckpoints(err));
}

// (1) INVERSION of round-1 case (c). With the decoupled RELAUNCH default
// scriptAssumeValidHeight==0, a value-valid GARBAGE-signature spend at a low
// height DURING IBD is REJECTED — where the round-1 coupled gate (reading
// dfmpAssumeValidHeight=44000/44233) ACCEPTED the identical block. Under the
// deploy-grandfather profile the same block is (by design, checkpoint-pinned)
// skipped in IBD but STILL rejected at the tip — asserted first.
BOOST_FIXTURE_TEST_CASE(cc_high1_scriptavh_default0_rejects_garbage_sig_in_ibd, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);

    // Profile invariant (never a literal 0): a positive knob must be checkpoint-pinned.
    RequireScriptAVHInvariant(*Dilithion::g_chainParams, "fixture(Mainnet)");
    BOOST_REQUIRE(Dilithion::g_chainParams->dfmpAssumeValidHeight > 0);
    // Deploy-profile guarantee: whatever the knob, a low-height block AT THE TIP
    // (not IBD) always verifies.
    BOOST_CHECK(ConnectPathVerifyScripts(Dilithion::g_chainParams, 100, /*IBD=*/false));

    // Model the RELAUNCH profile on the fixture-owned copy (restored on teardown).
    // Decoupled by construction: the signature knob is 0 while the DFMP knob
    // keeps its live (raise-only) value. If a regression copied the DFMP value
    // into the script knob, the reject below would flip.
    Dilithion::g_chainParams->scriptAssumeValidHeight = 0;

    Key owner = MakeKey();
    COutPoint prev(MakeHash(0x98), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, owner.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    const uint32_t H = 100;   // far below dfmpAssumeValidHeight — the round-1 skip window

    // Derive fVerifyScripts EXACTLY as ConnectTip does (via the shared helper).
    // Default scriptAVH=0 => ConnectPathMaySkipScriptVerify is false => verify.
    const bool fVerify = ConnectPathVerifyScripts(Dilithion::g_chainParams, (int)H, /*IBD=*/true);
    BOOST_CHECK_MESSAGE(fVerify,
        "scriptAssumeValidHeight default 0 must verify signatures even at a low height during IBD");

    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        Spend(prev, 90 * COIN, DummyP2PKH(0x02), nullptr)   // garbage 0xAA sig, value-valid
    };
    CBlock b = MakeBlock(txs);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(b, utxo, (int)H, fVerify, err),
        "garbage-sig spend at height 100 during IBD must be REJECTED under the decoupled default "
        "(round-1's coupled knob accepted it)");
    BOOST_CHECK_MESSAGE(err.find("signature") != std::string::npos ||
                        err.find("script") != std::string::npos,
        "rejection must be attributable to the signature gate, got: " << err);

    utxo.Close(); CleanupUTXO(path);
}

// (2) DECOUPLING proof. Raising dfmpAssumeValidHeight to a large value must NOT
// change fVerifyScripts. If the signature gate still read the DFMP knob, a raise
// to 999999 would (height 100, IBD) skip signatures and ACCEPT the theft spend.
BOOST_FIXTURE_TEST_CASE(cc_high1_dfmp_raise_does_not_disable_signatures, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);

    Key owner = MakeKey();
    COutPoint prev(MakeHash(0x99), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, owner.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    const uint32_t H = 100;

    // Profile invariant (never a literal 0), then model the RELAUNCH profile on
    // the fixture-owned copy so the "default 0" decoupling semantics are what
    // is exercised (under the deploy-grandfather profile the IBD skip at H=100
    // is by-design and would mask the decoupling signal this test pins).
    RequireScriptAVHInvariant(*Dilithion::g_chainParams, "fixture(Mainnet)");
    Dilithion::g_chainParams->scriptAssumeValidHeight = 0;

    // Baseline: with the DFMP knob at its shipped value, signatures verify.
    BOOST_REQUIRE(ConnectPathVerifyScripts(Dilithion::g_chainParams, (int)H, /*IBD=*/true));

    // Raise the DFMP knob far above H; leave scriptAssumeValidHeight at 0 (the
    // fixture owns its ChainParams copy, restored on teardown). The signature gate
    // reads the script knob, so it is UNAFFECTED — still verifies.
    Dilithion::g_chainParams->dfmpAssumeValidHeight = 999999;
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->scriptAssumeValidHeight, 0);
    const bool fVerify = ConnectPathVerifyScripts(Dilithion::g_chainParams, (int)H, /*IBD=*/true);
    BOOST_CHECK_MESSAGE(fVerify,
        "raising dfmpAssumeValidHeight must NOT disable ML-DSA signature verification (decoupling)");

    // End-to-end: the theft spend is still REJECTED after the DFMP-knob raise.
    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        Spend(prev, 90 * COIN, DummyP2PKH(0x02), nullptr)   // garbage sig
    };
    CBlock b = MakeBlock(txs);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(b, utxo, (int)H, fVerify, err),
        "after raising dfmpAssumeValidHeight, a garbage-sig spend must still be REJECTED");
    BOOST_CHECK_MESSAGE(err.find("signature") != std::string::npos ||
                        err.find("script") != std::string::npos,
        "rejection must be attributable to the signature gate, got: " << err);

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// MEDIUM-1 — overlay: multiple children of one same-block parent
// ============================================================================
// Two children spend DISTINCT outputs of a same-block parent (both real sigs):
// both resolve from the per-block overlay -> ACCEPT. Load-bearing: without the
// overlay both children fail "input not found".
BOOST_FIXTURE_TEST_CASE(cc_overlay_multi_child_accepted, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    Key k1 = MakeKey();  // owns the confirmed coin
    Key k2 = MakeKey();  // owns txA output 0
    Key k3 = MakeKey();  // owns txA output 1

    COutPoint prev(MakeHash(0x91), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k1.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // txA: spends prev (k1) -> out0 = 60 (k2), out1 = 39 (k3). fee = 1.
    std::vector<CTxOut> aOuts = { CTxOut(60 * COIN, k2.spk), CTxOut(39 * COIN, k3.spk) };
    CTransactionRef txA = SpendTo(prev, aOuts, &k1);
    COutPoint a0(txA->GetHash(), 0);
    COutPoint a1(txA->GetHash(), 1);

    // txB spends a0 (k2) -> 59 (fee 1); txC spends a1 (k3) -> 38 (fee 1).
    CTransactionRef txB = Spend(a0, 59 * COIN, DummyP2PKH(0x05), &k2);
    CTransactionRef txC = Spend(a1, 38 * COIN, DummyP2PKH(0x06), &k3);

    // total in-block fees = 3.
    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H) + 3 * COIN, H), txA, txB, txC };
    CBlock block = MakeBlock(txs);
    std::string err;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/true, err),
        "two children spending distinct outputs of a same-block parent must be accepted: " << err);

    utxo.Close(); CleanupUTXO(path);
}

// Two children spend the SAME output of a same-block parent (overlay outpoint):
// the second is a double-spend -> REJECT. Load-bearing on the spentInBlock guard
// applied to an OVERLAY-resolved outpoint (both sigs are valid, so only the
// double-spend check can reject).
BOOST_FIXTURE_TEST_CASE(cc_overlay_double_spend_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    Key k1 = MakeKey();
    Key k2 = MakeKey();
    COutPoint prev(MakeHash(0x92), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k1.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // txA: spends prev (k1) -> out0 = 99 (k2).
    std::vector<CTxOut> aOuts = { CTxOut(99 * COIN, k2.spk) };
    CTransactionRef txA = SpendTo(prev, aOuts, &k1);
    COutPoint a0(txA->GetHash(), 0);

    // txB and txC BOTH spend a0, both signed by the real owner k2 (distinct
    // output values => distinct txids, so seenTxids does NOT fire first).
    CTransactionRef txB = Spend(a0, 98 * COIN, DummyP2PKH(0x05), &k2);
    CTransactionRef txC = Spend(a0, 97 * COIN, DummyP2PKH(0x06), &k2);

    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H) + 4 * COIN, H), txA, txB, txC };
    CBlock block = MakeBlock(txs);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/true, err),
        "second spend of a same-block (overlay) output must be rejected");
    BOOST_CHECK(err.find("double-spend") != std::string::npos);

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// MEDIUM-2 — MoneyRange guards (out-of-range input / output)
// ============================================================================
// Attribution: each assertion pins the SPECIFIC guard that must fire first. If
// that guard is neutered the reject falls through to a different-message guard
// (or the block is accepted), reddening the token check.
BOOST_FIXTURE_TEST_CASE(cc_value_out_of_range_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 5;

    // (a) SPENT-OUTPUT (input side) value out of range. The spent coin's value is
    //     MAX_MONEY+1; the per-input MoneyRange guard must fire ("spent output
    //     value out of range") BEFORE the totalIn/fee accumulators.
    {
        COutPoint big(MakeHash(0x93), 0);
        BOOST_REQUIRE(utxo.AddUTXO(big, CTxOut((uint64_t)TxValidation::MAX_MONEY + 1, DummyP2PKH(0xAA)), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        std::vector<CTransactionRef> txs = {
            Coinbase(Subsidy(H), H),
            Spend(big, 10 * COIN, DummyP2PKH(0x02), nullptr)   // small in-range output
        };
        CBlock block = MakeBlock(txs);
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/false, err),
            "spend of an out-of-range coin must be rejected");
        BOOST_CHECK_MESSAGE(err.find("spent output value out of range") != std::string::npos,
            "expected the per-input MoneyRange guard to fire, got: " << err);
    }

    // (b) OUTPUT value out of range. In-range input (100), output = MAX_MONEY+1.
    //     The per-output MoneyRange guard must fire ("output value out of range")
    //     before the totalOut accumulator ("total output ...") or the mint check.
    {
        COutPoint ok(MakeHash(0x94), 0);
        BOOST_REQUIRE(utxo.AddUTXO(ok, CTxOut(100 * COIN, DummyP2PKH(0xAA)), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        std::vector<CTransactionRef> txs = {
            Coinbase(Subsidy(H), H),
            Spend(ok, (uint64_t)TxValidation::MAX_MONEY + 1, DummyP2PKH(0x02), nullptr)
        };
        CBlock block = MakeBlock(txs);
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/false, err),
            "an out-of-range output value must be rejected");
        // "output value out of range" must be present, but NOT the accumulator
        // ("total output ...") nor the mint ("less than outputs") message — those
        // are the fall-through guards a neutered per-output check would hit.
        BOOST_CHECK_MESSAGE(err.find("output value out of range") != std::string::npos &&
                            err.find("total") == std::string::npos &&
                            err.find("less than outputs") == std::string::npos,
            "expected the per-output MoneyRange guard to fire first, got: " << err);
    }

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// MEDIUM-3 — coinbase maturity at the EXACT threshold (off-by-one pinning)
// ============================================================================
// Coinbase created at height 1, maturity M. Spending at height M (confs = M-1)
// is immature -> REJECT; spending at height M+1 (confs = M) is mature -> ACCEPT.
// Together these pin `<` (dropping to `<=` reddens the accept; loosening reddens
// the reject).
BOOST_FIXTURE_TEST_CASE(cc_coinbase_maturity_exact_threshold, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);

    const unsigned int M = (unsigned int)Dilithion::g_chainParams->coinbaseMaturity;
    BOOST_REQUIRE(M >= 1);

    COutPoint cb(MakeHash(0x95), 0);
    BOOST_REQUIRE(utxo.AddUTXO(cb, CTxOut(50 * COIN, DummyP2PKH(0xAA)), 1, /*coinbase=*/true));
    BOOST_REQUIRE(utxo.Flush());

    // confs = M-1 at H = M -> immature -> REJECT.
    {
        const uint32_t H = M;                 // confs = M - 1
        std::vector<CTransactionRef> txs = {
            Coinbase(Subsidy(H), H),
            Spend(cb, 40 * COIN, DummyP2PKH(0x02), nullptr)
        };
        CBlock block = MakeBlock(txs);
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, (int)H, /*fVerifyScripts=*/false, err),
            "coinbase spend at exactly maturity-1 confirmations must be rejected");
        BOOST_CHECK(err.find("immature") != std::string::npos);
    }

    // confs = M at H = M+1 -> mature -> ACCEPT.
    {
        const uint32_t H = M + 1;             // confs = M
        std::vector<CTransactionRef> txs = {
            Coinbase(Subsidy(H), H),
            Spend(cb, 40 * COIN, DummyP2PKH(0x02), nullptr)
        };
        CBlock block = MakeBlock(txs);
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, (int)H, /*fVerifyScripts=*/false, err),
            "coinbase spend at exactly maturity confirmations must be accepted: " << err);
    }

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// LOW — duplicate txid and non-topological (child-before-parent) rejects
// ============================================================================
// Two identical non-coinbase txs (same txid) -> the seenTxids guard fires
// ("duplicate transaction") BEFORE the double-spend guard. Load-bearing: with
// seenTxids removed the second copy would instead reject as a double-spend
// (different message), reddening the token check.
BOOST_FIXTURE_TEST_CASE(cc_duplicate_txid_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    COutPoint prev(MakeHash(0x96), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, DummyP2PKH(0xAA)), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // Two byte-identical spends => identical txid.
    CTransactionRef dup1 = Spend(prev, 90 * COIN, DummyP2PKH(0x02), nullptr);
    CTransactionRef dup2 = Spend(prev, 90 * COIN, DummyP2PKH(0x02), nullptr);
    BOOST_REQUIRE(dup1->GetHash() == dup2->GetHash());

    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H), H), dup1, dup2 };
    CBlock block = MakeBlock(txs);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/false, err),
        "a block containing a duplicate transaction must be rejected");
    BOOST_CHECK_MESSAGE(err.find("duplicate") != std::string::npos,
        "expected the duplicate-txid guard to fire first, got: " << err);
}

// Child-before-parent (non-topological) ordering: the child's input is not yet
// in the overlay or the confirmed set -> "input not found" REJECT. Pins that the
// connect path requires topological order (matches ApplyBlock).
BOOST_FIXTURE_TEST_CASE(cc_child_before_parent_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    Key k1 = MakeKey();
    Key k2 = MakeKey();
    COutPoint prev(MakeHash(0x97), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k1.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    CTransactionRef txA = SpendTo(prev, { CTxOut(99 * COIN, k2.spk) }, &k1);
    COutPoint a0(txA->GetHash(), 0);
    CTransactionRef txB = Spend(a0, 98 * COIN, DummyP2PKH(0x05), &k2);

    // Child (txB) placed BEFORE parent (txA).
    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H) + 2 * COIN, H), txB, txA };
    CBlock block = MakeBlock(txs);
    std::string err;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/true, err),
        "child-before-parent (non-topological) block must be rejected");
    BOOST_CHECK(err.find("not found") != std::string::npos);

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// MALLEABILITY (finding #4) — canonical P2PKH scriptSig ON THE CONNECT PATH
// ============================================================================
// MALLEABILITY_REREVIEW HIGH: the canonical-scriptSig gate lived only on the
// mempool/relay path (CheckTransactionInputs) and a DEAD block validator, so a
// malleated scriptSig MINED INTO A BLOCK was accepted by every node on connect.
// CHECK 6 closes that: ConnectBlockChecks now enforces the SAME single-source
// predicate (IsCanonicalP2PKHScriptSig) that the mempool path uses.
//
// Every rejection below runs with fVerifyScripts=FALSE so ONLY the UNCONDITIONAL
// canonical gate can reject — the ML-DSA step is off, and each spend is otherwise
// value-valid, mature, existent, single-spend, correct-merkle. So a reject is
// attributable to CHECK 6 alone, and neutering CHECK 6 flips every reject to
// ACCEPT (the mutation proof; see the malleability-integration record for the run).

// Positive control: the honest canonical layout is ACCEPTED on the connect path,
// both with signatures OFF (proves the gate passes the canonical LAYOUT) and with
// signatures ON over a real ML-DSA signature (proves the gate does not reject the
// honest producer's byte-string). The coinbase in each block carries a NON-
// canonical scriptSig ({0x04,...}) yet the block is accepted — proving CHECK 6 is
// correctly exempt for the coinbase input.
BOOST_FIXTURE_TEST_CASE(cc_mall_canonical_scriptsig_accepted, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    Key k = MakeKey();
    COutPoint prev(MakeHash(0xC0), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k.spk), 1, false));  // committed to k
    BOOST_REQUIRE(utxo.Flush());

    // Real ML-DSA signature => the exact 5265-byte canonical layout.
    std::vector<CTransactionRef> txs = {
        Coinbase(Subsidy(H), H),
        Spend(prev, 90 * COIN, DummyP2PKH(0x02), &k)
    };
    CBlock block = MakeBlock(txs);

    std::string errOn;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/true, errOn),
        "honest canonical spend must be accepted with signatures ON: " << errOn);
    std::string errOff;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/false, errOff),
        "honest canonical layout must pass CHECK 6 with signatures OFF: " << errOff);

    utxo.Close(); CleanupUTXO(path);
}

// Rejection matrix: each malleated LAYOUT (the txid-malleability vectors B1..B4)
// mined into a block is REJECTED on the connect path. Anti-vacuity: the SAME
// harness first accepts the base canonical layout, so every reject is caused by
// the layout mutation, not incidental structural failure.
BOOST_FIXTURE_TEST_CASE(cc_mall_malleated_scriptsig_rejected_on_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    // Confirmed P2PKH coin. Signatures are OFF for this whole case, so the pubkey<->
    // hash binding is not checked and a Dummy P2PKH scriptPubKey suffices; the coin
    // only needs to BE P2PKH so CHECK 6 keys on it.
    COutPoint prev(MakeHash(0xC0), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, DummyP2PKH(0xC1)), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    const std::vector<uint8_t> canonical = CanonicalLayoutSig(0xAA);  // 5265 bytes, valid layout
    BOOST_REQUIRE_EQUAL(canonical.size(), (size_t)5265);

    // --- Anti-vacuity: the base canonical layout is ACCEPTED (scripts off) --------
    {
        CBlock ok = MallBlock(prev, canonical, H);
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(ok, utxo, H, /*fVerifyScripts=*/false, err),
            "base canonical layout must be accepted so rejects are attributable: " << err);
    }

    auto expectReject = [&](const std::vector<uint8_t>& ss, const char* label) {
        CBlock b = MallBlock(prev, ss, H);
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(b, utxo, H, /*fVerifyScripts=*/false, err),
            label << ": malleated scriptSig must be REJECTED on the connect path");
        BOOST_CHECK_MESSAGE(err.find("malleability") != std::string::npos ||
                            err.find("canonical") != std::string::npos,
            label << ": reject must be attributable to CHECK 6, got: " << err);
    };

    // B3 — prepend junk: size 5266 != 5265 (size branch).
    {
        std::vector<uint8_t> s = canonical;
        s.insert(s.begin(), 0x00);
        expectReject(s, "junk-prepended");
    }
    // B3 — stack residue: an extra pushed element appended (size 5267, size branch).
    {
        std::vector<uint8_t> s = canonical;
        s.push_back(0x01); s.push_back(0xFF);   // trailing residue
        expectReject(s, "stack-residue-appended");
    }
    // B4 — wrong pk_len FIELD: total size stays 5265, but the pk_len field is 1951
    // (not 1952). This is the sub-vector IsLegacyScriptSig misses (pk_len branch).
    {
        std::vector<uint8_t> s = canonical;
        const size_t off = 2 + 3309;            // pk_len field offset
        s[off] = (uint8_t)(1951 & 0xFF); s[off + 1] = (uint8_t)((1951 >> 8) & 0xFF);
        expectReject(s, "wrong-pk_len");
    }
    // wrong sig_len FIELD: size stays 5265, sig_len field is 3308 (sig_len branch).
    {
        std::vector<uint8_t> s = canonical;
        s[0] = (uint8_t)(3308 & 0xFF); s[1] = (uint8_t)((3308 >> 8) & 0xFF);
        expectReject(s, "wrong-sig_len");
    }
    // B1/B2 — push-opcode / non-minimal-push framing: encode sig & pk via a
    // 4-byte-length PUSHDATA4-style prefix instead of the canonical 2-byte length.
    // Size = 5 + 3309 + 5 + 1952 = 5271 != 5265 (size branch); no push opcodes are
    // part of the canonical layout at all.
    {
        std::vector<uint8_t> s;
        auto pushData4 = [&](size_t n) {
            s.push_back(0x4e);                                   // OP_PUSHDATA4
            for (int i = 0; i < 4; ++i) s.push_back((uint8_t)((n >> (i * 8)) & 0xFF));
            s.insert(s.end(), n, 0xAA);
        };
        pushData4(3309);   // sig
        pushData4(1952);   // pk
        BOOST_REQUIRE_EQUAL(s.size(), (size_t)5271);
        expectReject(s, "push-opcode-nonminimal");
    }

    utxo.Close(); CleanupUTXO(path);
}

// The gate is UNCONDITIONAL: a malleated scriptSig is rejected on the connect path
// EVEN when signatures are assume-valid-skipped (fVerifyScripts=false). This is the
// property that makes the closure a real consensus rule rather than a signature-
// path artifact, and that keeps the connect surface identical to the mempool
// surface (which enforces it unconditionally). Contrast: the SAME junk-prepended
// layout with signatures ON is ALSO rejected (via CHECK 6 before the sig step).
BOOST_FIXTURE_TEST_CASE(cc_mall_gate_unconditional_wrt_assumevalid, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 2;

    COutPoint prev(MakeHash(0xC2), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, DummyP2PKH(0xC3)), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    std::vector<uint8_t> malleated = CanonicalLayoutSig(0xAA);
    malleated.insert(malleated.begin(), 0x00);   // junk-prepended -> non-canonical

    CBlock b = MallBlock(prev, malleated, H);

    std::string errOff;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(b, utxo, H, /*fVerifyScripts=*/false, errOff),
        "malleated scriptSig must be rejected even with signatures assume-valid-skipped");
    BOOST_CHECK_MESSAGE(errOff.find("malleability") != std::string::npos ||
                        errOff.find("canonical") != std::string::npos,
        "scripts-off reject must be the canonical gate, got: " << errOff);

    std::string errOn;
    BOOST_CHECK_MESSAGE(!ConnectBlockChecks(b, utxo, H, /*fVerifyScripts=*/true, errOn),
        "malleated scriptSig must also be rejected with signatures ON");

    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// ROUND-2 FOLD — BLOCKER/HIGH KATs
// (branch fold/external-round2-blockers). Each rejection is paired with a
// positive control so it is attributable to the specific rule under test, and
// each rule was mutation-verified: reverting the corresponding fix in the
// validator turns the named assertion RED (see the fold commit message).
// ============================================================================

// ---- helpers local to the round-2 KATs -------------------------------------

// A "fake coinbase": a NORMAL-form transaction (single NON-null input) placed at
// index 0, paying `value` to a miner-style P2PKH. Pre-fold, ConnectBlockChecks
// and ApplyBlock trusted POSITION (txIdx == 0 => coinbase) so this tx's input
// was never resolved and its value never conserved.
CTransactionRef FakeCoinbaseAtIdx0(uint64_t value, uint8_t seed) {
    CTransaction tx;
    tx.nVersion = 1; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(COutPoint(MakeHash(seed), 0), CanonicalLayoutSig(0xAA), CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(value, DummyP2PKH(0x33)));
    return MakeTransactionRef(tx);
}

// A block whose only tx is a coinbase built by CoinbaseRaw with an explicit
// output list — used by the tax / scriptSig-cap KATs.
CBlock TaxBlock(uint32_t H, const std::vector<CTxOut>& outs, uint32_t data = 0x51) {
    std::vector<uint8_t> ss = {0x04, (uint8_t)data, (uint8_t)H, 0, 0};
    return MakeBlock({ CoinbaseRaw(outs, ss) });
}

// ---- #1 BLOCKER: coinbase by FORM, not POSITION -----------------------------

// A normal-form spend at index 0 (the "fake coinbase") is REJECTED by the
// connect-path validator on FORM — even when its value is within the coinbase
// cap (subsidy) so the value cap alone could NOT have caught it — and ApplyBlock
// independently refuses to mutate on it. Positive control: a real coinbase at
// index 0 is accepted. Mutation: revert CHECK 0 (position-only) => the
// value==subsidy variant is ACCEPTED by ConnectBlockChecks => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2_fake_coinbase_at_idx0_rejected_by_form, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 7;

    // (a) 1e6 DIL "mint" at index 0 — the supply-inflation shape.
    {
        CBlock blk = MakeBlock({ FakeCoinbaseAtIdx0(1000000ULL * COIN, 0x71) });
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(blk, utxo, H, false, err),
                            "fake coinbase (1e6 DIL) at index 0 must be rejected");
        BOOST_CHECK_MESSAGE(err.find("not coinbase-form") != std::string::npos,
                            "rejection must be attributable to the FORM check, got: " << err);
        // ApplyBlock (the mutator) refuses independently.
        BOOST_CHECK_MESSAGE(!utxo.ApplyBlock(blk, H, blk.GetHash()),
                            "ApplyBlock must refuse a non-coinbase-form first tx");
    }
    // (b) value == subsidy at index 0 — passes the value cap; ONLY the form
    //     check can reject it. This is the load-bearing mutation target.
    {
        CBlock blk = MakeBlock({ FakeCoinbaseAtIdx0(Subsidy(H), 0x72) });
        std::string err;
        BOOST_CHECK_MESSAGE(!ConnectBlockChecks(blk, utxo, H, false, err),
                            "fake coinbase (== subsidy) at index 0 must be rejected on FORM");
        BOOST_CHECK(err.find("not coinbase-form") != std::string::npos);
        BOOST_CHECK(!utxo.ApplyBlock(blk, H, blk.GetHash()));
        // Refused before any batch write: none of its outputs were created.
        BOOST_CHECK(!utxo.HaveUTXO(COutPoint(blk.GetHash(), 0)));
    }
    // (c) positive control: real coinbase at index 0 accepted + applied.
    {
        CBlock ok = MakeBlock({ Coinbase(Subsidy(H), H) });
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(ok, utxo, H, false, err),
                            "real coinbase must be accepted: " << err);
        BOOST_CHECK(utxo.ApplyBlock(ok, H, ok.GetHash()));
    }
    utxo.Close(); CleanupUTXO(path);
}

// A coinbase-FORM tx at index > 0 is REJECTED structurally (not merely by the
// incidental input-not-found on its null prevout), and ApplyBlock refuses.
// Positive control: the same block with a real spend at index 1 is accepted.
// Mutation: delete the idx>0 IsCoinBase() reject in ConnectBlockChecks => the
// error string is no longer the structural one => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2_coinbase_form_at_idx1_rejected, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 3;

    CBlock bad = MakeBlock({ Coinbase(Subsidy(H), H), Coinbase(Subsidy(H), H + 100) });
    std::string err;
    BOOST_CHECK(!ConnectBlockChecks(bad, utxo, H, false, err));
    BOOST_CHECK_MESSAGE(err.find("coinbase-form transaction at index 1") != std::string::npos,
                        "must be the structural reject, got: " << err);
    BOOST_CHECK(!utxo.ApplyBlock(bad, H, bad.GetHash()));

    // Positive control: real spend at index 1.
    Key k = MakeKey();
    COutPoint prev(MakeHash(0x90), 0);
    BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k.spk), 1, false));
    BOOST_REQUIRE(utxo.Flush());
    CBlock ok = MakeBlock({ Coinbase(Subsidy(H) + 10 * COIN, H),
                            Spend(prev, 90 * COIN, DummyP2PKH(0x02), &k) });
    std::string err2;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(ok, utxo, H, true, err2), "control: " << err2);
    utxo.Close(); CleanupUTXO(path);
}

// ---- #2 HIGH: coinbase structure + Dev-Fund/Dev-Reward tax enforced at CONNECT

// A coinbase that OMITS the Dev Fund output (value otherwise <= subsidy) is
// REJECTED by ConnectBlockChecks — with fVerifyScripts=false, i.e. exactly the
// connect that arrival could have skipped (forkPreValidated / skipPoWCheck /
// feeCalcReliable=false). Underpaid Dev Reward likewise. Positive control: the
// full tax layout at the same height is accepted. Mutation: revert CHECK 3 to
// the value-cap-only form => both bad blocks ACCEPTED => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2_dev_tax_enforced_at_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 11;
    const uint64_t S = Subsidy(H);
    const uint64_t df = RequiredDevFund(H), dr = RequiredDevReward(H);
    BOOST_REQUIRE(df > 0 && dr > 0);

    // (a) Dev Fund output missing (miner takes it).
    {
        CBlock blk = TaxBlock(H, { CTxOut(S - dr, DummyP2PKH(0x01)), CTxOut(dr, DevRewardSpk()),
                                   CTxOut(0, DummyP2PKH(0x05)) /* pad to 3 outputs */ });
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("Dev Fund") != std::string::npos, "got: " << err);
    }
    // (b) Dev Reward underpaid by 1.
    {
        CBlock blk = TaxBlock(H, { CTxOut(S - df - dr + 1, DummyP2PKH(0x01)),
                                   CTxOut(df, DevFundSpk()), CTxOut(dr - 1, DevRewardSpk()) });
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("Dev Reward") != std::string::npos, "got: " << err);
    }
    // (c) positive control: exact layout accepted.
    {
        CBlock blk = TaxBlock(H, { CTxOut(S - df - dr, DummyP2PKH(0x01)),
                                   CTxOut(df, DevFundSpk()), CTxOut(dr, DevRewardSpk()) });
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(blk, utxo, H, false, err), "control: " << err);
    }
    // (d) genesis keeps CheckCoinbase's structure-only treatment: at height 0
    //     no tax and any value is accepted (pre-funded genesis).
    {
        CBlock blk = TaxBlock(0, { CTxOut(123456789ULL * COIN, DummyP2PKH(0x01)) });
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(blk, utxo, 0, false, err), "genesis: " << err);
    }
    utxo.Close(); CleanupUTXO(path);
}

// ---- #8: coinbase scriptSig size cap at the connect seam ---------------------

// An oversize (MAX+1) or undersize (MIN-1) coinbase scriptSig is REJECTED by
// ConnectBlockChecks BEFORE any parser touches it; exactly MAX bytes is
// accepted (positive control at the boundary). The MIN-1 assertion pins the
// CHECK 0 error string so the cap's PRE-PARSE position is what is tested
// (CheckCoinbase at the end of the validator would also reject, with a
// different message). Mutation: delete the CHECK 0 size bounds => the MIN-1
// message changes to CheckCoinbase's => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2_coinbase_scriptsig_cap_at_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 4;
    const uint64_t S = Subsidy(H);
    const uint64_t df = RequiredDevFund(H), dr = RequiredDevReward(H);
    std::vector<CTxOut> outs = { CTxOut(S - df - dr, DummyP2PKH(0x01)),
                                 CTxOut(df, DevFundSpk()), CTxOut(dr, DevRewardSpk()) };

    auto blockWithSs = [&](size_t n) {
        std::vector<uint8_t> ss(n, 0x42);
        if (n >= 4) { ss[0] = 0x04; ss[1] = (uint8_t)H; }
        return MakeBlock({ CoinbaseRaw(outs, ss) });
    };
    {
        // MAX+1: the wire deserializer (CTransaction::Deserialize, 20000-byte
        // scriptSig bound) already culls this before CHECK 0 can — so the
        // oversize case is DOUBLY bounded on the connect seam; either message
        // is a rejection BEFORE any coinbase parser runs.
        CBlock blk = blockWithSs(Consensus::COINBASE_SCRIPTSIG_MAX_SIZE + 1);
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("coinbase scriptSig size out of bounds") != std::string::npos ||
                            err.find("scriptSig too large") != std::string::npos,
                            "must be a size-bound rejection, got: " << err);
    }
    {
        // MIN-1: only CHECK 0 rejects this before the parsers — pins the cap's
        // pre-parse position (mutation target).
        CBlock blk = blockWithSs(Consensus::COINBASE_SCRIPTSIG_MIN_SIZE - 1);
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("coinbase scriptSig size out of bounds") != std::string::npos,
                            "must be the pre-parse CHECK 0 cap, got: " << err);
    }
    {
        CBlock blk = blockWithSs(Consensus::COINBASE_SCRIPTSIG_MAX_SIZE);
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(blk, utxo, H, false, err), "boundary control: " << err);
    }
    utxo.Close(); CleanupUTXO(path);
}

// ============================================================================
// The tx-validation belt at the CONNECT seam.
// Every predicate below was replayed over 100% of both stored chains
// (tools/check_tx_rules_history: 0 violations on DIL h<=92,630 and DilV
// h<=250,624) BEFORE it was wired to reject here. Each rejection is paired with
// a positive control; the mutation for each is "delete the predicate".
// ============================================================================
namespace {

// Non-coinbase spend with an explicit version + nSequence (garbage canonical-
// layout scriptSig; the cases below run with fVerifyScripts=false so the
// predicate under test — not the signature — is what decides).
CTransactionRef SpendV(const COutPoint& prevout, uint64_t outVal, int32_t version, uint32_t nSequence) {
    CTransaction tx;
    tx.nVersion = version; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(prevout, CanonicalLayoutSig(0xAA), nSequence));
    tx.vout.push_back(CTxOut(outVal, DummyP2PKH(0x02)));
    return MakeTransactionRef(tx);
}

// {OP_HASH160 0x14 <the 20-byte hash of a pinned P2PKH> OP_EQUAL}: a P2SH-shaped
// script that CONTAINS the dev-fund hash but is not the dev-fund script.
std::vector<uint8_t> P2SHShapedFrom(const std::vector<uint8_t>& p2pkh) {
    std::vector<uint8_t> s = {0xa9, 0x14};
    s.insert(s.end(), p2pkh.begin() + 3, p2pkh.begin() + 23);
    s.push_back(0x87);
    return s;
}

} // namespace

// R4 at connect — CheckTransactionBasic runs on no block path, so this is the
// ONLY version gate a mined block meets. A version -1 spend (wire 0xFFFFFFFF)
// and a version -1 coinbase are both rejected attributably; positive control:
// the same block at version 1 is accepted. Mutation: delete the R4 line in
// ConnectBlockChecks => (a) and (b) ACCEPTED => RED.
BOOST_FIXTURE_TEST_CASE(a05_cc_r4_version_out_of_range_rejected_at_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 9;
    COutPoint coin(MakeHash(0xA1), 0);
    BOOST_REQUIRE(utxo.AddUTXO(coin, CTxOut(100 * COIN, DummyP2PKH(0xAA)), 1, false));
    BOOST_REQUIRE(utxo.Flush());

    // (a) spend at version -1.
    {
        CBlock blk = MakeBlock({ Coinbase(Subsidy(H), H), SpendV(coin, 90 * COIN, -1, CTxIn::SEQUENCE_FINAL) });
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("version out of range") != std::string::npos, "got: " << err);
    }
    // (b) coinbase at version -1 (a copy of the valid coinbase with the version flipped).
    {
        CTransaction cb = *Coinbase(Subsidy(H), H);
        cb.nVersion = -1;
        CBlock blk = MakeBlock({ MakeTransactionRef(cb) });
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("version out of range") != std::string::npos, "got: " << err);
    }
    // (c) version 0 and 256 likewise; (d) positive control at version 1.
    {
        CBlock blk0 = MakeBlock({ Coinbase(Subsidy(H), H), SpendV(coin, 90 * COIN, 0, CTxIn::SEQUENCE_FINAL) });
        std::string e0;
        BOOST_CHECK(!ConnectBlockChecks(blk0, utxo, H, false, e0) && e0.find("version") != std::string::npos);
        CBlock blk256 = MakeBlock({ Coinbase(Subsidy(H), H), SpendV(coin, 90 * COIN, 256, CTxIn::SEQUENCE_FINAL) });
        std::string e256;
        BOOST_CHECK(!ConnectBlockChecks(blk256, utxo, H, false, e256) && e256.find("version") != std::string::npos);
        CBlock ok = MakeBlock({ Coinbase(Subsidy(H), H), SpendV(coin, 90 * COIN, 1, CTxIn::SEQUENCE_FINAL) });
        std::string eok;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(ok, utxo, H, false, eok), "control: " << eok);
    }
    utxo.Close(); CleanupUTXO(path);
}

// X6 — the dev-fund output is recognised by BYTE-EQUALITY against the pinned
// 25-byte P2PKH script. A P2SH-shaped script carrying the right 20-byte hash,
// and a 25-byte near-miss (OP_CHECKSIGVERIFY in the last slot), are NOT the
// dev-fund output => "Missing Dev Fund"; positive control: the pinned script
// with the exact required amount is accepted. Also pins the pinned-script
// builders against the consensus hashes. Mutation: make CheckCoinbase skip
// CoinbaseHasPinnedDevOutputs => (a)/(b) ACCEPTED => RED.
BOOST_FIXTURE_TEST_CASE(a05_cc_x6_dev_fund_byte_equality_at_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 13;
    const uint64_t S = Subsidy(H);
    const uint64_t df = RequiredDevFund(H), dr = RequiredDevReward(H);
    BOOST_REQUIRE(df > 0 && dr > 0);

    // KAT: the pinned scripts ARE the P2PKH forms of the consensus hashes, and
    // RequiredDevTax matches the test's own arithmetic.
    BOOST_CHECK(CBlockValidator::PinnedDevFundScript() == DevFundSpk());
    BOOST_CHECK(CBlockValidator::PinnedDevRewardScript() == DevRewardSpk());
    BOOST_CHECK_EQUAL(CBlockValidator::PinnedDevFundScript().size(), 25u);
    {
        uint64_t a = 0, b = 0;
        CBlockValidator::RequiredDevTax(H, a, b);
        BOOST_CHECK_EQUAL(a, df); BOOST_CHECK_EQUAL(b, dr);
    }

    // (a) P2SH-shaped script containing the dev-fund hash, correct amount.
    {
        CBlock blk = TaxBlock(H, { CTxOut(S - df - dr, DummyP2PKH(0x01)),
                                   CTxOut(df, P2SHShapedFrom(DevFundSpk())), CTxOut(dr, DevRewardSpk()) });
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("Dev Fund") != std::string::npos, "got: " << err);
    }
    // (b) 25-byte near-miss: identical except OP_CHECKSIG -> OP_CHECKSIGVERIFY (0xad).
    {
        std::vector<uint8_t> nearMiss = DevFundSpk();
        nearMiss[24] = 0xad;
        CBlock blk = TaxBlock(H, { CTxOut(S - df - dr, DummyP2PKH(0x01)),
                                   CTxOut(df, nearMiss), CTxOut(dr, DevRewardSpk()) });
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("Dev Fund") != std::string::npos, "got: " << err);
    }
    // (c) dev-reward paid to the P2SH shape likewise.
    {
        CBlock blk = TaxBlock(H, { CTxOut(S - df - dr, DummyP2PKH(0x01)),
                                   CTxOut(df, DevFundSpk()), CTxOut(dr, P2SHShapedFrom(DevRewardSpk())) });
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("Dev Reward") != std::string::npos, "got: " << err);
    }
    // (d) positive control: pinned scripts, exact amounts.
    {
        CBlock blk = TaxBlock(H, { CTxOut(S - df - dr, DummyP2PKH(0x01)),
                                   CTxOut(df, DevFundSpk()), CTxOut(dr, DevRewardSpk()) });
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(blk, utxo, H, false, err), "control: " << err);
    }
    utxo.Close(); CleanupUTXO(path);
}

// R2 at connect — a coin whose recorded height is ABOVE the connect height
// (signed delta negative). Immature under the signed predicate; positive
// control: the same coin at creation + maturity is accepted. Mutation: replace
// TxRules::CoinbaseMatured with the uint32 subtraction => (a) ACCEPTED => RED.
BOOST_FIXTURE_TEST_CASE(a05_cc_r2_future_height_coinbase_rejected_at_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    COutPoint cb(MakeHash(0xA2), 0);
    BOOST_REQUIRE(utxo.AddUTXO(cb, CTxOut(50 * COIN, DummyP2PKH(0xAA)), 500, /*coinbase=*/true));
    BOOST_REQUIRE(utxo.Flush());
    const uint32_t maturity = (uint32_t)Dilithion::g_chainParams->coinbaseMaturity;

    {
        const uint32_t H = 5;   // 5 - 500 wraps to 4,294,966,801 on uint32
        CBlock blk = MakeBlock({ Coinbase(Subsidy(H), H), Spend(cb, 40 * COIN, DummyP2PKH(0x02), nullptr) });
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(blk, utxo, H, false, err));
        BOOST_CHECK_MESSAGE(err.find("immature") != std::string::npos, "got: " << err);
    }
    {
        const uint32_t H = 500 + maturity;
        CBlock blk = MakeBlock({ Coinbase(Subsidy(H), H), Spend(cb, 40 * COIN, DummyP2PKH(0x02), nullptr) });
        std::string err;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(blk, utxo, H, false, err), "control: " << err);
    }
    utxo.Close(); CleanupUTXO(path);
}

// BIP-68 at connect (R2 + X11) — the connect seam never evaluated relative
// locks. Block-based: version 2, nSequence 10, coin at 100: H=105 rejected
// (delta 5), H=109 rejected (delta 9), H=110 accepted (delta 10). Time-based
// (type flag) rejected attributably. Version 1 with the same nSequence is not
// a BIP-68 tx and is accepted. Overlay: a version-2 child spending its same-
// block parent under a 1-block lock is rejected (delta 0); with the disable
// bit it is accepted. Mutation: delete CHECK 7 => every reject ACCEPTED => RED.
BOOST_FIXTURE_TEST_CASE(a05_cc_bip68_relative_lock_enforced_at_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    COutPoint coin(MakeHash(0xA3), 0);
    BOOST_REQUIRE(utxo.AddUTXO(coin, CTxOut(100 * COIN, DummyP2PKH(0xAA)), 100, false));
    BOOST_REQUIRE(utxo.Flush());
    const uint32_t lock10 = 10;
    const uint32_t timeLock = TxRules::SEQUENCE_LOCKTIME_TYPE_FLAG | 3u;

    auto tryAt = [&](uint32_t H, int32_t ver, uint32_t seq, std::string& err) {
        CBlock blk = MakeBlock({ Coinbase(Subsidy(H), H), SpendV(coin, 90 * COIN, ver, seq) });
        return ConnectBlockChecks(blk, utxo, H, false, err);
    };
    std::string e;
    BOOST_CHECK(!tryAt(105, 2, lock10, e)); BOOST_CHECK_MESSAGE(e.find("BIP-68") != std::string::npos, "got: " << e);
    BOOST_CHECK(!tryAt(109, 2, lock10, e)); BOOST_CHECK_MESSAGE(e.find("BIP-68") != std::string::npos, "got: " << e);
    BOOST_CHECK_MESSAGE(tryAt(110, 2, lock10, e), "delta 10 satisfies lock 10: " << e);
    BOOST_CHECK(!tryAt(500, 2, timeLock, e)); BOOST_CHECK_MESSAGE(e.find("time-based") != std::string::npos, "got: " << e);
    BOOST_CHECK_MESSAGE(tryAt(500, 2, timeLock | TxRules::SEQUENCE_LOCKTIME_DISABLE_FLAG, e), "disabled: " << e);
    BOOST_CHECK_MESSAGE(tryAt(105, 1, lock10, e), "version 1 is not BIP-68: " << e);

    // Overlay: parent at index 1 (spends `coin`), child at index 2 spends the
    // parent's output 0 created in THIS block (delta 0).
    {
        const uint32_t H = 200;
        CTransactionRef parent = SpendV(coin, 90 * COIN, 1, CTxIn::SEQUENCE_FINAL);
        COutPoint po(parent->GetHash(), 0);
        CBlock bad = MakeBlock({ Coinbase(Subsidy(H), H), parent, SpendV(po, 80 * COIN, 2, 1u) });
        std::string eb;
        BOOST_CHECK(!ConnectBlockChecks(bad, utxo, H, false, eb));
        BOOST_CHECK_MESSAGE(eb.find("BIP-68") != std::string::npos, "got: " << eb);
        CBlock ok = MakeBlock({ Coinbase(Subsidy(H), H), parent,
                                SpendV(po, 80 * COIN, 2, 1u | TxRules::SEQUENCE_LOCKTIME_DISABLE_FLAG) });
        std::string eo;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(ok, utxo, H, false, eo), "overlay control: " << eo);
    }
    utxo.Close(); CleanupUTXO(path);
}

// X13 at connect — an output at exactly 2^63 (promotes to INT64_MIN) and an
// OP_RETURN output at 2^64-1 are both out of range on the unsigned predicate;
// positive control: an in-range OP_RETURN output is accepted.
BOOST_FIXTURE_TEST_CASE(a05_cc_x13_unsigned_range_before_promotion_at_connect, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    const uint32_t H = 21;
    COutPoint coin(MakeHash(0xA4), 0);
    BOOST_REQUIRE(utxo.AddUTXO(coin, CTxOut(100 * COIN, DummyP2PKH(0xAA)), 1, false));
    BOOST_REQUIRE(utxo.Flush());
    const std::vector<uint8_t> opret = {0x6a, 0x02, 0xbe, 0xef};

    auto blockWith = [&](uint64_t extraVal, const std::vector<uint8_t>& extraSpk) {
        CTransaction tx;
        tx.nVersion = 1; tx.nLockTime = 0;
        tx.vin.push_back(CTxIn(coin, CanonicalLayoutSig(0xAA), CTxIn::SEQUENCE_FINAL));
        tx.vout.push_back(CTxOut(90 * COIN, DummyP2PKH(0x02)));
        tx.vout.push_back(CTxOut(extraVal, extraSpk));
        return MakeBlock({ Coinbase(Subsidy(H), H), MakeTransactionRef(tx) });
    };
    // The PER-OUTPUT guard must fire — not the running-total guard ("total
    // output value out of range/overflow"), which is the fall-through a deleted
    // per-output check would hit for 2^63 (and which would MISS 2^64-1, since
    // 90 DIL + (-1) is in range: that block would be ACCEPTED).
    std::string e;
    BOOST_CHECK(!ConnectBlockChecks(blockWith(1ULL << 63, DummyP2PKH(0x03)), utxo, H, false, e));
    BOOST_CHECK_MESSAGE(e.find("output value out of range") != std::string::npos &&
                        e.find("total") == std::string::npos, "got: " << e);
    BOOST_CHECK(!ConnectBlockChecks(blockWith(~0ULL, opret), utxo, H, false, e));
    BOOST_CHECK_MESSAGE(e.find("output value out of range") != std::string::npos &&
                        e.find("total") == std::string::npos, "got: " << e);
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(blockWith(0, opret), utxo, H, false, e), "control: " << e);
    utxo.Close(); CleanupUTXO(path);
}

// ---- #3 HIGH: null pUTXOSet FAILS CLOSED in ConnectTip -----------------------

// With NO UTXO set attached and the test opt-in OFF, ConnectTip must return
// false and must NOT mark the block BLOCK_VALID_CHAIN. Positive control: with
// the (test-only) opt-in ON the very same call proceeds and marks the block —
// which is precisely the pre-fold fail-open behaviour, now reachable only via
// the explicit switch. Mutation: delete the null-UTXO guard => opt-in-OFF arm
// returns true / marks valid => RED. Uses a height-0 legacy block so no
// other gate (DFMP/attestation/VDF) can be the cause of the result.
BOOST_FIXTURE_TEST_CASE(cc_r2_null_utxoset_fails_closed, ChainParamsFixture) {
    const bool savedAllow = CChainState::TestAllowConnectWithoutUTXOSet();
    struct Restore { bool v; ~Restore() { CChainState::SetTestAllowConnectWithoutUTXOSet(v); } } restore{savedAllow};

    // RECONCILIATION 2026-09-13: was `CBlock blk;` with an EMPTY body. LP-4's
    // merkle recompute in ConnectTip deserializes vtx, so an empty body is
    // rejected for "no transaction data" before the null-UTXO guard this case
    // pins is reached — which made arm (a) pass for the WRONG REASON (it would
    // pass with the guard deleted) and failed the positive control in arm (b).
    CBlock blk = MakeBlock({ Coinbase(Subsidy(0), 0) });   // height-0 shape
    blk.nVersion = 1; blk.nTime = 1700000000u; blk.nBits = 0x1d00ffff;

    auto makeIdx = [&]() {
        auto idx = std::make_unique<CBlockIndex>();
        idx->nHeight = 0;
        idx->nStatus = 0;
        idx->phashBlock = blk.GetHash();
        return idx;
    };

    // (a) opt-in OFF => fail closed.
    {
        CChainState cs;               // pUTXOSet == nullptr
        CChainState::SetTestAllowConnectWithoutUTXOSet(false);
        auto idx = makeIdx();
        CBlockIndex* p = idx.get();
        BOOST_REQUIRE(cs.AddBlockIndex(p->GetBlockHash(), std::move(idx)));
        BOOST_CHECK_MESSAGE(!cs.ConnectTip(p, blk, false),
                            "ConnectTip must FAIL CLOSED with no UTXO set");
        BOOST_CHECK_MESSAGE((p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0,
                            "block must NOT be marked BLOCK_VALID_CHAIN");
        BOOST_CHECK_MESSAGE((p->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
                            "misconfiguration must not brand the block invalid");
    }
    // (b) opt-in ON (test exemption) => proceeds and marks valid.
    {
        CChainState cs;
        CChainState::SetTestAllowConnectWithoutUTXOSet(true);
        auto idx = makeIdx();
        CBlockIndex* p = idx.get();
        BOOST_REQUIRE(cs.AddBlockIndex(p->GetBlockHash(), std::move(idx)));
        BOOST_CHECK(cs.ConnectTip(p, blk, false));
        BOOST_CHECK((p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0);
    }
}

// ---- #4: PoW target validity — zero / overflow / over-easy nBits -------------

// CheckProofOfWork and CheckProofOfWorkDFMP reject a compact nBits whose target
// is ZERO (mantissa 0 / size 0), OVERFLOWS (size > 32) or is EASIER than
// powLimit (target > CompactToBig(MAX_DIFFICULTY_BITS)) — even for the
// all-zero hash that trivially satisfies hash < target. Canonical-range nBits
// (genesis 0x1e01fffe, hardest 0x1d00ffff, powLimit 0x1f0fffff itself, and a
// bit-23 "negative" mantissa as carried by 1,667 canonical DIL blocks around
// h=18,4xx) are ACCEPTED as targets. Mutation: delete the powLimit compare in
// IsValidPoWTarget => 0x2000ffff / 0x20ffffff accepted => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2_pow_rejects_over_easy_nbits, ChainParamsFixture) {
    uint256 zeroHash; std::memset(zeroHash.data, 0, 32);   // < any non-zero target

    // Over-easy encodings.
    BOOST_CHECK(!CheckProofOfWork(zeroHash, 0x2000ffff));  // size 32, target > powLimit
    BOOST_CHECK(!CheckProofOfWork(zeroHash, 0x20ffffff));  // size 32, ~all-ones target
    BOOST_CHECK(!CheckProofOfWork(zeroHash, 0x1f10ffff));  // just above powLimit
    BOOST_CHECK(!CheckProofOfWork(zeroHash, 0x21000001));  // size 33 => overflow => zero
    BOOST_CHECK(!CheckProofOfWork(zeroHash, 0x1d000000));  // zero mantissa
    BOOST_CHECK(!CheckProofOfWork(zeroHash, 0x00ffffff));  // size 0
    BOOST_CHECK(!CheckProofOfWork(zeroHash, 0));

    // Canonical-range encodings accepted (zero hash satisfies hash < target).
    BOOST_CHECK(CheckProofOfWork(zeroHash, 0x1f0fffff));   // == powLimit (MAX_DIFFICULTY_BITS)
    BOOST_CHECK(CheckProofOfWork(zeroHash, 0x1e01fffe));   // DIL genesis
    BOOST_CHECK(CheckProofOfWork(zeroHash, 0x1d00ffff));   // MIN_DIFFICULTY_BITS / DilV
    BOOST_CHECK(CheckProofOfWork(zeroHash, 0x1dac1449));   // bit-23 set: canonical DIL h=18,496 — NOT rejected

    // IsValidPoWTarget agrees.
    uint256 t;
    BOOST_CHECK(IsValidPoWTarget(0x1dac1449, t));
    BOOST_CHECK(!IsValidPoWTarget(0x2000ffff, t));
    BOOST_CHECK(!IsValidPoWTarget(0x21000001, t));

    // DFMP path agrees: over-easy nBits rejected before any MIK work; canonical
    // nBits proceeds (legacy block, assume-valid range AND in IBD =>
    // HashLessThan(hash, target)). Round-2b: the positive control passes
    // fIBD=true because the skip is no longer height-only.
    CBlock blk = MakeBlock({ Coinbase(Subsidy(5), 5) });
    blk.nVersion = 1;
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, zeroHash, 0x2000ffff, 5, /*activationHeight=*/0, /*fIBD=*/true));
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, zeroHash, 0x21000001, 5, 0, true));
    BOOST_CHECK(CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, 5, 0, true));
}

// ---- #5: CheckProofOfWorkDFMP must not index vin[0] of an input-less first tx

// A legacy block whose first tx has NO inputs reaches the MIK-parse step
// (deserialises fine); `coinbaseTx.vin[0]` must not be indexed there. The block
// is REJECTED (not coinbase-form). Positive control: a real coinbase with the
// same hash/nBits proceeds. Mutation: delete the IsCoinBase() guard => the
// input-less block is no longer rejected => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2_dfmp_pow_rejects_inputless_first_tx, ChainParamsFixture) {
    uint256 zeroHash; std::memset(zeroHash.data, 0, 32);
    CTransaction noIn; noIn.nVersion = 1; noIn.nLockTime = 0;
    noIn.vout.push_back(CTxOut(1 * COIN, DummyP2PKH(0x01)));
    CBlock bad = MakeBlock({ MakeTransactionRef(noIn) });
    bad.nVersion = 1;
    BOOST_CHECK(!CheckProofOfWorkDFMP(bad, zeroHash, 0x1f0fffff, 5, 0));

    // Two-input first tx (also not coinbase-form) rejected as well.
    CTransaction twoIn; twoIn.nVersion = 1; twoIn.nLockTime = 0;
    twoIn.vin.push_back(CTxIn(COutPoint(), {0x04,1,2,3,4}));
    twoIn.vin.push_back(CTxIn(COutPoint(MakeHash(0x11), 0), {0x04,1,2,3,4}, CTxIn::SEQUENCE_FINAL));
    twoIn.vout.push_back(CTxOut(1 * COIN, DummyP2PKH(0x01)));
    CBlock bad2 = MakeBlock({ MakeTransactionRef(twoIn) });
    bad2.nVersion = 1;
    BOOST_CHECK(!CheckProofOfWorkDFMP(bad2, zeroHash, 0x1f0fffff, 5, 0));

    CBlock ok = MakeBlock({ Coinbase(Subsidy(5), 5) });
    ok.nVersion = 1;
    BOOST_CHECK(CheckProofOfWorkDFMP(ok, zeroHash, 0x1f0fffff, 5, 0, /*fIBD=*/true));
}

// ---- Round-2b #1: CheckProofOfWorkDFMP assume-valid skip is NOT height-only --

// The DFMP penalty / MIK-lookup skip in CheckProofOfWorkDFMP uses the SAME
// predicate as ConnectTip (ConnectPathMaySkipDFMPChecks): height <= AVH AND
// (IBD OR checkpoint-anchored). A legacy block at/below dfmpAssumeValidHeight
// with NO MIK data is the probe: if the skip fires it returns HashLessThan
// (true for the zero hash); if the skip does NOT fire the missing MIK is a
// hard reject. Synced + unanchored => REJECT; IBD => skip; anchored => skip;
// above AVH => never skip. Base PoW still runs on the skip path (a hash that
// fails hash < target is rejected even in IBD). Mutation: restore the
// height-only `dfmpAssumeValidHeight > 0 && height <= dfmpAssumeValidHeight`
// => the synced/unanchored probe returns true => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2b_dfmp_pow_skip_needs_ibd_or_anchor, ChainParamsFixture) {
    uint256 zeroHash; std::memset(zeroHash.data, 0, 32);
    uint256 maxHash;  std::memset(maxHash.data, 0xff, 32);   // fails hash < any target
    const int AVH = Dilithion::g_chainParams->dfmpAssumeValidHeight;
    BOOST_REQUIRE(AVH > 0);
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->dfmpActivationHeight, 0);

    CBlock blk = MakeBlock({ Coinbase(Subsidy(5), 5) });   // no MIK in coinbase
    blk.nVersion = 1;

    // Default args (both flags false) == the SAFE side: never skip.
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, 5, 0));
    // Synced (fIBD=false), unanchored, height <= AVH => penalty/MIK NOT skipped.
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, 5,   0, false, false));
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, AVH, 0, false, false));
    // IBD => skipped as before.
    BOOST_CHECK( CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, 5,   0, true,  false));
    BOOST_CHECK( CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, AVH, 0, true,  false));
    // Checkpoint-anchored (synced) => skipped.
    BOOST_CHECK( CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, 5,   0, false, true));
    BOOST_CHECK( CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, AVH, 0, false, true));
    // Above AVH => never skipped, whatever the flags.
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, AVH + 1, 0, true,  true));
    // Base PoW still enforced on the skip path.
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, maxHash,  0x1f0fffff, 5,   0, true,  false));
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, maxHash,  0x1f0fffff, 5,   0, false, true));
    // AVH <= 0 disables the skip entirely.
    Dilithion::g_chainParams->dfmpAssumeValidHeight = 0;
    BOOST_CHECK(!CheckProofOfWorkDFMP(blk, zeroHash, 0x1f0fffff, 5,   0, true,  true));
}

// ---- Round-2b #2: VDF headers still get IsValidPoWTarget on nBits ------------

// A v4 (VDF) block skips hash < target (its PoW is the VDF proof), but its nBits
// still feeds chainwork / fork-choice, so a zero / overflow / over-easy nBits
// must be rejected BEFORE the VDF early-return. Canonical DilV nBits
// (0x1d00ffff, every header genesis..tip) is accepted. Mutation: move the
// IsValidPoWTarget call back below the VDF dispatch => 0x2000ffff v4 header
// accepted => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2b_vdf_header_nbits_validated, ChainParamsFixture) {
    uint256 zeroHash; std::memset(zeroHash.data, 0, 32);
    Dilithion::g_chainParams->vdfActivationHeight = 0;   // v4 blocks legal from genesis
    Dilithion::g_chainParams->vdfExclusiveHeight  = 0;

    CBlock v4 = MakeBlock({ Coinbase(Subsidy(5), 5) });
    v4.nVersion = CBlock::VDF_VERSION;
    BOOST_REQUIRE(v4.IsVDFBlock());

    // Over-easy / overflow / zero encodings rejected on VDF headers too.
    BOOST_CHECK(!CheckProofOfWorkDFMP(v4, zeroHash, 0x2000ffff, 5, 0));
    BOOST_CHECK(!CheckProofOfWorkDFMP(v4, zeroHash, 0x20ffffff, 5, 0));
    BOOST_CHECK(!CheckProofOfWorkDFMP(v4, zeroHash, 0x21000001, 5, 0));
    BOOST_CHECK(!CheckProofOfWorkDFMP(v4, zeroHash, 0x1d000000, 5, 0));
    BOOST_CHECK(!CheckProofOfWorkDFMP(v4, zeroHash, 0,          5, 0));
    // Canonical DilV nBits (and powLimit itself) accepted; the VDF path then
    // returns true regardless of hash (proof verified elsewhere).
    BOOST_CHECK( CheckProofOfWorkDFMP(v4, zeroHash, 0x1d00ffff, 5, 0));
    BOOST_CHECK( CheckProofOfWorkDFMP(v4, zeroHash, 0x1f0fffff, 5, 0));
    uint256 maxHash; std::memset(maxHash.data, 0xff, 32);
    BOOST_CHECK( CheckProofOfWorkDFMP(v4, maxHash,  0x1d00ffff, 5, 0));   // hash irrelevant on VDF path
    // Pre-activation v4 header still invalid (ordering preserved).
    Dilithion::g_chainParams->vdfActivationHeight = 100;
    BOOST_CHECK(!CheckProofOfWorkDFMP(v4, zeroHash, 0x1d00ffff, 5, 0));
}

// ---- #6: CheckMIKExpiration FAILS CLOSED on parse failure --------------------

// Post-activation, a block with an empty vtx / unparseable coinbase / no MIK
// data is REJECTED (was: returned true, "let other checks handle"). Pre-
// activation the same blocks pass (rule not in force). Mutation: restore the
// `return true` on the empty-vtx / no-MIK arms => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2_mik_expiration_fails_closed, ChainParamsFixture) {
    // ACTIVATE the rule on the fixture's private params copy (live chains: disabled).
    owned->mikExpirationActivationHeight = 1;
    owned->mikExpirationThreshold = 100;

    std::string err;
    // (a) empty vtx.
    {
        CBlock blk; blk.nVersion = CBlockHeader::VDF_VERSION;
        BOOST_CHECK_MESSAGE(!CheckMIKExpiration(blk, 10, err), "empty vtx must fail closed");
        BOOST_CHECK(err.find("no transactions") != std::string::npos);
    }
    // (b) coinbase with no MIK data (plain height-push scriptSig).
    {
        CBlock blk = MakeBlock({ Coinbase(Subsidy(10), 10) });
        blk.nVersion = CBlockHeader::VDF_VERSION;
        err.clear();
        BOOST_CHECK_MESSAGE(!CheckMIKExpiration(blk, 10, err), "no MIK data must fail closed");
        BOOST_CHECK(err.find("no parseable MIK") != std::string::npos);
    }
    // (c) first tx not coinbase-form.
    {
        CBlock blk = MakeBlock({ FakeCoinbaseAtIdx0(1 * COIN, 0x77) });
        blk.nVersion = CBlockHeader::VDF_VERSION;
        err.clear();
        BOOST_CHECK(!CheckMIKExpiration(blk, 10, err));
        BOOST_CHECK(err.find("not coinbase-form") != std::string::npos);
    }
    // (d) garbage vtx (unparseable varint / coinbase).
    {
        CBlock blk; blk.nVersion = CBlockHeader::VDF_VERSION;
        blk.vtx = {0xfe, 0x00};                    // 0xfe varint prefix, truncated
        err.clear();
        BOOST_CHECK(!CheckMIKExpiration(blk, 10, err));
        blk.vtx = {0x01, 0xff, 0xff};              // 1 tx, junk body
        err.clear();
        BOOST_CHECK(!CheckMIKExpiration(blk, 10, err));
    }
    // (e) pre-activation positive control: the same empty block passes.
    {
        owned->mikExpirationActivationHeight = 999999999;
        CBlock blk; blk.nVersion = CBlockHeader::VDF_VERSION;
        err.clear();
        BOOST_CHECK(CheckMIKExpiration(blk, 10, err));
    }
}

// ---- #7: DFMP assume-valid gate — IBD guard + checkpoint anchor -------------

// The DFMP-family skip needs a POSITIVE configured height, nHeight <= it, and
// (IBD OR checkpoint-anchored). Mirrors cc_high1_script_assumevalid_predicate.
// Mutation: drop the (fIBD || anchored) term => the synced-unanchored row
// returns true => RED.
BOOST_AUTO_TEST_CASE(cc_r2_dfmp_assumevalid_predicate) {
    const int AVH = 44000;
    // In IBD, at/below AVH => skip (regardless of anchor).
    BOOST_CHECK( ConnectPathMaySkipDFMPChecks(1,     AVH, true,  false));
    BOOST_CHECK( ConnectPathMaySkipDFMPChecks(AVH,   AVH, true,  false));
    // Synced, at/below AVH, NOT anchored => must check (the round-2 gap).
    BOOST_CHECK(!ConnectPathMaySkipDFMPChecks(1,     AVH, false, false));
    BOOST_CHECK(!ConnectPathMaySkipDFMPChecks(AVH,   AVH, false, false));
    // Synced but proven checkpoint-anchored => skip (canonical history is safe).
    BOOST_CHECK( ConnectPathMaySkipDFMPChecks(1,     AVH, false, true));
    BOOST_CHECK( ConnectPathMaySkipDFMPChecks(AVH,   AVH, false, true));
    // Above AVH => never skip, whatever the flags.
    BOOST_CHECK(!ConnectPathMaySkipDFMPChecks(AVH+1, AVH, true,  true));
    BOOST_CHECK(!ConnectPathMaySkipDFMPChecks(AVH+1, AVH, false, false));
    // Non-positive configured height => never skip.
    BOOST_CHECK(!ConnectPathMaySkipDFMPChecks(1, 0,  true, true));
    BOOST_CHECK(!ConnectPathMaySkipDFMPChecks(1, -1, true, true));
}

// ============================================================================
// ROUND-2c KATs
// ============================================================================

namespace {

// Two-block skeleton for the ConnectTip-level round-2c KATs: a height-0 parent
// and a height-1 child, both registered in a fresh CChainState. The child body
// is a legacy (v1) block so no VDF/attestation gate can be the cause of a
// result; ConnectTip runs UTXO-less via the explicit test opt-in, exactly as
// cc_r2_null_utxoset_fails_closed does, so ConnectBlockChecks/ApplyBlock cannot
// interfere either.
struct ConnectTipPair {
    CChainState cs;
    CBlock      parentBlk;
    CBlock      childBlk;
    CBlockIndex* parent{nullptr};
    CBlockIndex* child{nullptr};

    // parentBits: the parent header's nBits. On mainnet at height 1 the
    // difficulty algorithm is on its legacy branch and 1 % 2016 != 0, so
    // GetNextWorkRequired(parent, t) == parent->header.nBits — the child's
    // ONLY rule-conformant nBits.
    ConnectTipPair(uint32_t parentBits, uint32_t childBits, uint32_t childNonce) {
        // RECONCILIATION 2026-09-13: these blocks MUST carry real transactions.
        //
        // ConnectTip runs LP-4's merkle recompute, which deserializes vtx. A
        // header-only fixture is rejected with "failed to deserialize
        // transactions for merkle check" BEFORE the rule each KAT pins is ever
        // consulted -- so the POSITIVE controls failed loudly, and, far worse,
        // the NEGATIVE cases kept passing FOR THE WRONG REASON: they would have
        // passed with the nBits rules deleted entirely. The suite had gone
        // vacuous and only the positive control revealed it.
        // [[lesson_absence_of_failure_is_not_evidence]]
        //
        // Coinbase(Subsidy(H), H) is the file's own positive-control shape: it
        // carries the mainnet-required miner/Dev-Fund/Dev-Reward layout, so it
        // also satisfies CheckCoinbase's >= 3 outputs and value cap at connect.
        parentBlk = MakeBlock({ Coinbase(Subsidy(0), 0) });
        parentBlk.nVersion = 1; parentBlk.nTime = 1700000000u;
        parentBlk.nBits = parentBits; parentBlk.nNonce = 0;

        childBlk = MakeBlock({ Coinbase(Subsidy(1), 1) });
        childBlk.nVersion = 1;  childBlk.nTime = 1700000240u;
        childBlk.nBits = childBits; childBlk.nNonce = childNonce;
        childBlk.hashPrevBlock = parentBlk.GetHash();

        auto pIdx = std::make_unique<CBlockIndex>();
        pIdx->nHeight = 0; pIdx->nStatus = 0;
        pIdx->nTime = parentBlk.nTime; pIdx->nBits = parentBits;
        pIdx->header = parentBlk;
        pIdx->phashBlock = parentBlk.GetHash();
        parent = pIdx.get();
        BOOST_REQUIRE(cs.AddBlockIndex(parent->GetBlockHash(), std::move(pIdx)));

        auto cIdx = std::make_unique<CBlockIndex>();
        cIdx->nHeight = 1; cIdx->nStatus = 0;
        cIdx->nTime = childBlk.nTime; cIdx->nBits = childBits;
        cIdx->header = childBlk;
        cIdx->pprev = parent;
        // v4.6.0 integration: ConnectTip now also enforces hash < target for
        // legacy blocks on EVERY path (CON-13(a) belt (iii), 08e4fe32). The
        // child is never ground, so pin a hash far below any valid target —
        // the same TinyPoWHash technique connect_gate_wiring_tests uses — so
        // the rule each KAT pins (retarget equality / target sanity / anchor
        // tri-state) is the ONLY gate that can reject, and the positive
        // controls still connect. Distinct per nonce so no two pairs collide.
        {
            uint256 tiny; std::memset(tiny.data, 0, 32);
            tiny.data[16] = 1;
            tiny.data[17] = static_cast<uint8_t>(childNonce);
            tiny.data[18] = static_cast<uint8_t>(childNonce >> 8);
            cIdx->phashBlock = tiny;
        }
        child = cIdx.get();
        BOOST_REQUIRE(cs.AddBlockIndex(child->GetBlockHash(), std::move(cIdx)));
    }
};

struct UtxoOptIn {
    bool saved;
    UtxoOptIn() : saved(CChainState::TestAllowConnectWithoutUTXOSet()) {
        CChainState::SetTestAllowConnectWithoutUTXOSet(true);
    }
    ~UtxoOptIn() { CChainState::SetTestAllowConnectWithoutUTXOSet(saved); }
};

// A coinbase whose scriptSig carries PARSEABLE MIK data (the wire layout
// DFMP::ParseMIKFromScriptSig expects: BIP34-style height push, then
// 0xDF marker, type byte, identity/pubkey, signature). The signature bytes are
// filler — CheckMIKExpiration only PARSES the MIK, it never verifies it — so
// this needs no key material and stays deterministic.
CTransactionRef CoinbaseWithMIK(uint64_t value, uint32_t height, bool isRegistration) {
    std::vector<uint8_t> ss;
    ss.push_back(0x04);
    for (int i = 0; i < 4; ++i) ss.push_back((uint8_t)((height >> (i * 8)) & 0xFF));
    ss.push_back(DFMP::MIK_MARKER);
    ss.push_back(isRegistration ? DFMP::MIK_TYPE_REGISTRATION : DFMP::MIK_TYPE_REFERENCE);
    if (isRegistration) {
        ss.insert(ss.end(), DFMP::MIK_PUBKEY_SIZE, 0x5A);      // filler pubkey
    } else {
        ss.insert(ss.end(), DFMP::MIK_IDENTITY_SIZE, 0x3C);    // filler identity
    }
    ss.insert(ss.end(), DFMP::MIK_SIGNATURE_SIZE, 0xA5);       // filler signature

    const uint64_t df = RequiredDevFund(height), dr = RequiredDevReward(height);
    std::vector<CTxOut> outs = { CTxOut(value - df - dr, DummyP2PKH(0x01)),
                                 CTxOut(df, DevFundSpk()),
                                 CTxOut(dr, DevRewardSpk()) };
    return CoinbaseRaw(outs, ss);
}

} // namespace

// ---- F1(ii): nBits == GetNextWorkRequired is a CONNECT invariant ------------

// BLOCKER. Before this fold, a VDF block >=2 deep on a fork got NO nBits
// validation on ANY path: ConnectTip's CheckProofOfWorkDFMP call is inside
// `if (!skipValidation)` (so reorg/fork-activation connects skip it), and the
// arrival-path `nBits == GetNextWorkRequired` check is gated on
// parentOnActiveChain (so fork blocks skip it). nChainWork derives from nBits,
// so an over-HARD nBits INFLATES a fork's chainwork and can win fork choice.
// IsValidPoWTarget cannot close this — it only rejects targets that are too
// EASY.
//
// Both arms below use a legacy v1 block at height 1 with dfmpActivationHeight
// pushed out of reach, so the MIK/DFMP/attestation/VDF gates are all inert and
// the ONLY thing that can reject is the new retarget invariant.
//
// Mutation (both directions): delete the retarget check => the over-hard arms
// return true => RED. Invert the comparison (`==` -> `!=`) => the positive
// controls return false => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2c_connect_nbits_retarget_invariant, ChainParamsFixture) {
    UtxoOptIn optIn;
    Dilithion::g_chainParams->dfmpActivationHeight = 999999999;  // silence DFMP
    // The invariant is ACTIVATION-GATED (mainnet: 24,500 — see chainparams and
    // the round-2c re-walk). Drive it down to height 1 so the two-block
    // skeleton exercises it; arm (e) below covers the gate itself.
    Dilithion::g_chainParams->nBitsConnectInvariantHeight = 1;
    const uint32_t PARENT_BITS = 0x1d00ffff;   // valid target, well under powLimit
    const uint32_t OVER_HARD   = 0x1c00ffff;   // 256x HARDER => inflated chainwork

    // (a) REORG PATH (skipValidation = true) — the arm that had NO coverage.
    {
        ConnectTipPair t(PARENT_BITS, OVER_HARD, /*nonce=*/1);
        BOOST_CHECK_MESSAGE(!t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/true),
            "over-hard nBits must be rejected on the REORG connect path");
        BOOST_CHECK_MESSAGE((t.child->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0,
            "a wrong-difficulty block is a genuine consensus verdict — brand it");
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0);
    }
    // (b) Same block on the NORMAL path (skipValidation = false) — the arrival
    //     seam a fork block reaches when its parent is not on the active chain.
    {
        ConnectTipPair t(PARENT_BITS, OVER_HARD, /*nonce=*/2);
        BOOST_CHECK_MESSAGE(!t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/false),
            "over-hard nBits must be rejected on the normal connect path too");
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0);
    }
    // (c) POSITIVE CONTROLS — the rule-conformant nBits still connects on BOTH
    //     paths. Without these, (a)/(b) would also pass if ConnectTip rejected
    //     everything.
    {
        ConnectTipPair t(PARENT_BITS, PARENT_BITS, /*nonce=*/3);
        BOOST_CHECK_MESSAGE(t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/true),
            "a rule-conformant fork block must still connect on the reorg path");
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0);
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0);
    }
    {
        ConnectTipPair t(PARENT_BITS, PARENT_BITS, /*nonce=*/4);
        BOOST_CHECK(t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/false));
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0);
    }
    // (d) An over-EASY-but-still-valid-encoding nBits is caught by the SAME
    //     invariant (IsValidPoWTarget would accept 0x1e01fffe — it is under
    //     powLimit — so this arm is attributable to the retarget check alone).
    {
        ConnectTipPair t(PARENT_BITS, 0x1e01fffe, /*nonce=*/5);
        uint256 tgt;
        BOOST_REQUIRE_MESSAGE(IsValidPoWTarget(0x1e01fffe, tgt),
            "control: 0x1e01fffe must be a VALID encoding, so only the retarget "
            "check can reject it");
        BOOST_CHECK(!t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/true));
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0);
    }
    // (e) THE ACTIVATION GATE, stated honestly. Below
    //     nBitsConnectInvariantHeight the invariant is deliberately OFF — DIL
    //     mainnet carries 25 canonical blocks (7,034..7,040 and
    //     24,458..24,475) whose nBits the shipped algorithm does not reproduce,
    //     and enforcing over them would be a chain split. This arm pins that
    //     exemption so it cannot be widened by accident, and it is also the
    //     anti-vacuity proof for (a)-(d): the SAME over-hard block connects
    //     when the gate is above it.
    {
        Dilithion::g_chainParams->nBitsConnectInvariantHeight = 1000;
        ConnectTipPair t(PARENT_BITS, OVER_HARD, /*nonce=*/6);
        BOOST_CHECK_MESSAGE(t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/true),
            "below the activation height the retarget invariant must not fire");
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0);
    }
    // (f) Disabled (<= 0) also means off.
    {
        Dilithion::g_chainParams->nBitsConnectInvariantHeight = 0;
        ConnectTipPair t(PARENT_BITS, OVER_HARD, /*nonce=*/7);
        BOOST_CHECK(t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/true));
    }
}

// ---- F1(ii): the shipped per-network activation heights ---------------------

// The gate is a consensus knob backed by a measured re-walk, so pin the shipped
// values. Lowering one without repeating the walk is a chain-split risk; raising
// mainnet's above the live tip would silently disable the invariant.
// Mutation: change any value in chainparams.cpp => RED.
BOOST_AUTO_TEST_CASE(cc_r2c_nbits_invariant_activation_heights) {
    const Dilithion::ChainParams main = Dilithion::ChainParams::Mainnet();
    const Dilithion::ChainParams test = Dilithion::ChainParams::Testnet();
    const Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
    const Dilithion::ChainParams reg  = Dilithion::ChainParams::Regtest();

    // Mainnet: must be ABOVE the highest measured divergence (24,475) or
    // canonical history is rejected. Since the v4.6.0 activation discipline
    // (D-DIL-2026-09-24-7) the connect-time equality is a tier-G tightening on
    // DIL, so it is coupled to the DIL v4.6.0 activation height (startup-
    // checked) rather than sitting at the 24,500 re-anchor.
    BOOST_CHECK_EQUAL(main.nBitsConnectInvariantHeight, main.v460ActivationHeight);
    BOOST_CHECK_EQUAL(main.nBitsConnectInvariantHeight, 145000);
    BOOST_CHECK_MESSAGE(main.nBitsConnectInvariantHeight > 24475,
        "must sit above the last historical nBits divergence on DIL mainnet");
    BOOST_CHECK_GE(main.nBitsConnectInvariantHeight, main.timestampValidationHeight);

    // Testnet: OFF (no re-walk source; fPowAllowMinDifficultyBlocks is true).
    BOOST_CHECK_EQUAL(test.nBitsConnectInvariantHeight, 0);
    BOOST_CHECK(test.fPowAllowMinDifficultyBlocks);

    // DilV / regtest: fixed-nBits VDF chains — GetNextWorkRequired returns
    // genesisNBits for every height, so the invariant reduces to
    // "nBits == genesisNBits" and is safe from height 1. These are the chains
    // the finding is actually about: a VDF block's nBits gets no other
    // hard-side bound anywhere in the codebase.
    BOOST_CHECK_EQUAL(dilv.nBitsConnectInvariantHeight, 1);
    BOOST_CHECK_EQUAL(reg.nBitsConnectInvariantHeight, 1);
    BOOST_CHECK(dilv.IsDilV());
}

// ---- F1(i): target-sanity is UNCONDITIONAL at the connect seam --------------

// The round-2b IsValidPoWTarget check rides inside CheckProofOfWorkDFMP, which
// ConnectTip only calls under `if (!skipValidation)`. Split out, it must now
// reject a zero / overflow / over-easy nBits on EVERY connect, reorg included.
// The parent carries the SAME bogus nBits so the retarget invariant would be
// satisfied — the ONLY check that can reject is target sanity. (Mutation:
// delete the IsValidPoWTarget block in ConnectTip => the reorg arms return
// true => RED.)
BOOST_FIXTURE_TEST_CASE(cc_r2c_connect_pow_target_sanity_unconditional, ChainParamsFixture) {
    UtxoOptIn optIn;
    Dilithion::g_chainParams->dfmpActivationHeight = 999999999;

    const uint32_t BAD[] = { 0x2000ffff,   // target > powLimit
                             0x21000001,   // size 33 => overflow => zero target
                             0x1d000000,   // zero mantissa
                             0x00000000 }; // zero
    uint32_t nonce = 100;
    for (uint32_t bits : BAD) {
        uint256 tgt;
        BOOST_REQUIRE(!IsValidPoWTarget(bits, tgt));
        // Parent AND child carry the same nBits => GetNextWorkRequired returns
        // exactly this value => the retarget invariant is SATISFIED.
        ConnectTipPair t(bits, bits, nonce++);
        BOOST_CHECK_MESSAGE(!t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/true),
            "invalid PoW-target encoding must be rejected on the REORG path, nBits=" << bits);
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0);
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0);
    }
    // Positive control at the boundary: powLimit itself is a VALID encoding and
    // connects on the reorg path.
    {
        ConnectTipPair t(MAX_DIFFICULTY_BITS, MAX_DIFFICULTY_BITS, nonce++);
        BOOST_CHECK(t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/true));
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0);
    }
}

// ---- F2(a): checkpoint-anchor evidence is TRI-state -------------------------

// IsCheckpointAnchored returned false both when the anchoring checkpoint proves
// the block is NOT canonical AND when the checkpoint header simply is not in
// mapBlockIndex yet (reindex / pre-headers-sync). The second case is absence of
// evidence; collapsing it silently disabled the DFMP assume-valid skip and any
// resulting false reject was PERSISTED as BLOCK_FAILED_VALID — permanently
// exiling canonical AVH-window history.
//
// Decision (F2a): keep running every check (no security relaxation) but refuse
// to PERSIST a DFMP-family verdict reached with INDETERMINATE evidence.
//
// Mutation: fold INDETERMINATE back into NOT_ANCHORED (or drop the
// BrandDFMPFamilyFailure guard) => arm (a) below persists FAILED_VALID => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2c_checkpoint_anchor_tristate, ChainParamsFixture) {
    UtxoOptIn optIn;
    // Mainnet defaults: dfmpActivationHeight == 0 and dfmpAssumeValidHeight ==
    // 44000, so a height-1 legacy block with NO MIK in its coinbase fails
    // CheckProofOfWorkDFMP — a DFMP-family rejection, which is exactly the
    // class whose branding F2 governs.
    BOOST_REQUIRE_EQUAL(Dilithion::g_chainParams->dfmpActivationHeight, 0);
    BOOST_REQUIRE(Dilithion::g_chainParams->dfmpAssumeValidHeight > 1);
    BOOST_REQUIRE(!Dilithion::g_chainParams->checkpoints.empty());

    const uint32_t BITS = 0x1d00ffff;

    // (a) Checkpoints SHIPPED but none of them indexed => INDETERMINATE =>
    //     reject, but DO NOT persist the verdict.
    {
        ConnectTipPair t(BITS, BITS, /*nonce=*/200);
        BOOST_CHECK_MESSAGE(t.cs.GetCheckpointAnchorState(1, t.child->GetBlockHash()) ==
                            CChainState::CheckpointAnchorState::INDETERMINATE,
            "an unindexed anchoring checkpoint must read as INDETERMINATE");
        BOOST_CHECK(!t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/false));
        BOOST_CHECK_MESSAGE((t.child->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
            "a DFMP verdict reached WITHOUT anchor evidence must not be persisted");
        BOOST_CHECK((t.child->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0);
    }
    // (b) NO checkpoint above the height at all => NOT_ANCHORED (a permanent,
    //     config-determined fact) => reject AND persist, exactly as before.
    {
        Dilithion::g_chainParams->checkpoints.clear();
        ConnectTipPair t(BITS, BITS, /*nonce=*/201);
        BOOST_CHECK(t.cs.GetCheckpointAnchorState(1, t.child->GetBlockHash()) ==
                    CChainState::CheckpointAnchorState::NOT_ANCHORED);
        BOOST_CHECK(!t.cs.ConnectTip(t.child, t.childBlk, /*skipValidation=*/false));
        BOOST_CHECK_MESSAGE((t.child->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0,
            "with evidence available, a DFMP verdict is still branded permanently");
    }
    // (c) The tri-state's ANCHORED arm still resolves: pin a checkpoint at the
    //     child's own height/hash, index it, and the state becomes ANCHORED
    //     (which is what re-enables the assume-valid skip).
    {
        ConnectTipPair t(BITS, BITS, /*nonce=*/202);
        Dilithion::g_chainParams->checkpoints.clear();
        Dilithion::g_chainParams->checkpoints.emplace_back(1, t.child->GetBlockHash());
        BOOST_CHECK(t.cs.GetCheckpointAnchorState(1, t.child->GetBlockHash()) ==
                    CChainState::CheckpointAnchorState::ANCHORED);
        // A DIFFERENT hash at the same height is provably NOT anchored.
        BOOST_CHECK(t.cs.GetCheckpointAnchorState(1, MakeHash(0x5e)) ==
                    CChainState::CheckpointAnchorState::NOT_ANCHORED);
        // And the legacy boolean wrapper agrees with the tri-state.
        BOOST_CHECK(t.cs.IsCheckpointAnchored(1, t.child->GetBlockHash()));
        BOOST_CHECK(!t.cs.IsCheckpointAnchored(1, MakeHash(0x5e)));
    }
}

// ---- F2(b): every network's AVH is covered by a shipped checkpoint ----------

// The coverage invariant: dfmpAssumeValidHeight > 0 requires the HIGHEST
// shipped checkpoint to be at or above it, otherwise blocks in the band
// (highest checkpoint, AVH] can NEVER be proven anchored and a synced node runs
// identity-dependent DFMP checks on canonical history the network never
// enforced them on. Testnet shipped AVH 86,850 against a highest checkpoint of
// 86,000 — an 850-block dead zone, closed by lowering the knob to 86,000.
// Regtest inherits the testnet baseline and then CLEARS every checkpoint, so
// its AVH is now 0.
//
// Mutation: restore testnet's AVH to 86,850 (or regtest's to the inherited
// value) => this test RED, and both node binaries refuse to start.
BOOST_AUTO_TEST_CASE(cc_r2c_dfmp_avh_checkpoint_coverage) {
    struct { const char* name; Dilithion::ChainParams p; } nets[] = {
        { "mainnet", Dilithion::ChainParams::Mainnet() },
        { "testnet", Dilithion::ChainParams::Testnet() },
        { "dilv",    Dilithion::ChainParams::DilV()    },
        { "regtest", Dilithion::ChainParams::Regtest()  },
    };
    for (auto& n : nets) {
        std::string err;
        BOOST_CHECK_MESSAGE(n.p.ValidateAssumeValidCheckpoints(err),
            n.name << ": shipped params must satisfy the assume-valid invariants: " << err);
        if (n.p.dfmpAssumeValidHeight > 0) {
            BOOST_CHECK_MESSAGE(
                n.p.GetHighestCheckpointHeight() >= n.p.dfmpAssumeValidHeight,
                n.name << ": AVH " << n.p.dfmpAssumeValidHeight
                       << " exceeds highest checkpoint "
                       << n.p.GetHighestCheckpointHeight());
        }
    }
    // The guard is load-bearing, not vacuous: raising AVH one block past the
    // highest checkpoint must FAIL.
    {
        Dilithion::ChainParams p = Dilithion::ChainParams::Mainnet();
        p.dfmpAssumeValidHeight = p.GetHighestCheckpointHeight() + 1;
        std::string err;
        BOOST_CHECK_MESSAGE(!p.ValidateAssumeValidCheckpoints(err),
            "AVH above the highest checkpoint must be rejected");
        BOOST_CHECK(err.find("dfmpAssumeValidHeight") != std::string::npos);
    }
    // Exactly AT the highest checkpoint is allowed (boundary control).
    {
        Dilithion::ChainParams p = Dilithion::ChainParams::Mainnet();
        p.dfmpAssumeValidHeight = p.GetHighestCheckpointHeight();
        std::string err;
        BOOST_CHECK_MESSAGE(p.ValidateAssumeValidCheckpoints(err), err);
    }
}

// ---- F3: MIK-expiration "state unavailable" is not a block verdict ----------

// CheckMIKExpiration fails closed on an unavailable identity DB. ConnectTip
// branded that BLOCK_FAILED_VALID, so a node whose identity DB failed to load
// would permanently exile valid blocks once the rule activates. The
// pfStateUnavailable out-param separates "this node cannot evaluate the rule"
// from "this block is invalid".
//
// Latent today (mikExpirationActivationHeight is 999,999,999 on every network),
// so the KAT drives activation down explicitly. Mutation: always leave
// pfStateUnavailable false => arm (a) reports a block verdict => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2c_mik_expiration_state_unavailable, ChainParamsFixture) {
    BOOST_REQUIRE(DFMP::g_identityDb == nullptr);   // no identity DB in unit tests
    Dilithion::g_chainParams->mikExpirationActivationHeight = 1;

    // (a) A reference-block coinbase with NO identity DB => refusal, flagged as
    //     state-unavailable.
    {
        CBlock blk = MakeBlock({ CoinbaseWithMIK(Subsidy(5), 5, /*isRegistration=*/false) });
        std::string err; bool unavailable = false;
        BOOST_CHECK(!CheckMIKExpiration(blk, 5, err, &unavailable));
        BOOST_CHECK_MESSAGE(unavailable,
            "an unloaded identity DB is a NODE problem, not a block verdict: " << err);
    }
    // (b) A structurally invalid block (empty vtx) => refusal, NOT flagged:
    //     that IS a block verdict and must still be branded.
    {
        CBlock empty; empty.nVersion = CBlockHeader::VDF_VERSION;
        std::string err; bool unavailable = true;   // seeded true to prove it is cleared
        BOOST_CHECK(!CheckMIKExpiration(empty, 5, err, &unavailable));
        BOOST_CHECK_MESSAGE(!unavailable,
            "a malformed block is a genuine verdict, not a state problem");
    }
    // (c) A registration coinbase passes without touching the identity DB, and
    //     the flag stays false (positive control).
    {
        CBlock blk = MakeBlock({ CoinbaseWithMIK(Subsidy(5), 5, /*isRegistration=*/true) });
        std::string err; bool unavailable = true;
        BOOST_CHECK_MESSAGE(CheckMIKExpiration(blk, 5, err, &unavailable), err);
        BOOST_CHECK(!unavailable);
    }
    // (d) Pre-activation the rule is inert and the flag is false.
    {
        Dilithion::g_chainParams->mikExpirationActivationHeight = 999999999;
        CBlock empty; empty.nVersion = CBlockHeader::VDF_VERSION;
        std::string err; bool unavailable = true;
        BOOST_CHECK(CheckMIKExpiration(empty, 5, err, &unavailable));
        BOOST_CHECK(!unavailable);
    }
}

// ---- F6: an UNLOADED identity DB is not a block verdict (DFMP path) ---------

// Round-2d. The MIK-expiration fix covered this for CheckMIKExpiration
// and the UTXO-lookup fix likewise, but CheckProofOfWorkDFMP kept returning a bare
// `false` when DFMP::g_identityDb was null — and ConnectTip branded that
// BLOCK_FAILED_VALID. On a SYNCED DIL node (skipDFMPPenalty false) whose
// identity DB failed to open, a rule-conformant block would be permanently
// exiled along with every descendant (BLOCK_FAILED_CHILD), unrecoverable
// without index surgery. This is the LIVE DIL mainnet path — DilV/VDF blocks
// short-circuit before this arm.
//
// Mutation: drop the `*pfStateUnavailable = true` assignment in pow.cpp's
// identity-DB-null arm => arm (a) reports a block verdict => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2d_dfmp_identity_db_state_unavailable, ChainParamsFixture) {
    BOOST_REQUIRE(DFMP::g_identityDb == nullptr);   // no identity DB in unit tests

    const int kHeight = 5;
    Dilithion::g_chainParams->dfmpActivationHeight = 1;

    // A REFERENCE (non-registration) MIK coinbase forces the identity-DB
    // lookup arm; a registration coinbase derives the identity instead.
    CBlock blk = MakeBlock({ CoinbaseWithMIK(Subsidy(kHeight), kHeight, /*isRegistration=*/false) });
    const uint256 h = blk.GetHash();

    // (a) Synced node (fInitialBlockDownload=false, fCheckpointAnchored=false
    //     => no assume-valid skip) with no identity DB, and a block that DID
    //     the proof-of-work: refusal flagged as state-unavailable, NOT a
    //     verdict about the block.
    //
    //     round-2f: this arm previously used the default nBits (0x1d00ffff)
    //     with an un-ground nonce — i.e. a block with INVALID PoW — and still
    //     asserted `unavailable == true`. That assertion was itself the bug:
    //     it certified the laundering path as correct. The arm now uses
    //     powLimit as nBits so a trivial nonce genuinely satisfies
    //     hash < target, which is the only case that should ever be treated
    //     as state-unavailable.
    //     CheckProofOfWorkDFMP takes the hash as a PARAMETER rather than
    //     recomputing it, so both arms below pin the PoW outcome exactly
    //     instead of depending on what a particular header happens to hash to.
    //     (An earlier draft set nBits to powLimit and used the block's real
    //     hash, assuming that was "trivially met". It is not — powLimit is a
    //     target of ~2^244, so a random hash satisfies it only ~1 time in
    //     4096. That arm was both wrong and flaky.)
    {
        uint256 lowHash; std::memset(lowHash.data, 0x00, 32);   // < any valid target
        bool unavailable = false;
        BOOST_CHECK(!CheckProofOfWorkDFMP(blk, lowHash, blk.nBits, kHeight,
                                          /*activationHeight=*/1,
                                          /*fInitialBlockDownload=*/false,
                                          /*fCheckpointAnchored=*/false,
                                          &unavailable));
        BOOST_CHECK_MESSAGE(unavailable,
            "an unloaded identity DB is a NODE fault for a block that did the "
            "work — branding it exiles canonical blocks permanently");
    }

    // (a2) THE BASE-POW GUARD. A block that fails BASE PROOF-OF-WORK must
    //      NEVER be flagged state-unavailable, even while the identity DB is
    //      down. The identity-DB arm sits BEFORE the hash<target check, so
    //      the gate is what keeps a block with insufficient work classified
    //      as invalid rather than as merely unverifiable (the arrival seams
    //      return before Misbehaving() and InvalidateHeader() for the latter).
    //      Mutation: drop the HashLessThan gate in pow.cpp => RED.
    {
        uint256 highHash; std::memset(highHash.data, 0xFF, 32);  // > any valid target
        bool unavailable = true;             // seeded true to prove it is cleared
        BOOST_CHECK(!CheckProofOfWorkDFMP(blk, highHash, blk.nBits, kHeight,
                                          /*activationHeight=*/1,
                                          /*fInitialBlockDownload=*/false,
                                          /*fCheckpointAnchored=*/false,
                                          &unavailable));
        BOOST_CHECK_MESSAGE(!unavailable,
            "a block that fails base PoW is a VERDICT and must stay brandable "
            "and bannable even while the identity DB is unavailable — "
            "otherwise the escape hatch is a free invalid-block spam channel");
    }

    // (b) A genuine block verdict must NOT be laundered into the new
    //     state-unavailable escape hatch. An over-easy nBits is rejected by
    //     IsValidPoWTarget before any DB access; the flag stays false so
    //     ConnectTip still brands it. Seeded true to prove it is cleared.
    {
        CBlock bad = blk;
        bad.nBits = 0x2000ffff;              // target > powLimit => invalid
        bool unavailable = true;
        BOOST_CHECK(!CheckProofOfWorkDFMP(bad, bad.GetHash(), bad.nBits, kHeight,
                                          /*activationHeight=*/1,
                                          /*fInitialBlockDownload=*/false,
                                          /*fCheckpointAnchored=*/false,
                                          &unavailable));
        BOOST_CHECK_MESSAGE(!unavailable,
            "an over-easy nBits is a genuine verdict and must stay brandable");
    }

    // (c) The out-param is optional: the legacy 7-arg call must still compile
    //     and behave identically (no caller is silently changed).
    {
        BOOST_CHECK(!CheckProofOfWorkDFMP(blk, h, blk.nBits, kHeight, 1, false, false));
    }
}

// ---- an UNREADABLE chainstate is not a block verdict --------------------

// ConnectBlockChecks turned every failed UTXO lookup into BLOCK_FAILED_VALID.
// CUTXOSet::GetUTXO returns a bare false for FOUR conditions — db-not-open, a
// non-NotFound LevelDB status, a corrupt record, and a genuine miss — and only
// the last is a statement about the block. Branding the other three undercuts
// the BUG #277 UTXO-corruption recovery path, which deliberately does NOT brand
// blocks when the UTXO layer misbehaves, and it is materially reachable on the
// REORG path where DisconnectTip has just rolled the set back.
//
// Mutation: route UNAVAILABLE back through the NOT_FOUND branch => arm (a)
// reports a block verdict => RED.
BOOST_FIXTURE_TEST_CASE(cc_r2c_utxo_unavailable_is_not_a_verdict, ChainParamsFixture) {
    const uint32_t H = 2;
    Key k = MakeKey();
    COutPoint prev(MakeHash(0xC4), 0);
    CTransactionRef spend = Spend(prev, 90 * COIN, DummyP2PKH(0x02), &k);
    CBlock block = MakeBlock({ Coinbase(Subsidy(H), H), spend });

    // (a) CLOSED UTXO set — the layer cannot answer => UNAVAILABLE.
    {
        CUTXOSet closed;                       // never Open()ed
        BOOST_REQUIRE(!closed.IsOpen());
        std::string err; bool unavailable = false;
        BOOST_CHECK(!ConnectBlockChecks(block, closed, H, /*fVerifyScripts=*/false,
                                        err, &unavailable));
        BOOST_CHECK_MESSAGE(unavailable,
            "an unreadable chainstate is a NODE problem, not a block verdict: " << err);
    }
    // (b) OPEN but empty UTXO set — the coin is provably absent => NOT_FOUND,
    //     a genuine consensus rejection that must still be branded.
    {
        CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
        std::string err; bool unavailable = true;   // seeded true to prove it is cleared
        BOOST_CHECK(!ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/false,
                                        err, &unavailable));
        BOOST_CHECK_MESSAGE(!unavailable,
            "a spend of a non-existent output IS a block verdict: " << err);
        BOOST_CHECK(err.find("input not found") != std::string::npos);
        utxo.Close(); CleanupUTXO(path);
    }
    // (c) The same block with the coin PRESENT is accepted — proves (a)/(b) are
    //     attributable to the lookup and not to some other structural failure.
    {
        CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
        BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k.spk), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        std::string err; bool unavailable = true;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/true,
                                               err, &unavailable), err);
        BOOST_CHECK(!unavailable);
        utxo.Close(); CleanupUTXO(path);
    }
    // (d) The tri-state itself: closed set => UNAVAILABLE; open+empty =>
    //     NOT_FOUND; open+present => FOUND.
    {
        CUTXOEntry e;
        CUTXOSet closed;
        BOOST_CHECK(closed.LookupUTXO(prev, e) == CUTXOSet::LookupResult::UNAVAILABLE);

        CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
        BOOST_CHECK(utxo.LookupUTXO(prev, e) == CUTXOSet::LookupResult::NOT_FOUND);
        BOOST_REQUIRE(utxo.AddUTXO(prev, CTxOut(100 * COIN, k.spk), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        BOOST_CHECK(utxo.LookupUTXO(prev, e) == CUTXOSet::LookupResult::FOUND);
        utxo.Close(); CleanupUTXO(path);
    }
}

// Lookups at keys in the "undo_" range.
namespace undo_key_range {

uint256 BlockHashFor(uint8_t seed) {
    uint256 h;
    for (int i = 0; i < 32; i++) h.data[i] = (uint8_t)(seed + 7 * i + 1);
    return h;
}

std::string UndoKeyOf(const uint256& h) {
    std::string k = "undo_";
    k.append(reinterpret_cast<const char*>(h.data), 32);
    return k;
}

// The outpoint whose lookup key is the given key.
COutPoint OutpointForKey(const std::string& key) {
    BOOST_REQUIRE(key.size() == 37 && key[0] == 'u');
    uint256 txid;
    memcpy(txid.data, key.data() + 1, 32);
    uint32_t n = 0;
    memcpy(&n, key.data() + 33, 4);
    return COutPoint(txid, n);
}

// Byte-for-byte reconstruction of CUTXOSet::SerializeOutPoint (private).
std::string LookupKeyOf(const COutPoint& o) {
    std::string key;
    key.push_back('u');
    key.append(reinterpret_cast<const char*>(o.hash.begin()), 32);
    uint32_t n = o.n;
    key.append(reinterpret_cast<const char*>(&n), 4);
    return key;
}

std::string Hex(const std::string& s) {
    static const char* d = "0123456789abcdef";
    std::string r;
    for (unsigned char c : s) { r.push_back(d[c >> 4]); r.push_back(d[c & 15]); }
    return r;
}

// Raw access; the coin set at `path` must be closed.
bool RawGet(const std::string& path, const std::string& key, std::string& val) {
    leveldb::DB* raw = nullptr;
    leveldb::Options opts; opts.create_if_missing = false;
    if (!leveldb::DB::Open(opts, path, &raw).ok()) return false;
    std::unique_ptr<leveldb::DB> own(raw);
    return own->Get(leveldb::ReadOptions(), key, &val).ok();
}
bool RawPut(const std::string& path, const std::string& key, const std::string& val) {
    leveldb::DB* raw = nullptr;
    leveldb::Options opts; opts.create_if_missing = false;
    if (!leveldb::DB::Open(opts, path, &raw).ok()) return false;
    std::unique_ptr<leveldb::DB> own(raw);
    return own->Put(leveldb::WriteOptions(), key, val).ok();
}

// Seed `nSpends` confirmed coins, connect a block (coinbase + one spend each)
// at height 2 under hash `h`. Returns the seeded outpoints.
std::vector<COutPoint> BuildAppliedBlock(CUTXOSet& utxo, int nSpends,
                                         const uint256& h, CBlock& blockOut)
{
    std::vector<COutPoint> seeded;
    for (int i = 0; i < nSpends; i++) {
        COutPoint c(MakeHash((uint8_t)(0xC0 + i)), 0);
        BOOST_REQUIRE(utxo.AddUTXO(c, CTxOut(10 * COIN, DummyP2PKH(0x11)), 1, false));
        seeded.push_back(c);
    }
    BOOST_REQUIRE(utxo.Flush());
    const uint32_t H = 2;
    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H), H) };
    for (int i = 0; i < nSpends; i++)
        txs.push_back(Spend(seeded[i], 9 * COIN, DummyP2PKH((uint8_t)(0x30 + i)), nullptr));
    blockOut = MakeBlock(txs);
    BOOST_REQUIRE(utxo.ApplyBlock(blockOut, H, h));
    return seeded;
}

}  // namespace undo_key_range

// K1 + K5
BOOST_FIXTURE_TEST_CASE(lookup_in_the_undo_key_range_is_not_found_and_changes_nothing, ChainParamsFixture) {
    using namespace undo_key_range;
    std::string path;
    const uint256 h = BlockHashFor(0x20);
    CBlock block;
    std::vector<COutPoint> seeded;
    {
        CUTXOSet utxo; path = OpenTempUTXO(utxo);
        seeded = BuildAppliedBlock(utxo, 2, h, block);
        CBlockUndo u;
        BOOST_REQUIRE_MESSAGE(utxo.ReadUndoBlock(h, u), "undo record must exist for the applied block");
        utxo.Close();
    }
    const COutPoint P = OutpointForKey(UndoKeyOf(h));
    const std::string undoKey = UndoKeyOf(h);
    BOOST_CHECK_EQUAL(LookupKeyOf(P).size(), 37u);
    BOOST_TEST_MESSAGE("K1 lookup key hex=" << Hex(LookupKeyOf(P)));
    BOOST_REQUIRE_MESSAGE(LookupKeyOf(P) == undoKey,
        "set-up: the lookup key must be in the undo key range: key=" << Hex(LookupKeyOf(P)));
    std::string before, viaP;
    BOOST_REQUIRE(RawGet(path, undoKey, before));
    BOOST_REQUIRE(RawGet(path, LookupKeyOf(P), viaP));
    BOOST_CHECK(before == viaP);

    {
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CUTXOEntry e;
        BOOST_CHECK_MESSAGE(utxo.LookupUTXO(P, e) == CUTXOSet::LookupResult::NOT_FOUND,
            "LookupUTXO in the undo key range must be NOT_FOUND");
        BOOST_CHECK_MESSAGE(!utxo.GetUTXO(P, e), "GetUTXO in the undo key range must be false");
        BOOST_CHECK_MESSAGE(!utxo.HaveUTXO(P), "HaveUTXO in the undo key range must be false");
        utxo.Close();
    }

    // K5: nothing was cached or altered by the lookups.
    std::string after;
    BOOST_REQUIRE(RawGet(path, undoKey, after));
    BOOST_CHECK_MESSAGE(before == after, "stored bytes in the undo key range must be unchanged by the lookups");
    {
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CBlockUndo u;
        BOOST_CHECK(utxo.ReadUndoBlock(h, u));
        BOOST_CHECK_MESSAGE(utxo.UndoBlock(block, h), "UndoBlock must still succeed");
        CUTXOEntry e;
        for (const auto& c : seeded)
            BOOST_CHECK_MESSAGE(utxo.GetUTXO(c, e), "UndoBlock must restore the pre-block coin");
        utxo.Close();
    }
    CleanupUTXO(path);
}

// K2 control
BOOST_FIXTURE_TEST_CASE(lookup_of_an_absent_outpoint_is_not_found, ChainParamsFixture) {
    CUTXOSet utxo; std::string path = OpenTempUTXO(utxo);
    BOOST_REQUIRE(utxo.AddUTXO(COutPoint(MakeHash(0x01), 0), CTxOut(COIN, DummyP2PKH(0x11)), 1, false));
    BOOST_REQUIRE(utxo.Flush());
    CUTXOEntry e;
    BOOST_CHECK(utxo.LookupUTXO(COutPoint(MakeHash(0x77), 5), e) == CUTXOSet::LookupResult::NOT_FOUND);
    BOOST_CHECK(!utxo.GetUTXO(COutPoint(MakeHash(0x77), 5), e));
    BOOST_CHECK(!utxo.HaveUTXO(COutPoint(MakeHash(0x77), 5)));
    utxo.Close(); CleanupUTXO(path);
}

// K3 control
BOOST_FIXTURE_TEST_CASE(lookup_of_a_damaged_coin_entry_is_unavailable, ChainParamsFixture) {
    using namespace undo_key_range;
    std::string path;
    const COutPoint q(MakeHash(0x5A), 3);
    {
        CUTXOSet utxo; path = OpenTempUTXO(utxo);
        BOOST_REQUIRE(utxo.AddUTXO(q, CTxOut(COIN, DummyP2PKH(0x11)), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        utxo.Close();
    }
    BOOST_REQUIRE(RawPut(path, LookupKeyOf(q), std::string("\x01\x02", 2)));
    CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
    CUTXOEntry e;
    BOOST_CHECK_MESSAGE(utxo.LookupUTXO(q, e) == CUTXOSet::LookupResult::UNAVAILABLE,
        "a damaged coin entry must stay UNAVAILABLE");
    utxo.Close(); CleanupUTXO(path);
}

// K4: undo record of a coinbase-only block (0 entries), of 1 spend, of 3 spends.
BOOST_FIXTURE_TEST_CASE(block_spending_an_input_in_the_undo_key_range_is_invalid, ChainParamsBelowReservedHeight) {
    using namespace undo_key_range;
    for (int nSpends : {0, 1, 3}) {
        std::string path;
        const uint256 h = BlockHashFor((uint8_t)(0x40 + nSpends));
        {
            CUTXOSet utxo; path = OpenTempUTXO(utxo);
            CBlock applied;
            BuildAppliedBlock(utxo, nSpends, h, applied);
            CBlockUndo u;
            BOOST_REQUIRE_MESSAGE(utxo.ReadUndoBlock(h, u), "undo record present, nSpends=" << nSpends);
            utxo.Close();
        }
        const COutPoint P = OutpointForKey(UndoKeyOf(h));
        BOOST_REQUIRE(LookupKeyOf(P) == UndoKeyOf(h));

        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        const uint32_t H = 3;
        std::vector<CTransactionRef> txs = {
            Coinbase(Subsidy(H), H),
            Spend(P, 10 * COIN, DummyP2PKH(0x02), nullptr)
        };
        CBlock block = MakeBlock(txs);
        std::string err; bool unavailable = false;
        const bool ok = ConnectBlockChecks(block, utxo, H, /*fVerifyScripts=*/false, err, &unavailable);
        BOOST_CHECK_MESSAGE(!ok, "block must not connect, nSpends=" << nSpends);
        BOOST_CHECK_MESSAGE(!unavailable,
            "state-unavailable flag must be false (nSpends=" << nSpends << "), err: " << err);
        BOOST_CHECK_MESSAGE(err.find("input not found") != std::string::npos,
            "error must name a missing input (nSpends=" << nSpends << "), got: " << err);
        utxo.Close(); CleanupUTXO(path);
    }
}


// ----------------------------------------------------------------------------
// Rows A, B, C, D: lookups at keys in the "undo_" range.
// Each assertion message begins with its row id; "ROW <id> done" is logged when
// a row's checks have run.
// ----------------------------------------------------------------------------
namespace undo_key_range {

#define ROW_DONE(id) BOOST_TEST_MESSAGE("ROW " id " done")

struct CerrCapture {
    std::ostringstream buf;
    std::streambuf* saved;
    CerrCapture() : saved(std::cerr.rdbuf(buf.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(saved); }
    std::string Str() const { return buf.str(); }
};

size_t CountOf(const std::string& hay, const std::string& needle) {
    size_t n = 0, at = 0;
    while ((at = hay.find(needle, at)) != std::string::npos) { n++; at += needle.size(); }
    return n;
}
bool Has(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

const char* const kDamageLine =
    "[ERROR] CUTXOSet::LookupUTXO: damaged record in the undo key range";
const char* const kCorruptLine =
    "[ERROR] CUTXOSet::LookupUTXO: corrupt UTXO record for outpoint";

void PutLE32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    for (int i = 0; i < 4; i++) v[off + i] = (uint8_t)(x >> (8 * i));
}
void PutLE64(std::vector<uint8_t>& v, size_t off, uint64_t x) {
    for (int i = 0; i < 8; i++) v[off + i] = (uint8_t)(x >> (8 * i));
}

// An outpoint whose txid is "ndo_" followed by 28 bytes derived from `seed`.
COutPoint NdoOutpoint(uint8_t seed, uint32_t n) {
    uint256 t;
    memcpy(t.data, "ndo_", 4);
    for (int i = 4; i < 32; i++) t.data[i] = (uint8_t)(seed + i);
    return COutPoint(t, n);
}

// ParsingValue: a value at UndoKeyOf(Q2) that parses; the set is left closed.
std::string MakeParsingValue(const uint256& Q2, std::string& vOut) {
    CUTXOSet u; std::string path = OpenTempUTXO(u);
    std::vector<uint8_t> p(40, 0x5C);
    PutLE32(p, 0, 1);
    p[4] = 0;
    PutLE64(p, 5, 10 * COIN);
    PutLE32(p, 13, 55);
    BOOST_REQUIRE(u.WriteFramedUndoForTesting(Q2, p));
    u.Close();
    BOOST_REQUIRE(RawGet(path, UndoKeyOf(Q2), vOut));
    BOOST_REQUIRE_EQUAL(vOut.size(), 72u);
    uint8_t d[32];
    SHA3_256(reinterpret_cast<const uint8_t*>(vOut.data()), 40, d);
    BOOST_REQUIRE(memcmp(d, vOut.data() + 40, 32) == 0);
    BOOST_REQUIRE_EQUAL(17u + 55u, (unsigned)vOut.size());
    return path;
}

// ShortValue: 40 bytes at UndoKeyOf(Q) that do not parse; the set is left closed.
std::string MakeShortValue(uint32_t count, const uint256& Q) {
    CUTXOSet u; std::string path = OpenTempUTXO(u);
    u.Close();
    std::vector<uint8_t> v(40, 0x11);
    PutLE32(v, 0, count);
    PutLE32(v, 13, 24);
    uint8_t d[32];
    SHA3_256(v.data(), 8, d);
    BOOST_REQUIRE(memcmp(d, v.data() + 8, 32) != 0);
    BOOST_REQUIRE(RawPut(path, UndoKeyOf(Q), std::string(reinterpret_cast<const char*>(v.data()), v.size())));
    return path;
}

// A set with one real entry at `o` overwritten by 2 bytes; the set is left closed.
std::string MakeDamagedEntry(const COutPoint& o) {
    CUTXOSet u; std::string path = OpenTempUTXO(u);
    BOOST_REQUIRE(u.AddUTXO(o, CTxOut(COIN, DummyP2PKH(0x11)), 1, false));
    BOOST_REQUIRE(u.Flush());
    u.Close();
    BOOST_REQUIRE(RawPut(path, LookupKeyOf(o), std::string("\x01\x02", 2)));
    return path;
}

// Applied block under `h`; the set is left closed. Returns the outpoint of the lookup key.
std::string MakeAppliedSet(int nSpends, const uint256& h, CBlock& block) {
    CUTXOSet u; std::string path = OpenTempUTXO(u);
    BuildAppliedBlock(u, nSpends, h, block);
    BOOST_REQUIRE(u.Flush());
    u.Close();
    return path;
}

struct Verdict { bool ok; bool unavailable; std::string err; };
Verdict RunChecks(const CBlock& block, CUTXOSet& utxo, uint32_t H, bool verify) {
    Verdict v; v.unavailable = false;
    v.ok = ConnectBlockChecks(block, utxo, H, verify, v.err, &v.unavailable);
    return v;
}

// B6: the v4.5.2 oracle and ConnectBlockChecks agree on accept/reject; on a
// reject both errors name the input and the fixed function reports !unavailable.
void Differential(const std::string& label, const CBlock& block, CUTXOSet& utxo,
                  uint32_t H, bool verify) {
    const Verdict nw = RunChecks(block, utxo, H, verify);
    std::string oldErr;
    const bool oldOk = v452_oracle::ConnectBlockChecks(block, utxo, H, verify, oldErr);
    BOOST_CHECK_MESSAGE(nw.ok == oldOk,
        "B6 (" << label << "): accept/reject differs from the oracle: new ok=" << nw.ok
        << " (" << nw.err << ") oracle ok=" << oldOk << " (" << oldErr << ")");
    if (!oldOk) {
        BOOST_CHECK_MESSAGE(oldErr.find("input not found") != std::string::npos,
            "B6 (" << label << "): oracle error: " << oldErr);
        BOOST_CHECK_MESSAGE(nw.err.find("input not found") != std::string::npos,
            "B6 (" << label << "): error must contain 'input not found', got: " << nw.err);
        BOOST_CHECK_MESSAGE(!nw.unavailable,
            "B6 (" << label << "): the verdict must not be state-unavailable");
    }
}

// Group C skeleton: a height-1 child registered under `t`, hash pinned far below target.
CBlockIndex* AddChildIndex(ConnectTipPair& t, const std::vector<CTransactionRef>& txs,
                           uint32_t nonce, CBlock& blkOut) {
    blkOut = MakeBlock(txs);
    blkOut.nVersion = 1;
    blkOut.nTime = 1700000240u;
    blkOut.nBits = 0x1d00ffff;
    blkOut.nNonce = nonce;
    blkOut.hashPrevBlock = t.parentBlk.GetHash();
    auto idx = std::make_unique<CBlockIndex>();
    idx->nHeight = 1; idx->nStatus = 0;
    idx->nTime = blkOut.nTime; idx->nBits = blkOut.nBits;
    idx->header = blkOut;
    idx->pprev = t.parent;
    uint256 tiny; memset(tiny.data, 0, 32);
    tiny.data[16] = 1;
    tiny.data[17] = (uint8_t)nonce;
    tiny.data[18] = (uint8_t)(nonce >> 8);
    idx->phashBlock = tiny;
    CBlockIndex* raw = idx.get();
    BOOST_REQUIRE(t.cs.AddBlockIndex(raw->GetBlockHash(), std::move(idx)));
    return raw;
}

struct GroupCSet {
    std::string path;
    uint256 h;
    COutPoint P, q, ndo;
    Key key;
};
// Leaves the set closed: an applied block under h (1 spend), a damaged entry at q,
// and a real entry at an "ndo_" outpoint owned by key.
void BuildGroupCSet(GroupCSet& g) {
    g.h = BlockHashFor(0x20);
    g.key = MakeKey();
    CUTXOSet u; g.path = OpenTempUTXO(u);
    CBlock applied;
    BuildAppliedBlock(u, 1, g.h, applied);
    g.P = OutpointForKey(UndoKeyOf(g.h));
    g.q = COutPoint(MakeHash(0x5A), 3);
    g.ndo = NdoOutpoint(0x5D, 1);
    BOOST_REQUIRE(u.AddUTXO(g.q, CTxOut(COIN, DummyP2PKH(0x11)), 1, false));
    BOOST_REQUIRE(u.AddUTXO(g.ndo, CTxOut(10 * COIN, g.key.spk), 0, false));
    BOOST_REQUIRE(u.Flush());
    u.Close();
    BOOST_REQUIRE(RawPut(g.path, LookupKeyOf(g.q), std::string("\x01\x02", 2)));
}

void SetGroupCParams() {
    Dilithion::g_chainParams->dfmpActivationHeight = 999999999;
    Dilithion::g_chainParams->nBitsConnectInvariantHeight = 1;
}

const char* const kRejectedInputNotFound =
    "REJECTED by connect-path validator: ConnectBlockChecks: input not found";

// The lines an invalid-block verdict must not print.
void CheckNoFaultLines(const std::string& s, const char* row) {
    BOOST_CHECK_MESSAGE(!Has(s, "[ERROR] CUTXOSet::"), row << ": prints a [ERROR] CUTXOSet:: line");
    BOOST_CHECK_MESSAGE(!Has(s, "UTXO failure #"), row << ": prints 'UTXO failure #'");
    BOOST_CHECK_MESSAGE(!Has(s, "REFUSED by connect-path validator"), row << ": prints 'REFUSED by connect-path validator'");
    BOOST_CHECK_MESSAGE(!Has(s, "Chainstate problem, not a block verdict"), row << ": prints 'Chainstate problem, not a block verdict'");
    BOOST_CHECK_MESSAGE(!Has(s, "[CRITICAL]"), row << ": prints [CRITICAL]");
}

}  // namespace undo_key_range

// A2, A10
BOOST_FIXTURE_TEST_CASE(lookup_in_the_undo_key_range_that_does_not_parse_is_not_found, ChainParamsFixture) {
    using namespace undo_key_range;
    // A2
    {
        const uint256 h = BlockHashFor(0x20);
        CBlock block;
        std::string path = MakeAppliedSet(2, h, block);
        const COutPoint P = OutpointForKey(UndoKeyOf(h));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CUTXOEntry e;
        BOOST_CHECK_MESSAGE(utxo.LookupUTXO(P, e) == CUTXOSet::LookupResult::NOT_FOUND,
            "A2: first lookup must be NOT_FOUND");
        BOOST_CHECK_MESSAGE(utxo.LookupUTXO(P, e) == CUTXOSet::LookupResult::NOT_FOUND,
            "A2: second lookup must be NOT_FOUND");
        std::vector<CTransactionRef> txs; std::string derr;
        CBlockValidator v;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(block, txs, derr));
        for (const auto& tx : txs)
            for (uint32_t n = 0; n < tx->vout.size(); n++)
                BOOST_CHECK_MESSAGE(utxo.LookupUTXO(COutPoint(tx->GetHash(), n), e) == CUTXOSet::LookupResult::FOUND,
                    "A2: an output of the applied block must be FOUND");
        for (int i = 0; i < 2; i++)
            BOOST_CHECK_MESSAGE(utxo.LookupUTXO(COutPoint(MakeHash((uint8_t)(0xC0 + i)), 0), e) == CUTXOSet::LookupResult::NOT_FOUND,
                "A2: a seeded input spent by the applied block must be NOT_FOUND");
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("A2");
    }
    // A10
    {
        bool quiet = true;
        std::string seen;
        for (int nSpends : {0, 1, 3}) {
            const uint256 h = BlockHashFor((uint8_t)(0x41 + nSpends));
            CBlock block;
            std::string path = MakeAppliedSet(nSpends, h, block);
            const COutPoint P = OutpointForKey(UndoKeyOf(h));
            CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
            CUTXOEntry e;
            CerrCapture cap;
            utxo.LookupUTXO(P, e);
            utxo.LookupUTXO(P, e);
            utxo.GetUTXO(P, e);
            utxo.HaveUTXO(P);
            const std::string s = cap.Str();
            if (Has(s, "[ERROR]")) { quiet = false; seen += s; }
            utxo.Close(); CleanupUTXO(path);
        }
        {
            const uint256 Q = BlockHashFor(0x70);
            std::string path = MakeShortValue(0, Q);
            CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
            CUTXOEntry e;
            CerrCapture cap;
            utxo.LookupUTXO(OutpointForKey(UndoKeyOf(Q)), e);
            const std::string s = cap.Str();
            if (Has(s, "[ERROR]")) { quiet = false; seen += s; }
            utxo.Close(); CleanupUTXO(path);
        }
        BOOST_CHECK_MESSAGE(quiet, "A10: no [ERROR] line expected, captured: " << seen);
        ROW_DONE("A10");
    }
}

// A7a, A7b, A7c, A8
BOOST_FIXTURE_TEST_CASE(lookup_in_the_undo_key_range_reports_a_short_value_as_damage, ChainParamsFixture) {
    using namespace undo_key_range;
    const uint256 Q = BlockHashFor(0x70);
    struct Arm { const char* row; uint32_t count; bool expectLine; };
    const Arm arms[] = { {"A7a", 5000u, true}, {"A7b", 0u, false}, {"A7c", 81037119u, true} };
    for (const Arm& a : arms) {
        std::string path = MakeShortValue(a.count, Q);
        const COutPoint P = OutpointForKey(UndoKeyOf(Q));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CUTXOEntry e;
        std::string s1, s2, s3;
        CUTXOSet::LookupResult r;
        bool g, hv;
        { CerrCapture cap; r = utxo.LookupUTXO(P, e); s1 = cap.Str(); }
        { CerrCapture cap; g = utxo.GetUTXO(P, e); s2 = cap.Str(); }
        { CerrCapture cap; hv = utxo.HaveUTXO(P); s3 = cap.Str(); }
        BOOST_CHECK_MESSAGE(r == CUTXOSet::LookupResult::NOT_FOUND, a.row << ": LookupUTXO must be NOT_FOUND");
        BOOST_CHECK_MESSAGE(!g && !hv, a.row << ": GetUTXO / HaveUTXO must be false");
        for (const std::string* s : {&s1, &s2, &s3}) {
            if (a.expectLine) {
                BOOST_CHECK_MESSAGE(CountOf(*s, kDamageLine) == 1, a.row << ": exactly one damage line per lookup, got: " << *s);
                BOOST_CHECK_MESSAGE(!Has(*s, kCorruptLine), a.row << ": no corrupt-entry line, got: " << *s);
                BOOST_CHECK_MESSAGE(!Has(*s, "Size mismatch"), a.row << ": no 'Size mismatch', got: " << *s);
            } else {
                BOOST_CHECK_MESSAGE(!Has(*s, "[ERROR]"), a.row << ": no [ERROR] line, got: " << *s);
            }
        }
        utxo.Close(); CleanupUTXO(path);
        if (std::string(a.row) == "A7a") ROW_DONE("A7a");
        if (std::string(a.row) == "A7b") ROW_DONE("A7b");
        if (std::string(a.row) == "A7c") ROW_DONE("A7c");
    }
    // A8
    {
        const uint256 h = BlockHashFor(0x20);
        std::string path; CBlock block;
        {
            CUTXOSet u; path = OpenTempUTXO(u);
            BuildAppliedBlock(u, 1, h, block);
            BOOST_REQUIRE(u.CorruptUndoForTesting(h));
            u.Close();
        }
        const COutPoint P = OutpointForKey(UndoKeyOf(h));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CUTXOEntry e;
        std::string s; CUTXOSet::LookupResult r;
        { CerrCapture cap; r = utxo.LookupUTXO(P, e); s = cap.Str(); }
        BOOST_CHECK_MESSAGE(r == CUTXOSet::LookupResult::NOT_FOUND, "A8: LookupUTXO must be NOT_FOUND");
        BOOST_CHECK_MESSAGE(CountOf(s, kDamageLine) == 1, "A8: exactly one damage line, got: " << s);
        BOOST_CHECK_MESSAGE(!Has(s, kCorruptLine), "A8: no corrupt-entry line, got: " << s);
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("A8");
    }
}

// A4, A5, A6
BOOST_FIXTURE_TEST_CASE(lookup_outside_the_undo_key_range_that_does_not_parse_is_unavailable, ChainParamsFixture) {
    using namespace undo_key_range;
    auto Arm = [&](const char* row, const COutPoint& o, bool expectDetail) {
        std::string path;
        {
            CUTXOSet u; path = OpenTempUTXO(u); u.Close();
        }
        BOOST_REQUIRE(RawPut(path, LookupKeyOf(o), std::string("\x01\x02", 2)));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CUTXOEntry e; std::string s; CUTXOSet::LookupResult r;
        { CerrCapture cap; r = utxo.LookupUTXO(o, e); s = cap.Str(); }
        BOOST_CHECK_MESSAGE(r == CUTXOSet::LookupResult::UNAVAILABLE, row << ": LookupUTXO must be UNAVAILABLE");
        BOOST_CHECK_MESSAGE(Has(s, kCorruptLine), row << ": corrupt-entry line expected, got: " << s);
        if (expectDetail)
            BOOST_CHECK_MESSAGE(Has(s, "Data too small (2 bytes)"), row << ": detail line expected, got: " << s);
        BOOST_CHECK_MESSAGE(!Has(s, kDamageLine), row << ": no damage line expected, got: " << s);
        utxo.Close(); CleanupUTXO(path);
    };
    // A4: the key of K3's outpoint.
    Arm("A4", COutPoint(MakeHash(0x5A), 3), true);
    ROW_DONE("A4");
    // A5: txid "ndoX" + 28 bytes (key bytes 75 6E 64 6F 58).
    {
        uint256 t; memset(t.data, 0x33, 32);
        memcpy(t.data, "ndoX", 4);
        Arm("A5", COutPoint(t, 1), true);
        ROW_DONE("A5");
    }
    // A6: txid "xundo_" + 26 bytes ("undo_" at key offset 2).
    {
        uint256 t; memset(t.data, 0x34, 32);
        memcpy(t.data, "xundo_", 6);
        Arm("A6", COutPoint(t, 1), true);
        ROW_DONE("A6");
    }
}

// A9, A12
BOOST_FIXTURE_TEST_CASE(lookup_parses_first_at_every_key, ChainParamsFixture) {
    using namespace undo_key_range;
    // A9
    {
        const COutPoint o = NdoOutpoint(0x5D, 1);
        const CTxOut out(5 * COIN, DummyP2PKH(0x11));
        std::string path;
        { CUTXOSet u; path = OpenTempUTXO(u);
          BOOST_REQUIRE(u.AddUTXO(o, out, 7, false)); BOOST_REQUIRE(u.Flush()); u.Close(); }
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CUTXOEntry e;
        for (int i = 0; i < 2; i++) {
            BOOST_CHECK_MESSAGE(utxo.LookupUTXO(o, e) == CUTXOSet::LookupResult::FOUND,
                "A9: lookup #" << i << " must be FOUND");
            BOOST_CHECK_MESSAGE(e.out.nValue == 5 * COIN && e.out.scriptPubKey == out.scriptPubKey &&
                                e.nHeight == 7 && !e.fCoinBase, "A9: entry must equal what was added");
        }
        utxo.Close();
        BOOST_REQUIRE(utxo.Open(path, false));
        BOOST_CHECK_MESSAGE(utxo.LookupUTXO(o, e) == CUTXOSet::LookupResult::FOUND,
            "A9: lookup after reopen must be FOUND");
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("A9");
    }
    // A12
    {
        const uint256 Q2 = BlockHashFor(0x60);
        std::string v;
        std::string path = MakeParsingValue(Q2, v);
        const COutPoint P = OutpointForKey(UndoKeyOf(Q2));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CUTXOEntry e;
        CerrCapture cap;
        for (int i = 0; i < 2; i++) {
            BOOST_CHECK_MESSAGE(utxo.LookupUTXO(P, e) == CUTXOSet::LookupResult::FOUND, "A12: lookup #" << i << " must be FOUND");
            BOOST_CHECK_MESSAGE(e.nHeight == 1 && !e.fCoinBase && e.out.nValue == 10 * COIN, "A12: parsed fields");
            BOOST_CHECK_MESSAGE(e.out.scriptPubKey.size() == 55 &&
                memcmp(e.out.scriptPubKey.data(), v.data() + 17, 55) == 0, "A12: script must be bytes 17..71");
        }
        BOOST_CHECK_MESSAGE(utxo.GetUTXO(P, e) && utxo.HaveUTXO(P), "A12: GetUTXO and HaveUTXO must be true");
        utxo.Close();
        BOOST_REQUIRE(utxo.Open(path, false));
        BOOST_CHECK_MESSAGE(utxo.LookupUTXO(P, e) == CUTXOSet::LookupResult::FOUND, "A12: lookup after reopen must be FOUND");
        utxo.Close();
        std::string after;
        BOOST_CHECK_MESSAGE(RawGet(path, UndoKeyOf(Q2), after) && after == v, "A12: stored bytes unchanged");
        BOOST_CHECK_MESSAGE(!Has(cap.Str(), "[ERROR]"), "A12: no [ERROR] line, got: " << cap.Str());
        CleanupUTXO(path);
        ROW_DONE("A12");
    }
}

// B2-B7, B9 (and B6, distributed over them)
BOOST_FIXTURE_TEST_CASE(connect_checks_input_in_the_undo_key_range, ChainParamsBelowReservedHeight) {
    using namespace undo_key_range;
    const uint32_t H = 3;
    // B6 over B1's three blocks.
    for (int nSpends : {0, 1, 3}) {
        const uint256 h = BlockHashFor((uint8_t)(0x40 + nSpends));
        CBlock applied;
        std::string path = MakeAppliedSet(nSpends, h, applied);
        const COutPoint P = OutpointForKey(UndoKeyOf(h));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CBlock block = MakeBlock({ Coinbase(Subsidy(H), H), Spend(P, 10 * COIN, DummyP2PKH(0x02), nullptr) });
        Differential("B1 nSpends=" + std::to_string(nSpends), block, utxo, H, false);
        utxo.Close(); CleanupUTXO(path);
    }
    // B2
    {
        Key k = MakeKey();
        const COutPoint o = NdoOutpoint(0x5D, 1);
        std::string path;
        { CUTXOSet u; path = OpenTempUTXO(u);
          BOOST_REQUIRE(u.AddUTXO(o, CTxOut(10 * COIN, k.spk), 1, false)); BOOST_REQUIRE(u.Flush()); u.Close(); }
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H), H), Spend(o, 9 * COIN, DummyP2PKH(0x02), &k) };
        CBlock block = MakeBlock(txs);
        const Verdict v = RunChecks(block, utxo, H, true);
        BOOST_CHECK_MESSAGE(v.ok && !v.unavailable, "B2: the block must connect, err: " << v.err);
        Differential("B2", block, utxo, H, true);
        const uint256 bh = BlockHashFor(0x62);
        CUTXOEntry e;
        BOOST_CHECK_MESSAGE(utxo.ApplyBlock(block, H, bh), "B2: ApplyBlock must succeed");
        BOOST_CHECK_MESSAGE(utxo.LookupUTXO(o, e) == CUTXOSet::LookupResult::NOT_FOUND, "B2: the spent entry must be NOT_FOUND");
        BOOST_CHECK_MESSAGE(utxo.LookupUTXO(COutPoint(txs[1]->GetHash(), 0), e) == CUTXOSet::LookupResult::FOUND, "B2: the new output must be FOUND");
        BOOST_CHECK_MESSAGE(utxo.UndoBlock(block, bh), "B2: UndoBlock must succeed");
        BOOST_CHECK_MESSAGE(utxo.LookupUTXO(o, e) == CUTXOSet::LookupResult::FOUND, "B2: UndoBlock must restore the entry");
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("B2");
    }
    // B3
    {
        const COutPoint q(MakeHash(0x5A), 3);
        std::string path = MakeDamagedEntry(q);
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CBlock block = MakeBlock({ Coinbase(Subsidy(H), H), Spend(q, 10 * COIN, DummyP2PKH(0x02), nullptr) });
        Verdict v;
        { CerrCapture cap; v = RunChecks(block, utxo, H, false); }
        BOOST_CHECK_MESSAGE(!v.ok && v.unavailable && v.err.find("UTXO lookup unavailable") != std::string::npos,
            "B3: must be refused as state-unavailable, ok=" << v.ok << " unavailable=" << v.unavailable << " err: " << v.err);
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("B3");
    }
    // B4 (and B6 for it)
    {
        const uint256 h = BlockHashFor(0x41);
        std::string path; CBlock applied;
        { CUTXOSet u; path = OpenTempUTXO(u);
          BuildAppliedBlock(u, 1, h, applied);
          BOOST_REQUIRE(u.DeleteUndoForTesting(h)); u.Close(); }
        const COutPoint P = OutpointForKey(UndoKeyOf(h));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CBlock block = MakeBlock({ Coinbase(Subsidy(H), H), Spend(P, 10 * COIN, DummyP2PKH(0x02), nullptr) });
        const Verdict v = RunChecks(block, utxo, H, false);
        BOOST_CHECK_MESSAGE(!v.ok && !v.unavailable && v.err.find("input not found") != std::string::npos,
            "B4: must be an input-not-found verdict, ok=" << v.ok << " unavailable=" << v.unavailable << " err: " << v.err);
        Differential("B4", block, utxo, H, false);
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("B4");
    }
    // B5 (and B6 for it)
    {
        const uint256 Q = BlockHashFor(0x70);
        std::string path = MakeShortValue(5000, Q);
        const COutPoint P = OutpointForKey(UndoKeyOf(Q));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CBlock block = MakeBlock({ Coinbase(Subsidy(H), H), Spend(P, 10 * COIN, DummyP2PKH(0x02), nullptr) });
        const Verdict v = RunChecks(block, utxo, H, false);
        BOOST_CHECK_MESSAGE(!v.ok && !v.unavailable && v.err.find("input not found") != std::string::npos,
            "B5: must be an input-not-found verdict, ok=" << v.ok << " unavailable=" << v.unavailable << " err: " << v.err);
        Differential("B5", block, utxo, H, false);
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("B5");
    }
    // B7
    {
        const uint256 h = BlockHashFor(0x41);
        CBlock applied;
        std::string path = MakeAppliedSet(1, h, applied);
        const COutPoint P = OutpointForKey(UndoKeyOf(h));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        std::vector<CTransactionRef> txs = { Coinbase(Subsidy(H), H), Spend(P, 10 * COIN, DummyP2PKH(0x02), nullptr) };
        CBlock block = MakeBlock(txs);
        std::string err; uint256 off;
        const TemplateCheckResult r = CheckBlockTemplate(block, utxo, H, err, &off);
        BOOST_CHECK_MESSAGE(r == TemplateCheckResult::FAIL_TX && off == txs[1]->GetHash(),
            "B7: must be FAIL_TX naming the spend, result=" << (int)r << " err: " << err);
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("B7");
    }
    // B9 (and B6 for it)
    {
        const uint256 Q2 = BlockHashFor(0x60);
        std::string v;
        std::string path = MakeParsingValue(Q2, v);
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CBlock block = MakeBlock({ Coinbase(Subsidy(H), H),
                                   Spend(OutpointForKey(UndoKeyOf(Q2)), 9 * COIN, DummyP2PKH(0x02), nullptr) });
        const Verdict nv = RunChecks(block, utxo, H, false);
        BOOST_CHECK_MESSAGE(nv.ok && !nv.unavailable, "B9: the block must connect, err: " << nv.err);
        std::string oerr;
        BOOST_CHECK_MESSAGE(v452_oracle::ConnectBlockChecks(block, utxo, H, false, oerr),
            "B9: the oracle must accept, err: " << oerr);
        Differential("B9", block, utxo, H, false);
        utxo.Close(); CleanupUTXO(path);
        ROW_DONE("B9");
        ROW_DONE("B6");
    }
}

// B8
BOOST_FIXTURE_TEST_CASE(connect_checks_input_in_the_undo_key_range_on_the_second_chain, dilithion_test::DilVParamsFixture) {
    using namespace undo_key_range;
    const uint32_t H = 3;
    for (int nSpends : {0, 1, 3}) {
        const uint256 h = BlockHashFor((uint8_t)(0x40 + nSpends));
        CBlock applied;
        std::string path = MakeAppliedSet(nSpends, h, applied);
        const COutPoint P = OutpointForKey(UndoKeyOf(h));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CBlock block = MakeBlock({ Coinbase(Subsidy(H), H), Spend(P, 10 * COIN, DummyP2PKH(0x02), nullptr) });
        const Verdict v = RunChecks(block, utxo, H, false);
        BOOST_CHECK_MESSAGE(!v.ok && !v.unavailable && v.err.find("input not found") != std::string::npos,
            "B8 (B1 nSpends=" << nSpends << "): ok=" << v.ok << " unavailable=" << v.unavailable << " err: " << v.err);
        utxo.Close(); CleanupUTXO(path);
    }
    {
        const uint256 Q = BlockHashFor(0x70);
        std::string path = MakeShortValue(5000, Q);
        const COutPoint P = OutpointForKey(UndoKeyOf(Q));
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CBlock block = MakeBlock({ Coinbase(Subsidy(H), H), Spend(P, 10 * COIN, DummyP2PKH(0x02), nullptr) });
        const Verdict v = RunChecks(block, utxo, H, false);
        BOOST_CHECK_MESSAGE(!v.ok && !v.unavailable && v.err.find("input not found") != std::string::npos,
            "B8 (B5): ok=" << v.ok << " unavailable=" << v.unavailable << " err: " << v.err);
        utxo.Close(); CleanupUTXO(path);
    }
    ROW_DONE("B8");
}

// C1, C2, C6
BOOST_FIXTURE_TEST_CASE(connect_tip_input_in_the_undo_key_range_is_an_invalid_block, ChainParamsBelowReservedHeight) {
    using namespace undo_key_range;
    SetGroupCParams();
    // C1, C2
    {
        GroupCSet g; BuildGroupCSet(g);
        ConnectTipPair t(0x1d00ffff, 0x1d00ffff, 200);
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(g.path, false));
        t.cs.SetUTXOSet(&utxo);
        CBlock blkB;
        CBlockIndex* B = AddChildIndex(t, { Coinbase(Subsidy(1), 1),
                                            Spend(g.P, 9 * COIN, DummyP2PKH(0x02), nullptr) }, 1, blkB);
        std::string all;
        bool failedEach = true, notHaltedEach = true, stampedAfterFirst = false, parentClean = true;
        for (int i = 0; i < 5; i++) {
            CerrCapture cap;
            const bool r = t.cs.ConnectTip(B, blkB);
            all += cap.Str();
            if (r) failedEach = false;
            if (t.cs.IsActivationHalted()) notHaltedEach = false;
            if (i == 0) {
                stampedAfterFirst = (B->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
                                    (B->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) == 0;
                parentClean = (t.parent->nStatus & CBlockIndex::BLOCK_FAILED_MASK) == 0;
            }
        }
        BOOST_CHECK_MESSAGE(failedEach, "C1: ConnectTip must be false on every call");
        BOOST_CHECK_MESSAGE(stampedAfterFirst, "C1: the block must carry BLOCK_FAILED_VALID and not BLOCK_VALID_CHAIN after the first call");
        BOOST_CHECK_MESSAGE(parentClean, "C1: the parent must carry no failed bit");
        BOOST_CHECK_MESSAGE(notHaltedEach, "C1: activation must not be halted after any call");
        {
            CerrCapture cap;
            t.cs.RecordUTXOFailure(1);
            t.cs.RecordUTXOFailure(1);
            BOOST_CHECK_MESSAGE(!t.cs.IsActivationHalted(), "C1: the failure counter must be 0 (two further failures must not halt)");
        }
        BOOST_CHECK_MESSAGE(CountOf(all, kRejectedInputNotFound) == 5,
            "C1: 'REJECTED ... input not found' must print 5 times, got " << CountOf(all, kRejectedInputNotFound));
        CheckNoFaultLines(all, "C1");
        ROW_DONE("C1");
        // C2: a valid coinbase-only sibling on the same chain object.
        {
            CBlock blkV;
            CBlockIndex* V = AddChildIndex(t, { Coinbase(Subsidy(1), 1) }, 2, blkV);
            bool r;
            { CerrCapture cap; r = t.cs.ConnectTip(V, blkV); }
            BOOST_CHECK_MESSAGE(r, "C2: the valid sibling must connect");
            BOOST_CHECK_MESSAGE((V->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0 &&
                                (V->nStatus & CBlockIndex::BLOCK_FAILED_MASK) == 0,
                "C2: the sibling must carry BLOCK_VALID_CHAIN and no failed bit");
            BOOST_CHECK_MESSAGE(!t.cs.IsActivationHalted(), "C2: activation must not be halted");
        }
        ROW_DONE("C2");
        utxo.Close(); CleanupUTXO(g.path);
    }
    // C6
    {
        GroupCSet g; BuildGroupCSet(g);
        ConnectTipPair t(0x1d00ffff, 0x1d00ffff, 202);
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(g.path, false));
        t.cs.SetUTXOSet(&utxo);
        CBlock blkB;
        CBlockIndex* B = AddChildIndex(t, { Coinbase(Subsidy(1), 1),
                                            Spend(g.P, 9 * COIN, DummyP2PKH(0x02), nullptr) }, 1, blkB);
        memset(t.parent->nChainWork.data, 0, 32); t.parent->nChainWork.data[0] = 1;
        memset(B->nChainWork.data, 0, 32);        B->nChainWork.data[0] = 2;
        t.cs.SetTipForTest(t.parent);
        std::string first, all;
        bool falseEach = true;
        for (int i = 0; i < 5; i++) {
            CerrCapture cap;
            bool reorg = false;
            const bool r = t.cs.ActivateBestChain(B, blkB, reorg);
            const std::string s = cap.Str();
            if (i == 0) first = s;
            all += s;
            if (r) falseEach = false;
        }
        BOOST_CHECK_MESSAGE(falseEach, "C6: ActivateBestChain must be false on every call");
        BOOST_CHECK_MESSAGE(Has(first, "REJECTED by connect-path validator") &&
                            Has(first, "Failed to connect block extending tip"),
            "C6: the first call must print the rejection and the connect-failure lines, got: " << first);
        CheckNoFaultLines(all, "C6");
        BOOST_CHECK_MESSAGE(!t.cs.IsActivationHalted(), "C6: activation must not be halted after the fifth call");
        utxo.Close(); CleanupUTXO(g.path);
        ROW_DONE("C6");
    }
}

// C3, C3b
BOOST_FIXTURE_TEST_CASE(connect_tip_unreadable_coin_entry_reaches_the_halt, ChainParamsBelowReservedHeight) {
    using namespace undo_key_range;
    SetGroupCParams();
    // C3
    {
        GroupCSet g; BuildGroupCSet(g);
        ConnectTipPair t(0x1d00ffff, 0x1d00ffff, 203);
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(g.path, false));
        t.cs.SetUTXOSet(&utxo);
        CBlock blkD;
        CBlockIndex* D = AddChildIndex(t, { Coinbase(Subsidy(1), 1),
                                            Spend(g.q, 9 * COIN, DummyP2PKH(0x02), nullptr) }, 3, blkD);
        { CerrCapture cap; (void)t.cs.ConnectTip(D, blkD); }
        { CerrCapture cap; (void)t.cs.ConnectTip(D, blkD); }
        BOOST_CHECK_MESSAGE(!t.cs.IsActivationHalted(), "C3: not halted after two calls");
        BOOST_CHECK_MESSAGE((D->nStatus & CBlockIndex::BLOCK_FAILED_MASK) == 0, "C3: D must be unstamped after two calls");
        { CerrCapture cap; (void)t.cs.ConnectTip(D, blkD); }
        BOOST_CHECK_MESSAGE(t.cs.IsActivationHalted(), "C3: halted after the third call");
        BOOST_CHECK_MESSAGE((D->nStatus & CBlockIndex::BLOCK_FAILED_MASK) == 0, "C3: D must be unstamped after the third call");
        BOOST_CHECK_MESSAGE(!t.cs.NeedsChainRebuild(), "C3: no rebuild requested");
        utxo.Close(); CleanupUTXO(g.path);
        ROW_DONE("C3");
    }
    // C3b: D, D, B, D
    {
        GroupCSet g; BuildGroupCSet(g);
        ConnectTipPair t(0x1d00ffff, 0x1d00ffff, 204);
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(g.path, false));
        t.cs.SetUTXOSet(&utxo);
        CBlock blkD, blkB;
        CBlockIndex* D = AddChildIndex(t, { Coinbase(Subsidy(1), 1),
                                            Spend(g.q, 9 * COIN, DummyP2PKH(0x02), nullptr) }, 3, blkD);
        CBlockIndex* B = AddChildIndex(t, { Coinbase(Subsidy(1), 1),
                                            Spend(g.P, 9 * COIN, DummyP2PKH(0x02), nullptr) }, 1, blkB);
        { CerrCapture cap; (void)t.cs.ConnectTip(D, blkD); }
        { CerrCapture cap; (void)t.cs.ConnectTip(D, blkD); }
        { CerrCapture cap; (void)t.cs.ConnectTip(B, blkB); }
        BOOST_CHECK_MESSAGE(!t.cs.IsActivationHalted(), "C3b: not halted after D, D, B");
        { CerrCapture cap; (void)t.cs.ConnectTip(D, blkD); }
        BOOST_CHECK_MESSAGE(t.cs.IsActivationHalted(), "C3b: halted after the fourth call");
        BOOST_CHECK_MESSAGE((B->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0, "C3b: B must be stamped");
        BOOST_CHECK_MESSAGE((D->nStatus & CBlockIndex::BLOCK_FAILED_MASK) == 0, "C3b: D must be unstamped");
        utxo.Close(); CleanupUTXO(g.path);
        ROW_DONE("C3b");
    }
}

// C4
BOOST_FIXTURE_TEST_CASE(connect_tip_control_coin_connects, ChainParamsBelowReservedHeight) {
    using namespace undo_key_range;
    SetGroupCParams();
    GroupCSet g; BuildGroupCSet(g);
    ConnectTipPair t(0x1d00ffff, 0x1d00ffff, 205);
    CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(g.path, false));
    t.cs.SetUTXOSet(&utxo);
    uint256 tail;
    memcpy(tail.data, LookupKeyOf(g.ndo).data() + 5, 32);
    BOOST_CHECK_MESSAGE(t.cs.GetBlockIndex(tail) == nullptr, "C4: set-up: the key tail must name no block in the chain object");
    std::vector<CTransactionRef> txs = { Coinbase(Subsidy(1), 1), Spend(g.ndo, 9 * COIN, DummyP2PKH(0x02), &g.key) };
    CBlock blk;
    CBlockIndex* C = AddChildIndex(t, txs, 4, blk);
    bool r;
    { CerrCapture cap; r = t.cs.ConnectTip(C, blk); }
    CUTXOEntry e;
    BOOST_CHECK_MESSAGE(r, "C4: ConnectTip must connect the block");
    BOOST_CHECK_MESSAGE(!utxo.GetUTXO(g.ndo, e), "C4: the spent entry must be gone");
    BOOST_CHECK_MESSAGE(utxo.GetUTXO(COutPoint(txs[1]->GetHash(), 0), e), "C4: the new output must be present");
    utxo.Close(); CleanupUTXO(g.path);
    ROW_DONE("C4");
}

// D1, D2
BOOST_FIXTURE_TEST_CASE(pool_and_rpc_lookup_in_the_undo_key_range_print_nothing, ChainParamsFixture) {
    using namespace undo_key_range;
    const uint256 h = BlockHashFor(0x20);
    CBlock applied;
    std::string path = MakeAppliedSet(1, h, applied);
    const COutPoint P = OutpointForKey(UndoKeyOf(h));
    // D1
    {
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        CTransactionRef tx = Spend(P, 9 * COIN, DummyP2PKH(0x02), nullptr);
        CTransactionValidator validator;
        CAmount fee = 0; std::string err; bool ok;
        std::string s;
        { CerrCapture cap; ok = validator.CheckTransactionInputs(*tx, utxo, 100, fee, err); s = cap.Str(); }
        BOOST_CHECK_MESSAGE(!ok && err.find("non-existent UTXO") != std::string::npos,
            "D1: must refuse with a non-existent-input error, got: " << err);
        BOOST_CHECK_MESSAGE(!Has(s, "[ERROR]"), "D1: no [ERROR] line, got: " << s);
        utxo.Close();
        ROW_DONE("D1");
    }
    // D2
    {
        CUTXOSet utxo; BOOST_REQUIRE(utxo.Open(path, false));
        const std::string dbPath = path + "_rpcdb";
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(dbPath, true));
        CChainState cs;
        CRPCServer srv(0);
        srv.RegisterBlockchain(&db);
        srv.RegisterChainState(&cs);
        srv.RegisterUTXOSet(&utxo);
        std::string res, s;
        {
            CerrCapture cap;
            res = srv.InvokeRPCForTest("gettxout",
                "{\"txid\":\"" + P.hash.GetHex() + "\",\"n\":" + std::to_string(P.n) + "}");
            s = cap.Str();
        }
        BOOST_CHECK_MESSAGE(res == "null", "D2: result must be null, got: " << res);
        BOOST_CHECK_MESSAGE(!Has(s, "[ERROR]"), "D2: no [ERROR] line, got: " << s);
        db.Close();
        CleanupUTXO(dbPath);
        utxo.Close();
        ROW_DONE("D2");
    }
    CleanupUTXO(path);
}


// ---- L4: the shape predicates (tier G11) --------------------------------------
// The compare is on the stored bytes 0..3 (6E 64 6F 5F), never on the displayed
// hex, which prints the bytes in reverse. Every message begins with the row id.
BOOST_AUTO_TEST_CASE(g11_shape_vectors) {
    auto make = [](uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t rest) {
        uint256 h;
        std::memset(h.data, rest, 32);
        h.data[0] = b0; h.data[1] = b1; h.data[2] = b2; h.data[3] = b3;
        return h;
    };
    // True for the four stored bytes with any rest.
    for (uint8_t rest : {0x00, 0x01, 0x5F, 0xFF}) {
        const uint256 h = make(0x6E, 0x64, 0x6F, 0x5F, rest);
        BOOST_CHECK_MESSAGE(IsUndoRangeTxid(h), "L4: true for 6E 64 6F 5F then " << int(rest) << " fill");
    }
    // False for each one-byte change at 0..3 (four arms).
    for (int pos = 0; pos < 4; ++pos) {
        uint256 h = make(0x6E, 0x64, 0x6F, 0x5F, 0x00);
        h.data[pos] = (uint8_t)(h.data[pos] + 1);
        BOOST_CHECK_MESSAGE(!IsUndoRangeTxid(h), "L4: false when byte " << pos << " is changed by one");
    }
    // False for the four bytes at offset 1 and for 75 6E 64 6F.
    {
        uint256 h; std::memset(h.data, 0, 32);
        h.data[1] = 0x6E; h.data[2] = 0x64; h.data[3] = 0x6F; h.data[4] = 0x5F;
        BOOST_CHECK_MESSAGE(!IsUndoRangeTxid(h), "L4: false for the four bytes at offset 1");
        const uint256 u = make(0x75, 0x6E, 0x64, 0x6F, 0x00);
        BOOST_CHECK_MESSAGE(!IsUndoRangeTxid(u), "L4: false for 75 6E 64 6F");
    }
    // The outpoint form equals the id form for every n.
    for (uint32_t n : {0u, 1u, 0xFFFFFFFFu}) {
        const uint256 in = make(0x6E, 0x64, 0x6F, 0x5F, 0x33);
        const uint256 out = make(0x6E, 0x64, 0x6F, 0x5E, 0x33);
        BOOST_CHECK_MESSAGE(IsUndoRangeOutpoint(COutPoint(in, n)) == IsUndoRangeTxid(in) && IsUndoRangeOutpoint(COutPoint(in, n)),
                            "L4: an outpoint of an in-range id is in the range, n=" << n);
        BOOST_CHECK_MESSAGE(!IsUndoRangeOutpoint(COutPoint(out, n)), "L4: an outpoint of a near-miss id is not in the range, n=" << n);
    }
    // The shared vectors: displayed hex, so the stored bytes are the reverse.
    {
        uint256 in, nearMiss;
        in.SetHex(g11_fixtures::kVectorInRangeDisplayedHex);
        nearMiss.SetHex(g11_fixtures::kVectorNearMissDisplayedHex);
        BOOST_CHECK_MESSAGE(in.data[0] == 0x6E && in.data[3] == 0x5F, "L4: set-up, the displayed vector's stored bytes begin 6E 64 6F 5F");
        BOOST_CHECK_MESSAGE(IsUndoRangeTxid(in), "L4: the displayed id ending 5f6f646e is in the range");
        BOOST_CHECK_MESSAGE(!IsUndoRangeTxid(nearMiss), "L4: the displayed near miss ending 5f6f646f is not in the range");
    }
    BOOST_TEST_MESSAGE("ROW L4 done");
}

BOOST_AUTO_TEST_SUITE_END()
