// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * v4.6.0 ACTIVATION DISCIPLINE (D-DIL-2026-09-24-7), Phase A: boundary,
 * ungated-rule, policy and miner = validator tests. See
 * src/consensus/activation.h for the tiers.
 *
 * AC-2 (boundary): every connect-time tier-G rule, reached through the REAL
 * CChainState::ConnectTip at height N-1 (ACCEPTED, UTXO set mutated, no stamp)
 * and at N (REJECTED as a verdict: BLOCK_FAILED_VALID, UTXO set untouched), on
 * three connect paths:
 *   NORMAL  skipValidation=false, not in IBD
 *   REORG   skipValidation=true  (reorg / fork-activation / rollback connects)
 *   IBD     skipValidation=false, sync coordinator reporting IBD
 * Every connect path reaches the gate through ConnectTip -> ConnectBlockChecks
 * at pindex->nHeight (pinned statically by scripts/check_activation_gates.py).
 * The harness is the connect_gate_wiring_tests one (DIL params, legacy v1
 * block, DFMP out of range, trackers neutralised) with v460ActivationHeight = N.
 * A rejection at N is attributable to the rule under test because the SAME
 * builder is accepted at N-1 and an honest block is accepted at N.
 *
 * AC-4 (ungated): coinbase form (D-DIL-2026-09-26-4 item 2), the powLimit
 * bound (COORD ruling under D-DIL-2026-09-24-7 Q2: v4.5.3 parity), the zero
 * mantissa, block version at height and hash-under-target are rejected at
 * heights 1, N-1 and N on every path, with an honest control accepted.
 *
 * Mutation contract (run by lane L5-A, recorded in its evidence):
 *   V460RulesState -> always ACTIVE     => every *_below arm RED
 *   V460RulesState -> always INACTIVE   => every predicate-gated *_at arm RED
 *   `>=` -> `>` in V460RulesState       => every predicate-gated *_at arm RED
 *   delete one rule's gated check       => that rule's *_at arm RED
 *   drop one rule's `v460Apply &&`      => that rule's *_below arm RED
 *   gate CHECK 0 or the powLimit bound  => the ungated arms RED
 */

#include <boost/test/unit_test.hpp>

#include <consensus/activation.h>
#include <test/v452_connect_checks_oracle.h>   // AC-11 oracle (v4.5.2 verbatim)
#include <test/v453_connect_checks_oracle.h>   // AC-11 oracle (v4.5.3 verbatim, own decoder)
#include <consensus/chain.h>
#include <consensus/connect_checks.h>
#include <test/connect_checks_test_util.h>  // five-argument ConnectBlockChecks (verdict only)
#include <test/reserved_range_fixtures.h>     // tier G11 rows: FT, FC, T1 builders
#include <test/source_scan_helpers.h>        // O4(d) wiring guard on the miner source
#include <leveldb/db.h>
#include <leveldb/options.h>
#include <iostream>
#include <consensus/params.h>
#include <consensus/pow.h>
#include <consensus/sighash_preimage.h>
#include <consensus/signature_batch_verifier.h>   // R3-5: the running batch verifier
#include <consensus/tx_validation.h>
#include <consensus/validation.h>
#include <consensus/vdf_validation.h>   // REGTEST-MINE: ConnectPathCheckVDFMIKSig
#include <core/chainparams.h>
#include <core/node_context.h>
#include <crypto/sha3.h>
#include <dfmp/dfmp.h>
#include <miner/controller.h>
#include <miner/vdf_miner.h>
#include <dfmp/mik.h>          // kMIKVerifyBackwardWindowSeconds
#include <net/headers_manager.h>
#include <net/net.h>
#include <net/peers.h>
#include <net/protocol.h>
#include <net/tx_relay.h>
#include <net/serialize.h>
#include <net/port/sync_coordinator.h>
#include <node/block_index.h>
#include <node/fork_candidate.h>
#include <node/fork_manager.h>
#include <node/genesis.h>        // Genesis::CreateGenesisBlockForChain (P3)
#include <node/blockchain_storage.h>
#include <node/block_validation_queue.h>  // Phase B: the queue's identity verdict
#include <node/block_processing.h>        // R2-1: DFMPIdentityFailIsActionable + its action seam
#include <script/script.h>               // R2-2: OP_PUSHDATA2 (a non-canonical scriptSig)
#include <dfmp/identity_db.h>              // Phase B: an identity DB (or none)
#include <node/mempool.h>
#include <node/utxo_set.h>
#include <vdf/cooldown_tracker.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <amount.h>
#include <uint256.h>

extern "C" {
    #include <api.h>   // pqcrystals_dilithium3_ref_{keypair,signature}
}

#include <cstdint>
#include <cstring>
#include <sstream>
#include <ctime>
#include <filesystem>
#include <functional>
#include <atomic>
#include <thread>
#include <map>
#include <memory>
#include <util/time.h>
#include <chrono>
#include <set>
#include <tuple>
#include <string>
#include <vector>

extern CChainState g_chainstate;

BOOST_AUTO_TEST_SUITE(activation_gate_tests)

namespace {

constexpr int N = 200;   // the test activation height (no DIL checkpoint near it)

// ---------------------------------------------------------------------------
// Params: DIL mainnet copy with the activation height at N. DFMP out of range
// (the harness has no MIK), checkpoints cleared, and the coupled DIL heights
// set to N the way chainparams couples them.
// ---------------------------------------------------------------------------
struct GateParams {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    explicit GateParams(bool nbitsEqualityAtN = true) {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        owned->dfmpActivationHeight = 999999999;   // DFMP (and so C-3) never runs here
        owned->v460ActivationHeight = N;
        owned->nBitsConnectInvariantHeight = nbitsEqualityAtN ? N : 0;
        owned->checkpoints.clear();
        Dilithion::g_chainParams = owned;
    }
    ~GateParams() {
        Dilithion::g_chainParams = saved;
        delete owned;
    }
};

// A sync coordinator that answers IsInitialBlockDownload() as told.
struct IbdStub : public dilithion::net::port::ISyncCoordinator {
    bool ibd;
    explicit IbdStub(bool b) : ibd(b) {}
    bool IsInitialBlockDownload() const override { return ibd; }
    bool IsSynced() const override { return !ibd; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
};

// Neutralise the g_node_context consensus deps ConnectTip consults (as
// connect_gate_wiring_tests does); optionally install an IBD coordinator.
struct NodeContextGuard {
    CCooldownTracker* tracker;
    std::unique_ptr<digital_dna::DNARegistryDB> dna;
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync;
    explicit NodeContextGuard(bool ibd) {
        tracker = g_node_context.cooldown_tracker;
        dna = std::move(g_node_context.dna_registry);
        sync = std::move(g_node_context.sync_coordinator);
        g_node_context.cooldown_tracker = nullptr;
        if (ibd) g_node_context.sync_coordinator = std::make_unique<IbdStub>(true);
    }
    ~NodeContextGuard() {
        g_node_context.sync_coordinator = std::move(sync);
        g_node_context.cooldown_tracker = tracker;
        g_node_context.dna_registry = std::move(dna);
    }
};

enum class Path { NORMAL, REORG, IBD };
const char* PathName(Path p) {
    return p == Path::NORMAL ? "NORMAL" : p == Path::REORG ? "REORG(skipValidation)" : "IBD";
}

// ---------------------------------------------------------------------------
// Builders (the connect_gate_wiring_tests shapes)
// ---------------------------------------------------------------------------
uint256 MakeHash(uint8_t seed) { uint256 h; std::memset(h.data, seed, 32); return h; }

uint256 TinyPoWHash(uint32_t tag) {
    uint256 h; std::memset(h.data, 0, 32);
    h.data[16] = 1;
    h.data[17] = static_cast<uint8_t>(tag);
    h.data[18] = static_cast<uint8_t>(tag >> 8);
    return h;
}

void WriteCompactSize(std::vector<uint8_t>& d, uint64_t s) {
    if (s < 253) { d.push_back((uint8_t)s); }
    else if (s <= 0xFFFF) { d.push_back(253); d.push_back(s & 0xFF); d.push_back((s >> 8) & 0xFF); }
    else { d.push_back(254); for (int i = 0; i < 4; i++) d.push_back((s >> (i * 8)) & 0xFF); }
}

CBlock MakeBlock(const std::vector<CTransactionRef>& txs, uint32_t nBits = 0) {
    CBlock block;
    block.nVersion = 1;
    block.nTime = 1700000000;
    block.nBits = nBits ? nBits : (Dilithion::g_chainParams ? Dilithion::g_chainParams->genesisNBits : 0x1d00ffff);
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

struct Key { std::vector<uint8_t> pk, sk, spk; };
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
    std::vector<uint8_t> ss;
    ss.push_back((uint8_t)(siglen & 0xFF)); ss.push_back((uint8_t)((siglen >> 8) & 0xFF));
    ss.insert(ss.end(), sig.begin(), sig.end());
    uint16_t pklen = (uint16_t)k.pk.size();
    ss.push_back((uint8_t)(pklen & 0xFF)); ss.push_back((uint8_t)((pklen >> 8) & 0xFF));
    ss.insert(ss.end(), k.pk.begin(), k.pk.end());
    return ss;
}

uint64_t Subsidy(uint32_t h) { return CBlockValidator::CalculateBlockSubsidy(h); }
uint64_t RequiredDevFund(uint32_t H) {
    uint64_t tax = (Subsidy(H) * Consensus::MINING_TAX_PERCENT) / 100;
    return (tax * Consensus::DEV_FUND_SHARE) / 100;
}
uint64_t RequiredDevReward(uint32_t H) {
    uint64_t tax = (Subsidy(H) * Consensus::MINING_TAX_PERCENT) / 100;
    return tax - RequiredDevFund(H);
}

// Mainnet-valid coinbase (miner + Dev Fund + Dev Reward) paying `value` total.
CTransactionRef Coinbase(uint64_t value, uint32_t h, int32_t version = 1, bool devOutputs = true) {
    CTransaction tx;
    tx.nVersion = version; tx.nLockTime = 0;
    std::vector<uint8_t> ss = {0x04, (uint8_t)(h & 0xFF), (uint8_t)((h >> 8) & 0xFF),
                               (uint8_t)((h >> 16) & 0xFF), (uint8_t)((h >> 24) & 0xFF)};
    tx.vin.push_back(CTxIn(COutPoint(), ss));
    if (devOutputs) {
        const uint64_t df = RequiredDevFund(h), dr = RequiredDevReward(h);
        tx.vout.push_back(CTxOut(value - df - dr, DummyP2PKH(0x01)));
        tx.vout.push_back(CTxOut(df, P2PKH(Consensus::DEV_FUND_PUBKEY_HASH)));
        tx.vout.push_back(CTxOut(dr, P2PKH(Consensus::DEV_REWARD_PUBKEY_HASH)));
    } else {
        tx.vout.push_back(CTxOut(value, DummyP2PKH(0x01)));
    }
    return MakeTransactionRef(tx);
}

CTransactionRef Spend(const COutPoint& prevout, uint64_t outVal, const Key& signer,
                      int32_t version = 1, uint32_t nSequence = CTxIn::SEQUENCE_FINAL,
                      uint32_t nLockTime = 0, uint8_t outFill = 0x02) {
    CTransaction tx;
    tx.nVersion = version; tx.nLockTime = nLockTime;
    tx.vin.push_back(CTxIn(prevout, std::vector<uint8_t>(), nSequence));
    tx.vout.push_back(CTxOut(outVal, DummyP2PKH(outFill)));
    tx.vin[0].scriptSig = SignInputLegacy(tx, 0, signer);
    return MakeTransactionRef(tx);
}

std::string OpenTempUTXO(CUTXOSet& utxo) {
    static unsigned long long counter = 0;
    std::string p = std::filesystem::temp_directory_path().string() +
                    "/actgate_" + std::to_string((unsigned long long)time(nullptr)) +
                    "_" + std::to_string(counter++);
    std::filesystem::create_directories(p);
    BOOST_REQUIRE(utxo.Open(p, true));
    return p;
}

// ---------------------------------------------------------------------------
// The connect harness: a live UTXO set holding coins owned by `owner`, one
// CChainState wired to it, and the REAL ConnectTip.
// ---------------------------------------------------------------------------
struct Harness {
    CUTXOSet utxo;
    std::string path;
    Key owner;
    std::vector<COutPoint> coins;
    CChainState cs;
    CBlockIndex parent;
    CBlockIndex* pprev{nullptr};

    explicit Harness(uint32_t coinHeight = 1, int nCoins = 1) {
        path = OpenTempUTXO(utxo);
        owner = MakeKey();
        for (int i = 0; i < nCoins; ++i) {
            COutPoint op(MakeHash(static_cast<uint8_t>(0x80 + i)), 0);
            BOOST_REQUIRE(utxo.AddUTXO(op, CTxOut(100 * COIN, owner.spk), coinHeight, false));
            coins.push_back(op);
        }
        BOOST_REQUIRE(utxo.Flush());
        cs.SetUTXOSet(&utxo);
        BOOST_REQUIRE(!cs.HasTestOverrides());
    }
    ~Harness() { utxo.Close(); try { std::filesystem::remove_all(path); } catch (...) {} }

    bool Connect(const CBlock& block, bool skipValidation, CBlockIndex& idx, int height, uint32_t tag) {
        idx.nHeight = height;
        idx.nVersion = block.nVersion;
        idx.nStatus = 0;
        idx.pprev = pprev;
        idx.phashBlock = TinyPoWHash(tag);
        return cs.ConnectTip(&idx, block, skipValidation);
    }
};

uint32_t g_tag = 1;

using Builder = std::function<CBlock(Harness&, int)>;
using HarnessHeight = std::function<uint32_t(int)>;   // coin height for a block height

// Both helpers list the block's transactions with v4.5.2's decoder
// (v452_oracle::DecodeTransactions), which applies no coinbase-form rule:
// since the RC took lane L1's v4.5.3 port (17b16ec7) the shared decoder
// refuses a block whose first transaction is not coinbase-form, so decoding
// with it would make "no output present" false for exactly the blocks the
// coinbase-form arms build, whatever the UTXO set holds.
bool AllOutputsPresent(Harness& h, const CBlock& b) {
    std::vector<CTransactionRef> txs; std::string e;
    if (!v452_oracle::DecodeTransactions(b, txs, e)) return false;
    std::set<COutPoint> spentInBlock;
    for (size_t k = 1; k < txs.size(); ++k)
        for (const auto& in : txs[k]->vin) spentInBlock.insert(in.prevout);
    for (const auto& tx : txs)
        for (uint32_t i = 0; i < tx->vout.size(); ++i) {
            const COutPoint op(tx->GetHash(), i);
            if (spentInBlock.count(op)) continue;
            if (!h.utxo.HaveUTXO(op)) return false;
        }
    return true;
}
bool NoOutputPresent(Harness& h, const CBlock& b) {
    std::vector<CTransactionRef> txs; std::string e;
    if (!v452_oracle::DecodeTransactions(b, txs, e)) return false;
    for (const auto& tx : txs)
        for (uint32_t i = 0; i < tx->vout.size(); ++i)
            if (h.utxo.HaveUTXO(COutPoint(tx->GetHash(), i))) return false;
    return true;
}

// One arm: build at `height` on `path`, connect, and assert the verdict.
void RunArm(const char* rule, Path path, int height, bool expectAccept,
            const Builder& build, const HarnessHeight& coinHeight, int nCoins,
            const std::function<void(Harness&, int)>& prep) {
    NodeContextGuard nc(path == Path::IBD);
    Harness h(coinHeight(height), nCoins);
    if (prep) prep(h, height);
    const CBlock b = build(h, height);
    const uint64_t before = h.utxo.GetUTXOCount();
    CBlockIndex idx;
    const bool ok = h.Connect(b, path == Path::REORG, idx, height, g_tag++);
    if (expectAccept) {
        BOOST_CHECK_MESSAGE(ok, rule << ": must be ACCEPTED at height " << height
                            << " (below activation " << N << ") on " << PathName(path));
        BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
                            rule << ": no failure stamp below activation on " << PathName(path));
        BOOST_CHECK_MESSAGE(AllOutputsPresent(h, b),
                            rule << ": ApplyBlock must have applied the block (no stall) on " << PathName(path));
    } else {
        BOOST_CHECK_MESSAGE(!ok, rule << ": must be REJECTED at height " << height
                            << " (activation " << N << ") on " << PathName(path));
        BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0,
                            rule << ": the rejection must be a VERDICT (BLOCK_FAILED_VALID) on " << PathName(path));
        BOOST_CHECK_MESSAGE(NoOutputPresent(h, b) && h.utxo.GetUTXOCount() == before,
                            rule << ": the UTXO set must be untouched on " << PathName(path));
    }
}

void RunBoundary(const char* rule, const Builder& build,
                 const HarnessHeight& coinHeight = [](int) { return 1u; },
                 int nCoins = 1,
                 const std::function<void(Harness&, int)>& prep = nullptr) {
    for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
        RunArm(rule, p, N - 1, /*accept=*/true, build, coinHeight, nCoins, prep);
        RunArm(rule, p, N, /*accept=*/false, build, coinHeight, nCoins, prep);
    }
}

// The honest block at N on every path: the rejections above are the rules'.
CBlock HonestBlock(Harness& h, int H) {
    return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner) });
}

// A throwaway CBlockchainDB (AC-3: DisconnectTip reads the block it undoes).
struct TempBlockDb {
    std::string path;
    CBlockchainDB db;
    TempBlockDb() {
        static unsigned long long counter = 0;
        path = std::filesystem::temp_directory_path().string() + "/actgate_bdb_" +
               std::to_string((unsigned long long)time(nullptr)) + "_" + std::to_string(counter++);
        std::filesystem::create_directories(path);
        BOOST_REQUIRE(db.Open(path, true));
    }
    ~TempBlockDb() { db.Close(); try { std::filesystem::remove_all(path); } catch (...) {} }
};

// An ungated rule: REJECTED as a verdict at heights 1, N-1 and N on every path.
void RunUngated(const char* rule, const Builder& build,
                const std::function<void(Harness&, int)>& prep = nullptr) {
    for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
        for (int H : {1, N - 1, N}) {
            RunArm(rule, p, H, /*accept=*/false, build, [](int) { return 1u; }, 1, prep);
        }
    }
}
// Its honest control: ACCEPTED at heights 1, N-1 and N on every path.
void RunHonestEverywhere(const char* rule, const Builder& build,
                         const std::function<void(Harness&, int)>& prep = nullptr) {
    for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
        for (int H : {1, N - 1, N}) {
            RunArm(rule, p, H, /*accept=*/true, build, [](int) { return 1u; }, 1, prep);
        }
    }
}

}  // namespace

// ============================================================================
// AC-1: parameters, coupling and the startup self-check
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_params_values_and_coupling) {
    const auto dil = Dilithion::ChainParams::Mainnet();
    const auto dilv = Dilithion::ChainParams::DilV();
    const auto test = Dilithion::ChainParams::Testnet();
    const auto reg = Dilithion::ChainParams::Regtest();
    // Set by D-DIL-2026-12-04-1 (scripts/check_activation_runway.py).
    BOOST_CHECK_EQUAL(dil.v460ActivationHeight, 145000);
    BOOST_CHECK_EQUAL(dilv.v460ActivationHeight, 297000);
    BOOST_CHECK_EQUAL(test.v460ActivationHeight, 0);
    BOOST_CHECK_EQUAL(reg.v460ActivationHeight, 1);
    // DIL: one number per chain.
    {   // C-3 coupling, through the single predicate every reader calls
        Dilithion::ChainParams* keep = Dilithion::g_chainParams;
        Dilithion::ChainParams copy = dil;
        Dilithion::g_chainParams = &copy;
        BOOST_CHECK(!DFMP::DfmpSaturatingMathActive(dil.v460ActivationHeight - 1));
        BOOST_CHECK(DFMP::DfmpSaturatingMathActive(dil.v460ActivationHeight));
        Dilithion::g_chainParams = keep;
    }
    BOOST_CHECK_EQUAL(dil.nBitsConnectInvariantHeight, dil.v460ActivationHeight);
    // DilV: fixed-nBits rule stays active from release (tier U4).
    BOOST_CHECK_EQUAL(dilv.nBitsConnectInvariantHeight, 1);
    // The G7 gate must never apply under the 24,500 re-anchor (measured).
    BOOST_CHECK_GE(dil.nBitsConnectInvariantHeight, 24500);
    // D-DIL-2026-09-24-10: the DilV MIK-signature rule is v4.7, OFF in v4.6.0.
    for (const auto* p : {&dil, &dilv, &test, &reg}) {
        BOOST_CHECK_EQUAL(p->vdfMIKSigEnforcementHeight, 999999999);
    }

    // L5 R3 reorg-identity: the gated reorg-path identity check must never meet an
    // assume-valid-skipped registration, so activation sits above the AVH floor.
    for (const auto* p : {&dil, &dilv}) {
        BOOST_CHECK_MESSAGE(p->v460ActivationHeight > p->dfmpAssumeValidHeight,
                            "v460ActivationHeight must exceed dfmpAssumeValidHeight");
    }
    std::string err;
    for (const auto* p : {&dil, &dilv, &test, &reg}) {
        BOOST_CHECK_MESSAGE(p->ValidateActivationHeights(err), "shipped params must pass: " << err);
    }
}

BOOST_AUTO_TEST_CASE(ag_startup_self_check_refuses_every_uncoupled_mutation) {
    std::string err;
    // The C-3 height is left where Mainnet() put it; H_act and the nBits
    // gate move together one block either way, so ONLY the C-3 coupling can
    // refuse (the refusal names the DFMP field, not nBits).
    for (int delta : {+1, -1}) {
        auto p = Dilithion::ChainParams::Mainnet();
        p.v460ActivationHeight += delta; p.nBitsConnectInvariantHeight += delta;
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("dfmp") != std::string::npos &&
                            err.find("nBitsConnectInvariantHeight") == std::string::npos,
                            "the C-3 coupling is what refuses (" << err << ")");
    }
    {   auto p = Dilithion::ChainParams::Mainnet(); p.nBitsConnectInvariantHeight = 24500;
        BOOST_CHECK(!p.ValidateActivationHeights(err)); }
    {   auto p = Dilithion::ChainParams::Mainnet(); p.v460ActivationHeight += 1000;
        BOOST_CHECK(!p.ValidateActivationHeights(err)); }
    {   // the checks are RELATIONAL, not a comparison with 114,000: moving
        // H_act and the nBits gate to 120,000 is refused only for the C-3
        // field left behind (the nBits coupling holds)
        auto p = Dilithion::ChainParams::Mainnet();
        p.v460ActivationHeight = p.nBitsConnectInvariantHeight = 120000;
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("nBitsConnectInvariantHeight") == std::string::npos, err); }
    {   auto p = Dilithion::ChainParams::DilV(); p.nBitsConnectInvariantHeight = p.v460ActivationHeight;
        BOOST_CHECK(!p.ValidateActivationHeights(err)); }
    {   auto p = Dilithion::ChainParams::DilV(); p.v460ActivationHeight = -1;
        BOOST_CHECK(!p.ValidateActivationHeights(err)); }
    // DIL's lower bound (the design-tip floor, which also covers the 24,500
    // re-anchor) is ag_f4_dil_design_tip_floor below.
    // Panel LF-12: on DilV the C-3 height is coupled to H_act as on DIL. A
    // one-sided H_act re-pin either way is refused BY the C-3 coupling. (Before
    // LF-12 this case asserted a one-sided DilV re-pin STARTED: the rule it
    // pinned is the one LF-12 changes.) The checks that name the C-3 field
    // (shipped equality, a one-sided C-3 re-pin, the coupled re-pin) are G6 in
    // dfmp_heat_overflow_tests, the one file G3 lets name it.
    for (int delta : {+1, -1}) {
        auto p = Dilithion::ChainParams::DilV(); p.v460ActivationHeight += delta;
        err.clear();
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("DilV dfmp") != std::string::npos && err.find("coupled") != std::string::npos,
                            "the DilV C-3 coupling is what refuses (" << err << ")");
    }
    {   // shipped DilV starts (so its coupling holds) and is not behind the measured 2026-10-07 tip
        const auto p = Dilithion::ChainParams::DilV();
        err.clear();
        BOOST_CHECK_MESSAGE(p.ValidateActivationHeights(err), err);
        BOOST_CHECK_GT(p.v460ActivationHeight, 269509); }
}

BOOST_AUTO_TEST_CASE(ag_predicate_tristate) {
    auto p = Dilithion::ChainParams::Regtest();
    p.v460ActivationHeight = N;
    BOOST_CHECK(V460RulesState(&p, N - 1) == V460RuleState::INACTIVE);
    BOOST_CHECK(V460RulesState(&p, N) == V460RuleState::ACTIVE);
    BOOST_CHECK(V460RulesState(nullptr, N) == V460RuleState::UNKNOWN);
    BOOST_CHECK(!V460RulesActive(nullptr, N));
    BOOST_CHECK(V460RulesMayApply(V460RuleState::UNKNOWN));
    BOOST_CHECK(!V460RulesMayApply(V460RuleState::INACTIVE));
    // Pre-connect seams (fold round 3, P5): the SAME tri-state as connect.
    // Null params are UNKNOWN, never ACTIVE (the old seam said ACTIVE)...
    BOOST_CHECK(V460RulesStateAtSeam(nullptr, N) == V460RuleState::UNKNOWN);
    BOOST_CHECK(V460RulesStateAtSeam(nullptr, 0) == V460RuleState::UNKNOWN);
    BOOST_CHECK(V460RulesStateAtSeam(nullptr, -1) == V460RuleState::UNKNOWN);
    // ...a known height is judged exactly as at connect, on both sides...
    BOOST_CHECK(V460RulesStateAtSeam(&p, N - 1) == V460RuleState::INACTIVE);
    BOOST_CHECK(V460RulesStateAtSeam(&p, N) == V460RuleState::ACTIVE);
    // ...an unknown height (-1) cannot be compared with H_act > 0...
    BOOST_CHECK(V460RulesStateAtSeam(&p, -1) == V460RuleState::UNKNOWN);
    // ...and where the rules are on from genesis (H_act = 0, testnet) EVERY
    // height is at or above activation, so -1 is ACTIVE (the old seam said
    // "below activation" and skipped the rule).
    p.v460ActivationHeight = 0;
    BOOST_CHECK(V460RulesStateAtSeam(&p, -1) == V460RuleState::ACTIVE);
    BOOST_CHECK(V460RulesStateAtSeam(&p, 0) == V460RuleState::ACTIVE);
    const auto testnet = Dilithion::ChainParams::Testnet();
    BOOST_CHECK(V460RulesStateAtSeam(&testnet, -1) == V460RuleState::ACTIVE);
    // Agreement with the connect tri-state at every known height, for H_act at
    // genesis, at 1 and at N.
    int disagreements = 0;
    for (int hact : {0, 1, N}) {
        p.v460ActivationHeight = hact;
        for (int h = 0; h <= N + 2; ++h) {
            if (V460RulesStateAtSeam(&p, h) != V460RulesState(&p, h)) ++disagreements;
        }
    }
    BOOST_CHECK_EQUAL(disagreements, 0);
}

// P4 (fold round 3): the startup self-check covers EVERY network. Before it,
// Testnet and Regtest got only the >= 0 floor (a one-sided re-pin there
// started cleanly) and DilV had no floor (a bad cut could activate tier G over
// history). Also: the four network predicates are mutually exclusive, and an
// identity that matches none is refused.
BOOST_AUTO_TEST_CASE(ag_p4_startup_self_check_covers_every_network) {
    std::string err;
    // Exclusivity: each factory matches exactly one network predicate.
    struct Net { const char* name; Dilithion::ChainParams p; };
    const Net nets[] = {{"Mainnet", Dilithion::ChainParams::Mainnet()}, {"Testnet", Dilithion::ChainParams::Testnet()},
                        {"DilV", Dilithion::ChainParams::DilV()}, {"Regtest", Dilithion::ChainParams::Regtest()}};
    for (const Net& n : nets) {
        const int matched = int(n.p.IsMainnet()) + int(n.p.IsTestnet()) + int(n.p.IsDilV()) + int(n.p.IsRegtest());
        BOOST_CHECK_MESSAGE(matched == 1, n.name << " matches " << matched << " network predicates");
        BOOST_CHECK_MESSAGE(n.p.ValidateActivationHeights(err), n.name << " shipped params must pass: " << err);
    }
    BOOST_CHECK(nets[0].p.IsMainnet() && nets[1].p.IsTestnet() && nets[2].p.IsDilV() && nets[3].p.IsRegtest());
    {   // an identity outside the four matches no predicate: refused. (LF-13:
        // Network has the fixed underlying type int, so 7 is a valid value, not UB.)
        auto p = Dilithion::ChainParams::Mainnet();
        p.network = static_cast<Dilithion::Network>(7);
        err.clear();
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("exactly one") != std::string::npos, err);
    }
    // Testnet: H_act moved alone (the C-3 height left where Testnet() put it)
    // is refused by the C-3 coupling, both directions.
    for (int delta : {+1, +1000}) {
        auto p = Dilithion::ChainParams::Testnet();
        p.v460ActivationHeight += delta;
        err.clear();
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("Testnet") != std::string::npos && err.find("dfmp") != std::string::npos, err);
    }
    {   // Testnet: the retarget equality is not the testnet rule (min-difficulty)
        auto p = Dilithion::ChainParams::Testnet();
        p.nBitsConnectInvariantHeight = p.v460ActivationHeight + 1;
        err.clear();
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("Testnet nBitsConnectInvariantHeight") != std::string::npos, err);
    }
    // Regtest (a VDF chain): the fixed-nBits rule from block 1, exactly.
    for (int nbits : {0, 2}) {
        auto p = Dilithion::ChainParams::Regtest();
        p.nBitsConnectInvariantHeight = nbits;
        err.clear();
        BOOST_CHECK(!p.ValidateActivationHeights(err));
        BOOST_CHECK_MESSAGE(err.find("Regtest nBitsConnectInvariantHeight") != std::string::npos, err);
    }
    // DilV floor: strictly above the DilV tip when the rules were decided.
    for (int h : {0, 1, 255000, Dilithion::ChainParams::kDilVV460DesignTipHeight}) {
        auto p = Dilithion::ChainParams::DilV();
        p.v460ActivationHeight = h;
        err.clear();
        BOOST_CHECK_MESSAGE(!p.ValidateActivationHeights(err), "DilV H_act " << h << " must be refused");
        BOOST_CHECK_MESSAGE(err.find("265,361") != std::string::npos, err);
    }
    {   auto p = Dilithion::ChainParams::DilV();
        p.v460ActivationHeight = Dilithion::ChainParams::kDilVV460DesignTipHeight + 1;
        err.clear();
        (void)p.ValidateActivationHeights(err);
        // LF-12: above the floor only the C-3 coupling refuses (as ag_f4 for DIL);
        // the coupled re-pin starting there is G6 in dfmp_heat_overflow_tests.
        BOOST_CHECK_MESSAGE(err.find("265,361") == std::string::npos && err.find("dfmp") != std::string::npos,
                            "the first height after the design tip passes the floor: " << err); }
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::kDilVV460DesignTipHeight, 265361);
}

// Fold round 4: DIL gets a design-tip floor, as
// DilV has. Before it DIL's only lower bound was the 24,500 re-anchor, so a
// coupled DIL re-pin into 24,500..99,746 passed the startup check and applied
// tier G to history mined before the v4.6.0 rules existed. 99,746 = the DIL
// tip when they were decided (2026-09-23 22:40Z; activation proposal section
// 3.1).
//
// H_act and the nBits gate move together; the C-3 height stays where
// Mainnet() put it, because naming that field here trips
// dfmp_heat_overflow_tests G3 (which confines it to chainparams, dfmp.cpp and
// that suite). The floor is checked BEFORE the couplings and reads only
// H_act, so at or below it the refusal must name the floor (99,746); above it
// the floor lets the set through and only the C-3 coupling refuses. The fully
// coupled re-pin (all three heights moved) is G5 in dfmp_heat_overflow_tests.
BOOST_AUTO_TEST_CASE(ag_f4_dil_design_tip_floor) {
    BOOST_CHECK_EQUAL(Dilithion::ChainParams::kDilMainnetV460DesignTipHeight, 99746);
    std::string err;
    for (int h : {0, 24499, 24500, 50000, 99745, Dilithion::ChainParams::kDilMainnetV460DesignTipHeight}) {
        auto p = Dilithion::ChainParams::Mainnet();
        p.v460ActivationHeight = p.nBitsConnectInvariantHeight = h;
        err.clear();
        BOOST_CHECK_MESSAGE(!p.ValidateActivationHeights(err), "DIL H_act " << h << " must be refused");
        BOOST_CHECK_MESSAGE(err.find("99,746") != std::string::npos, "refused by the floor at " << h << ": " << err);
    }
    for (int h : {Dilithion::ChainParams::kDilMainnetV460DesignTipHeight + 1, 100000}) {
        auto p = Dilithion::ChainParams::Mainnet();
        p.v460ActivationHeight = p.nBitsConnectInvariantHeight = h;
        err.clear();
        (void)p.ValidateActivationHeights(err);
        BOOST_CHECK_MESSAGE(err.find("99,746") == std::string::npos && err.find("dfmp") != std::string::npos,
                            "above the floor only the C-3 coupling refuses at " << h << ": " << err);
    }
    BOOST_CHECK_GT(Dilithion::ChainParams::Mainnet().v460ActivationHeight,
                   Dilithion::ChainParams::kDilMainnetV460DesignTipHeight);
}

// P3 (fold round 3): testnet ships v460ActivationHeight = 0, so its genesis
// is connected (ConnectTip case 1, then ConnectBlockChecks at height 0) under
// the ACTIVE rule set, G5's full CheckCoinbase included. CheckCoinbase exempts
// height 0 from its value and dev-output halves (validation.cpp "Genesis
// block: pre-funded addresses"), and its structure half is the ungated CHECK 0
// form rule, so at height 0 ACTIVE adds only G1 (the coinbase version). Every
// network's REAL genesis, under its own shipped params, connects at height 0;
// the controls prove the ACTIVE path really ran there on testnet.
BOOST_AUTO_TEST_CASE(ag_p3_every_real_genesis_connects_at_height_0_under_its_shipped_params) {
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    using Factory = Dilithion::ChainParams (*)();
    struct Net { const char* name; Factory factory; };
    const Net nets[] = {{"Mainnet", &Dilithion::ChainParams::Mainnet}, {"Testnet", &Dilithion::ChainParams::Testnet},
                        {"DilV", &Dilithion::ChainParams::DilV}, {"Regtest", &Dilithion::ChainParams::Regtest}};
    int activeAtGenesis = 0;
    for (const Net& n : nets) {
        auto* owned = new Dilithion::ChainParams(n.factory());
        Dilithion::g_chainParams = owned;
        const CBlock genesis = Genesis::CreateGenesisBlockForChain();
        CUTXOSet utxo;
        const std::string path = OpenTempUTXO(utxo);
        std::string err;
        bool su = false;
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(genesis, utxo, 0, /*fVerifyScripts=*/true, err, &su),
                            n.name << " genesis must connect at height 0 under its shipped params: " << err);
        BOOST_CHECK(!su);
        if (V460RulesState(owned, 0) == V460RuleState::ACTIVE) ++activeAtGenesis;
        utxo.Close();
        try { std::filesystem::remove_all(path); } catch (...) {}
        Dilithion::g_chainParams = saved;
        delete owned;
    }
    BOOST_CHECK_MESSAGE(activeAtGenesis >= 1, "non-vacuity: at least one shipped network (testnet) is ACTIVE at genesis");
    // Controls on testnet (ACTIVE at 0) against mainnet (INACTIVE at 0):
    //  - a genesis-shaped coinbase paying far more than the subsidy connects on
    //    BOTH (the genesis exemption applies on the ACTIVE path too);
    //  - a version-0 coinbase is refused by G1 on testnet (the ACTIVE set ran)
    //    and accepted on mainnet (v4.5.2 had no version rule at connect).
    for (const Net& n : {nets[1], nets[0]}) {
        auto* owned = new Dilithion::ChainParams(n.factory());
        Dilithion::g_chainParams = owned;
        const bool active = V460RulesState(owned, 0) == V460RuleState::ACTIVE;
        CUTXOSet utxo;
        const std::string path = OpenTempUTXO(utxo);
        std::string err;
        bool su = false;
        const CBlock prefunded = MakeBlock({ Coinbase(1000 * Subsidy(1), 0, 1, false) });
        BOOST_CHECK_MESSAGE(ConnectBlockChecks(prefunded, utxo, 0, true, err, &su),
                            n.name << ": a pre-funded genesis coinbase connects at 0: " << err);
        const CBlock v0 = MakeBlock({ Coinbase(Subsidy(1), 0, 0, true) });
        err.clear();
        const bool v0ok = ConnectBlockChecks(v0, utxo, 0, true, err, &su);
        BOOST_CHECK_MESSAGE(v0ok == !active, n.name << ": version-0 coinbase at 0 " << (v0ok ? "accepted" : err)
                            << " (ACTIVE=" << active << ")");
        if (!v0ok) BOOST_CHECK_MESSAGE(err.find("version") != std::string::npos, err);
        utxo.Close();
        try { std::filesystem::remove_all(path); } catch (...) {}
        Dilithion::g_chainParams = saved;
        delete owned;
    }
}

// G6: the C-3 heat math reads the coupled DIL height through the one predicate
// the validator (pow.cpp) and every miner mirror (controller.cpp, both mains)
// call, DFMP::DfmpSaturatingMathActive (pinned by check_activation_gates.py).
BOOST_AUTO_TEST_CASE(ag_g6_c3_math_boundary_is_the_activation_height) {
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    auto* owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
    Dilithion::g_chainParams = owned;
    const int H = owned->v460ActivationHeight;
    BOOST_CHECK(!DFMP::DfmpSaturatingMathActive(H - 1));
    BOOST_CHECK(DFMP::DfmpSaturatingMathActive(H));
    Dilithion::g_chainParams = saved;
    delete owned;
}

// ============================================================================
// AC-2: every connect-time tier-G rule, both sides of N, three paths
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_honest_block_connects_at_N_on_every_path) {
    GateParams gp;
    for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
        RunArm("honest control", p, N, /*accept=*/true, HonestBlock,
               [](int) { return 1u; }, 1, nullptr);
    }
}

BOOST_AUTO_TEST_CASE(ag_g1_negative_tx_version) {
    GateParams gp;
    RunBoundary("G1 tx version -1", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner, -1) });
    });
}
BOOST_AUTO_TEST_CASE(ag_g1_tx_version_0_and_256) {
    GateParams gp;
    RunBoundary("G1 tx version 0", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner, 0) });
    });
    RunBoundary("G1 tx version 256", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner, 256) });
    });
}
BOOST_AUTO_TEST_CASE(ag_g1_coinbase_version_0) {
    GateParams gp;
    RunBoundary("G1 coinbase version 0", [](Harness&, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H, /*version=*/0) });
    });
}

BOOST_AUTO_TEST_CASE(ag_g2_time_type_relative_lock) {
    GateParams gp;
    RunBoundary("G2 BIP-68 time-type nSequence 0x00400001", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H),
                           Spend(h.coins[0], 90 * COIN, h.owner, 2, 0x00400001u) });
    });
}

BOOST_AUTO_TEST_CASE(ag_g3_block_type_relative_lock_on_a_3_conf_coin) {
    GateParams gp;
    RunBoundary("G3 BIP-68 10-block lock on a 3-conf coin", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H),
                           Spend(h.coins[0], 90 * COIN, h.owner, 2, 10u) });
    }, [](int H) { return static_cast<uint32_t>(H - 3); });
}

BOOST_AUTO_TEST_CASE(ag_g3_block_type_relative_lock_on_a_same_block_parent) {
    GateParams gp;
    RunBoundary("G3 BIP-68 1-block lock on a same-block parent", [](Harness& h, int H) {
        // parent re-pays the owner so the child can be signed by the owner key
        CTransaction p2 = *Spend(h.coins[0], 95 * COIN, h.owner);
        p2.vout[0].scriptPubKey = h.owner.spk;
        p2.vin[0].scriptSig = SignInputLegacy(p2, 0, h.owner);
        CTransactionRef pref = MakeTransactionRef(p2);
        CTransactionRef child = Spend(COutPoint(pref->GetHash(), 0), 90 * COIN, h.owner, 2, 1u, 0, 0x03);
        return MakeBlock({ Coinbase(Subsidy(H), H), pref, child });
    });
}

BOOST_AUTO_TEST_CASE(ag_g5_coinbase_without_dev_outputs) {
    GateParams gp;
    RunBoundary("G5 coinbase with no dev outputs", [](Harness&, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H, 1, /*devOutputs=*/false) });
    });
    // Below activation the seam is exactly v4.5.2's value cap: an over-mint is
    // still a verdict there (the cap is not gated).
    for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
        RunArm("G5 below: value cap still enforced", p, N - 1, /*accept=*/false, [](Harness&, int H) {
            return MakeBlock({ Coinbase(Subsidy(H) + 1, H, 1, /*devOutputs=*/false) });
        }, [](int) { return 1u; }, 1, nullptr);
    }
}

BOOST_AUTO_TEST_CASE(ag_g7_dil_nbits_equality_at_connect) {
    GateParams gp;
    const uint32_t PARENT_BITS = 0x1d00ffff;
    const uint32_t WRONG_BITS  = 0x1e00ffff;   // easier, still within powLimit
    auto prep = [PARENT_BITS](Harness& h, int H) {
        h.parent.nHeight = H - 1;
        h.parent.nBits = PARENT_BITS;
        h.parent.nTime = 1700000000 - 240;
        h.parent.nVersion = 1;
        h.parent.header.nBits = PARENT_BITS;
        h.parent.header.nTime = h.parent.nTime;
        h.parent.phashBlock = MakeHash(0x77);
        h.pprev = &h.parent;
    };
    {   // the fixture is honest: the parent determines a nBits the block does not carry
        NodeContextGuard nc(false); Harness h; prep(h, N);
        BOOST_REQUIRE_NE(GetNextWorkRequired(&h.parent, 1700000000), WRONG_BITS);
        uint256 t;
        BOOST_REQUIRE_MESSAGE(IsValidPoWTarget(WRONG_BITS, t),
                              "fixture: the wrong nBits is a valid target, so only G7 can reject it");
    }
    RunBoundary("G7 DIL nBits != GetNextWorkRequired", [WRONG_BITS](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner) }, WRONG_BITS);
    }, [](int) { return 1u; }, 1, prep);
    // control: the retarget-conformant nBits connects at N on every path
    for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
        RunArm("G7 control (nBits == GNWR)", p, N, true, [](Harness& h, int H) {
            return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner) },
                             GetNextWorkRequired(&h.parent, 1700000000));
        }, [](int) { return 1u; }, 1, prep);
    }
}

BOOST_AUTO_TEST_CASE(ag_g10_height_nlocktime_finality_at_connect) {
    GateParams gp;
    RunBoundary("G10 nLockTime = height + 1", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H),
                           Spend(h.coins[0], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, static_cast<uint32_t>(H + 1)) });
    });
    for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
        RunArm("G10 control (nLockTime == height)", p, N, true, [](Harness& h, int H) {
            return MakeBlock({ Coinbase(Subsidy(H), H),
                               Spend(h.coins[0], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, static_cast<uint32_t>(H)) });
        }, [](int) { return 1u; }, 1, nullptr);
        RunArm("G10 control (lock not in force: every input FINAL)", p, N, true, [](Harness& h, int H) {
            return MakeBlock({ Coinbase(Subsidy(H), H),
                               Spend(h.coins[0], 90 * COIN, h.owner, 1, CTxIn::SEQUENCE_FINAL, static_cast<uint32_t>(H + 50)) });
        }, [](int) { return 1u; }, 1, nullptr);
        RunArm("G10 control (time-type nLockTime is not judged at connect)", p, N, true, [](Harness& h, int H) {
            return MakeBlock({ Coinbase(Subsidy(H), H),
                               Spend(h.coins[0], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, 0xFFFFFFF0u) });
        }, [](int) { return 1u; }, 1, nullptr);
    }
}

// ============================================================================
// AC-3: a reorg across the boundary. A block that violates a tier-G rule at
// N-1 survives a disconnect and a reconnect through the reorg path; the same
// violation one block later, at N, is refused and the tip does not move.
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_ac3_reorg_across_the_boundary) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 2);
    TempBlockDb tdb;
    h.cs.SetDatabase(&tdb.db);

    // V at N-1: a negative-version spend (G1), accepted below activation.
    const CBlock V = MakeBlock({ Coinbase(Subsidy(N - 1), N - 1),
                                 Spend(h.coins[0], 90 * COIN, h.owner, -1) });
    CBlockIndex idxV;
    BOOST_REQUIRE(h.Connect(V, /*skipValidation=*/false, idxV, N - 1, g_tag++));
    BOOST_REQUIRE(tdb.db.WriteBlock(idxV.GetBlockHash(), V));
    h.cs.SetTipForTest(&idxV);
    BOOST_REQUIRE(AllOutputsPresent(h, V));

    // Disconnect V (undo), then reconnect it on the reorg path.
    BOOST_REQUIRE_MESSAGE(h.cs.DisconnectTip(&idxV), "V must disconnect cleanly");
    BOOST_CHECK_MESSAGE(NoOutputPresent(h, V), "after the disconnect V's outputs are gone");
    BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(h.coins[0]), "after the disconnect V's spent coin is back");
    h.cs.SetTipForTest(nullptr);
    idxV.nStatus = 0;
    BOOST_CHECK_MESSAGE(h.cs.ConnectTip(&idxV, V, /*skipValidation=*/true),
                        "the N-1 violation is ACCEPTED again on the reorg reconnect");
    BOOST_CHECK((idxV.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0);
    BOOST_CHECK(AllOutputsPresent(h, V));
    h.cs.SetTipForTest(&idxV);

    // W at N, child of V: the same class of violation is refused as a verdict.
    const CBlock W = MakeBlock({ Coinbase(Subsidy(N), N),
                                 Spend(h.coins[1], 90 * COIN, h.owner, -1) });
    CBlockIndex idxW;
    idxW.nHeight = N; idxW.nVersion = W.nVersion; idxW.nStatus = 0;
    idxW.pprev = &idxV; idxW.phashBlock = TinyPoWHash(g_tag++);
    for (bool skip : {false, true}) {
        idxW.nStatus = 0;
        BOOST_CHECK_MESSAGE(!h.cs.ConnectTip(&idxW, W, skip),
                            "the N violation must be REJECTED (skipValidation=" << skip << ")");
        BOOST_CHECK((idxW.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0);
    }
    BOOST_CHECK_MESSAGE(h.cs.GetTip() == &idxV, "the tip does not move");
    BOOST_CHECK(NoOutputPresent(h, W));
    BOOST_CHECK(h.utxo.HaveUTXO(h.coins[1]));
    h.cs.SetTipForTest(nullptr);
}

// ============================================================================
// AC-4: rules that are NOT gated reject at heights 1, N-1 and N
// ============================================================================
// Coinbase FORM (D-DIL-2026-09-26-4 item 2): v4.5.3 rejects both shapes in the
// shared decoder at every height, so v4.6.0 must too.
BOOST_AUTO_TEST_CASE(ag_ungated_coinbase_form_rejected_at_every_height) {
    GateParams gp;
    RunUngated("coinbase form: txs[0] with a non-null prevout", [](Harness&, int H) {
        CTransaction tx = *Coinbase(Subsidy(H), H);
        tx.vin[0].prevout = COutPoint(MakeHash(0x55), 0);
        return MakeBlock({ MakeTransactionRef(tx) });
    });
    RunUngated("coinbase form: zero-output coinbase", [](Harness&, int H) {
        CTransaction tx = *Coinbase(Subsidy(H), H);
        tx.vout.clear();
        return MakeBlock({ MakeTransactionRef(tx) });
    });
    RunUngated("coinbase form: scriptSig of 1 byte", [](Harness&, int H) {
        CTransaction tx = *Coinbase(Subsidy(H), H);
        tx.vin[0].scriptSig = {0x01};
        return MakeBlock({ MakeTransactionRef(tx) });
    });
    RunHonestEverywhere("coinbase form: honest control", HonestBlock);
}

// The powLimit bound (COORD ruling under D-DIL-2026-09-24-7 Q2, verified at
// 6c88b31c: v4.5.3's ConnectTip applies IsValidPoWTarget unconditionally).
BOOST_AUTO_TEST_CASE(ag_ungated_powlimit_rejected_at_every_height) {
    GateParams gp(/*nbitsEqualityAtN=*/false);   // isolate from G7
    RunUngated("powLimit: nBits 0x2000ffff", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner) }, 0x2000ffff);
    });
    RunUngated("powLimit: nBits 0x1f10ffff (just above)", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner) }, 0x1f10ffff);
    });
    RunHonestEverywhere("powLimit: control (powLimit itself)", [](Harness& h, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H), Spend(h.coins[0], 90 * COIN, h.owner) }, MAX_DIFFICULTY_BITS);
    });
}

// Tiers U and S (proposal section 3.3): U3 zero mantissa, U2 a DIL v4 block,
// S1 a legacy block with no work under its own target.
BOOST_AUTO_TEST_CASE(ag_tier_u_s_rules_reject_at_every_height) {
    GateParams gp;
    RunUngated("U3 zero mantissa", [](Harness&, int H) {
        return MakeBlock({ Coinbase(Subsidy(H), H) }, 0x1d000000);
    });
    RunUngated("U2 DIL v4 (VDF-version) block", [](Harness&, int H) {
        CBlock b = MakeBlock({ Coinbase(Subsidy(H), H) });
        b.nVersion = CBlockHeader::VDF_VERSION;
        return b;
    });
    for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
        for (int H : {1, N - 1, N}) {
            NodeContextGuard nc(p == Path::IBD); Harness h;
            CBlock b = MakeBlock({ Coinbase(Subsidy(H), H) });
            CBlockIndex idx;
            idx.nHeight = H; idx.nVersion = 1; idx.nStatus = 0; idx.pprev = nullptr;
            uint256 huge; std::memset(huge.data, 0xFF, 32);
            idx.phashBlock = huge;
            BOOST_CHECK_MESSAGE(!h.cs.ConnectTip(&idx, b, p == Path::REORG),
                                "S1 no-work legacy block must be rejected at height " << H << " on " << PathName(p));
            BOOST_CHECK((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0);
        }
    }
    RunHonestEverywhere("tier U/S: honest control", HonestBlock);
}

// ApplyBlock's coinbase-form belt is ungated too (a belt that disagreed with
// ConnectBlockChecks would turn a verdict into a retry-forever stall).
BOOST_AUTO_TEST_CASE(ag_ungated_applyblock_form_belt) {
    GateParams gp;
    for (int H : {1, N - 1, N}) {
        Harness h;
        CTransaction tx = *Coinbase(Subsidy(H), H);
        tx.vin[0].prevout = COutPoint(MakeHash(0x56), 0);
        const CBlock b = MakeBlock({ MakeTransactionRef(tx) });
        BOOST_CHECK_MESSAGE(!h.utxo.ApplyBlock(b, H, TinyPoWHash(g_tag++)),
                            "ApplyBlock refuses a non-coinbase-form txs[0] at height " << H);
    }
}

// The empty-vin first-tx guard is not gated: rejected (never applied) at every height.
BOOST_AUTO_TEST_CASE(ag_empty_vin_first_tx_is_rejected_at_every_height) {
    GateParams gp;
    for (int H : {1, N - 1, N}) {
        NodeContextGuard nc(false); Harness h;
        CTransaction tx = *Coinbase(Subsidy(H), H);
        tx.vin.clear();
        CBlock b = MakeBlock({ MakeTransactionRef(tx) });
        CBlockIndex idx;
        BOOST_CHECK_MESSAGE(!h.Connect(b, true, idx, H, g_tag++),
                            "an input-less first transaction is rejected at height " << H);
        std::string err;
        BOOST_CHECK(!ConnectBlockChecks(b, h.utxo, H, true, err));
    }
}

// The header door, the CheckProofOfWorkDFMP pre-dispatch and fork staging keep
// the powLimit bound at every height (no seam below connect is looser).
namespace {
CBlockHeader Hdr(uint32_t nBits) {
    CBlockHeader h;
    h.nVersion = 1;
    h.nTime = static_cast<uint32_t>(std::time(nullptr));
    h.nBits = nBits;
    h.hashPrevBlock = MakeHash(0x33);
    return h;
}
}  // namespace

BOOST_AUTO_TEST_CASE(ag_ungated_powlimit_at_the_header_door) {
    // Construct the headers manager under default params (zero
    // nMinimumChainWork, so the U5 bound is inert and these arms isolate the
    // target rules), then judge with the DIL params copy (activation at N).
    Dilithion::ChainParams* keep = Dilithion::g_chainParams;
    Dilithion::ChainParams defaults;
    Dilithion::g_chainParams = &defaults;
    std::unique_ptr<CHeadersManager> hmp = std::make_unique<CHeadersManager>();
    Dilithion::g_chainParams = keep;
    GateParams gp;
    CHeadersManager& hm = *hmp;
    for (int H : {-1, 1, N - 1, N}) {
        BOOST_CHECK_MESSAGE(!hm.QuickValidateHeader(Hdr(0x2000ffff), nullptr, H),
                            "over-easy nBits refused at the door at height " << H);
        BOOST_CHECK_MESSAGE(!hm.QuickValidateHeader(Hdr(0x1d000000), nullptr, H),
                            "zero mantissa refused at the door at height " << H);
        BOOST_CHECK_MESSAGE(hm.QuickValidateHeader(Hdr(0x1d00ffff), nullptr, H),
                            "control: a canonical header passes the door at height " << H);
    }
}

BOOST_AUTO_TEST_CASE(ag_ungated_powlimit_at_the_dfmp_predispatch) {
    GateParams gp;
    const uint256 tiny = TinyPoWHash(3);
    for (int H : {1, N - 1, N}) {
        const CBlock b = MakeBlock({ Coinbase(Subsidy(H), H) }, 0x2000ffff);
        BOOST_CHECK_MESSAGE(!CheckProofOfWorkDFMP(b, tiny, 0x2000ffff, H, 999999999),
                            "CheckProofOfWorkDFMP refuses an over-easy nBits at height " << H);
        const CBlock ok = MakeBlock({ Coinbase(Subsidy(H), H) }, 0x1d00ffff);
        BOOST_CHECK_MESSAGE(CheckProofOfWorkDFMP(ok, tiny, 0x1d00ffff, H, 999999999),
                            "control at height " << H);
    }
    BOOST_CHECK(!CheckProofOfWork(tiny, 0x2000ffff));
    BOOST_CHECK(CheckProofOfWork(tiny, 0x1d00ffff));
}

namespace {
struct StagedResult { bool prevalidated{false}; std::string reason; };
StagedResult StageLegacy(const CBlock& block, int32_t height, const uint256& hash) {
    // PreValidateBlock step 2b reads g_chainstate's tip; the staged heights
    // must not collide with a tip another suite left behind.
    BOOST_REQUIRE_MESSAGE(g_chainstate.GetTip() == nullptr || g_chainstate.GetHeight() < height - 2,
                          "precondition: no global tip at or above the staged height");
    auto& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) fm.CancelActive(g_node_context, CancelReason::Operator, "activation_gate_tests reset");
    std::map<int32_t, uint256> expected;
    expected[height] = hash;
    auto fork = fm.CreateForkCandidate(g_node_context, hash, height - 1, height - 1, height, expected).fork;
    BOOST_REQUIRE(fork != nullptr);
    BOOST_REQUIRE(fork->AddBlock(block, hash, height));
    BOOST_REQUIRE(fork->HasBlockAtHeight(height));
    CBlockchainDB db;
    StagedResult r;
    uint256 stagedHash;
    r.prevalidated = (fm.PreValidateStagedBlock(fork, height, db, stagedHash, r.reason) == StagedVerdict::Passed);
    fm.CancelActive(g_node_context, CancelReason::Operator, "activation_gate_tests done");
    return r;
}
}  // namespace

BOOST_AUTO_TEST_CASE(ag_ungated_powlimit_at_fork_staging) {
    GateParams gp;
    int k = 0;
    for (int H : {N - 1, N}) {
        const CBlock b = MakeBlock({ Coinbase(Subsidy(H), H) }, 0x2000ffff);
        StagedResult r = StageLegacy(b, H, TinyPoWHash(0x401 + k++));
        BOOST_CHECK_MESSAGE(!r.prevalidated, "0x2000ffff is refused at staging at height " << H);
        BOOST_CHECK_EQUAL(r.reason, "Invalid proof of work");
    }
}

// ============================================================================
// Null params at the connect seam: a gated failure is STATE_UNAVAILABLE; an
// ungated one stays a verdict.
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_null_params_gated_failure_is_state_unavailable) {
    GateParams gp;
    Harness h;
    const CBlock bad = MakeBlock({ Coinbase(Subsidy(N - 1), N - 1),
                                   Spend(h.coins[0], 90 * COIN, h.owner, -1) });
    Dilithion::ChainParams* keep = Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;
    std::string err; bool su = false;
    BOOST_CHECK(!ConnectBlockChecks(bad, h.utxo, N - 1, true, err, &su));
    BOOST_CHECK_MESSAGE(su, "no params: the gated version rule must not produce a verdict (" << err << ")");
    Dilithion::g_chainParams = keep;
    // and with params the same block below N is simply accepted by this seam
    su = true;
    BOOST_CHECK_MESSAGE(ConnectBlockChecks(bad, h.utxo, N - 1, true, err, &su), err);
    BOOST_CHECK(!su);
    // an UNGATED failure with no params stays a verdict
    CTransaction cb = *Coinbase(Subsidy(N - 1), N - 1);
    cb.vout.clear();
    const CBlock form = MakeBlock({ MakeTransactionRef(cb) });
    Dilithion::g_chainParams = nullptr;
    su = true;
    BOOST_CHECK(!ConnectBlockChecks(form, h.utxo, N - 1, true, err, &su));
    BOOST_CHECK_MESSAGE(!su, "an ungated rule is a verdict even with no params (" << err << ")");
    Dilithion::g_chainParams = keep;
}

// ============================================================================
// AC-5: policy refuses at EVERY height, and classifies what it refuses
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_policy_refuses_every_trigger_at_every_height) {
    GateParams gp;
    Harness h(1, 8);
    CTransactionValidator v;
    struct Case { const char* name; std::function<CTransactionRef(uint32_t)> make; };
    const std::vector<Case> cases = {
        {"G1 version -1",  [&](uint32_t) { return Spend(h.coins[0], 90 * COIN, h.owner, -1); }},
        {"G1 version 0",   [&](uint32_t) { return Spend(h.coins[1], 90 * COIN, h.owner, 0); }},
        {"G1 version 256", [&](uint32_t) { return Spend(h.coins[2], 90 * COIN, h.owner, 256); }},
        {"G2 time-type",   [&](uint32_t) { return Spend(h.coins[3], 90 * COIN, h.owner, 2, 0x00400001u); }},
        {"G3 block-type",  [&](uint32_t) { return Spend(h.coins[4], 90 * COIN, h.owner, 2, 0xFFFFu); }},
        {"G10 nLockTime",  [&](uint32_t cur) { return Spend(h.coins[5], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, cur + 1); }},
        {"X13 OP_RETURN 2^64-1", [&](uint32_t) {
            CTransaction tx; tx.nVersion = 1; tx.nLockTime = 0;
            tx.vin.push_back(CTxIn(h.coins[6], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
            tx.vout.push_back(CTxOut(90 * COIN, DummyP2PKH(0x09)));
            tx.vout.push_back(CTxOut(UINT64_MAX, std::vector<uint8_t>{0x6a, 0x01, 0x00}));
            tx.vin[0].scriptSig = SignInputLegacy(tx, 0, h.owner);
            return MakeTransactionRef(tx); }},
    };
    for (uint32_t cur : {1u, (uint32_t)N - 2, (uint32_t)N - 1, (uint32_t)N, (uint32_t)N + 5}) {
        for (const auto& c : cases) {
            CTransactionRef tx = c.make(cur);
            CAmount fee = 0; std::string err;
            BOOST_CHECK_MESSAGE(!v.CheckTransaction(*tx, h.utxo, cur, fee, err),
                                c.name << " must be refused by policy at height " << cur);
        }
        // control: the honest spend (fee 0.01) passes policy at the same height
        CTransactionRef ok = Spend(h.coins[7], 100 * COIN - 1000000, h.owner);
        CAmount fee = 0; std::string err;
        BOOST_CHECK_MESSAGE(v.CheckTransaction(*ok, h.utxo, cur, fee, err), err);
    }
}

// AC-5 through the REAL tx message handler (net.cpp): every violating class is
// refused (never enters the mempool); the honest control is admitted. Each tx
// comes from its own peer, so a score or ban from one cannot make another arm
// pass vacuously. (Whether the handler scores the relayer is AC-6, Phase B.)
BOOST_AUTO_TEST_CASE(ag_net_handler_refuses_every_policy_violation) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 8);

    CTxMemPool mempool;
    CTransactionValidator validator;
    // RAII: the globals are restored and the chainstate cleaned even when a
    // BOOST_REQUIRE below throws (a dangling global would break later suites).
    struct GlobalsGuard {
        CTxMemPool* pool; CTransactionValidator* val; CUTXOSet* utxo; CTxRelayManager* relay;
        ~GlobalsGuard() {
            g_tx_relay_manager.store(relay);
            g_utxo_set.store(utxo);
            g_tx_validator.store(val);
            g_mempool.store(pool);
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
        }
    } globalsGuard{ g_mempool.exchange(&mempool), g_tx_validator.exchange(&validator),
                    g_utxo_set.exchange(&h.utxo), g_tx_relay_manager.exchange(nullptr) };

    // The handler drops every tx while the node has no tip: give it a real
    // in-memory index chain 0..N (a parentless index cannot enter
    // mapBlockIndex above height 0, and GetHeight reads the height SetTip caches).
    g_chainstate.Cleanup();
    {
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= N; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = static_cast<uint8_t>(ht & 0xFF);
            hh.data[1] = static_cast<uint8_t>((ht >> 8) & 0xFF);
            hh.data[2] = 0x5A;
            auto idx = std::make_unique<CBlockIndex>();
            idx->pprev = parent;
            idx->nHeight = ht;
            idx->phashBlock = hh;
            idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
            parent = g_chainstate.GetBlockIndex(hh);
            BOOST_REQUIRE(parent != nullptr);
        }
        g_chainstate.SetTip(parent);
    }
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), N);

    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    uint32_t ip = 0x0A010200;
    auto AddPeer = [&]() {
        NetProtocol::CAddress addr;
        addr.SetIPv4(++ip);
        addr.port = 19444;
        auto p = pm.AddPeer(addr);
        BOOST_REQUIRE(p != nullptr);
        return p->id;
    };
    auto Send = [&](const CTransactionRef& tx) {
        return proc.ProcessMessage(AddPeer(), CNetMessage("tx", tx->Serialize()));
    };

    CTransactionRef honest = Spend(h.coins[7], 100 * COIN - 1000000, h.owner);
    Send(honest);
    BOOST_CHECK_MESSAGE(mempool.Exists(honest->GetHash()),
                        "control: the handler admits an honest tx (format and wiring are live)");

    std::vector<std::pair<std::string, CTransactionRef>> bad = {
        {"G1 version -1", Spend(h.coins[0], 90 * COIN, h.owner, -1)},
        {"G1 version 0", Spend(h.coins[1], 90 * COIN, h.owner, 0)},
        {"G2 time-type", Spend(h.coins[2], 90 * COIN, h.owner, 2, 0x00400001u)},
        {"G3 block-type", Spend(h.coins[3], 90 * COIN, h.owner, 2, 0xFFFFu)},
        {"G10 nLockTime", Spend(h.coins[4], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, N + 5)},
    };
    {
        CTransaction t; t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(h.coins[5], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(90 * COIN, DummyP2PKH(0x09)));
        t.vout.push_back(CTxOut(UINT64_MAX, std::vector<uint8_t>{0x6a, 0x01, 0x00}));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
        bad.push_back({"X13 OP_RETURN 2^64-1", MakeTransactionRef(t)});
    }
    for (const auto& b : bad) {
        Send(b.second);
        BOOST_CHECK_MESSAGE(!mempool.Exists(b.second->GetHash()), b.first << " must not enter the mempool");
    }
}

// ============================================================================
// AC-6 / P2, the classifier: CheckTransaction reports POLICY_ONLY only when the
// tx passes every rule once the three v4.6.0 policy-only parts are waived, as
// v4.5.x evaluated them (never by the first failing rule). The X13 arms pin
// the classifier's handling of OP_RETURN output values: shapes that v4.5.x
// admitted and the v4.6.0 range check refuses are POLICY_ONLY; a shape whose
// fee is out of bounds is not.
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_p2_reject_class_waives_only_the_policy_only_part) {
    GateParams gp;
    Harness h(1, 32);
    CTransactionValidator v;
    const Key stranger = MakeKey();
    const uint64_t kHonestOut = 100 * COIN - 1000000;   // fee 0.01
    auto OpReturnSpend = [&](const COutPoint& c, uint64_t outVal, uint64_t opVal, const Key& signer,
                             int32_t version = 1, uint32_t nSequence = CTxIn::SEQUENCE_FINAL) {
        CTransaction t; t.nVersion = version; t.nLockTime = 0;
        t.vin.push_back(CTxIn(c, std::vector<uint8_t>(), nSequence));
        t.vout.push_back(CTxOut(outVal, DummyP2PKH(0x09)));
        t.vout.push_back(CTxOut(opVal, std::vector<uint8_t>{0x6a, 0x01, 0x00}));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, signer);
        return MakeTransactionRef(t);
    };
    const uint64_t kTwo64Minus = [] { return uint64_t{0} - uint64_t{1000000}; }();   // "-0.01" in v4.5.x's sum
    auto MultiOpReturnSpend = [&](const COutPoint& c, uint64_t outVal, const std::vector<uint64_t>& opVals,
                                  const Key& signer, int32_t version = 1) {
        CTransaction t; t.nVersion = version; t.nLockTime = 0;
        t.vin.push_back(CTxIn(c, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(outVal, DummyP2PKH(0x09)));
        for (uint64_t v : opVals) t.vout.push_back(CTxOut(v, std::vector<uint8_t>{0x6a, 0x01, 0x00}));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, signer);
        return MakeTransactionRef(t);
    };
    const uint64_t kTwo62 = uint64_t{1} << 62;
    // H-2: 8,785 OP_RETURNs, each at or below MAX_MONEY, summing to exactly 2^64.
    const uint64_t kMaxMoney = static_cast<uint64_t>(TxValidation::MAX_MONEY);
    std::vector<uint64_t> wrapInRange(8784, kMaxMoney);
    wrapInRange.push_back(uint64_t{0} - 8784 * kMaxMoney);
    BOOST_REQUIRE(wrapInRange.back() <= kMaxMoney);
    struct Case { const char* name; CTransactionRef tx; TxRejectClass want; };
    const std::vector<Case> cases = {
        {"G1 version -1",                 Spend(h.coins[0], kHonestOut, h.owner, -1), TxRejectClass::POLICY_ONLY},
        {"G1 version INT32_MIN",          Spend(h.coins[1], kHonestOut, h.owner, INT32_MIN), TxRejectClass::POLICY_ONLY},
        {"G2 time-type",                  Spend(h.coins[2], kHonestOut, h.owner, 2, 0x00400001u), TxRejectClass::POLICY_ONLY},
        {"X13 OP_RETURN 2^64-1",          OpReturnSpend(h.coins[3], kHonestOut, UINT64_MAX, h.owner), TxRejectClass::POLICY_ONLY},
        {"X13 fee only through the wrap", OpReturnSpend(h.coins[4], 100 * COIN, kTwo64Minus, h.owner), TxRejectClass::POLICY_ONLY},
        {"G2 + X13 together",             OpReturnSpend(h.coins[5], kHonestOut, UINT64_MAX, h.owner, 2, 0x00400001u),
                                          TxRejectClass::POLICY_ONLY},
        {"H-1 OP_RETURNs 2^62 + 3*2^62 wrap to zero",
                                          MultiOpReturnSpend(h.coins[24], kHonestOut, {kTwo62, 3 * kTwo62}, h.owner),
                                          TxRejectClass::POLICY_ONLY},
        {"H-1 four OP_RETURNs of 2^62, none at or above 2^63",
                                          MultiOpReturnSpend(h.coins[25], kHonestOut, {kTwo62, kTwo62, kTwo62, kTwo62}, h.owner),
                                          TxRejectClass::POLICY_ONLY},
        {"H-2 8,785 OP_RETURNs, each <= MAX_MONEY, summing to 2^64",
                                          MultiOpReturnSpend(h.coins[26], kHonestOut, wrapInRange, h.owner),
                                          TxRejectClass::POLICY_ONLY},
        {"OP_RETURNs 1 + 2^64-1 (the pair wraps to zero; the trigger's per-value check)",
                                          MultiOpReturnSpend(h.coins[30], kHonestOut, {1, UINT64_MAX}, h.owner),
                                          TxRejectClass::POLICY_ONLY},
        {"five OP_RETURNs of 2^62 (wraps to 2^62: negative fee)",
                                          MultiOpReturnSpend(h.coins[27], kHonestOut, {kTwo62, kTwo62, kTwo62, kTwo62, kTwo62}, h.owner),
                                          TxRejectClass::CONSENSUS},
        {"H-1 wrap to zero + wrong signer",
                                          MultiOpReturnSpend(h.coins[28], kHonestOut, {kTwo62, 3 * kTwo62}, stranger),
                                          TxRejectClass::CONSENSUS},
        {"L-2 version -1 + a non-OP_RETURN output at 2^64-1", [&] {
             CTransaction t; t.nVersion = -1; t.nLockTime = 0;
             t.vin.push_back(CTxIn(h.coins[29], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
             t.vout.push_back(CTxOut(kHonestOut, DummyP2PKH(0x09)));
             t.vout.push_back(CTxOut(UINT64_MAX, DummyP2PKH(0x0A)));
             t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
             return MakeTransactionRef(t); }(), TxRejectClass::CONSENSUS},
        {"G1 version 0",                  Spend(h.coins[6], kHonestOut, h.owner, 0), TxRejectClass::CONSENSUS},
        {"G1 version 256",                Spend(h.coins[7], kHonestOut, h.owner, 256), TxRejectClass::CONSENSUS},
        // Panel LF-3: an unmet lock / a missing input is Core's TX_PREMATURE_SPEND /
        // TX_MISSING_INPUTS (view-dependent, never punished), with or without a
        // policy-only part beside it. The context-free M-1 shapes stay CONSENSUS.
        {"G3 block-type, unmet",          Spend(h.coins[8], kHonestOut, h.owner, 2, 0xFFFFu), TxRejectClass::PREMATURE_SPEND},
        {"M-1 version -1 + missing input", Spend(COutPoint(MakeHash(0x98), 1), 1 * COIN, h.owner, -1), TxRejectClass::MISSING_INPUTS},
        {"M-1 version -1 + wrong signer", Spend(h.coins[9], kHonestOut, stranger, -1), TxRejectClass::CONSENSUS},
        {"M-1 version -1 + fee too high", Spend(h.coins[10], 90 * COIN, h.owner, -1), TxRejectClass::CONSENSUS},
        {"M-1 version -1 + outputs above inputs", Spend(h.coins[11], 101 * COIN, h.owner, -1), TxRejectClass::CONSENSUS},
        {"M-1 time-type + wrong signer",  Spend(h.coins[12], kHonestOut, stranger, 2, 0x00400001u), TxRejectClass::CONSENSUS},
        {"M-1 time-type on input 0 + an unmet block lock on input 1", [&] {
             CTransaction t; t.nVersion = 2; t.nLockTime = 0;
             t.vin.push_back(CTxIn(h.coins[13], std::vector<uint8_t>(), 0x00400001u));
             t.vin.push_back(CTxIn(h.coins[20], std::vector<uint8_t>(), 0xFFFFu));
             t.vout.push_back(CTxOut(200 * COIN - 1000000, DummyP2PKH(0x09)));
             t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
             t.vin[1].scriptSig = SignInputLegacy(t, 1, h.owner);
             return MakeTransactionRef(t); }(), TxRejectClass::PREMATURE_SPEND},
        {"M-1 OP_RETURN 2^64-1 + wrong signer", OpReturnSpend(h.coins[14], kHonestOut, UINT64_MAX, stranger), TxRejectClass::CONSENSUS},
        {"X13 OP_RETURN MAX_MONEY+1",     OpReturnSpend(h.coins[15], kHonestOut, static_cast<uint64_t>(TxValidation::MAX_MONEY) + 1, h.owner),
                                          TxRejectClass::CONSENSUS},
        {"X13 OP_RETURN 2^63-1",          OpReturnSpend(h.coins[16], kHonestOut, uint64_t{INT64_MAX}, h.owner), TxRejectClass::CONSENSUS},
        {"X13 OP_RETURN 2^63 (fee wraps out of range)", OpReturnSpend(h.coins[17], kHonestOut, uint64_t{1} << 63, h.owner),
                                          TxRejectClass::CONSENSUS},
        {"X13 wrap pushes the fee above the relay bound", OpReturnSpend(h.coins[18], kHonestOut, uint64_t{0} - uint64_t{COIN}, h.owner),
                                          TxRejectClass::CONSENSUS},
        {"X13 non-OP_RETURN output at 2^64-1", [&] {
             CTransaction t; t.nVersion = 1; t.nLockTime = 0;
             t.vin.push_back(CTxIn(h.coins[19], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
             t.vout.push_back(CTxOut(kHonestOut, DummyP2PKH(0x09)));
             t.vout.push_back(CTxOut(UINT64_MAX, DummyP2PKH(0x0A)));
             t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
             return MakeTransactionRef(t); }(), TxRejectClass::CONSENSUS},
    };
    for (uint32_t cur : {1u, (uint32_t)N - 1, (uint32_t)N, (uint32_t)N + 5}) {
        for (const auto& c : cases) {
            CAmount fee = 0; std::string err;
            TxRejectClass cls = (c.want == TxRejectClass::POLICY_ONLY) ? TxRejectClass::CONSENSUS
                                                                       : TxRejectClass::POLICY_ONLY;
            BOOST_CHECK_MESSAGE(!v.CheckTransaction(*c.tx, h.utxo, cur, fee, err, &cls),
                                c.name << " must be refused by policy at height " << cur);
            BOOST_CHECK_MESSAGE(cls == c.want, c.name << ": wrong reject class at height " << cur << " (" << err << ")");
            // The class never changes the verdict: without a class pointer the
            // refusal and its reason are the same.
            CAmount fee2 = 0; std::string err2;
            BOOST_CHECK(!v.CheckTransaction(*c.tx, h.utxo, cur, fee2, err2));
            BOOST_CHECK_EQUAL(err, err2);
        }
        CTransactionRef ok = Spend(h.coins[23], kHonestOut, h.owner);
        CAmount fee = 0; std::string err; TxRejectClass cls = TxRejectClass::POLICY_ONLY;
        BOOST_CHECK_MESSAGE(v.CheckTransaction(*ok, h.utxo, cur, fee, err, &cls), err);
        BOOST_CHECK(cls == TxRejectClass::CONSENSUS);
        BOOST_CHECK_EQUAL(fee, 1000000);
    }
}

// ============================================================================
// Panel R2-2 (LF-3 concurrent view, 2026-10-08). The tx handler validates
// against the live UTXO set without cs_main, so a ConnectTip on another thread
// can spend an input AFTER the HaveUTXO loop found it. Every later lookup of
// that coin must surface MISSING_INPUTS (unscored, Core v28.0
// MaybePunishNodeForTx), never default to CONSENSUS (+10). The seam
// SetTestTxInputsPause names each later lookup; the arm spends the coin there.
// Monetary corruption found by the same lookups (an out-of-range coin value, an
// input-sum overflow) is NOT view-dependent and stays CONSENSUS.
// ============================================================================
namespace {
struct TxInputsPauseScope {
    ~TxInputsPauseScope() { SetTestTxInputsPause(nullptr); }
};
// The legacy [len16][sig][len16][pk] scriptSig re-encoded as two OP_PUSHDATA2
// pushes: the same (sig, pk), so the interpreter verifies it, but not the ONE
// canonical layout (malleability finding #4), so the canonical gate refuses it.
std::vector<uint8_t> PushData2Form(const std::vector<uint8_t>& legacy) {
    BOOST_REQUIRE(legacy.size() >= 4);
    const size_t sigLen = legacy[0] | (legacy[1] << 8);
    BOOST_REQUIRE(legacy.size() >= 2 + sigLen + 2);
    const size_t pkLen = legacy[2 + sigLen] | (legacy[3 + sigLen] << 8);
    BOOST_REQUIRE_EQUAL(legacy.size(), 2 + sigLen + 2 + pkLen);
    std::vector<uint8_t> s;
    s.push_back(OP_PUSHDATA2); s.insert(s.end(), legacy.begin(), legacy.begin() + 2 + sigLen);
    s.push_back(OP_PUSHDATA2); s.insert(s.end(), legacy.begin() + 2 + sigLen, legacy.end());
    return s;
}
} // namespace

BOOST_AUTO_TEST_CASE(ag_r22_input_spent_mid_validation_is_missing_inputs_at_every_later_lookup) {
    GateParams gp;
    Harness h(1, 16);
    CTransactionValidator v;
    TxInputsPauseScope seamScope;
    const uint32_t cur = N + 5;
    const uint64_t kOut = 100 * COIN - 1000000;
    const CTxOut coinOut(100 * COIN, h.owner.spk);

    // Runs one validation; at `spendAt` the coin is spent (a concurrent
    // connect), and at `restoreAt` (if any) it is restored (a reorg puts it back).
    auto Run = [&](const CTransactionRef& tx, const COutPoint& coin, const char* spendAt,
                   const char* restoreAt, TxRejectClass& cls, std::string& err) {
        int spent = 0, restored = 0;
        SetTestTxInputsPause([&](const char* p) {
            if (std::strcmp(p, spendAt) == 0 && spent == 0) {
                ++spent;
                BOOST_REQUIRE(h.utxo.SpendUTXO(coin));
                BOOST_REQUIRE(!h.utxo.HaveUTXO(coin));
            } else if (restoreAt && std::strcmp(p, restoreAt) == 0 && spent == 1 && restored == 0) {
                ++restored;
                BOOST_REQUIRE(h.utxo.AddUTXO(coin, coinOut, 1, false));
            }
        });
        CAmount fee = 0;
        cls = TxRejectClass::CONSENSUS;
        const bool ok = v.CheckTransaction(*tx, h.utxo, cur, fee, err, &cls);
        SetTestTxInputsPause(nullptr);
        BOOST_REQUIRE_MESSAGE(spent == 1, spendAt << ": the seam must fire and spend the coin");
        // `restoreAt` is reached only when the gate let the miss through (the defect).
        return ok;
    };

    int k = 0;
    // 1. One lookup per seam point; a 1-input P2PKH spend (v2 + a met block
    //    lock where the BIP-68 lookup is the target, so that lookup runs).
    struct Point { const char* at; int32_t version; uint32_t nSequence; };
    for (const Point& pt : {Point{"canonical-gate", 1, CTxIn::SEQUENCE_FINAL}, Point{"bip68", 2, 1u},
                            Point{"maturity", 1, CTxIn::SEQUENCE_FINAL}, Point{"total-in", 1, CTxIn::SEQUENCE_FINAL},
                            Point{"scripts", 1, CTxIn::SEQUENCE_FINAL}}) {
        const COutPoint coin = h.coins[k++];
        CTransactionRef tx = Spend(coin, kOut, h.owner, pt.version, pt.nSequence);
        {   // control: untouched, it is valid
            CAmount fee = 0; std::string err;
            BOOST_REQUIRE_MESSAGE(v.CheckTransaction(*tx, h.utxo, cur, fee, err), pt.at << " control: " << err);
        }
        TxRejectClass cls; std::string err;
        BOOST_CHECK_MESSAGE(!Run(tx, coin, pt.at, nullptr, cls, err), pt.at << ": refused once its input is spent");
        BOOST_CHECK_MESSAGE(cls == TxRejectClass::MISSING_INPUTS,
            pt.at << ": a coin spent after the HaveUTXO loop is MISSING_INPUTS, not CONSENSUS (class "
                  << static_cast<int>(cls) << ", " << err << ")");
    }
    {   // 2. The sequential script loop's own lookup, on the SECOND input.
        const COutPoint c0 = h.coins[k++], c1 = h.coins[k++];
        CTransaction t; t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(c0, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vin.push_back(CTxIn(c1, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(2 * kOut, DummyP2PKH(0x02)));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
        t.vin[1].scriptSig = SignInputLegacy(t, 1, h.owner);
        CTransactionRef tx = MakeTransactionRef(t);
        TxRejectClass cls; std::string err;
        BOOST_CHECK(!Run(tx, c1, "scripts-next-input", nullptr, cls, err));
        BOOST_CHECK_MESSAGE(cls == TxRejectClass::MISSING_INPUTS,
            "scripts-next-input: MISSING_INPUTS (class " << static_cast<int>(cls) << ", " << err << ")");
    }
    // 3. A coin that vanishes at a gate and REAPPEARS before the next lookup is
    //    not let through unjudged: the gate refuses on the miss.
    {   // the canonical gate, with a scriptSig only that gate refuses
        const COutPoint coin = h.coins[k++];
        CTransaction t; t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(coin, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(kOut, DummyP2PKH(0x02)));
        t.vin[0].scriptSig = PushData2Form(SignInputLegacy(t, 0, h.owner));
        CTransactionRef tx = MakeTransactionRef(t);
        CAmount fee = 0; std::string err0; TxRejectClass cls0 = TxRejectClass::POLICY_ONLY;
        BOOST_REQUIRE_MESSAGE(!v.CheckTransaction(*tx, h.utxo, cur, fee, err0, &cls0) &&
                              err0.find("Non-canonical scriptSig") != std::string::npos,
            "control: untouched, the canonical gate refuses it (" << err0 << ")");
        BOOST_CHECK(cls0 == TxRejectClass::CONSENSUS);
        TxRejectClass cls; std::string err;
        BOOST_CHECK_MESSAGE(!Run(tx, coin, "canonical-gate", "maturity", cls, err),
            "a coin missing at the canonical gate and back by the next lookup is refused, not skipped");
        BOOST_CHECK(cls == TxRejectClass::MISSING_INPUTS);
    }
    {   // the BIP-68 lookup, with a block lock only that lookup refuses
        const COutPoint coin = h.coins[k++];
        CTransactionRef tx = Spend(coin, kOut, h.owner, 2, 0xFFFFu);
        CAmount fee = 0; std::string err0; TxRejectClass cls0 = TxRejectClass::CONSENSUS;
        BOOST_REQUIRE_MESSAGE(!v.CheckTransaction(*tx, h.utxo, cur, fee, err0, &cls0) &&
                              cls0 == TxRejectClass::PREMATURE_SPEND,
            "control: untouched, the unmet block lock is PREMATURE_SPEND (" << err0 << ")");
        TxRejectClass cls; std::string err;
        BOOST_CHECK_MESSAGE(!Run(tx, coin, "bip68", "maturity", cls, err),
            "a coin missing at the BIP-68 lookup and back by the next lookup is refused, not skipped");
        BOOST_CHECK(cls == TxRejectClass::MISSING_INPUTS);
    }
    // 4. Monetary corruption is never reclassified: the same lookup
    //    (CalculateTotalInputValue) refusing on the VALUE stays CONSENSUS.
    {
        const COutPoint big(MakeHash(0xB1), 0);
        BOOST_REQUIRE(h.utxo.AddUTXO(big, CTxOut(static_cast<uint64_t>(TxValidation::MAX_MONEY) + 1, h.owner.spk), 1,
                                     false));
        CTransactionRef tx = Spend(big, kOut, h.owner);
        CAmount fee = 0; std::string err; TxRejectClass cls = TxRejectClass::MISSING_INPUTS;
        BOOST_CHECK(!v.CheckTransaction(*tx, h.utxo, cur, fee, err, &cls));
        BOOST_CHECK_MESSAGE(err.find("UTXO value out of range") != std::string::npos, err);
        BOOST_CHECK_MESSAGE(cls == TxRejectClass::CONSENSUS, "an out-of-range coin value stays CONSENSUS");
    }
    {
        const COutPoint m0(MakeHash(0xB2), 0), m1(MakeHash(0xB3), 0);
        const uint64_t half = static_cast<uint64_t>(TxValidation::MAX_MONEY) / 2 + 1;
        BOOST_REQUIRE(h.utxo.AddUTXO(m0, CTxOut(half, h.owner.spk), 1, false));
        BOOST_REQUIRE(h.utxo.AddUTXO(m1, CTxOut(half, h.owner.spk), 1, false));
        CTransaction t; t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(m0, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vin.push_back(CTxIn(m1, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(kOut, DummyP2PKH(0x02)));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
        t.vin[1].scriptSig = SignInputLegacy(t, 1, h.owner);
        CAmount fee = 0; std::string err; TxRejectClass cls = TxRejectClass::MISSING_INPUTS;
        BOOST_CHECK(!v.CheckTransaction(*MakeTransactionRef(t), h.utxo, cur, fee, err, &cls));
        BOOST_CHECK_MESSAGE(err.find("Total input value overflow") != std::string::npos, err);
        BOOST_CHECK_MESSAGE(cls == TxRejectClass::CONSENSUS, "an input-sum overflow stays CONSENSUS");
    }
}

// L5 R3-5 (LF-3 family): the BATCH script path's own coin lookup. With a running
// batch verifier and an all-P2PKH, >=2-input spend, CheckTransactionImpl takes
// BatchVerifyScripts, whose per-input GetUTXO is a lookup of the same coin that
// the earlier gates looked up: one a concurrent connect removed in between is
// MISSING_INPUTS (our view), not a script failure. The seam point "before-batch"
// (fires only on the batch path, after the all_p2pkh scan) removes the coin.
// Through the real handler: refused, unscored.
BOOST_AUTO_TEST_CASE(lf3_batch_verify_missing_input_is_missing_inputs_unscored) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 8);
    const bool hadVerifier = (g_signature_verifier != nullptr);
    if (!hadVerifier) InitSignatureVerifier(2);
    struct VerifierGuard {
        bool own;
        ~VerifierGuard() { SetTestTxInputsPause(nullptr); if (own) ShutdownSignatureVerifier(); }
    } verifierGuard{!hadVerifier};
    BOOST_REQUIRE(g_signature_verifier != nullptr && g_signature_verifier->IsRunning());

    CTransactionValidator validator;
    const uint64_t kOut = 100 * COIN - 1000000;
    auto TwoInputSpend = [&](const COutPoint& c0, const COutPoint& c1, uint8_t fill) {
        CTransaction t; t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(c0, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vin.push_back(CTxIn(c1, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(2 * kOut, DummyP2PKH(fill)));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
        t.vin[1].scriptSig = SignInputLegacy(t, 1, h.owner);
        return MakeTransactionRef(t);
    };
    const uint32_t cur = N + 5;

    // Direct: control (untouched: valid, the seam fires => the batch path was taken), then the miss.
    {
        CTransactionRef tx = TwoInputSpend(h.coins[0], h.coins[1], 0x31);
        int batchPoints = 0;
        SetTestTxInputsPause([&](const char* p) { if (std::strcmp(p, "before-batch") == 0) ++batchPoints; });
        CAmount fee = 0; std::string err;
        BOOST_REQUIRE_MESSAGE(validator.CheckTransaction(*tx, h.utxo, cur, fee, err), "control: valid untouched (" << err << ")");
        BOOST_CHECK_MESSAGE(batchPoints == 1, "control: the BATCH path was taken (seam fired " << batchPoints << "x)");

        int removed = 0;
        SetTestTxInputsPause([&](const char* p) {
            if (std::strcmp(p, "before-batch") == 0 && removed == 0) {
                ++removed;
                BOOST_REQUIRE(h.utxo.SpendUTXO(h.coins[1]));
            }
        });
        TxRejectClass cls = TxRejectClass::CONSENSUS;
        BOOST_CHECK(!validator.CheckTransaction(*tx, h.utxo, cur, fee, err, &cls));
        BOOST_CHECK_EQUAL(removed, 1);
        BOOST_CHECK_MESSAGE(err.find("batch verification") != std::string::npos, "the batch lookup refused: " << err);
        BOOST_CHECK_MESSAGE(cls == TxRejectClass::MISSING_INPUTS,
                            "a coin gone at the batch lookup is MISSING_INPUTS (class " << static_cast<int>(cls) << ")");
        SetTestTxInputsPause(nullptr);
    }

    // Through the real handler: returns true (not the peer's fault), no score, not admitted.
    CTxMemPool mempool;
    CTxRelayManager relay;
    struct GlobalsGuard {
        CTxMemPool* pool; CTransactionValidator* val; CUTXOSet* utxo; CTxRelayManager* relay;
        ~GlobalsGuard() {
            SetTestTxInputsPause(nullptr);
            g_tx_relay_manager.store(relay);
            g_utxo_set.store(utxo);
            g_tx_validator.store(val);
            g_mempool.store(pool);
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
        }
    } globalsGuard{ g_mempool.exchange(&mempool), g_tx_validator.exchange(&validator),
                    g_utxo_set.exchange(&h.utxo), g_tx_relay_manager.exchange(&relay) };
    g_chainstate.Cleanup();
    {
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= N; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = static_cast<uint8_t>(ht & 0xFF);
            hh.data[1] = static_cast<uint8_t>((ht >> 8) & 0xFF);
            hh.data[2] = 0x5E;
            auto idx = std::make_unique<CBlockIndex>();
            idx->pprev = parent;
            idx->nHeight = ht;
            idx->phashBlock = hh;
            idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
            parent = g_chainstate.GetBlockIndex(hh);
            BOOST_REQUIRE(parent != nullptr);
        }
        g_chainstate.SetTip(parent);
    }
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), N);
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    NetProtocol::CAddress addr;
    addr.SetIPv4(0x0A010700);
    addr.port = 19444;
    auto peer = pm.AddPeer(addr);
    BOOST_REQUIRE(peer != nullptr);

    CTransactionRef tx = TwoInputSpend(h.coins[2], h.coins[3], 0x32);
    int removed = 0;
    SetTestTxInputsPause([&](const char* p) {
        if (std::strcmp(p, "before-batch") == 0 && removed == 0) {
            ++removed;
            BOOST_REQUIRE(h.utxo.SpendUTXO(h.coins[3]));
        }
    });
    const bool handled = proc.ProcessMessage(peer->id, CNetMessage("tx", tx->Serialize()));
    BOOST_CHECK_EQUAL(removed, 1);
    BOOST_CHECK_MESSAGE(handled, "the handler returns true: a lookup miss is not the peer's fault");
    BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(peer->id), 0);
    BOOST_CHECK(!mempool.Exists(tx->GetHash()));
}

// ============================================================================
// AC-6 / P2 through the REAL tx message handler (net.cpp): an honest v4.5.x
// peer that relays transactions only v4.6.0 POLICY refuses is not scored. The
// policy-only shapes are ones a v4.5.x mempool admits and relays: G1 a
// negative version, G2 a BIP-68 time-type lock, X13 OP_RETURN values above
// MAX_MONEY (which v4.5.x admitted): see the case table. Each
// carries an honest fee (0.01), so the trigger is the ONLY thing wrong.
// Controls, each on its own peer: the honest tx is admitted, and every
// consensus-invalid relay still scores, including the shapes in
// which a policy-only trigger rides on a consensus failure (the class must be
// judged with only the policy rule waived, never by the first failing rule).
// Pressure: after its 20 relays the same peer sends a wrong-signer tx and must
// score, which proves its messages still reach validation.
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_p2_policy_only_relays_do_not_score_the_peer) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 40);

    CTxMemPool mempool;
    CTransactionValidator validator;
    struct GlobalsGuard {
        CTxMemPool* pool; CTransactionValidator* val; CUTXOSet* utxo; CTxRelayManager* relay;
        ~GlobalsGuard() {
            g_tx_relay_manager.store(relay);
            g_utxo_set.store(utxo);
            g_tx_validator.store(val);
            g_mempool.store(pool);
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
        }
    } globalsGuard{ g_mempool.exchange(&mempool), g_tx_validator.exchange(&validator),
                    g_utxo_set.exchange(&h.utxo), g_tx_relay_manager.exchange(nullptr) };

    g_chainstate.Cleanup();
    {
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= N; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = static_cast<uint8_t>(ht & 0xFF);
            hh.data[1] = static_cast<uint8_t>((ht >> 8) & 0xFF);
            hh.data[2] = 0x5B;
            auto idx = std::make_unique<CBlockIndex>();
            idx->pprev = parent;
            idx->nHeight = ht;
            idx->phashBlock = hh;
            idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
            parent = g_chainstate.GetBlockIndex(hh);
            BOOST_REQUIRE(parent != nullptr);
        }
        g_chainstate.SetTip(parent);
    }
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), N);

    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    uint32_t ip = 0x0A010300;
    auto AddPeer = [&]() {
        NetProtocol::CAddress addr;
        addr.SetIPv4(++ip);
        addr.port = 19444;
        auto p = pm.AddPeer(addr);
        BOOST_REQUIRE(p != nullptr);
        BOOST_REQUIRE_EQUAL(pm.GetMisbehaviorScore(p->id), 0);
        return p->id;
    };
    auto Send = [&](int peer, const CTransactionRef& tx) {
        proc.ProcessMessage(peer, CNetMessage("tx", tx->Serialize()));
    };
    ResetPolicyOnlyBudgetForTest();   // LF-7: full buckets whatever earlier cases spent
    const uint64_t kHonestOut = 100 * COIN - 1000000;   // fee 0.01, inside every fee bound
    auto OpReturnSpend = [&](const COutPoint& c, uint64_t outVal, uint64_t opVal, const Key& signer) {
        CTransaction t; t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(c, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(outVal, DummyP2PKH(0x09)));
        t.vout.push_back(CTxOut(opVal, std::vector<uint8_t>{0x6a, 0x01, 0x00}));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, signer);
        return MakeTransactionRef(t);
    };
    auto MultiOpReturnSpend = [&](const COutPoint& c, uint64_t outVal, const std::vector<uint64_t>& opVals,
                                  const Key& signer, int32_t version = 1) {
        CTransaction t; t.nVersion = version; t.nLockTime = 0;
        t.vin.push_back(CTxIn(c, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(outVal, DummyP2PKH(0x09)));
        for (uint64_t v : opVals) t.vout.push_back(CTxOut(v, std::vector<uint8_t>{0x6a, 0x01, 0x00}));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, signer);
        return MakeTransactionRef(t);
    };
    const uint64_t kTwo62 = uint64_t{1} << 62;
    // One outpoint spent twice in one tx, both inputs signed.
    auto DupInputSpend = [&](const COutPoint& c, int32_t version) {
        CTransaction t; t.nVersion = version; t.nLockTime = 0;
        t.vin.push_back(CTxIn(c, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vin.push_back(CTxIn(c, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(kHonestOut, DummyP2PKH(0x09)));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
        t.vin[1].scriptSig = SignInputLegacy(t, 1, h.owner);
        return MakeTransactionRef(t);
    };

    // Control: the wiring is live.
    const int control = AddPeer();
    CTransactionRef honest = Spend(h.coins[39], kHonestOut, h.owner);
    Send(control, honest);
    BOOST_CHECK_MESSAGE(mempool.Exists(honest->GetHash()),
                        "control: the handler admits an honest tx (format and wiring are live)");
    BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(control), 0);

    // 20 distinct policy-only relays from a single peer.
    const int relayer = AddPeer();
    std::set<uint256> seen;
    int maxScore = 0;
    for (int i = 0; i < 20; ++i) {
        CTransactionRef tx;
        if (i % 3 == 0)      tx = Spend(h.coins[i], kHonestOut, h.owner, -1);
        else if (i % 3 == 1) tx = Spend(h.coins[i], kHonestOut, h.owner, 2, 0x00400001u);
        else if (i % 2 == 0) tx = OpReturnSpend(h.coins[i], kHonestOut, UINT64_MAX, h.owner);
        else                 tx = MultiOpReturnSpend(h.coins[i], kHonestOut, {kTwo62, kTwo62, kTwo62, kTwo62}, h.owner);
        BOOST_REQUIRE(seen.insert(tx->GetHash()).second);
        Send(relayer, tx);
        BOOST_CHECK_MESSAGE(!mempool.Exists(tx->GetHash()), "policy still refuses relay " << i);
        maxScore = std::max(maxScore, pm.GetMisbehaviorScore(relayer));
    }
    BOOST_CHECK_EQUAL(seen.size(), 20u);
    BOOST_CHECK_MESSAGE(maxScore == 0,
                        "an honest v4.5.x relayer of policy-only transactions must not be scored "
                        "(highest score seen " << maxScore << ")");

    // Consensus-invalid relays still score, each on its own peer.
    const Key stranger = MakeKey();
    const std::vector<std::pair<std::string, CTransactionRef>> scored = {
        {"wrong signer", Spend(h.coins[20], kHonestOut, stranger)},
        // Panel LF-3: the contract's double-spend control is a REAL double-spend,
        // one outpoint spent twice in one tx (Core: bad-txns-inputs-duplicate,
        // TX_CONSENSUS). It used to be a spend of an outpoint this node lacks,
        // which is Core's TX_MISSING_INPUTS (never punished): see `unscored`.
        {"duplicate inputs (the contract's double-spend control)", DupInputSpend(h.coins[33], 1)},
        {"M-1: version -1 + duplicate inputs", DupInputSpend(h.coins[34], -1)},
        {"missing input + duplicate inputs (a context-free defect comes first)",
         DupInputSpend(COutPoint(MakeHash(0x97), 3), 1)},
        {"M-1: version -1 + wrong signer", Spend(h.coins[21], kHonestOut, stranger, -1)},
        {"M-1: version -1 + outputs above inputs", Spend(h.coins[22], 101 * COIN, h.owner, -1)},
        {"M-1: version -1 + fee above the relay bound", Spend(h.coins[23], 90 * COIN, h.owner, -1)},
        {"M-1: time-type + wrong signer", Spend(h.coins[24], kHonestOut, stranger, 2, 0x00400001u)},
        {"M-1: OP_RETURN 2^64-1 + wrong signer", OpReturnSpend(h.coins[25], kHonestOut, UINT64_MAX, stranger)},
        {"X13 below 2^63: OP_RETURN MAX_MONEY+1 (v4.5.x refuses it too)",
         OpReturnSpend(h.coins[26], kHonestOut, static_cast<uint64_t>(TxValidation::MAX_MONEY) + 1, h.owner)},
        {"X13 below 2^63: OP_RETURN 2^63-1", OpReturnSpend(h.coins[27], kHonestOut, uint64_t{INT64_MAX}, h.owner)},
        {"M-1: OP_RETURN 2^63 + fee wrapped out of range (v4.5.x refuses it too)",
         OpReturnSpend(h.coins[28], kHonestOut, uint64_t{1} << 63, h.owner)},
        {"five OP_RETURNs of 2^62 (wraps to 2^62: negative fee)",
         MultiOpReturnSpend(h.coins[30], kHonestOut, {kTwo62, kTwo62, kTwo62, kTwo62, kTwo62}, h.owner)},
        {"H-1: OP_RETURNs wrapping to zero + wrong signer",
         MultiOpReturnSpend(h.coins[31], kHonestOut, {kTwo62, 3 * kTwo62}, stranger)},
    };
    for (const auto& s : scored) {
        const int peer = AddPeer();
        Send(peer, s.second);
        BOOST_CHECK_MESSAGE(!mempool.Exists(s.second->GetHash()), s.first << " must not enter the mempool");
        BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(peer) > 0, s.first << ": a consensus-invalid relay must score");
    }

    // Panel LF-3 (+ the LF-8 census gap): view-dependent refusals are never
    // scored (Core v28.0 MaybePunishNodeForTx: TX_MISSING_INPUTS and
    // TX_PREMATURE_SPEND are not punished). Each on its own peer, each refused,
    // each classified as expected, and each peer's next consensus-invalid tx
    // still scores (the handler ran).
    const uint32_t tipH = static_cast<uint32_t>(N);
    const COutPoint youngCoin(MakeHash(0xC0), 0), raceCoin(MakeHash(0xC1), 0), youngCoinbase(MakeHash(0xC2), 0);
    BOOST_REQUIRE(h.utxo.AddUTXO(youngCoin, CTxOut(100 * COIN, h.owner.spk), tipH - 1, false));
    // A coin from the block being connected: ConnectTip applies the UTXOs before
    // it moves the tip, so the handler's lock-free height can be one behind.
    BOOST_REQUIRE(h.utxo.AddUTXO(raceCoin, CTxOut(100 * COIN, h.owner.spk), tipH + 1, false));
    BOOST_REQUIRE(h.utxo.AddUTXO(youngCoinbase, CTxOut(100 * COIN, h.owner.spk), tipH - 1, true));
    BOOST_REQUIRE(h.utxo.Flush());
    const std::vector<std::tuple<std::string, CTransactionRef, TxRejectClass>> unscored = {
        {"missing input (an outpoint this node lacks: a parent it has not seen)",
         Spend(COutPoint(MakeHash(0x99), 7), 1 * COIN, h.owner), TxRejectClass::MISSING_INPUTS},
        {"version -1 + missing input (policy-only part + view-dependent)",
         Spend(COutPoint(MakeHash(0x98), 1), 1 * COIN, h.owner, -1), TxRejectClass::MISSING_INPUTS},
        {"nLockTime 5 blocks ahead", Spend(h.coins[35], kHonestOut, h.owner, 1, 0xFFFFFFFEu, tipH + 5),
         TxRejectClass::PREMATURE_SPEND},
        {"nLockTime a day ahead (timestamp type)",
         Spend(h.coins[37], kHonestOut, h.owner, 1, 0xFFFFFFFEu, static_cast<uint32_t>(GetTime() + 86400)),
         TxRejectClass::PREMATURE_SPEND},
        {"BIP-68 block lock 10 on a 1-confirmation coin", Spend(youngCoin, kHonestOut, h.owner, 2, 10u),
         TxRejectClass::PREMATURE_SPEND},
        {"LF-8 gap: BIP-68 lock 0 on a coin one block above our height (tip-update race)",
         Spend(raceCoin, kHonestOut, h.owner, 2, 0u), TxRejectClass::PREMATURE_SPEND},
        {"immature coinbase spend", Spend(youngCoinbase, kHonestOut, h.owner), TxRejectClass::PREMATURE_SPEND},
    };
    for (const auto& u : unscored) {
        const std::string& name = std::get<0>(u);
        const CTransactionRef& tx = std::get<1>(u);
        CAmount fee = 0; std::string err;
        TxRejectClass cls = TxRejectClass::CONSENSUS;
        BOOST_CHECK_MESSAGE(!validator.CheckTransaction(*tx, h.utxo, tipH, fee, err, &cls), name << " is refused");
        BOOST_CHECK_MESSAGE(cls == std::get<2>(u), name << ": class " << static_cast<int>(cls) << " (" << err << ")");
        const int peer = AddPeer();
        Send(peer, tx);
        BOOST_CHECK_MESSAGE(!mempool.Exists(tx->GetHash()), name << " must not enter the mempool");
        BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(peer) == 0, name << ": a view-dependent refusal must not score");
        Send(peer, Spend(h.coins[36], kHonestOut, stranger));
        BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(peer) > 0, name << ": pressure: the peer's next bad tx scores");
    }

    // Pressure: the relayer's messages still reach validation.
    Send(relayer, Spend(h.coins[29], kHonestOut, stranger));
    BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(relayer) > 0,
                        "pressure: the relayer's later consensus-invalid tx must still score");
}

// L5 FR2 (carried from FR1; the LF-7 family): Bitcoin Core v28.0
// MemPoolAccept::PreChecks ordering through the REAL tx handler. A tx that
// conflicts with the mempool is refused BEFORE its scripts run (the R2-2 seam's
// "scripts" point counts script-phase entries), unscored (TX_MEMPOOL_POLICY).
// Controls: the same shape without a conflict does reach the script phase; an
// in-tx duplicate input (context-free, CONSENSUS) still scores.
BOOST_AUTO_TEST_CASE(ag_conflict_with_the_mempool_is_refused_before_scripts_run) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 4);

    CTxMemPool mempool;
    CTransactionValidator validator;
    struct GlobalsGuard {
        CTxMemPool* pool; CTransactionValidator* val; CUTXOSet* utxo; CTxRelayManager* relay;
        ~GlobalsGuard() {
            SetTestTxInputsPause(nullptr);
            g_tx_relay_manager.store(relay);
            g_utxo_set.store(utxo);
            g_tx_validator.store(val);
            g_mempool.store(pool);
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
        }
    } globalsGuard{ g_mempool.exchange(&mempool), g_tx_validator.exchange(&validator),
                    g_utxo_set.exchange(&h.utxo), g_tx_relay_manager.exchange(nullptr) };

    g_chainstate.Cleanup();
    {
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= N; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = static_cast<uint8_t>(ht & 0xFF);
            hh.data[1] = static_cast<uint8_t>((ht >> 8) & 0xFF);
            hh.data[2] = 0x5C;
            auto idx = std::make_unique<CBlockIndex>();
            idx->pprev = parent;
            idx->nHeight = ht;
            idx->phashBlock = hh;
            idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
            parent = g_chainstate.GetBlockIndex(hh);
            BOOST_REQUIRE(parent != nullptr);
        }
        g_chainstate.SetTip(parent);
    }
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), N);

    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    uint32_t ip = 0x0A010500;
    auto AddPeer = [&]() {
        NetProtocol::CAddress addr;
        addr.SetIPv4(++ip);
        addr.port = 19444;
        auto p = pm.AddPeer(addr);
        BOOST_REQUIRE(p != nullptr);
        BOOST_REQUIRE_EQUAL(pm.GetMisbehaviorScore(p->id), 0);
        return p->id;
    };
    int scriptEntries = 0;
    SetTestTxInputsPause([&](const char* p) { if (std::strcmp(p, "scripts") == 0) ++scriptEntries; });
    auto Send = [&](int peer, const CTransactionRef& tx) {
        scriptEntries = 0;
        proc.ProcessMessage(peer, CNetMessage("tx", tx->Serialize()));
        return scriptEntries;
    };
    ResetPolicyOnlyBudgetForTest();
    const uint64_t kOut = 100 * COIN - 1000000;
    const Key stranger = MakeKey();

    // The mempool spender of coin 0.
    CTransactionRef a = Spend(h.coins[0], kOut, h.owner);
    const int pa = AddPeer();
    BOOST_CHECK_EQUAL(Send(pa, a), 1);
    BOOST_REQUIRE_MESSAGE(mempool.Exists(a->GetHash()), "control: the first spender is admitted");

    {   // a valid double-spend of coin 0: refused before its scripts run, unscored
        CTransactionRef b = Spend(h.coins[0], kOut - 1000, h.owner, 1, CTxIn::SEQUENCE_FINAL, 0, 0x03);
        const int pb = AddPeer();
        BOOST_CHECK_MESSAGE(Send(pb, b) == 0, "a mempool conflict must be refused before the script phase");
        BOOST_CHECK(!mempool.Exists(b->GetHash()));
        BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(pb), 0);
    }
    {   // the same with a bad signature: still never reaches the scripts (Core parity)
        CTransactionRef c = Spend(h.coins[0], kOut - 2000, stranger, 1, CTxIn::SEQUENCE_FINAL, 0, 0x04);
        const int pc = AddPeer();
        BOOST_CHECK_EQUAL(Send(pc, c), 0);
        BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(pc), 0);
    }
    {   // control: no conflict, so the script phase runs and the tx is admitted
        CTransactionRef d = Spend(h.coins[1], kOut, h.owner);
        const int pd = AddPeer();
        BOOST_CHECK_MESSAGE(Send(pd, d) == 1, "control: a non-conflicting tx reaches the script phase");
        BOOST_CHECK(mempool.Exists(d->GetHash()));
    }
    {   // control: an in-tx duplicate of the mempool-spent coin fails the
        // context-free checks first, so it is classified and scored as before
        CTransaction t; t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(h.coins[0], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vin.push_back(CTxIn(h.coins[0], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(kOut, DummyP2PKH(0x05)));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
        t.vin[1].scriptSig = SignInputLegacy(t, 1, h.owner);
        const int pe = AddPeer();
        (void)Send(pe, MakeTransactionRef(t));
        BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(pe) > 0, "an in-tx duplicate input still scores");
    }
}

// L5 R3-3: the mempool-conflict pre-check is gated on the consensus-context-free
// check with the policy-only parts WAIVED, so a policy-only (G1 negative version)
// tx that conflicts with the mempool is refused BEFORE its scripts run and before
// the per-peer policy-only budget is charged. Under the strict gate that tx skipped
// the pre-check, was budgeted, and had every signature verified by the classifier's
// waived pass before AddTx would have refused the conflict.
// Controls: the same policy-only shape WITHOUT a conflict is charged, reaches the
// script phase and is marked rejected (the probes below have power); a policy-only
// tx that ALSO carries a duplicate input (a consensus context-free defect) and
// conflicts still falls through to full validation and scores (the AC-6 control).
BOOST_AUTO_TEST_CASE(ag_policy_only_conflict_refused_before_scripts) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 6);

    CTxMemPool mempool;
    CTransactionValidator validator;
    CTxRelayManager relay;
    struct GlobalsGuard {
        CTxMemPool* pool; CTransactionValidator* val; CUTXOSet* utxo; CTxRelayManager* relay;
        ~GlobalsGuard() {
            SetTestTxInputsPause(nullptr);
            g_tx_relay_manager.store(relay);
            g_utxo_set.store(utxo);
            g_tx_validator.store(val);
            g_mempool.store(pool);
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
            ResetPolicyOnlyBudgetForTest();
        }
    } globalsGuard{ g_mempool.exchange(&mempool), g_tx_validator.exchange(&validator),
                    g_utxo_set.exchange(&h.utxo), g_tx_relay_manager.exchange(&relay) };

    g_chainstate.Cleanup();
    {
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= N; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = static_cast<uint8_t>(ht & 0xFF);
            hh.data[1] = static_cast<uint8_t>((ht >> 8) & 0xFF);
            hh.data[2] = 0x5D;
            auto idx = std::make_unique<CBlockIndex>();
            idx->pprev = parent;
            idx->nHeight = ht;
            idx->phashBlock = hh;
            idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
            parent = g_chainstate.GetBlockIndex(hh);
            BOOST_REQUIRE(parent != nullptr);
        }
        g_chainstate.SetTip(parent);
    }
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), N);

    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    uint32_t ip = 0x0A010600;
    auto AddPeer = [&]() {
        NetProtocol::CAddress addr;
        addr.SetIPv4(++ip);
        addr.port = 19444;
        auto p = pm.AddPeer(addr);
        BOOST_REQUIRE(p != nullptr);
        BOOST_REQUIRE_EQUAL(pm.GetMisbehaviorScore(p->id), 0);
        return p->id;
    };
    int scriptEntries = 0;
    SetTestTxInputsPause([&](const char* p) { if (std::strcmp(p, "scripts") == 0) ++scriptEntries; });
    auto Send = [&](int peer, const CTransactionRef& tx) {
        scriptEntries = 0;
        proc.ProcessMessage(peer, CNetMessage("tx", tx->Serialize()));
        return scriptEntries;
    };
    ResetPolicyOnlyBudgetForTest();
    const uint64_t kOut = 100 * COIN - 1000000;

    // The mempool spender S of coin 0.
    CTransactionRef s = Spend(h.coins[0], kOut, h.owner);
    BOOST_CHECK_EQUAL(Send(AddPeer(), s), 1);
    BOOST_REQUIRE_MESSAGE(mempool.Exists(s->GetHash()), "control: the first spender is admitted");

    {   // G1 (version -1) double-spend of coin 0: refused first, nothing charged
        CTransactionRef g1 = Spend(h.coins[0], kOut - 1000, h.owner, -1, CTxIn::SEQUENCE_FINAL, 0, 0x03);
        BOOST_REQUIRE(TxCarriesPolicyOnlyPart(*g1));
        const int p = AddPeer();
        BOOST_CHECK_MESSAGE(Send(p, g1) == 0, "a policy-only mempool conflict must be refused before the script phase");
        BOOST_CHECK(!mempool.Exists(g1->GetHash()));
        BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(p), 0);
        BOOST_CHECK_MESSAGE(!relay.AlreadyHave(g1->GetHash(), mempool), "and it is not marked rejected");
        BOOST_CHECK_MESSAGE(TestOnlyChargePolicyOnlyBudget(p, 200),
                            "and the peer's policy-only budget is untouched (a full 200-input charge still fits)");
        // control (another peer): an honest policy-only relay with NO conflict is classified
        CTransactionRef next = Spend(h.coins[2], kOut, h.owner, -1);
        BOOST_CHECK_MESSAGE(!relay.AlreadyHave(next->GetHash(), mempool), "precondition");
        (void)Send(AddPeer(), next);
        BOOST_CHECK_MESSAGE(relay.AlreadyHave(next->GetHash(), mempool), "control: the non-conflicting policy-only tx IS marked rejected");
    }
    {   // control: policy-only WITHOUT a conflict: budget charged, scripts entered (classification)
        CTransactionRef g1 = Spend(h.coins[3], kOut, h.owner, -1);
        const int p = AddPeer();
        BOOST_CHECK_MESSAGE(Send(p, g1) == 1, "control: a non-conflicting policy-only tx reaches the (waived) script phase");
        BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(p), 0);
        BOOST_CHECK_MESSAGE(!TestOnlyChargePolicyOnlyBudget(p, 200), "control: and it charged the budget");
    }
    {   // AC-6 control: policy-only + duplicate input of the mempool-spent coin: a CONSENSUS
        // context-free defect, so the pre-check does not apply and the peer is scored.
        CTransaction t; t.nVersion = -1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(h.coins[0], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vin.push_back(CTxIn(h.coins[0], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(kOut, DummyP2PKH(0x05)));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, h.owner);
        t.vin[1].scriptSig = SignInputLegacy(t, 1, h.owner);
        const int p = AddPeer();
        (void)Send(p, MakeTransactionRef(t));
        BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(p) > 0,
                            "policy-only + duplicate input + conflict still scores (consensus defect, not waived)");
    }
}

// L5 FR2 LF-7 hardening (panel R2). The budget table's cap must never hand an
// exhausted peer a fresh burst (the pre-fold Prune cleared every bucket at the
// cap), peer-id churn past the cap shares ONE overflow bucket, and a tx with
// more inputs than the burst is charged min(inputs, burst) (it needs a full
// bucket) rather than never being classifiable.
BOOST_AUTO_TEST_CASE(ag_lf7_budget_cap_never_resets_a_spent_bucket) {
    struct ResetAfter { ~ResetAfter() { ResetPolicyOnlyBudgetForTest(); } } resetAfter;
    ResetPolicyOnlyBudgetForTest();
    const int kCap = 4096;   // net.cpp kPolicyOnlyBudgetMaxPeers
    // Peer 1 spends its whole burst.
    BOOST_REQUIRE(TestOnlyChargePolicyOnlyBudget(1, 200));
    BOOST_REQUIRE_MESSAGE(!TestOnlyChargePolicyOnlyBudget(1, 1), "control: peer 1 is exhausted");
    // Fill the table with spent (non-full) buckets.
    for (int p = 2; p <= kCap; ++p) BOOST_REQUIRE(TestOnlyChargePolicyOnlyBudget(p, 1));
    // A new peer at the cap: nothing is full, so nothing is pruned; it is
    // charged against the shared overflow bucket.
    BOOST_CHECK_MESSAGE(TestOnlyChargePolicyOnlyBudget(100001, 200), "the overflow bucket starts full");
    BOOST_CHECK_MESSAGE(!TestOnlyChargePolicyOnlyBudget(100002, 1),
        "a second new peer at the cap shares the (now empty) overflow bucket: churn does not mint budget");
    BOOST_CHECK_MESSAGE(!TestOnlyChargePolicyOnlyBudget(1, 1),
        "the cap must not reset an exhausted peer's bucket");
    // Over-burst: a 250-input tx is classifiable from a full bucket, and empties it.
    ResetPolicyOnlyBudgetForTest();
    BOOST_CHECK_MESSAGE(TestOnlyChargePolicyOnlyBudget(7, 250), "a >burst tx is charged min(inputs, burst)");
    BOOST_CHECK_MESSAGE(!TestOnlyChargePolicyOnlyBudget(7, 1), "and it emptied the bucket");
    BOOST_CHECK_MESSAGE(TestOnlyChargePolicyOnlyBudget(8, 199), "control: a fresh peer");
    BOOST_CHECK_MESSAGE(!TestOnlyChargePolicyOnlyBudget(8, 250), "a >burst tx needs a FULL bucket");
}

// L5 R3-6: the LF-7 budget is charged in INPUTS (one Dilithium verification each),
// not per tx: TryCharge(peer, n) debits exactly min(n, burst); a tx with more
// inputs than the remaining budget is refused (unevaluated, by the handler) and
// does NOT debit, so the refusal cannot be used to drain a peer's bucket.
BOOST_AUTO_TEST_CASE(lf7_budget_debits_per_input) {
    struct ResetAfter { ~ResetAfter() { ResetPolicyOnlyBudgetForTest(); } } resetAfter;
    ResetPolicyOnlyBudgetForTest();
    // Exactly n per call: 150 + 50 spends the 200 burst to the unit.
    BOOST_REQUIRE(TestOnlyChargePolicyOnlyBudget(1, 150));
    BOOST_CHECK_MESSAGE(TestOnlyChargePolicyOnlyBudget(1, 50), "150 then 50: the 200 burst covers both exactly");
    BOOST_CHECK_MESSAGE(!TestOnlyChargePolicyOnlyBudget(1, 1), "and one more input is over budget");
    // A tx with k inputs over the remaining budget is refused and debits NOTHING.
    BOOST_REQUIRE(TestOnlyChargePolicyOnlyBudget(2, 160));
    BOOST_CHECK_MESSAGE(!TestOnlyChargePolicyOnlyBudget(2, 80), "80 inputs against 40 left: refused");
    BOOST_CHECK_MESSAGE(TestOnlyChargePolicyOnlyBudget(2, 40), "the refusal debited nothing: all 40 remain");
    // Per input, not per tx: 200 one-input txs spend the burst, the 201st is refused.
    for (int i = 0; i < 200; ++i) BOOST_REQUIRE_MESSAGE(TestOnlyChargePolicyOnlyBudget(3, 1), "tx " << i);
    BOOST_CHECK_MESSAGE(!TestOnlyChargePolicyOnlyBudget(3, 1), "201st one-input tx: over budget");
    // One 200-input tx costs the same as 200 one-input txs.
    BOOST_REQUIRE(TestOnlyChargePolicyOnlyBudget(4, 200));
    BOOST_CHECK(!TestOnlyChargePolicyOnlyBudget(4, 1));
}

// Panel LF-7 (2026-10-07): POLICY_ONLY classification is budgeted per peer in
// INPUTS (net.cpp PolicyOnlyBudget: burst 200, 100 per minute). Within budget a
// policy-only relay is classified (unscored) and a shape riding on a
// consensus failure is scored; past it, the peer's policy-carrying txs are
// refused UNEVALUATED (so not scored), while (a) another peer's identical tx is
// still classified and scored, and (b) the exhausted peer's txs WITHOUT a
// policy-only part still reach validation and score. The case also MEASURES
// the unscored work the budget bounds: the classifier's waived evaluation of an
// 80-input policy-only tx, per input, against the strict (cheap) refusal.
BOOST_AUTO_TEST_CASE(ag_lf7_policy_only_budget_bounds_unscored_script_work) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 2);

    CTxMemPool mempool;
    CTransactionValidator validator;
    struct GlobalsGuard {
        CTxMemPool* pool; CTransactionValidator* val; CUTXOSet* utxo; CTxRelayManager* relay;
        ~GlobalsGuard() {
            g_tx_relay_manager.store(relay);
            g_utxo_set.store(utxo);
            g_tx_validator.store(val);
            g_mempool.store(pool);
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
        }
    } globalsGuard{ g_mempool.exchange(&mempool), g_tx_validator.exchange(&validator),
                    g_utxo_set.exchange(&h.utxo), g_tx_relay_manager.exchange(nullptr) };

    g_chainstate.Cleanup();
    {
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= N; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = static_cast<uint8_t>(ht & 0xFF);
            hh.data[1] = static_cast<uint8_t>((ht >> 8) & 0xFF);
            hh.data[2] = 0x5B;
            auto idx = std::make_unique<CBlockIndex>();
            idx->pprev = parent;
            idx->nHeight = ht;
            idx->phashBlock = hh;
            idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
            parent = g_chainstate.GetBlockIndex(hh);
            BOOST_REQUIRE(parent != nullptr);
        }
        g_chainstate.SetTip(parent);
    }
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), N);

    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    uint32_t ip = 0x0A010300;
    auto AddPeer = [&]() {
        NetProtocol::CAddress addr;
        addr.SetIPv4(++ip);
        addr.port = 19444;
        auto p = pm.AddPeer(addr);
        BOOST_REQUIRE(p != nullptr);
        BOOST_REQUIRE_EQUAL(pm.GetMisbehaviorScore(p->id), 0);
        return p->id;
    };
    auto Send = [&](int peer, const CTransactionRef& tx) {
        proc.ProcessMessage(peer, CNetMessage("tx", tx->Serialize()));
    };
    ResetPolicyOnlyBudgetForTest();
    const Key stranger = MakeKey();
    std::vector<COutPoint> pool;
    for (uint32_t i = 0; i < 240; ++i) {
        const COutPoint op(MakeHash(0x41), i);
        BOOST_REQUIRE(h.utxo.AddUTXO(op, CTxOut(100 * COIN, h.owner.spk), 1u, false));
        pool.push_back(op);
    }
    BOOST_REQUIRE(h.utxo.Flush());
    auto MultiSpend = [&](size_t first, size_t n, int32_t version, const Key& signer) {
        CTransaction t; t.nVersion = version; t.nLockTime = 0;
        for (size_t i = 0; i < n; ++i)
            t.vin.push_back(CTxIn(pool[first + i], std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(static_cast<uint64_t>(n) * 100 * COIN - 5000000, DummyP2PKH(0x0A)));
        for (size_t i = 0; i < n; ++i) t.vin[i].scriptSig = SignInputLegacy(t, i, signer);
        return MakeTransactionRef(t);
    };
    const CTransactionRef p1 = MultiSpend(0, 80, -1, h.owner);
    const CTransactionRef p2 = MultiSpend(80, 80, -1, h.owner);
    const CTransactionRef m1 = MultiSpend(160, 80, -1, stranger);   // version -1 + wrong signer

    // Preconditions, and the measurement.
    {
        CAmount fee = 0; std::string err;
        TxRejectClass cls = TxRejectClass::CONSENSUS;
        BOOST_REQUIRE_MESSAGE(TxCarriesPolicyOnlyPart(*p1) && TxCarriesPolicyOnlyPart(*m1), "both carry G1");
        const auto t0 = std::chrono::steady_clock::now();
        BOOST_REQUIRE(!validator.CheckTransaction(*p1, h.utxo, N, fee, err));          // strict only
        const auto t1 = std::chrono::steady_clock::now();
        BOOST_REQUIRE(!validator.CheckTransaction(*p1, h.utxo, N, fee, err, &cls));    // + waived
        const auto t2 = std::chrono::steady_clock::now();
        BOOST_REQUIRE_MESSAGE(cls == TxRejectClass::POLICY_ONLY, "p1 is POLICY_ONLY (" << err << ")");
        cls = TxRejectClass::POLICY_ONLY;
        BOOST_REQUIRE(!validator.CheckTransaction(*m1, h.utxo, N, fee, err, &cls));
        BOOST_REQUIRE_MESSAGE(cls == TxRejectClass::CONSENSUS, "m1 is CONSENSUS (M-1)");
        const double strictMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
        const double classifyMs = std::chrono::duration<double, std::milli>(t2 - t1).count();
        BOOST_TEST_MESSAGE("LF-7 MEASURED: 80-input policy-only tx: strict refusal " << strictMs
                           << " ms; classification (strict + waived, every script) " << classifyMs
                           << " ms = " << (classifyMs / 80.0) << " ms/input");
    }

    const int p = AddPeer();
    Send(p, p1);
    Send(p, p2);                                    // 160 of 200 inputs spent
    BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(p) == 0, "within budget: policy-only relays are not scored");
    Send(p, m1);                                    // needs 80, 40 left: refused unevaluated
    BOOST_CHECK_MESSAGE(!mempool.Exists(m1->GetHash()), "m1 must not enter the mempool");
    BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(p) == 0,
        "over budget: the policy-carrying tx is refused UNEVALUATED (no script work, so no score)");

    const int q = AddPeer();                        // (a) the budget is per peer
    Send(q, m1);
    BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(q) > 0, "a fresh peer's M-1 relay is classified and scored");

    Send(p, Spend(h.coins[0], 100 * COIN - 1000000, stranger));   // (b) no policy-only part
    BOOST_CHECK_MESSAGE(pm.GetMisbehaviorScore(p) > 0,
        "the exhausted peer's tx without a policy-only part still reaches validation and scores");
    ResetPolicyOnlyBudgetForTest();
}

// Templates (all builders share BuildSelfCheckedTemplate; the controller's
// CreateBlockTemplate is driven here) never include a violating transaction,
// even one injected straight into the mempool (a reorg re-add / mempool.dat).
BOOST_AUTO_TEST_CASE(ag_template_excludes_violators_injected_into_the_mempool) {
    GateParams gp;
    for (int H : {N - 1, N, N + 1}) {
        NodeContextGuard nc(false);
        Harness h(1, 6);
        CTxMemPool mempool;
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        std::vector<CTransactionRef> bad = {
            Spend(h.coins[0], 90 * COIN, h.owner, -1),
            Spend(h.coins[1], 90 * COIN, h.owner, 2, 0x00400001u),
            Spend(h.coins[2], 90 * COIN, h.owner, 2, 0xFFFFu),
            Spend(h.coins[3], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, static_cast<uint32_t>(H + 2)),
        };
        for (auto& t : bad) {
            std::string e;
            BOOST_REQUIRE_MESSAGE(mempool.AddTx(t, 10 * COIN, now, 1, &e, /*bypass_fee_check=*/true), e);
        }
        CTransactionRef honest = Spend(h.coins[4], 100 * COIN - 1000000, h.owner);   // fee 0.01
        std::string e;
        BOOST_REQUIRE_MESSAGE(mempool.AddTx(honest, 1000000, now, 1, &e, true), e);

        CMiningController miner(1);
        CMIKCoinbaseData mik;
        std::string err;
        auto t = miner.CreateBlockTemplate(mempool, h.utxo, MakeHash(0x77), static_cast<uint32_t>(H),
                                           Dilithion::g_chainParams->genesisNBits, DummyP2PKH(0x44), mik, err);
        BOOST_REQUIRE_MESSAGE(t.has_value(), "template at height " << H << ": " << err);
        CBlockValidator v; std::vector<CTransactionRef> txs; std::string derr;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(t->block, txs, derr));
        std::set<uint256> ids;
        for (const auto& x : txs) ids.insert(x->GetHash());
        for (auto& b2 : bad) BOOST_CHECK_MESSAGE(ids.count(b2->GetHash()) == 0,
                                                 "a violating tx must not enter the template at height " << H);
        BOOST_CHECK_MESSAGE(ids.count(honest->GetHash()) == 1, "the honest tx is included at height " << H);
        // miner = validator: the template passes this node's connect checks at its height
        uint256 off;
        BOOST_CHECK(CheckBlockTemplate(t->block, h.utxo, H, derr, &off) == TemplateCheckResult::PASS);
    }
}

// ============================================================================
// AC-7 / P1: template self-check — evict the named tx and rebuild; refuse a
// template that fails as a block
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_p1_template_self_check_evicts_and_refuses) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 2);
    const int H = N;
    // A tx that fails connect at H (G10, the height lock is not reached) but
    // that a stale policy view could have admitted.
    CTransactionRef late = Spend(h.coins[0], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, H + 1);
    CTransactionRef good = Spend(h.coins[1], 90 * COIN, h.owner);
    auto build = [&](const TemplateExclusion& excluded) -> std::optional<CBlockTemplate> {
        std::vector<CTransactionRef> txs{ Coinbase(Subsidy(H), H) };
        for (auto& t : {late, good})
            if (!excluded.Excludes(t->GetHash())) txs.push_back(t);
        return CBlockTemplate(MakeBlock(txs), uint256(), static_cast<uint32_t>(H));
    };
    std::string err; uint256 off;
    BOOST_CHECK(CheckBlockTemplate(build(TemplateExclusion{})->block, h.utxo, H, err, &off) == TemplateCheckResult::FAIL_TX);
    BOOST_CHECK(off == late->GetHash());
    int builds = 0;
    auto counted = [&](const TemplateExclusion& ex) { ++builds; return build(ex); };
    auto t = BuildSelfCheckedTemplate(counted, &h.utxo);
    BOOST_REQUIRE_MESSAGE(t.has_value(), "the self-check must evict the offender and return a good template");
    BOOST_CHECK_EQUAL(builds, 2);
    CBlockValidator v; std::vector<CTransactionRef> txs; std::string derr;
    BOOST_REQUIRE(v.DeserializeBlockTransactions(t->block, txs, derr));
    BOOST_CHECK_EQUAL(txs.size(), 2u);
    BOOST_CHECK(txs[1]->GetHash() == good->GetHash());
    // a template that fails as a BLOCK (over-mint coinbase) is never returned
    auto overmint = [&](const TemplateExclusion&) -> std::optional<CBlockTemplate> {
        return CBlockTemplate(MakeBlock({ Coinbase(Subsidy(H) + 1, H) }), uint256(), static_cast<uint32_t>(H));
    };
    BOOST_CHECK(CheckBlockTemplate(overmint(TemplateExclusion{})->block, h.utxo, H, err, &off) == TemplateCheckResult::FAIL_BLOCK);
    BOOST_CHECK(!BuildSelfCheckedTemplate(overmint, &h.utxo).has_value());
    // below activation the same late-lock tx is NOT a connect failure (G10 is
    // gated), so the self-check passes it: miner = validator at the template's height
    auto buildBelow = [&](const TemplateExclusion& excluded) -> std::optional<CBlockTemplate> {
        std::vector<CTransactionRef> v2{ Coinbase(Subsidy(N - 1), N - 1) };
        if (!excluded.Excludes(late->GetHash())) v2.push_back(late);
        return CBlockTemplate(MakeBlock(v2), uint256(), static_cast<uint32_t>(N - 1));
    };
    BOOST_CHECK(CheckBlockTemplate(buildBelow(TemplateExclusion{})->block, h.utxo, N - 1, err, &off) == TemplateCheckResult::PASS);
}

// P1 (fold round 3): with no UTXO set the self-check cannot run, and it FAILS
// CLOSED: no template is built or returned. It used to return the template
// unchecked ("no mempool transactions can have been selected without one",
// which no builder enforces: the builders select from the mempool). Here the
// builder would hand out a template carrying a tx that fails connect at H.
BOOST_AUTO_TEST_CASE(ag_p1_null_utxo_set_fails_closed) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 1);
    const int H = N;
    CTransactionRef late = Spend(h.coins[0], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, H + 1);
    int builds = 0;
    auto build = [&](const TemplateExclusion& excluded) -> std::optional<CBlockTemplate> {
        ++builds;
        std::vector<CTransactionRef> txs{ Coinbase(Subsidy(H), H) };
        if (!excluded.Excludes(late->GetHash())) txs.push_back(late);
        return CBlockTemplate(MakeBlock(txs), uint256(), static_cast<uint32_t>(H));
    };
    std::string perr;
    auto t = BuildSelfCheckedTemplate(build, /*utxoSet=*/nullptr, &perr);
    BOOST_CHECK_MESSAGE(!t.has_value(), "no UTXO set: no template may be returned");
    BOOST_CHECK_EQUAL(builds, 0);
    BOOST_CHECK_MESSAGE(perr.find("no UTXO set") != std::string::npos, perr);
    // control: with the UTXO set the same builder yields a checked template
    // (the late-lock tx evicted)
    auto ok = BuildSelfCheckedTemplate(build, &h.utxo, &perr);
    BOOST_REQUIRE(ok.has_value());
    CBlockValidator v; std::vector<CTransactionRef> txs; std::string derr;
    BOOST_REQUIRE(v.DeserializeBlockTransactions(ok->block, txs, derr));
    BOOST_CHECK_EQUAL(txs.size(), 1u);
}

// L-2 / F-2 (2026-09-27): when eviction cannot fix a template (here:
// more bad transactions than the eviction budget), the self-check rebuilds
// ONCE with EVERY mempool transaction excluded, a true coinbase-only template,
// instead of refusing to mine. The pool (60 bad) is larger than one template
// (at most 8 transactions), so a rebuild that merely left out the failed
// template's transactions would refill with 8 more bad ones and fail.
BOOST_AUTO_TEST_CASE(ag_p1_falls_back_to_coinbase_only) {
    GateParams gp;
    NodeContextGuard nc(false);
    const int H = N;
    Harness h(1, 60);
    std::vector<CTransactionRef> late;
    for (int i = 0; i < 60; ++i) {   // each fails connect at H (G10)
        late.push_back(Spend(h.coins[i], 90 * COIN, h.owner, 1, 0xFFFFFFFEu, H + 1, static_cast<uint8_t>(i)));
    }
    int builds = 0;
    auto build = [&](const TemplateExclusion& excluded) -> std::optional<CBlockTemplate> {
        ++builds;
        std::vector<CTransactionRef> txs{ Coinbase(Subsidy(H), H) };
        for (auto& t : late) {
            if (txs.size() > 8) break;               // a template holds at most 8
            if (!excluded.Excludes(t->GetHash())) txs.push_back(t);
        }
        return CBlockTemplate(MakeBlock(txs), uint256(), static_cast<uint32_t>(H));
    };
    std::string perr;
    auto t = BuildSelfCheckedTemplate(build, &h.utxo, &perr);
    BOOST_REQUIRE_MESSAGE(t.has_value(), "coinbase-only fallback must produce a template: " << perr);
    CBlockValidator v; std::vector<CTransactionRef> txs; std::string derr;
    BOOST_REQUIRE(v.DeserializeBlockTransactions(t->block, txs, derr));
    BOOST_CHECK_EQUAL(txs.size(), 1u);
    BOOST_CHECK_EQUAL(builds, 32 + 1 + 1);   // 32 evictions, the first build, one coinbase-only rebuild
    uint256 off; std::string err;
    BOOST_CHECK(CheckBlockTemplate(t->block, h.utxo, H, err, &off) == TemplateCheckResult::PASS);
    // TemplateExclusion::all excludes every transaction
    TemplateExclusion all; all.all = true;
    for (auto& x : late) BOOST_CHECK(all.Excludes(x->GetHash()));
}

// Panel LF-6 (2026-10-07): BuildSelfCheckedTemplate builds WITHOUT cs_main and
// checks under it. A block connecting in between moves the tip and the UTXO
// view, so the template's parent must be the tip under the SAME hold as the
// check: a template built on the old tip is rebuilt, never checked against the
// new view (and never handed out). A builder that keeps building on a stale
// parent gets no template after a bounded number of rebuilds.
BOOST_AUTO_TEST_CASE(ag_lf6_template_built_on_a_moved_tip_is_rebuilt) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 1);
    struct ChainGuard {
        ChainGuard() { g_chainstate.Cleanup(); }
        ~ChainGuard() { g_chainstate.SetTip(nullptr); g_chainstate.Cleanup(); }
    } chainGuard;
    auto addIndex = [&](int ht, CBlockIndex* parent, uint8_t tag) {
        uint256 hh; std::memset(hh.data, 0, 32);
        hh.data[0] = tag; hh.data[1] = static_cast<uint8_t>(ht & 0xFF);
        hh.data[2] = 0x6C; hh.data[3] = static_cast<uint8_t>((ht >> 8) & 0xFF);
        auto idx = std::make_unique<CBlockIndex>();
        idx->pprev = parent;
        idx->nHeight = ht;
        idx->phashBlock = hh;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
        CBlockIndex* p = g_chainstate.GetBlockIndex(hh);
        BOOST_REQUIRE(p != nullptr);
        return p;
    };
    // A real chain from genesis (AddBlockIndex holds parent/height invariants).
    CBlockIndex* base = nullptr;
    for (int ht = 0; ht < N - 1; ++ht) base = addIndex(ht, base, 0x60);
    CBlockIndex* pX = addIndex(N - 1, base, 0x61);
    CBlockIndex* pX2 = addIndex(N, pX, 0x62);
    g_chainstate.SetTip(pX);
    auto templateOn = [&](const CBlockIndex* parent) {
        const int ht = parent->nHeight + 1;
        CBlock b = MakeBlock({ Coinbase(Subsidy(ht), ht) });
        b.hashPrevBlock = parent->GetBlockHash();
        return CBlockTemplate(b, uint256(), static_cast<uint32_t>(ht));
    };

    int builds = 0;
    auto racing = [&](const TemplateExclusion&) -> std::optional<CBlockTemplate> {
        ++builds;
        const CBlockIndex* parent = g_chainstate.GetTip();
        CBlockTemplate t = templateOn(parent);
        if (builds == 1) g_chainstate.SetTip(pX2);   // a block connects while the builder runs
        return t;
    };
    std::string perr;
    auto t = BuildSelfCheckedTemplate(racing, &h.utxo, &perr);
    BOOST_REQUIRE_MESSAGE(t.has_value(), "the rebuild on the new tip passes: " << perr);
    BOOST_CHECK_EQUAL(builds, 2);
    BOOST_CHECK_MESSAGE(t->block.hashPrevBlock == pX2->GetBlockHash(),
                        "the template handed out is built on the tip it was checked under");
    BOOST_CHECK_EQUAL(t->nHeight, static_cast<uint32_t>(N + 1));

    int staleBuilds = 0;
    auto stale = [&](const TemplateExclusion&) -> std::optional<CBlockTemplate> {
        ++staleBuilds;
        return templateOn(pX);                       // a caller-fixed parent the tip has left
    };
    perr.clear();
    BOOST_CHECK_MESSAGE(!BuildSelfCheckedTemplate(stale, &h.utxo, &perr).has_value(),
                        "a template on a parent that is no longer the tip is never handed out");
    BOOST_CHECK_MESSAGE(perr.find("tip moved") != std::string::npos, perr);
    BOOST_CHECK_EQUAL(staleBuilds, 1 + 3);           // the first build and three bounded rebuilds
}

// ============================================================================
// AC-7: VDF miner block timing from the PARENT timestamp
// ============================================================================
BOOST_AUTO_TEST_CASE(ag_vdf_miner_times_its_block_from_the_parent) {
    const int gap = 45;
    const int64_t now = 1800000000;
    // parent stamped 30 s in the future (peer clock ahead / our clock lagging):
    // the parent-based rule waits until now >= prev + 45 and never stamps less.
    const uint32_t prev = static_cast<uint32_t>(now + 30);
    BOOST_CHECK_EQUAL(VDFMinerGraceSeconds(/*sinceHeight=*/45, now, true, prev, gap), 75);
    BOOST_CHECK_EQUAL(VDFMinerGraceSeconds(/*sinceHeight=*/0, now, true, prev, gap), 75);
    BOOST_CHECK_GE(VDFMinerStampTime(now, true, prev, gap).value(), prev + gap);
    BOOST_CHECK_GE(VDFMinerStampTime(now + 75, true, prev, gap).value(), prev + gap);
    // an old parent: the local grace window decides, the stamp is now
    BOOST_CHECK_EQUAL(VDFMinerGraceSeconds(10, now, true, static_cast<uint32_t>(now - 600), gap), 35);
    BOOST_CHECK_EQUAL(VDFMinerStampTime(now, true, static_cast<uint32_t>(now - 600), gap).value(), static_cast<uint32_t>(now));
    // unknown parent (fold round 3, P6): the miner does NOT stamp its own clock
    // (it used to return `now`); there is no stamp, and the loop drops the round
    BOOST_CHECK_EQUAL(VDFMinerGraceSeconds(10, now, false, 0, gap), 35);
    BOOST_CHECK(!VDFMinerStampTime(now, false, 0, gap).has_value());
    BOOST_CHECK(!VDFMinerStampTime(now, false, static_cast<uint32_t>(now - 600), gap).has_value());
    // uint32 range (P6): a stamp that does not fit nTime is refused, never
    // wrapped to a small time (it used to cast: 0xFFFFFFF0 + 45 -> 29)
    BOOST_CHECK(!VDFMinerStampTime(now, true, 0xFFFFFFF0u, gap).has_value());
    BOOST_CHECK(!VDFMinerStampTime(static_cast<int64_t>(UINT32_MAX) + 1, true, 0, gap).has_value());
    BOOST_CHECK(!VDFMinerStampTime(-100, true, 0, -50).has_value());
    BOOST_CHECK_EQUAL(VDFMinerStampTime(now, true, UINT32_MAX - static_cast<uint32_t>(gap), gap).value(), UINT32_MAX);
    BOOST_CHECK_EQUAL(VDFMinerStampTime(static_cast<int64_t>(UINT32_MAX), true, 0, gap).value(), UINT32_MAX);
    // Over a clock-skew grid: after waiting exactly the grace the miner asks
    // for, (a) its clock has reached prev + gap, so the stamp is its OWN clock
    // (never a time in its future), and (b) the stamp satisfies the rule.
    // (a) is the property that can fail: a grace too short would make the
    // stamp jump ahead of the clock (the rule still held, via the max).
    for (int skew = -120; skew <= 120; skew += 7)
        for (int since = 0; since <= 90; since += 9) {
            const uint32_t p = static_cast<uint32_t>(now + skew);
            const int w = VDFMinerGraceSeconds(since, now, true, p, gap);
            BOOST_CHECK_EQUAL(static_cast<int64_t>(VDFMinerStampTime(now + w, true, p, gap).value()), now + w);
            BOOST_CHECK_GE(now + w, static_cast<int64_t>(p) + gap);
            BOOST_CHECK_GE(w, gap - since);   // the local grace window is kept
        }
}

// H-1 (2026-09-27): the template's MIK signature is made over the
// TEMPLATE's nTime and verifies only when 0 <= stamp - templateTime <= 180
// (DFMP::VerifyMIKSignature). Waiting for a parent stamped ahead of our clock
// can push the stamp past that window; VDFMinerSignatureCovers is what makes
// the miner re-sign instead of producing a block fork staging refuses.
BOOST_AUTO_TEST_CASE(ag_vdf_miner_resigns_outside_the_mik_window) {
    const uint32_t W = DFMP::kMIKVerifyBackwardWindowSeconds;
    BOOST_REQUIRE_EQUAL(W, 180u);
    const int gap = 45;
    const int64_t t1 = 1800000000;   // template built (and signed) at t1
    BOOST_CHECK(VDFMinerSignatureCovers(t1, t1, W));
    BOOST_CHECK(VDFMinerSignatureCovers(t1, t1 + W, W));
    BOOST_CHECK(!VDFMinerSignatureCovers(t1, t1 + W + 1, W));
    BOOST_CHECK(!VDFMinerSignatureCovers(t1, t1 - 1, W));    // a stamp before the signature
    // the ordinary case: VDF ~45 s + local grace, parent in the past
    {
        const int64_t now = t1 + 50;
        const uint32_t prev = static_cast<uint32_t>(t1 - 10);
        const int w = VDFMinerGraceSeconds(5, now, true, prev, gap);
        BOOST_CHECK(VDFMinerSignatureCovers(t1, VDFMinerStampTime(now + w, true, prev, gap).value(), W));
    }
    // the parent stamped 200 s ahead of our clock: the wait carries the stamp
    // past the window, so the signature must be refreshed
    {
        const uint32_t prev = static_cast<uint32_t>(t1 + 200);
        const int64_t now = t1 + 50;
        const int w = VDFMinerGraceSeconds(50, now, true, prev, gap);
        const uint32_t stamp = VDFMinerStampTime(now + w, true, prev, gap).value();
        BOOST_CHECK_EQUAL(stamp, prev + gap);
        BOOST_CHECK_MESSAGE(!VDFMinerSignatureCovers(t1, stamp, W),
                            "a stamp " << (stamp - t1) << " s after the signature is outside the window");
        // a fresh template built after the wait covers it
        BOOST_CHECK(VDFMinerSignatureCovers(static_cast<uint32_t>(now + w), stamp, W));
    }
}

namespace {
// A DilV-shaped template at `height` on `prev`: coinbase scriptSig carries a
// REFERENCE MIK signed over (prev, height, nTime), vout[0] pays `addr`.
CBlockTemplate SignedTemplate(const DFMP::CMiningIdentityKey& mik, const uint256& prev,
                              int height, uint32_t nTime, const std::array<uint8_t, 20>& addr) {
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(mik.Sign(prev, height, nTime, sig));
    std::vector<uint8_t> ss = {0x04, static_cast<uint8_t>(height & 0xFF), 0, 0, 0};
    std::vector<uint8_t> mikData;
    BOOST_REQUIRE(DFMP::BuildMIKScriptSigReference(mik.identity, sig, mikData));
    ss.insert(ss.end(), mikData.begin(), mikData.end());
    CTransaction cb; cb.nVersion = 1; cb.nLockTime = 0;
    cb.vin.push_back(CTxIn(COutPoint(), ss));
    cb.vout.push_back(CTxOut(Subsidy(height), P2PKH(addr.data())));
    CBlock b = MakeBlock({ MakeTransactionRef(cb) });
    b.hashPrevBlock = prev;
    b.nTime = nTime;
    return CBlockTemplate(b, uint256(), static_cast<uint32_t>(height));
}
bool MIKVerifiesAt(const DFMP::CMiningIdentityKey& mik, const CBlock& b, int height, uint32_t stamp) {
    CBlockValidator v; std::vector<CTransactionRef> txs; std::string e;
    if (!v.DeserializeBlockTransactions(b, txs, e) || txs.empty() || txs[0]->vin.empty()) return false;
    DFMP::CMIKScriptData d;
    if (!DFMP::ParseMIKFromScriptSig(txs[0]->vin[0].scriptSig, d)) return false;
    return DFMP::VerifyMIKSignature(mik.pubkey, d.signature, b.hashPrevBlock, height, stamp, mik.identity);
}
}  // namespace

// F-1 (round 2, 2026-09-27): the H-1 re-sign step itself, through the
// function MiningLoop calls (VDFMinerBlockForStamp), with a stub provider and
// a real MIK. The wiring (MiningLoop calls it before stamping) is pinned by
// scripts/check_activation_gates.py.
BOOST_AUTO_TEST_CASE(ag_vdf_miner_block_for_stamp_resigns) {
    const uint32_t W = DFMP::kMIKVerifyBackwardWindowSeconds;
    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    const uint256 prev = MakeHash(0x71);
    const int height = 5000;
    std::array<uint8_t, 20> addr{}; addr.fill(0x33);
    std::array<uint8_t, 20> other{}; other.fill(0x44);
    const uint32_t t1 = 1800000000;
    const CBlock original = SignedTemplate(mik, prev, height, t1, addr).block;
    int finalizes = 0;
    auto finalize = [&](CBlock&) { ++finalizes; return true; };

    // covered: the finalised block itself, no provider call, stamp unchanged
    {
        uint32_t stamp = t1 + 100;
        int calls = 0;
        auto provider = [&]() -> std::optional<CBlockTemplate> { ++calls; return std::nullopt; };
        auto r = VDFMinerBlockForStamp(original, stamp, W, provider, prev, height, addr, finalize);
        BOOST_REQUIRE(r.has_value());
        BOOST_CHECK(r->GetHash() == original.GetHash());
        BOOST_CHECK_EQUAL(calls, 0);
        BOOST_CHECK_EQUAL(stamp, t1 + 100);
        BOOST_CHECK(MIKVerifiesAt(mik, original, height, stamp));
    }
    const uint32_t late = t1 + 250;   // past the 180 s window
    BOOST_REQUIRE(!MIKVerifiesAt(mik, original, height, late));   // the defect H-1 describes
    // same work: re-signed, finalised once, and the signature verifies at the stamp
    {
        uint32_t stamp = late;
        auto provider = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, prev, height, late - 5, addr); };
        finalizes = 0;
        auto r = VDFMinerBlockForStamp(original, stamp, W, provider, prev, height, addr, finalize);
        BOOST_REQUIRE_MESSAGE(r.has_value(), "same-work template must re-sign");
        BOOST_CHECK_EQUAL(finalizes, 1);
        BOOST_CHECK_EQUAL(r->nTime, late - 5);
        BOOST_CHECK_EQUAL(stamp, late);
        BOOST_CHECK_MESSAGE(MIKVerifiesAt(mik, *r, height, stamp), "the re-signed block's MIK verifies at the stamp");
    }
    // the clock ticked: the fresh template is a second AFTER the stamp; the
    // stamp is raised to it (never lowered), and it still verifies
    {
        uint32_t stamp = late;
        auto provider = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, prev, height, late + 1, addr); };
        auto r = VDFMinerBlockForStamp(original, stamp, W, provider, prev, height, addr, finalize);
        BOOST_REQUIRE(r.has_value());
        BOOST_CHECK_EQUAL(stamp, late + 1);
        BOOST_CHECK(MIKVerifiesAt(mik, *r, height, stamp));
    }
    // different work, no template, no provider, finalize failure: drop the round
    {
        uint32_t stamp = late;
        auto otherPrev = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, MakeHash(0x72), height, late, addr); };
        auto otherHeight = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, prev, height + 1, late, addr); };
        auto otherAddr = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, prev, height, late, other); };
        auto none = [&]() -> std::optional<CBlockTemplate> { return std::nullopt; };
        auto stale = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, prev, height, late - W - 1, addr); };
        BOOST_CHECK(!VDFMinerBlockForStamp(original, stamp, W, otherPrev, prev, height, addr, finalize));
        BOOST_CHECK(!VDFMinerBlockForStamp(original, stamp, W, otherHeight, prev, height, addr, finalize));
        BOOST_CHECK(!VDFMinerBlockForStamp(original, stamp, W, otherAddr, prev, height, addr, finalize));
        BOOST_CHECK(!VDFMinerBlockForStamp(original, stamp, W, none, prev, height, addr, finalize));
        BOOST_CHECK(!VDFMinerBlockForStamp(original, stamp, W, nullptr, prev, height, addr, finalize));
        BOOST_CHECK(!VDFMinerBlockForStamp(original, stamp, W, stale, prev, height, addr, finalize));
        auto sameWork = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, prev, height, late, addr); };
        BOOST_CHECK(!VDFMinerBlockForStamp(original, stamp, W, sameWork, prev, height, addr,
                                           [](CBlock&) { return false; }));
        BOOST_CHECK_EQUAL(stamp, late);   // a dropped round never moves the stamp
    }
}


// O4(d) (K11, review R1 M-1): the VDF miner's FINALISED coinbase id stays out of the reserved
// range. Finalising embeds the proof in the coinbase scriptSig, so the id the template builder
// tested is not the id that is mined; the miner tests the final one through
// VDFMinerKeepCoinbaseOutOfRange (both the direct and the stamp path call it). The range
// predicate is injected so the in-range branch is reached.
BOOST_AUTO_TEST_CASE(o4d_vdf_final_coinbase_id_kept_out_of_range) {
    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    const uint256 prev = MakeHash(0x73);
    const int height = 5100;
    std::array<uint8_t, 20> addr{}; addr.fill(0x35);
    std::array<uint8_t, 20> other{}; other.fill(0x46);
    const uint32_t t1 = 1800000000;
    const CBlock first = SignedTemplate(mik, prev, height, t1, addr).block;
    // each template the provider hands out gets the next nTime, which marks which block is which
    uint32_t nextTime = t1 + 1;
    int providerCalls = 0, finalizes = 0;
    auto provider = [&]() -> std::optional<CBlockTemplate> {
        ++providerCalls;
        return SignedTemplate(mik, prev, height, nextTime++, addr);
    };
    auto finalize = [&](CBlock&) { ++finalizes; return true; };
    auto reset = [&] { nextTime = t1 + 1; providerCalls = 0; finalizes = 0; };

    // control: the finalised block is out of the range: returned as it is, no template taken
    {
        reset();
        auto r = VDFMinerKeepCoinbaseOutOfRange(first, provider, prev, height, addr, finalize,
                                                [](const CBlock&) { return false; });
        BOOST_REQUIRE(r.has_value());
        BOOST_CHECK(r->GetHash() == first.GetHash());
        BOOST_CHECK_EQUAL(providerCalls, 0);
        BOOST_CHECK_EQUAL(finalizes, 0);
    }
    // in the range the first time, out of it the second: the second block is the one returned
    {
        reset();
        int tests = 0;
        auto inRange = [&](const CBlock&) { return ++tests == 1; };
        auto r = VDFMinerKeepCoinbaseOutOfRange(first, provider, prev, height, addr, finalize, inRange);
        BOOST_REQUIRE_MESSAGE(r.has_value(), "O4(d): one fresh template gets the block out of the range");
        BOOST_CHECK_EQUAL(r->nTime, t1 + 1);              // the second block, not the first
        BOOST_CHECK(r->GetHash() != first.GetHash());
        BOOST_CHECK_EQUAL(providerCalls, 1);
        BOOST_CHECK_EQUAL(finalizes, 1);                  // the same VDF result, finalised once more
        BOOST_CHECK_EQUAL(tests, 2);
    }
    // in the range on the third try, out on the fourth (the last extra turn): returned
    {
        reset();
        int tests = 0;
        auto inRange = [&](const CBlock&) { return ++tests < 4; };
        auto r = VDFMinerKeepCoinbaseOutOfRange(first, provider, prev, height, addr, finalize, inRange);
        BOOST_REQUIRE(r.has_value());
        BOOST_CHECK_EQUAL(r->nTime, t1 + 3);
        BOOST_CHECK_EQUAL(providerCalls, 3);
    }
    // every turn in the range: nothing is returned, after exactly 3 extra turns
    {
        reset();
        auto r = VDFMinerKeepCoinbaseOutOfRange(first, provider, prev, height, addr, finalize,
                                                [](const CBlock&) { return true; });
        BOOST_CHECK_MESSAGE(!r.has_value(), "O4(d): all turns in the range: the round is dropped");
        BOOST_CHECK_EQUAL(providerCalls, 3);
        BOOST_CHECK_EQUAL(finalizes, 3);
    }
    // the template changed (parent, height, address, none, finalise failure): dropped, never submitted
    {
        auto always = [](const CBlock&) { return true; };
        auto otherPrev = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, MakeHash(0x74), height, t1 + 1, addr); };
        auto otherHeight = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, prev, height + 1, t1 + 1, addr); };
        auto otherAddr = [&]() -> std::optional<CBlockTemplate> { return SignedTemplate(mik, prev, height, t1 + 1, other); };
        auto none = [&]() -> std::optional<CBlockTemplate> { return std::nullopt; };
        BOOST_CHECK(!VDFMinerKeepCoinbaseOutOfRange(first, otherPrev, prev, height, addr, finalize, always));
        BOOST_CHECK(!VDFMinerKeepCoinbaseOutOfRange(first, otherHeight, prev, height, addr, finalize, always));
        BOOST_CHECK(!VDFMinerKeepCoinbaseOutOfRange(first, otherAddr, prev, height, addr, finalize, always));
        BOOST_CHECK(!VDFMinerKeepCoinbaseOutOfRange(first, none, prev, height, addr, finalize, always));
        BOOST_CHECK(!VDFMinerKeepCoinbaseOutOfRange(first, nullptr, prev, height, addr, finalize, always));
        BOOST_CHECK(!VDFMinerKeepCoinbaseOutOfRange(first, provider, prev, height, addr,
                                                    [](CBlock&) { return false; }, always));
        BOOST_CHECK(!VDFMinerKeepCoinbaseOutOfRange(first, provider, prev, height, addr, finalize, nullptr));
    }
    // the shipped predicate reads the coinbase of the block's own bytes: an ordinary one is out of the range
    BOOST_CHECK(!VDFMinerCoinbaseIdInRange(first));

    // (K11b, review K11-M1/K11-L1) the REAL predicate on blocks that carry more than the coinbase,
    // and on unreadable bytes. FC is a coinbase whose id is in the reserved range.
    {
        const CTransactionRef fc = g11_fixtures::BuildFC(g11_fixtures::kFcCounter);
        BOOST_REQUIRE(IsUndoRangeTxid(fc->GetHash()));
        const CTransactionRef ordinary = MakeTransactionRef(g11_fixtures::BuildT1(1, 5));
        const CTransactionRef honest = g11_fixtures::BuildHonestCoinbase(5100);
        BOOST_REQUIRE(!IsUndoRangeTxid(honest->GetHash()));
        const CBlock fcAlone = MakeBlock({ fc });
        const CBlock fcPlusTx = MakeBlock({ fc, ordinary });
        const CBlock honestPlusTx = MakeBlock({ honest, ordinary });
        // (i) [FC] alone
        BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(fcAlone), "K11b (i): [FC] is in the range");
        // (ii) [FC, one ordinary tx]: the K11-M1 case (the trailing tx bytes used to make it read false)
        BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(fcPlusTx), "K11b (ii): [FC, tx] is in the range");
        // (iii) an ordinary coinbase with one ordinary tx is out of the range
        BOOST_CHECK_MESSAGE(!VDFMinerCoinbaseIdInRange(honestPlusTx), "K11b (iii): [honest, tx] is out of the range");
        // (iv) unreadable bytes read as in the range (fail closed)
        {
            CBlock empty = fcPlusTx; empty.vtx.clear();
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(empty), "K11b (iv): empty vtx");
            CBlock zero = fcPlusTx; zero.vtx = { 0x00 };
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(zero), "K11b (iv): zero count");
            CBlock badCount = honestPlusTx; badCount.vtx[0] = 0xFE;
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(badCount), "K11b (iv): unsupported count encoding");
            CBlock shortWide = honestPlusTx; shortWide.vtx = { 0xFD, 0x02 };
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(shortWide), "K11b (iv): short wide count");
            CBlock cut = honestPlusTx; cut.vtx.resize(20);
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(cut), "K11b (iv): truncated coinbase");
            CBlock countOnly = honestPlusTx; countOnly.vtx.resize(1);
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(countOnly), "K11b (iv): count byte only");
        }
        // (vi) (K11c, review K11b-L1/L2) a block of 253 or more transactions has a 3-byte count; the
        // coinbase starts after it. An FC coinbase reads in the range, an honest one out of it.
        {
            std::vector<CTransactionRef> wideFc{ fc }, wideHonest{ honest };
            for (uint64_t k = 0; k < 252; ++k) {
                CTransactionRef filler = MakeTransactionRef(g11_fixtures::BuildT1(1, 100 + k));
                wideFc.push_back(filler);
                wideHonest.push_back(filler);
            }
            const CBlock wideFcBlock = MakeBlock(wideFc);
            const CBlock wideHonestBlock = MakeBlock(wideHonest);
            BOOST_REQUIRE_EQUAL((int)wideFcBlock.vtx[0], 253);
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(wideFcBlock), "K11c (vi): 253 tx, FC coinbase is in the range");
            BOOST_CHECK_MESSAGE(!VDFMinerCoinbaseIdInRange(wideHonestBlock), "K11c (vi): 253 tx, honest coinbase is out of the range");
            // a 3-byte count that encodes 0, or is not minimal, is unreadable: in the range
            CBlock wideZero = honestPlusTx;
            wideZero.vtx.erase(wideZero.vtx.begin());
            wideZero.vtx.insert(wideZero.vtx.begin(), { 0xFD, 0x00, 0x00 });
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(wideZero), "K11c (vi): 3-byte count of 0 reads in the range");
            CBlock wideNonMinimal = honestPlusTx;
            wideNonMinimal.vtx.erase(wideNonMinimal.vtx.begin());
            wideNonMinimal.vtx.insert(wideNonMinimal.vtx.begin(), { 0xFD, 0x02, 0x00 });
            BOOST_CHECK_MESSAGE(VDFMinerCoinbaseIdInRange(wideNonMinimal), "K11c (vi): non-minimal 3-byte count reads in the range");
        }
        // (v) the real helper with the real predicate: the finalised block [FC, tx] is in the range, the
        // provider's fresh block is out of it: the fresh block is what comes back
        {
            reset();
            auto r = VDFMinerKeepCoinbaseOutOfRange(fcPlusTx, provider, prev, height, addr, finalize,
                                                    VDFMinerCoinbaseIdInRange);
            BOOST_REQUIRE_MESSAGE(r.has_value(), "K11b (v): the in-range block is replaced by the fresh one");
            BOOST_CHECK_EQUAL(r->nTime, t1 + 1);
            BOOST_CHECK(r->GetHash() != fcPlusTx.GetHash());
            BOOST_CHECK_EQUAL(providerCalls, 1);
            BOOST_CHECK(!VDFMinerCoinbaseIdInRange(*r));
        }
    }

    // wiring (source guard, comments stripped): the direct path (after the first finalise, before
    // the stamp step) and the stamp path (inside the finalise callback given to
    // VDFMinerBlockForStamp) each call the helper with the shipped predicate.
    const std::string code = SourceScan::StripComments(SourceScan::ReadFile(SourceScan::FindSrcDir() + "/miner/vdf_miner.cpp"));
    const std::string call = "VDFMinerKeepCoinbaseOutOfRange(";
    BOOST_CHECK_EQUAL(SourceScan::CountOf(code, call), (size_t)3);                   // the definition and two calls
    BOOST_CHECK_EQUAL(SourceScan::CountOf(code, "VDFMinerCoinbaseIdInRange"), (size_t)3);   // the definition and two uses
    const size_t fin = code.find("FinalizeVDFBlock(block, result");
    const size_t direct = code.find(call, fin);
    const size_t stampCall = code.find("VDFMinerBlockForStamp(", fin);
    const size_t viaStamp = code.find(call, stampCall);
    const size_t stampEnd = code.find("if (!stamped)", stampCall);
    // (K11c, review K11b-L3) on the stamp path the helper runs AFTER the lambda's own finalise, so the
    // id it tests is the id of the block with the proof embedded.
    const size_t stampFin = code.find("FinalizeVDFBlock(b, result", stampCall);
    BOOST_CHECK(stampFin != std::string::npos && stampFin < viaStamp && stampFin < stampEnd);
    BOOST_CHECK(fin != std::string::npos && direct != std::string::npos && direct < stampCall);
    BOOST_CHECK(stampCall != std::string::npos && viaStamp != std::string::npos && viaStamp < stampEnd);
    // (K11-L2) the answer is used on each path: a missing kept block drops the round, and the kept
    // block replaces the one that is submitted.
    const size_t dropDirect = code.find("if (!kept)", direct);
    const size_t contDirect = code.find("continue;", dropDirect);
    const size_t useDirect = code.find("block = *kept;", direct);
    BOOST_CHECK(dropDirect != std::string::npos && dropDirect < stampCall);
    BOOST_CHECK(contDirect != std::string::npos && contDirect < useDirect);
    BOOST_CHECK(useDirect != std::string::npos && useDirect < stampCall);
    const size_t dropStamp = code.find("if (!kept) return false;", viaStamp);
    const size_t useStamp = code.find("b = *kept;", viaStamp);
    BOOST_CHECK(dropStamp != std::string::npos && dropStamp < stampEnd);
    BOOST_CHECK(useStamp != std::string::npos && dropStamp < useStamp && useStamp < stampEnd);
}


// ============================================================================
// AC-11: the orthogonal INV-1 check (verifying the verifier). Two oracles, one
// corpus, one set of pass conditions (RunAc11Differential):
//   v4.5.2's OWN ConnectBlockChecks (21524477), compiled verbatim into
//     test/v452_connect_checks_oracle.cpp;
//   v4.5.3's OWN ConnectBlockChecks AND its own block decoder (6c88b31c),
//     compiled verbatim into test/v453_connect_checks_oracle.cpp: what the
//     seeds run (v4.5.4 = 53d409a5 is identical over the whole call closure).
// Neither oracle shares the gate or any tier-G predicate with the code under
// test. A corpus of canonical-shaped blocks mutated along every connect-time
// tier-G dimension (tx version, nSequence / BIP-68 both arms, nLockTime,
// coinbase version, coinbase dev outputs, coin age) is judged by the oracle
// and by v4.6.0 at N-1 and at N. Pass conditions:
//   below N  the verdicts are IDENTICAL, block for block (INV-1);
//   at N     every block v4.6.0 accepts, the oracle accepts (only tightening),
//            and v4.6.0 rejects exactly the oracle's rejects plus the blocks an
//            INDEPENDENT classifier (Core's BIP-68 / finality formulas, not the
//            TxRules predicates) marks as tier-G violations.
// Non-vacuity: the corpus must contain violators of every dimension that the
// oracle ACCEPTS below N (so "identical below N" is exercised on the blocks
// that matter), and v4.6.0 must reject each dimension at N.
//
// The v4.5.3 run adds the coinbase-FORM dimension, the rule v4.5.3's decoder
// carries and v4.5.2's does not (D-DIL-2026-09-26-4 item 2 makes it ungated
// in v4.6.0): txs[0] with a non-null prevout, with no inputs, with two
// inputs, and with no outputs, each alone and followed by an honest spend,
// judged by the same pass conditions. Expected direction: v4.5.3 rejects every
// one at N-1 and at N, so v4.6.0 must too. Discrimination control: v4.5.2
// (whose decoder the v4.6.0 tree shares) accepts them, which proves the v4.5.3
// oracle runs its own decoder. Not in the corpus: a coinbase scriptSig outside
// [2, 20000]. v4.5.3 rejects that in CheckCoinbase at block arrival
// (block_processing.cpp), not in ConnectBlockChecks, so no connect-seam oracle
// can judge it.
// ============================================================================
namespace {
struct Ac11Tally {
    int blocks{0}, mismatchBelow{0}, looserAtN{0}, wrongAtN{0};
    std::map<std::string, int> violAcceptedBelow, violRejectedAtN;
    // Coinbase-form dimension (v4.5.3 run only), keyed by shape.
    std::map<std::string, int> cfBlocks, cfOracleRejects, cf460Rejects, cfV452AcceptOracleReject;
};

// Independent tier-G classifier for one coinbase + one spend. Returns the
// violated dimension names (empty = none).
std::vector<std::string> ClassifyTierG(int H, int32_t cbVersion, bool cbDev,
                                       int32_t ver, uint32_t seq, uint32_t lock, int coinHeight) {
    std::vector<std::string> v;
    if (cbVersion < 1 || cbVersion > 255) v.push_back("G1-coinbase-version");
    if (ver < 1 || ver > 255) v.push_back("G1-tx-version");
    if (!cbDev) v.push_back("G5-no-dev-outputs");
    const bool bip68 = ver >= 2 && (seq & 0x80000000u) == 0;
    if (bip68 && (seq & 0x00400000u)) v.push_back("G2-time-type");
    if (bip68 && !(seq & 0x00400000u)) {
        // Core: coinHeight + value - 1 < blockHeight
        const int64_t value = seq & 0xFFFF;
        if (!(static_cast<int64_t>(coinHeight) + value - 1 < H)) v.push_back("G3-block-lock");
    }
    if (lock != 0 && seq != 0xFFFFFFFFu && lock < 500000000u && static_cast<int64_t>(lock) > H) {
        v.push_back("G10-nlocktime");
    }
    return v;
}

// An AC-11 oracle: a verbatim pre-v4.6.0 ConnectBlockChecks.
using Ac11Oracle = bool (*)(const CBlock&, CUTXOSet&, int, bool, std::string&);

// The coinbase-FORM violators (v4.5.3's decoder rule; ungated in v4.6.0 per
// D-DIL-2026-09-26-4 item 2). Each is the honest coinbase with ONE structural
// change. {shape, first transaction}.
std::vector<std::pair<std::string, CTransactionRef>> CoinbaseFormViolators(int H) {
    std::vector<std::pair<std::string, CTransactionRef>> v;
    {
        CTransaction tx = *Coinbase(Subsidy(H), H);
        tx.vin[0].prevout = COutPoint(MakeHash(0x57), 0);
        v.emplace_back("CF-non-null-prevout", MakeTransactionRef(tx));
    }
    {
        CTransaction tx = *Coinbase(Subsidy(H), H);
        tx.vin.clear();
        v.emplace_back("CF-no-inputs", MakeTransactionRef(tx));
    }
    {
        CTransaction tx = *Coinbase(Subsidy(H), H);
        const CTxIn in0 = tx.vin[0];
        tx.vin.push_back(in0);
        v.emplace_back("CF-two-inputs", MakeTransactionRef(tx));
    }
    {
        CTransaction tx = *Coinbase(Subsidy(H), H);
        tx.vout.clear();
        v.emplace_back("CF-no-outputs", MakeTransactionRef(tx));
    }
    return v;
}

// The AC-11 corpus and pass conditions, judged by `oracle` (named `label` in
// every message) and by v4.6.0's ConnectBlockChecks. withCoinbaseForm adds the
// coinbase-form dimension (v4.5.3 run only: v4.5.2 accepts those blocks).
void RunAc11Differential(Ac11Oracle oracle, const std::string& label, bool withCoinbaseForm) {
    GateParams gp;
    CUTXOSet utxo;
    const std::string path = OpenTempUTXO(utxo);
    const Key owner = MakeKey();
    // One coin per creation height the corpus uses (ConnectBlockChecks never
    // mutates the set, so every block may spend the same coin).
    std::map<int, COutPoint> coinAt;
    uint8_t tag = 0xA0;
    for (int ch : {1, N - 4, N - 3, N - 2, N - 1}) {
        COutPoint op(MakeHash(tag++), 0);
        BOOST_REQUIRE(utxo.AddUTXO(op, CTxOut(100 * COIN, owner.spk), static_cast<uint32_t>(ch), false));
        coinAt[ch] = op;
    }
    BOOST_REQUIRE(utxo.Flush());

    const int32_t versions[] = {-1, 0, 1, 2, 255, 256};
    const uint32_t seqs[] = {0xFFFFFFFFu, 0xFFFFFFFEu, 0u, 3u, 10u, 0x00400001u, 0x80000005u};
    struct CbKind { int32_t version; bool dev; };
    const CbKind cbKinds[] = {{1, true}, {1, false}, {0, true}, {256, true}};

    Ac11Tally t;
    std::vector<std::string> firstProblems;
    // One block, judged by the oracle and by v4.6.0 at height H under the AC-11
    // pass conditions. Returns {oracle accepts, v4.6.0 accepts}.
    auto judge = [&](int H, const CBlock& b, const std::vector<std::string>& viol,
                     const std::string& id) -> std::pair<bool, bool> {
        std::string eO, e460;
        const bool aO = oracle(b, utxo, H, /*fVerifyScripts=*/true, eO);
        const bool a460 = ConnectBlockChecks(b, utxo, H, /*fVerifyScripts=*/true, e460);
        ++t.blocks;
        if (H == N - 1) {
            if (aO != a460) {
                ++t.mismatchBelow;
                if (firstProblems.size() < 8)
                    firstProblems.push_back("BELOW N differs: " + id + " " + label + "=" + (aO ? "ACCEPT" : eO) +
                                            " v460=" + (a460 ? "ACCEPT" : e460));
            }
            if (aO) for (const auto& d : viol) t.violAcceptedBelow[d]++;
        } else {
            if (a460 && !aO) {
                ++t.looserAtN;
                if (firstProblems.size() < 8) firstProblems.push_back("LOOSER at N: " + id + " " + label + "=" + eO);
            }
            const bool expect460 = aO && viol.empty();
            if (a460 != expect460) {
                ++t.wrongAtN;
                if (firstProblems.size() < 8)
                    firstProblems.push_back("AT N not (oracle AND no tier-G violation): " + id +
                                            " v460=" + (a460 ? "ACCEPT" : e460) +
                                            " " + label + "=" + (aO ? "ACCEPT" : eO));
            }
            if (aO && !a460) for (const auto& d : viol) t.violRejectedAtN[d]++;
        }
        return {aO, a460};
    };

    for (int H : {N - 1, N}) {
        const uint32_t locks[] = {0u, static_cast<uint32_t>(H), static_cast<uint32_t>(H + 1), 500000001u};
        const int coinHeights[] = {H - 1, H - 3, 1};
        for (int32_t ver : versions)
        for (uint32_t seq : seqs)
        for (uint32_t lock : locks)
        for (int ch : coinHeights)
        for (const CbKind& cb : cbKinds) {
            const CBlock b = MakeBlock({ Coinbase(Subsidy(H), H, cb.version, cb.dev),
                                         Spend(coinAt.at(ch), 90 * COIN, owner, ver, seq, lock) });
            const std::vector<std::string> viol = ClassifyTierG(H, cb.version, cb.dev, ver, seq, lock, ch);
            std::ostringstream id;
            id << "H=" << H << " ver=" << ver << " seq=0x" << std::hex << seq << std::dec
               << " lock=" << lock << " coin@" << ch << " cb=v" << cb.version << (cb.dev ? "+dev" : "-dev");
            judge(H, b, viol, id.str());
        }
    }

    const char* const cfShapes[] = {"CF-non-null-prevout", "CF-no-inputs", "CF-two-inputs", "CF-no-outputs"};
    if (withCoinbaseForm) {
        for (int H : {N - 1, N}) {
            for (const auto& cf : CoinbaseFormViolators(H)) {
                for (bool withSpend : {false, true}) {
                    std::vector<CTransactionRef> txs{cf.second};
                    if (withSpend) txs.push_back(Spend(coinAt.at(1), 90 * COIN, owner));
                    const CBlock b = MakeBlock(txs);
                    const std::string id = "H=" + std::to_string(H) + " " + cf.first +
                                           (withSpend ? " +spend" : " alone");
                    // The independent classifier has no coinbase-form arm: the
                    // expected v4.6.0 verdict is the oracle's (a reject).
                    const std::pair<bool, bool> v = judge(H, b, {}, id);
                    std::string e452;
                    const bool a452 = v452_oracle::ConnectBlockChecks(b, utxo, H, /*fVerifyScripts=*/true, e452);
                    t.cfBlocks[cf.first]++;
                    if (!v.first) t.cfOracleRejects[cf.first]++;
                    if (!v.second) t.cf460Rejects[cf.first]++;
                    if (a452 && !v.first) t.cfV452AcceptOracleReject[cf.first]++;
                }
            }
        }
    }

    for (const auto& p : firstProblems) BOOST_TEST_MESSAGE(p);
    BOOST_TEST_MESSAGE("AC-11 [" << label << "] corpus: " << t.blocks << " blocks; below-N mismatches "
                       << t.mismatchBelow << "; at-N looser " << t.looserAtN << "; at-N off-classifier " << t.wrongAtN);
    BOOST_CHECK_EQUAL(t.blocks, 2 * 6 * 7 * 4 * 3 * 4 + (withCoinbaseForm ? 2 * 4 * 2 : 0));
    BOOST_CHECK_MESSAGE(t.mismatchBelow == 0, "INV-1: below N v4.6.0 must judge exactly as " << label << " ("
                        << t.mismatchBelow << " differ; first: " << (firstProblems.empty() ? "" : firstProblems[0]) << ")");
    BOOST_CHECK_MESSAGE(t.looserAtN == 0, "at N v4.6.0 may only tighten vs " << label << " (" << t.looserAtN << " looser)");
    BOOST_CHECK_MESSAGE(t.wrongAtN == 0, "at N v4.6.0 = " << label << " AND no tier-G violation (" << t.wrongAtN << " off)");
    // Non-vacuity: every dimension appears as a violator the oracle accepts below
    // N, and every dimension is rejected by v4.6.0 at N.
    for (const char* d : {"G1-coinbase-version", "G1-tx-version", "G5-no-dev-outputs",
                          "G2-time-type", "G3-block-lock", "G10-nlocktime"}) {
        BOOST_CHECK_MESSAGE(t.violAcceptedBelow[d] > 0, "non-vacuity: " << d << " violators accepted by " << label
                            << " below N: " << t.violAcceptedBelow[d]);
        BOOST_CHECK_MESSAGE(t.violRejectedAtN[d] > 0, "non-vacuity: " << d << " violators rejected by v4.6.0 at N: "
                            << t.violRejectedAtN[d]);
        BOOST_TEST_MESSAGE("  [" << label << "] " << d << ": accepted-below " << t.violAcceptedBelow[d]
                           << ", rejected-at-N " << t.violRejectedAtN[d]);
    }
    // Coinbase form, expected direction: the oracle rejects every violator at
    // N-1 and at N, so v4.6.0 must too (ungated); and v4.5.2 accepts some block
    // of each shape the oracle rejects (the oracle runs its own decoder).
    if (withCoinbaseForm) {
        for (const char* s : cfShapes) {
            BOOST_CHECK_MESSAGE(t.cfBlocks[s] == 4, "coinbase form: " << s << " blocks judged: " << t.cfBlocks[s]);
            BOOST_CHECK_MESSAGE(t.cfOracleRejects[s] == t.cfBlocks[s], "coinbase form: " << label << " rejects every "
                                << s << " block at N-1 and N (" << t.cfOracleRejects[s] << "/" << t.cfBlocks[s] << ")");
            BOOST_CHECK_MESSAGE(t.cf460Rejects[s] == t.cfBlocks[s], "coinbase form (ungated): v4.6.0 rejects every "
                                << s << " block at N-1 and N (" << t.cf460Rejects[s] << "/" << t.cfBlocks[s] << ")");
            BOOST_CHECK_MESSAGE(t.cfV452AcceptOracleReject[s] > 0, "discrimination control: v4.5.2 accepts a " << s
                                << " block " << label << " rejects (" << t.cfV452AcceptOracleReject[s] << "/"
                                << t.cfBlocks[s] << "); 0 means the oracle is not running its own decoder");
            BOOST_TEST_MESSAGE("  [" << label << "] " << s << ": blocks " << t.cfBlocks[s] << ", " << label
                               << "-rejects " << t.cfOracleRejects[s] << ", v460-rejects " << t.cf460Rejects[s]
                               << ", v452-accepts-where-" << label << "-rejects " << t.cfV452AcceptOracleReject[s]);
        }
    }
    utxo.Close();
    try { std::filesystem::remove_all(path); } catch (...) {}
}
}  // namespace

BOOST_AUTO_TEST_CASE(ag_ac11_differential_against_v452_connect_checks) {
    RunAc11Differential(&v452_oracle::ConnectBlockChecks, "v4.5.2", /*withCoinbaseForm=*/false);
}

// Fold 3 P8: the seeds run v4.5.3 / v4.5.4, not v4.5.2. Same corpus and pass
// conditions against v4.5.3's own ConnectBlockChecks and decoder, plus the
// coinbase-form dimension its decoder adds.
BOOST_AUTO_TEST_CASE(ag_ac11_differential_against_v453_connect_checks) {
    RunAc11Differential(&v453_oracle::ConnectBlockChecks, "v4.5.3", /*withCoinbaseForm=*/true);
}

// Panel LF-5 (2026-10-07): X13 parity IN BLOCKS. X13 is POLICY_ONLY in the
// MEMPOOL (a v4.5.x mempool skipped the OP_RETURN range check and summed modulo
// 2^64). In BLOCKS every deployed version since v4.5.1 already refused it:
// v4.5.1 / v4.5.2 / v4.5.3's ConnectBlockChecks ran CC_MoneyRange(static_cast<
// CAmount>(nValue)) on EVERY output and on the running total (6c88b31c
// connect_checks.cpp:228-236), and v4.6.0's TxOutValueInRange(uint64_t) is the
// same predicate (a value above INT64_MAX is negative after the cast). So a
// v4.5.x-mined block carrying an X13-wrap tx is refused by v4.5.x itself, and
// v4.6.0 refusing it at every height is parity, not a below-activation split.
// Pinned here against both verbatim oracles, below AND at the activation
// height; the control (OP_RETURN value 0) connects everywhere, so the refusal
// is the X13 value and nothing else in the block.
BOOST_AUTO_TEST_CASE(ag_lf5_x13_wrap_in_a_block_is_refused_by_v453_and_v460_at_every_height) {
    GateParams gp;
    CUTXOSet utxo;
    const std::string path = OpenTempUTXO(utxo);
    const Key owner = MakeKey();
    const COutPoint coin(MakeHash(0x5A), 0);
    BOOST_REQUIRE(utxo.AddUTXO(coin, CTxOut(100 * COIN, owner.spk), 1u, false));
    BOOST_REQUIRE(utxo.Flush());

    const uint64_t kHonestOut = 100 * COIN - 1000000;   // fee 0.01
    const uint64_t kMaxMoney = static_cast<uint64_t>(TxValidation::MAX_MONEY);
    auto x13Tx = [&](uint64_t honestOut, uint64_t opVal) {
        CTransaction t; t.nVersion = 1; t.nLockTime = 0;
        t.vin.push_back(CTxIn(coin, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        t.vout.push_back(CTxOut(honestOut, DummyP2PKH(0x09)));
        t.vout.push_back(CTxOut(opVal, std::vector<uint8_t>{0x6a, 0x01, 0x00}));
        t.vin[0].scriptSig = SignInputLegacy(t, 0, owner);
        return MakeTransactionRef(t);
    };
    struct Shape { const char* name; uint64_t honestOut; uint64_t opVal; bool x13; };
    const Shape shapes[] = {
        {"control: OP_RETURN value 0",              kHonestOut, 0, false},
        {"X13 OP_RETURN 2^64-1 (wraps: fee 0.01+1 sat)", kHonestOut, UINT64_MAX, true},
        {"X13 fee only through the wrap",           100 * COIN, uint64_t{0} - uint64_t{1000000}, true},
        {"X13 OP_RETURN MAX_MONEY+1",               kHonestOut, kMaxMoney + 1, true},
        {"X13 OP_RETURN 2^63 (negative after the cast)", kHonestOut, uint64_t{1} << 63, true},
    };
    for (int H : {N - 1, N, N + 5}) {
        for (const Shape& sh : shapes) {
            const CBlock b = MakeBlock({ Coinbase(Subsidy(H), H), x13Tx(sh.honestOut, sh.opVal) });
            std::string e460, e453, e452;
            const bool a460 = ConnectBlockChecks(b, utxo, H, /*fVerifyScripts=*/true, e460);
            const bool a453 = v453_oracle::ConnectBlockChecks(b, utxo, H, /*fVerifyScripts=*/true, e453);
            const bool a452 = v452_oracle::ConnectBlockChecks(b, utxo, H, /*fVerifyScripts=*/true, e452);
            const std::string id = std::string(sh.name) + " H=" + std::to_string(H);
            BOOST_CHECK_MESSAGE(a460 == a453 && a460 == a452,
                "LF-5 parity: " << id << " v460=" << (a460 ? "ACCEPT" : e460) << " v453="
                << (a453 ? "ACCEPT" : e453) << " v452=" << (a452 ? "ACCEPT" : e452));
            BOOST_CHECK_MESSAGE(a460 == !sh.x13, "LF-5: " << id << " v460=" << (a460 ? "ACCEPT" : e460));
            if (sh.x13) {
                BOOST_CHECK_MESSAGE(e460.find("output value out of range") != std::string::npos,
                    "LF-5: " << id << " is refused by the output range check (got: " << e460 << ")");
            }
        }
    }
}

// ============================================================================
// Phase B (D-DIL-2026-09-24-7): the pre-connect seams that read the P5
// tri-state, each armed in all three states.
// ============================================================================

// G9, the header door's PoW-chain floor (headers_manager.cpp QuickValidateHeader
// rule 2b, PoW arm). A tightening against the deployed v4.5.2 / v4.5.3 doors,
// so it applies from the activation height, judged at the header's height:
//   INACTIVE (below N)   -> not judged: an over-hard header passes the door
//                           (v4.5.x parity; the ungated U5 bound still applies).
//   ACTIVE   (N, N+1)    -> refused.
//   UNKNOWN  (height -1 with N > 0, or no chain parameters) -> fail closed AND
//                           retryable: refused with nothing recorded (the door
//                           is stateless), and the same header passes when it is
//                           judged again at a known height below N. A header the
//                           floor passes is never refused for being UNKNOWN.
// The INACTIVE arms are RED on the pre-Phase-B tree (the floor was ungated).
BOOST_AUTO_TEST_CASE(ag_g9_header_door_floor_by_header_height) {
    // Construct under default params (zero nMinimumChainWork, so U5 is inert
    // and these arms isolate the floor), then judge with the DIL copy (N).
    Dilithion::ChainParams* keep = Dilithion::g_chainParams;
    Dilithion::ChainParams defaults;
    Dilithion::g_chainParams = &defaults;
    std::unique_ptr<CHeadersManager> hmp = std::make_unique<CHeadersManager>();
    Dilithion::g_chainParams = keep;
    GateParams gp;
    CHeadersManager& hm = *hmp;
    const uint32_t HARD = 0x1c00ffff;    // harder than MIN_DIFFICULTY_BITS (0x1d00ffff), still canonical
    const uint32_t FLOOR = MIN_DIFFICULTY_BITS;
    {   uint256 t;
        BOOST_REQUIRE(IsValidPoWTarget(HARD, t));
        BOOST_REQUIRE_MESSAGE(HashLessThan(t, CompactToBig(MIN_DIFFICULTY_BITS)),
                              "precondition: HARD is harder than the floor"); }
    BOOST_REQUIRE(V460RulesStateAtSeam(Dilithion::g_chainParams, N - 1) == V460RuleState::INACTIVE);
    BOOST_REQUIRE(V460RulesStateAtSeam(Dilithion::g_chainParams, N) == V460RuleState::ACTIVE);
    BOOST_REQUIRE(V460RulesStateAtSeam(Dilithion::g_chainParams, -1) == V460RuleState::UNKNOWN);

    for (int H : {1, N - 1}) {
        BOOST_CHECK_MESSAGE(hm.QuickValidateHeader(Hdr(HARD), nullptr, H),
                            "INACTIVE: an over-hard header passes the door below N (height " << H << ")");
    }
    for (int H : {N, N + 1}) {
        BOOST_CHECK_MESSAGE(!hm.QuickValidateHeader(Hdr(HARD), nullptr, H),
                            "ACTIVE: an over-hard header is refused at height " << H);
    }
    BOOST_CHECK_MESSAGE(!hm.QuickValidateHeader(Hdr(HARD), nullptr, -1),
                        "UNKNOWN (height -1, N > 0): fail closed");
    BOOST_CHECK_MESSAGE(hm.QuickValidateHeader(Hdr(HARD), nullptr, N - 1),
                        "UNKNOWN is retryable: the same header passes at a known height below N");
    for (int H : {-1, 1, N - 1, N}) {
        BOOST_CHECK_MESSAGE(hm.QuickValidateHeader(Hdr(FLOOR), nullptr, H),
                            "control: a header at the floor passes in every state (height " << H << ")");
    }
    {   // UNKNOWN (no chain parameters): fail closed, and only for what the floor refuses
        Dilithion::ChainParams* during = Dilithion::g_chainParams;
        Dilithion::g_chainParams = nullptr;
        BOOST_REQUIRE(V460RulesStateAtSeam(nullptr, N - 1) == V460RuleState::UNKNOWN);
        const bool hard = hm.QuickValidateHeader(Hdr(HARD), nullptr, N - 1);
        const bool floor = hm.QuickValidateHeader(Hdr(FLOOR), nullptr, N - 1);
        Dilithion::g_chainParams = during;
        BOOST_CHECK_MESSAGE(!hard, "UNKNOWN (no params): an over-hard header is refused");
        BOOST_CHECK_MESSAGE(floor, "UNKNOWN (no params): a header at the floor passes");
    }
    {   // testnet: activation at genesis, so even height -1 is ACTIVE
        Dilithion::ChainParams tn = Dilithion::ChainParams::Testnet();
        Dilithion::ChainParams* during = Dilithion::g_chainParams;
        Dilithion::g_chainParams = &tn;
        const bool unknownHeight = hm.QuickValidateHeader(Hdr(HARD), nullptr, -1);
        const bool one = hm.QuickValidateHeader(Hdr(HARD), nullptr, 1);
        Dilithion::g_chainParams = during;
        BOOST_CHECK_MESSAGE(!unknownHeight && !one, "testnet (H_act 0): the floor applies at every height");
    }
}

// ----------------------------------------------------------------------------
// D-15: the arrival identity verdict. CheckDFMPIdentity is CheckProofOfWorkDFMP's
// own implementation stopped before the heat half; these arms pin its three
// results and its assume-valid skip, then the queue's use of each.
// ----------------------------------------------------------------------------
namespace {
CTransactionRef MikCoinbase(const DFMP::CMiningIdentityKey& mik, const uint256& prevHash,
                            int height, uint32_t nTime, uint8_t fill) {
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(mik.Sign(prevHash, height, nTime, sig));
    std::vector<uint8_t> ss{0x04, static_cast<uint8_t>(height), 0, 0, 0};
    std::vector<uint8_t> mikData;
    BOOST_REQUIRE(DFMP::BuildMIKScriptSigReference(mik.identity, sig, mikData));
    ss.insert(ss.end(), mikData.begin(), mikData.end());
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 nullPrev;
    tx.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, ss, CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(50 * COIN, DummyP2PKH(fill)));
    return MakeTransactionRef(std::move(tx));
}
CTransactionRef MiklessCoinbase(uint8_t fill) {
    CTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = 0;
    uint256 nullPrev;
    tx.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, std::vector<uint8_t>{0x03, 0x01, 0x02, fill},
                           CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(50 * COIN, DummyP2PKH(fill)));
    return MakeTransactionRef(std::move(tx));
}
// Just under nBits' base target (real work for CheckProofOfWork, not for a
// first-seen identity's penalised target); `tag` keeps the hashes distinct.
uint256 JustUnderBase(uint32_t nBits, uint8_t tag = 0) {
    uint256 t = CompactToBig(nBits);
    for (int i = 0; i < 32; ++i) {
        if (t.data[i] != 0) { t.data[i]--; break; }
        t.data[i] = 0xff;
    }
    t.data[0] = static_cast<uint8_t>(t.data[0] - tag);   // the low byte is 0xff here
    return t;
}
// DIL copy with DFMP live from genesis, no assume-valid floor, no checkpoints.
struct DfmpParams {
    Dilithion::ChainParams* saved{Dilithion::g_chainParams};
    Dilithion::ChainParams p{Dilithion::ChainParams::Mainnet()};
    DfmpParams() {
        p.dfmpActivationHeight = 0;
        p.dfmpAssumeValidHeight = 0;
        p.checkpoints.clear();
        Dilithion::g_chainParams = &p;
    }
    ~DfmpParams() { Dilithion::g_chainParams = saved; }
};
// An identity DB installed as DFMP::g_identityDb (or none), restored on exit.
struct IdentityDbScope {
    DFMP::CIdentityDB db;
    DFMP::CIdentityDB* saved{DFMP::g_identityDb};
    std::filesystem::path dir;
    bool opened{false};
    explicit IdentityDbScope(bool install) {
        if (install) {
            dir = std::filesystem::temp_directory_path() /
                  ("dilithion-ag-d15-idb-" + std::to_string(reinterpret_cast<std::uintptr_t>(this)));
            std::error_code ec;
            std::filesystem::create_directories(dir, ec);
            BOOST_REQUIRE(db.Open(dir.string()));
            opened = true;
            DFMP::g_identityDb = &db;
        } else {
            DFMP::g_identityDb = nullptr;
        }
    }
    ~IdentityDbScope() {
        DFMP::g_identityDb = saved;
        if (opened) {
            db.Close();
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(ag_d15_check_dfmp_identity_is_the_identity_prefix) {
    DfmpParams dp;
    IdentityDbScope idb(/*install=*/true);
    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));
    const int H = 2;
    const uint256 prev = MakeHash(0x5a);

    // FAIL: no MIK in the coinbase (a verdict about the block).
    CBlock noMik = MakeBlock({ MiklessCoinbase(0x11) }, 0x1d00ffff);
    noMik.hashPrevBlock = prev;
    const uint256 hNoMik = TinyPoWHash(0x501);
    BOOST_CHECK(CheckDFMPIdentity(noMik, hNoMik, noMik.nBits, H, 0, false, false) == DFMPIdentityVerdict::FAIL);
    BOOST_CHECK(!CheckProofOfWorkDFMP(noMik, hNoMik, noMik.nBits, H, 0));

    // PASS with a heat failure: a registered MIK, real work under the base
    // target only. The identity verdict excludes the heat half; the full
    // verdict does not.
    CBlock good = MakeBlock({ MikCoinbase(mik, prev, H, 1700000000, 0x12) }, 0x1d00ffff);
    good.hashPrevBlock = prev;
    const uint256 hGood = JustUnderBase(good.nBits);
    BOOST_REQUIRE(CheckProofOfWork(hGood, good.nBits));
    BOOST_CHECK(CheckDFMPIdentity(good, hGood, good.nBits, H, 0, false, false) == DFMPIdentityVerdict::PASS);
    BOOST_CHECK_MESSAGE(!CheckProofOfWorkDFMP(good, hGood, good.nBits, H, 0),
                        "control: the full verdict fails this block on the heat half");

    // FAIL: a bad MIK signature (signed for another height).
    CBlock badSig = MakeBlock({ MikCoinbase(mik, prev, H + 1, 1700000000, 0x13) }, 0x1d00ffff);
    badSig.hashPrevBlock = prev;
    BOOST_CHECK(CheckDFMPIdentity(badSig, hGood, badSig.nBits, H, 0, false, false) == DFMPIdentityVerdict::FAIL);

    // Assume-valid: the SAME evidence-gated skip as the connect verdict.
    {
        dp.p.dfmpAssumeValidHeight = 10;
        BOOST_CHECK_MESSAGE(CheckDFMPIdentity(noMik, hNoMik, noMik.nBits, H, 0, /*fIBD=*/true, false)
                            == DFMPIdentityVerdict::PASS, "at/below the floor with IBD evidence: skipped");
        BOOST_CHECK_MESSAGE(CheckDFMPIdentity(noMik, hNoMik, noMik.nBits, H, 0, false, /*fAnchored=*/true)
                            == DFMPIdentityVerdict::PASS, "at/below the floor with checkpoint evidence: skipped");
        BOOST_CHECK_MESSAGE(CheckDFMPIdentity(noMik, hNoMik, noMik.nBits, H, 0, false, false)
                            == DFMPIdentityVerdict::FAIL, "no evidence: judged in full");
        dp.p.dfmpAssumeValidHeight = 0;
    }

    // STATE_UNAVAILABLE: a reference MIK with no identity DB (a statement about
    // this node), only for a block that did its base work.
    {
        IdentityDbScope none(/*install=*/false);
        BOOST_CHECK(CheckDFMPIdentity(good, hGood, good.nBits, H, 0, false, false)
                    == DFMPIdentityVerdict::STATE_UNAVAILABLE);
        uint256 noWork; std::memset(noWork.data, 0xff, 32);
        BOOST_CHECK_MESSAGE(CheckDFMPIdentity(good, noWork, good.nBits, H, 0, false, false)
                            == DFMPIdentityVerdict::FAIL, "no base work is a verdict, not state-unavailable");
    }

    // REGISTRATION MIKs (public key in the coinbase; no DB lookup). Below
    // dfmpV3ActivationHeight no registration PoW is needed: a correctly signed
    // registration passes and a mis-signed one fails. With registration PoW in
    // force (the v3 height moved to 0 here) a bogus nonce fails: the identity
    // verdict includes the registration PoW.
    {
        auto regCoinbase = [&](int signHeight, uint64_t nonce, bool withNonce) {
            std::vector<uint8_t> sig, data;
            BOOST_REQUIRE(mik.Sign(prev, signHeight, 1700000000, sig));
            if (withNonce) {
                BOOST_REQUIRE(DFMP::BuildMIKScriptSigRegistration(mik.pubkey, sig, nonce, data));
            } else {
                BOOST_REQUIRE(DFMP::BuildMIKScriptSigRegistration(mik.pubkey, sig, data));
            }
            std::vector<uint8_t> ss{0x04, static_cast<uint8_t>(H), 0, 0, 0};
            ss.insert(ss.end(), data.begin(), data.end());
            CTransaction tx;
            tx.nVersion = 1;
            tx.nLockTime = 0;
            uint256 nullPrev;
            tx.vin.push_back(CTxIn(nullPrev, 0xFFFFFFFFu, ss, CTxIn::SEQUENCE_FINAL));
            tx.vout.push_back(CTxOut(50 * COIN, DummyP2PKH(0x14)));
            CBlock b = MakeBlock({ MakeTransactionRef(std::move(tx)) }, 0x1d00ffff);
            b.hashPrevBlock = prev;
            return b;
        };
        BOOST_REQUIRE_GT(dp.p.dfmpV3ActivationHeight, H);
        const CBlock regOk = regCoinbase(H, 0, false);
        BOOST_CHECK_MESSAGE(CheckDFMPIdentity(regOk, hGood, regOk.nBits, H, 0, false, false)
                            == DFMPIdentityVerdict::PASS, "a correctly signed registration passes");
        const CBlock regBadSig = regCoinbase(H + 1, 0, false);
        BOOST_CHECK_MESSAGE(CheckDFMPIdentity(regBadSig, hGood, regBadSig.nBits, H, 0, false, false)
                            == DFMPIdentityVerdict::FAIL, "a mis-signed registration fails");
        const int savedV3 = dp.p.dfmpV3ActivationHeight;
        dp.p.dfmpV3ActivationHeight = 0;
        const CBlock regBadPow = regCoinbase(H, 0, true);
        const bool badPow = CheckDFMPIdentity(regBadPow, hGood, regBadPow.nBits, H, 0, false, false)
                            == DFMPIdentityVerdict::FAIL;
        dp.p.dfmpV3ActivationHeight = savedV3;
        BOOST_CHECK_MESSAGE(badPow, "registration PoW in force: a bogus registration nonce fails");
    }

    // VDF blocks: PASS (no identity verdict for them in either version).
    {
        CBlock vdf = noMik;
        vdf.nVersion = CBlockHeader::VDF_VERSION;
        dp.p.vdfActivationHeight = 0;
        BOOST_CHECK(CheckDFMPIdentity(vdf, hNoMik, vdf.nBits, H, 0, false, false) == DFMPIdentityVerdict::PASS);
    }
}

// REGTEST-MINE (fold R2): the production validators' verdict on a block that
// lacks / mis-signs its coinbase MIK at height 1 on the REAL Regtest()
// params (assume-valid 0, no checkpoints, a VDF-from-genesis chain).
//   - CheckProofOfWorkDFMP returns true for every VDF block (pow.cpp: "VDF
//     dispatch"), so on Regtest the DFMP half of the MIK rule never judges a
//     block; the connect-path seam ConnectPathCheckVDFMIKSig is the only
//     validator, and it is gated by vdfMIKSigEnforcementHeight, which is OFF
//     (999999999) on Regtest as on every network (LP-10, pending a history
//     replay). PART 1 pins that observed state so a change is a visible decision.
//   - PART 2 turns the gate ON for a Regtest copy at height 1 and proves the
//     production seam rejects a missing MIK and a bad MIK signature, and
//     accepts a good one: the rejection coverage the regtest chain would have
//     the day LP-10 is enabled.
BOOST_AUTO_TEST_CASE(ag_regtest_height1_missing_or_invalid_mik_production_validator)
{
    // Swaps the process-global Dilithion::g_chainParams for the scope of this
    // case and restores it on exit. SINGLE-THREAD ONLY: the global is not
    // synchronised, so this is safe only because Boost.Test runs cases serially
    // on one thread and nothing here starts a thread that reads g_chainParams.
    // Do not copy this into a case that spawns workers.
    struct RegtestScope {
        Dilithion::ChainParams* saved{Dilithion::g_chainParams};
        Dilithion::ChainParams p{Dilithion::ChainParams::Regtest()};
        RegtestScope() { Dilithion::g_chainParams = &p; }
        ~RegtestScope() { Dilithion::g_chainParams = saved; }
    } rs;
    BOOST_REQUIRE(rs.p.IsRegtest());
    BOOST_REQUIRE_EQUAL(rs.p.dfmpAssumeValidHeight, 0);
    BOOST_REQUIRE(rs.p.checkpoints.empty());
    IdentityDbScope idb(/*install=*/true);
    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));
    const int H = 1;
    const uint256 prev = MakeHash(0x77);   // MakeBlock's hashPrevBlock
    const uint32_t nTime = 1700000000;     // MakeBlock's nTime

    CBlock noMik = MakeBlock({ MiklessCoinbase(0x31) }, 0x1d00ffff);
    CBlock good = MakeBlock({ MikCoinbase(mik, prev, H, nTime, 0x32) }, 0x1d00ffff);
    CBlock badSig = MakeBlock({ MikCoinbase(mik, prev, H + 1, nTime, 0x33) }, 0x1d00ffff);
    for (CBlock* b : { &noMik, &good, &badSig }) b->nVersion = CBlockHeader::VDF_VERSION;
    const uint256 h = JustUnderBase(0x1d00ffff);

    // PART 1: as shipped (enforcement OFF).
    BOOST_REQUIRE_EQUAL(rs.p.vdfMIKSigEnforcementHeight, Dilithion::ChainParams::kActivationDisabledHeight);
    std::string err;
    BOOST_CHECK_MESSAGE(ConnectPathCheckVDFMIKSig(noMik, H, err) == ConnectGateVerdict::PASS,
                        "pinned: the LP-10 gate is OFF on Regtest, so no MIK-less VDF block is judged");
    BOOST_CHECK_MESSAGE(CheckProofOfWorkDFMP(noMik, h, noMik.nBits, H, 0, /*fIBD=*/true, /*fAnchored=*/true),
                        "pinned: CheckProofOfWorkDFMP does not judge VDF blocks");

    // PART 2: enforcement ON from height 1.
    rs.p.vdfMIKSigEnforcementHeight = 1;
    err.clear();
    BOOST_CHECK(ConnectPathCheckVDFMIKSig(noMik, H, err) == ConnectGateVerdict::REJECT);
    BOOST_CHECK_MESSAGE(err.find("missing or malformed MIK data") != std::string::npos, err);
    err.clear();
    BOOST_CHECK(ConnectPathCheckVDFMIKSig(badSig, H, err) == ConnectGateVerdict::REJECT);
    BOOST_CHECK_MESSAGE(err.find("invalid MIK signature") != std::string::npos, err);
    err.clear();
    BOOST_CHECK_MESSAGE(ConnectPathCheckVDFMIKSig(good, H, err) == ConnectGateVerdict::PASS, err);
}

// The async queue's twin (block_validation_queue.cpp QueueBlock): a local
// chainstate whose tip is the block's parent (parent on the active chain), no
// checkpoint, the worker not started (the pre-checks run synchronously).
//   FAIL              -> not queued; header invalidated in memory.  RED on the
//                        pre-Phase-B tree (the whole verdict was advisory).
//   STATE_UNAVAILABLE -> queued (advisory).
//   PASS, heat fails  -> queued (the heat half stays advisory).
BOOST_AUTO_TEST_CASE(ag_d15_queue_identity_verdict_by_state) {
    {   // Order-independent: the process-wide genesis-hash cache is set once.
        // Under the unit-test RandomX key the DIL (RandomX) genesis recompute
        // does not match its pin, so prime it under DilV (a SHA3 genesis that
        // matches its pin) before a CHeadersManager is built under DIL params,
        // as the suites that run earlier in a full run leave it.
        Dilithion::ChainParams* keep = Dilithion::g_chainParams;
        Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
        Dilithion::g_chainParams = &dilv;
        (void)Genesis::GetGenesisHash();
        Dilithion::g_chainParams = keep;
    }
    DfmpParams dp;
    std::unique_ptr<CHeadersManager> savedHm = std::move(g_node_context.headers_manager);
    g_node_context.headers_manager = std::make_unique<CHeadersManager>();
    struct HmRestore {
        std::unique_ptr<CHeadersManager>& saved;
        ~HmRestore() { g_node_context.headers_manager = std::move(saved); }
    } hmRestore{savedHm};

    CChainState cs;
    CBlockchainDB db;   // default: no disk I/O; the pre-checks do not touch it
    auto add = [&](CBlockIndex* pprev, int height, const uint256& hash) {
        CBlockHeader hdr;
        hdr.nVersion = 1;
        hdr.hashPrevBlock = pprev ? pprev->GetBlockHash() : uint256();
        hdr.nTime = 1700000000 + static_cast<uint32_t>(height) * 60;
        hdr.nBits = 0x1d00ffff;
        auto idx = std::make_unique<CBlockIndex>(hdr);
        idx->pprev = pprev;
        idx->nHeight = height;
        idx->phashBlock = hash;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* p = idx.get();
        BOOST_REQUIRE(cs.AddBlockIndex(hash, std::move(idx)));
        p->BuildChainWork();
        return p;
    };
    CBlockIndex* g = add(nullptr, 0, MakeHash(0x61));
    CBlockIndex* tip = add(g, 1, MakeHash(0x62));
    cs.SetTip(tip);
    CBlockValidationQueue queue(cs, db);

    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    const uint32_t nTime = tip->nTime + 60;
    const uint32_t nBits = GetNextWorkRequired(tip, static_cast<int64_t>(nTime));
    auto block = [&](CTransactionRef cb) {
        CBlock b = MakeBlock({ cb }, nBits);
        b.hashPrevBlock = tip->GetBlockHash();
        b.nTime = nTime;
        return b;
    };

    {   // FAIL
        IdentityDbScope idb(/*install=*/true);
        const CBlock b = block(MiklessCoinbase(0x21));
        const uint256 h = TinyPoWHash(0x601);
        BOOST_REQUIRE(CheckDFMPIdentity(b, h, b.nBits, 2, 0, false, false) == DFMPIdentityVerdict::FAIL);
        g_node_context.headers_manager->OnBlockActivated(b, h);
        BOOST_REQUIRE(!g_node_context.headers_manager->IsHashRejected(h));
        BOOST_CHECK_MESSAGE(!queue.QueueBlock(7, b, 2, h, nullptr), "FAIL: not queued");
        BOOST_CHECK_MESSAGE(g_node_context.headers_manager->IsHashRejected(h),
                            "FAIL: the header is invalidated in memory");
    }
    {   // STATE_UNAVAILABLE
        IdentityDbScope none(/*install=*/false);
        const CBlock b = block(MikCoinbase(mik, tip->GetBlockHash(), 2, nTime, 0x22));
        const uint256 h = JustUnderBase(b.nBits, 1);
        BOOST_REQUIRE(CheckDFMPIdentity(b, h, b.nBits, 2, 0, false, false) == DFMPIdentityVerdict::STATE_UNAVAILABLE);
        g_node_context.headers_manager->OnBlockActivated(b, h);
        BOOST_CHECK_MESSAGE(queue.QueueBlock(7, b, 2, h, nullptr), "STATE_UNAVAILABLE: queued (advisory)");
        BOOST_CHECK(!g_node_context.headers_manager->IsHashRejected(h));
    }
    {   // FAIL, but the block is already connected: the premise does not hold,
        // so the verdict is advisory and the header is left alone
        IdentityDbScope idb(/*install=*/true);
        const CBlock b = block(MiklessCoinbase(0x24));
        const uint256 h = TinyPoWHash(0x602);
        BOOST_REQUIRE(CheckDFMPIdentity(b, h, b.nBits, 2, 0, false, false) == DFMPIdentityVerdict::FAIL);
        CBlockIndex* self = add(tip, 2, h);
        BOOST_REQUIRE(self != nullptr);
        // Connected = on the active chain (panel LF-2: the BLOCK_VALID_CHAIN bit
        // alone is not membership), so the tip moves onto it for this case.
        cs.SetTip(self);
        g_node_context.headers_manager->OnBlockActivated(b, h);
        (void)queue.QueueBlock(7, b, 2, h, nullptr);
        BOOST_CHECK_MESSAGE(!g_node_context.headers_manager->IsHashRejected(h),
                            "already connected: the header is not invalidated");
        cs.SetTip(tip);
    }
    {   // PASS (heat fails)
        IdentityDbScope idb(/*install=*/true);
        BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));
        const CBlock b = block(MikCoinbase(mik, tip->GetBlockHash(), 2, nTime, 0x23));
        const uint256 h = JustUnderBase(b.nBits, 2);
        BOOST_REQUIRE(CheckDFMPIdentity(b, h, b.nBits, 2, 0, false, false) == DFMPIdentityVerdict::PASS);
        BOOST_REQUIRE(!CheckProofOfWorkDFMP(b, h, b.nBits, 2, 0));
        g_node_context.headers_manager->OnBlockActivated(b, h);
        BOOST_CHECK_MESSAGE(queue.QueueBlock(7, b, 2, h, nullptr), "PASS with a heat failure: queued (advisory)");
        BOOST_CHECK(!g_node_context.headers_manager->IsHashRejected(h));
    }
}

// Panel R2-1 (LF-1 action window, 2026-10-08). The FAIL verdict is acted on
// (the header invalidated) ATOMICALLY with its premise. The seam
// SetTestIdentityActionPause fires between the locked verdict and the
// invalidation; from there another thread does what a reorg does under cs_main:
//   (a) the block CONNECTS (the tip moves onto it), or
//   (b) its MIK registration is RECONNECTED (the identity DB gains it).
// Either makes the FAIL stale. The fixed code holds cs_headers then cs_main
// across the window, so the mutation cannot land inside it: it lands after the
// invalidation, against a verdict that was true when acted on. At 45d0e133 the
// verdict returned with cs_main released and the CALLER invalidated afterwards;
// MF-R21a re-creates that ordering (cs_main released before the commit, the
// seam in the gap) and this arm fails on it: the mutation completes inside the
// window and the header is invalidated anyway.
BOOST_AUTO_TEST_CASE(ag_r21_identity_invalidation_is_atomic_with_its_premise) {
    {   // Same genesis-cache priming as ag_d15_queue_identity_verdict_by_state.
        Dilithion::ChainParams* keep = Dilithion::g_chainParams;
        Dilithion::ChainParams dilv = Dilithion::ChainParams::DilV();
        Dilithion::g_chainParams = &dilv;
        (void)Genesis::GetGenesisHash();
        Dilithion::g_chainParams = keep;
    }
    DfmpParams dp;
    std::unique_ptr<CHeadersManager> savedHm = std::move(g_node_context.headers_manager);
    g_node_context.headers_manager = std::make_unique<CHeadersManager>();
    struct HmRestore {
        std::unique_ptr<CHeadersManager>& saved;
        ~HmRestore() {
            SetTestIdentityActionPause(nullptr);
            g_node_context.headers_manager = std::move(saved);
        }
    } hmRestore{savedHm};

    CChainState cs;
    auto add = [&](CBlockIndex* pprev, int height, const uint256& hash) {
        CBlockHeader hdr;
        hdr.nVersion = 1;
        hdr.hashPrevBlock = pprev ? pprev->GetBlockHash() : uint256();
        hdr.nTime = 1700000000 + static_cast<uint32_t>(height) * 60;
        hdr.nBits = 0x1d00ffff;
        auto idx = std::make_unique<CBlockIndex>(hdr);
        idx->pprev = pprev;
        idx->nHeight = height;
        idx->phashBlock = hash;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* p = idx.get();
        BOOST_REQUIRE(cs.AddBlockIndex(hash, std::move(idx)));
        p->BuildChainWork();
        return p;
    };
    CBlockIndex* g = add(nullptr, 0, MakeHash(0x71));
    CBlockIndex* tip = add(g, 1, MakeHash(0x72));
    cs.SetTip(tip);

    DFMP::CMiningIdentityKey mik;
    BOOST_REQUIRE(mik.Generate());
    const uint32_t nTime = tip->nTime + 60;
    const uint32_t nBits = GetNextWorkRequired(tip, static_cast<int64_t>(nTime));
    auto block = [&](CTransactionRef cb) {
        CBlock b = MakeBlock({ cb }, nBits);
        b.hashPrevBlock = tip->GetBlockHash();
        b.nTime = nTime;
        return b;
    };

    // Runs `mutate` on another thread from inside the action window, under the
    // chainstate's main lock (what ConnectTip / DisconnectTip and their
    // callbacks hold), waiting up to 1.5 s for it to finish there.
    auto runWindowCase = [&](const CBlock& b, const uint256& h, const std::function<void()>& mutate,
                             const char* label) {
        std::atomic<bool> done{false};
        std::thread th;
        bool completedInWindow = false;
        int fired = 0;
        SetTestIdentityActionPause([&] {
            ++fired;
            th = std::thread([&] {
                CChainState::MainLockGuard reorgLock(cs);
                mutate();
                done.store(true);
            });
            const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
            while (!done.load() && std::chrono::steady_clock::now() < until) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            completedInWindow = done.load();
        });
        g_node_context.headers_manager->OnBlockActivated(b, h);
        BOOST_REQUIRE(!g_node_context.headers_manager->IsHashRejected(h));
        const bool acted = DFMPIdentityFailIsActionable(cs, g_node_context.headers_manager.get(), b, h, 2, 0,
                                                        false, false);
        SetTestIdentityActionPause(nullptr);
        if (th.joinable()) th.join();
        const bool rejected = g_node_context.headers_manager->IsHashRejected(h);
        BOOST_REQUIRE_MESSAGE(fired == 1, label << ": the action seam must fire exactly once (fired=" << fired << ")");
        BOOST_CHECK_MESSAGE(done.load(), label << ": the reorg's mutation completed");
        BOOST_CHECK_MESSAGE(!(completedInWindow && rejected),
            label << ": the premise changed inside the action window and the header was invalidated anyway"
                     " (a stale verdict acted on)");
        BOOST_CHECK_MESSAGE(!completedInWindow,
            label << ": nothing that mutates under cs_main may land between the verdict and the invalidation");
        BOOST_CHECK_MESSAGE(acted && rejected,
            label << ": the verdict was FAIL with the premise holding when acted on, so the header is invalidated"
                  " (acted=" << acted << " rejected=" << rejected << ")");
    };

    {   // (a) the block CONNECTS inside the window
        IdentityDbScope idb(/*install=*/true);
        const CBlock b = block(MiklessCoinbase(0x31));
        const uint256 h = TinyPoWHash(0x701);
        BOOST_REQUIRE(CheckDFMPIdentity(b, h, b.nBits, 2, 0, false, false) == DFMPIdentityVerdict::FAIL);
        CBlockIndex* self = add(tip, 2, h);   // its header is indexed; it is not on the active chain
        runWindowCase(b, h, [&] { cs.SetTip(self); }, "(a) block connects");
        cs.SetTip(tip);
    }
    {   // (b) the MIK registration is RECONNECTED inside the window
        IdentityDbScope idb(/*install=*/true);
        const CBlock b = block(MikCoinbase(mik, tip->GetBlockHash(), 2, nTime, 0x32));
        const uint256 h = JustUnderBase(b.nBits, 3);
        BOOST_REQUIRE_MESSAGE(CheckDFMPIdentity(b, h, b.nBits, 2, 0, false, false) == DFMPIdentityVerdict::FAIL,
            "precondition: with the registration absent, the verdict is FAIL");
        runWindowCase(b, h, [&] { (void)idb.db.SetMIKPubKey(mik.identity, mik.pubkey); },
                      "(b) registration reconnects");
        BOOST_CHECK_MESSAGE(CheckDFMPIdentity(b, h, b.nBits, 2, 0, false, false) == DFMPIdentityVerdict::PASS,
            "control: the reconnected registration does make the verdict PASS, so a stale FAIL is a real error");
    }
}

// ============================================================================
// L5 R3 reorg-identity (approved, D-DIL-2026-10-09-1): the IDENTITY half of the DFMP
// verdict on the REORG connect path (ConnectTip skipValidation=true), gated at
// the block's height by v460ActivationHeight. T1..T6.
// ============================================================================
namespace {
// GateParams with DFMP live from height 1 and no assume-valid floor.
struct ReorgIdParams : GateParams {
    ReorgIdParams() { owned->dfmpActivationHeight = 1; owned->dfmpAssumeValidHeight = 0; }
};
// A gate-shaped coinbase (miner + Dev Fund + Dev Reward) whose scriptSig carries a
// REFERENCE MIK signed for (prev, height, nTime).
CTransactionRef GateMikCoinbase(const DFMP::CMiningIdentityKey& mik, const uint256& prev, int h, uint32_t nTime) {
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(mik.Sign(prev, h, nTime, sig));
    std::vector<uint8_t> mikData;
    BOOST_REQUIRE(DFMP::BuildMIKScriptSigReference(mik.identity, sig, mikData));
    CTransaction tx = *Coinbase(Subsidy(h), h);
    tx.vin[0].scriptSig = {0x04, (uint8_t)(h & 0xFF), (uint8_t)((h >> 8) & 0xFF), 0, 0};
    tx.vin[0].scriptSig.insert(tx.vin[0].scriptSig.end(), mikData.begin(), mikData.end());
    return MakeTransactionRef(tx);
}
CBlock BadIdentityBlock(int H) { return MakeBlock({ Coinbase(Subsidy(H), H) }); }   // no MIK: identity FAIL
CBlock HonestIdentityBlock(const DFMP::CMiningIdentityKey& mik, int H) {
    CBlock b = MakeBlock({ Coinbase(Subsidy(H), H) });             // for prev/nTime
    return MakeBlock({ GateMikCoinbase(mik, b.hashPrevBlock, H, b.nTime) });
}
}  // namespace

BOOST_AUTO_TEST_CASE(ag_reorg_identity_t1_t2_t3_gate_at_the_block_height) {
    ReorgIdParams gp;
    IdentityDbScope idb(/*install=*/true);
    for (bool skip : {true, false}) {
        for (int H : {N - 1, N}) {
            NodeContextGuard nc(false);
            Harness h(1, 1);
            const CBlock B = BadIdentityBlock(H);
            CBlockIndex idx;
            const bool ok = h.Connect(B, skip, idx, H, g_tag++);
            const bool failed = (idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
            // T3 (normal path): the identity verdict is ungated, refused at N-1 AND N.
            // T1 (reorg, below): byte-identical to v4.5.x, ACCEPTED.  T2 (reorg, at): REFUSED.
            const bool expectAccept = skip && H < N;
            BOOST_CHECK_MESSAGE(ok == expectAccept, "bad identity, skipValidation=" << skip << " H=" << H
                                << ": " << (expectAccept ? "must be ACCEPTED (below activation, v4.5.x parity)"
                                                         : "must be REFUSED"));
            BOOST_CHECK_MESSAGE(failed == !expectAccept, "BLOCK_FAILED_VALID iff refused (skip=" << skip << " H=" << H << ")");
            BOOST_CHECK_MESSAGE(expectAccept ? AllOutputsPresent(h, B) : NoOutputPresent(h, B),
                                "outputs present iff accepted (skip=" << skip << " H=" << H << ")");
        }
    }
}

BOOST_AUTO_TEST_CASE(ag_reorg_identity_t4_state_unavailable_is_refused_not_branded) {
    ReorgIdParams gp;
    DFMP::CMiningIdentityKey mik; BOOST_REQUIRE(mik.Generate());
    IdentityDbScope none(/*install=*/false);
    NodeContextGuard nc(false);
    Harness h(1, 1);
    const CBlock B = HonestIdentityBlock(mik, N);
    CBlockIndex idx;
    BOOST_CHECK_MESSAGE(!h.Connect(B, /*skip=*/true, idx, N, g_tag++), "no identity DB: refused on the reorg path");
    BOOST_CHECK_MESSAGE((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0,
                        "a node-state fault is NOT a verdict: not branded, retryable");
    BOOST_CHECK(NoOutputPresent(h, B));
}

BOOST_AUTO_TEST_CASE(ag_reorg_identity_t5_honest_block_is_accepted) {
    ReorgIdParams gp;
    IdentityDbScope idb(/*install=*/true);
    DFMP::CMiningIdentityKey mik; BOOST_REQUIRE(mik.Generate());
    BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));
    for (int H : {N - 1, N}) {
        NodeContextGuard nc(false);
        Harness h(1, 1);
        const CBlock B = HonestIdentityBlock(mik, H);
        CBlockIndex idx;
        BOOST_CHECK_MESSAGE(h.Connect(B, /*skip=*/true, idx, H, g_tag++),
                            "false-positive guard: a registered reference MIK is ACCEPTED on the reorg path at H=" << H);
        BOOST_CHECK((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0);
        BOOST_CHECK(AllOutputsPresent(h, B));
    }
}

// T6: the verdict follows the identity DB's undo. R (a reference to X, first seen at
// N) connects on the reorg path; DisconnectTip undoes X's registration (first-seen ==
// R's height); reconnecting R on the reorg path is then REFUSED; with the registration
// re-applied (what the connect callback does) it is ACCEPTED again.
BOOST_AUTO_TEST_CASE(ag_reorg_identity_t6_undo_parity) {
    ReorgIdParams gp;
    IdentityDbScope idb(/*install=*/true);
    NodeContextGuard nc(false);
    Harness h(1, 1);
    TempBlockDb tdb;
    h.cs.SetDatabase(&tdb.db);
    DFMP::CMiningIdentityKey mik; BOOST_REQUIRE(mik.Generate());
    BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));
    BOOST_REQUIRE(idb.db.SetFirstSeen(mik.identity, N));

    const CBlock R = HonestIdentityBlock(mik, N);
    CBlockIndex idx;
    BOOST_REQUIRE_MESSAGE(h.Connect(R, /*skip=*/true, idx, N, g_tag++), "R connects on the reorg path");
    BOOST_REQUIRE(tdb.db.WriteBlock(idx.GetBlockHash(), R));
    h.cs.SetTipForTest(&idx);

    BOOST_REQUIRE_MESSAGE(h.cs.DisconnectTip(&idx), "R disconnects");
    h.cs.SetTipForTest(nullptr);
    BOOST_CHECK_MESSAGE(!idb.db.HasMIKPubKey(mik.identity), "DisconnectTip undid the registration (first-seen == R's height)");

    idx.nStatus = 0;
    BOOST_CHECK_MESSAGE(!h.cs.ConnectTip(&idx, R, /*skipValidation=*/true),
                        "reconnect with the registration undone: REFUSED on the reorg path");
    BOOST_CHECK((idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0);

    BOOST_REQUIRE(idb.db.SetMIKPubKey(mik.identity, mik.pubkey));
    BOOST_REQUIRE(idb.db.SetFirstSeen(mik.identity, N));
    idx.nStatus = 0;
    BOOST_CHECK_MESSAGE(h.cs.ConnectTip(&idx, R, /*skipValidation=*/true),
                        "with the registration re-applied: ACCEPTED again (path-independent)");
    h.cs.SetTipForTest(nullptr);
}

// T7: the same assume-valid evidence as the normal path. Below the AVH floor, with IBD
// evidence, a bad-identity block is skipped (as on the normal path); with no evidence it
// is judged in full. (Pins that the reorg-path call forwards the REAL flags.)
BOOST_AUTO_TEST_CASE(ag_reorg_identity_t7_assume_valid_evidence_is_forwarded) {
    ReorgIdParams gp;
    gp.owned->dfmpAssumeValidHeight = N + 10;
    IdentityDbScope idb(/*install=*/true);
    for (bool ibd : {true, false}) {
        NodeContextGuard nc(ibd);
        Harness h(1, 1);
        const CBlock B = BadIdentityBlock(N);
        CBlockIndex idx;
        const bool ok = h.Connect(B, /*skip=*/true, idx, N, g_tag++);
        BOOST_CHECK_MESSAGE(ok == ibd, "bad identity at N <= AVH on the reorg path: IBD evidence skips it ("
                            << ibd << "), no evidence judges it in full");
    }
}

// ============================================================================
// L5 R4-2 (Core v28.0 m_recent_rejects): a MISSING_INPUTS refusal is about THIS
// node's view, so it is never remembered. Through the real handler: a child whose
// parent has not arrived is refused unscored and NOT in recently_rejected
// (AlreadyHave false, so the inv for it is still requested); the parent then
// arrives and the child is admitted. Control: a consensus-invalid tx IS remembered
// (AlreadyHave true), so the assertion is not vacuous. Tip change: every verdict
// is cleared (Core UpdatedBlockTip m_recent_rejects.reset()), policy-only and
// consensus ones included. Mutants: (M1) MarkRejected before the class branch
// again, (M2) ClearRecentlyRejected a no-op.
// ============================================================================
BOOST_AUTO_TEST_CASE(r42_missing_inputs_is_not_remembered_and_a_tip_change_clears_the_rest) {
    GateParams gp;
    NodeContextGuard nc(false);
    Harness h(1, 8);
    CTxMemPool mempool;
    CTransactionValidator validator;
    CTxRelayManager relay;
    struct GlobalsGuard {
        CTxMemPool* pool; CTransactionValidator* val; CUTXOSet* utxo; CTxRelayManager* relay;
        ~GlobalsGuard() {
            g_tx_relay_manager.store(relay);
            g_utxo_set.store(utxo);
            g_tx_validator.store(val);
            g_mempool.store(pool);
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
        }
    } globalsGuard{ g_mempool.exchange(&mempool), g_tx_validator.exchange(&validator),
                    g_utxo_set.exchange(&h.utxo), g_tx_relay_manager.exchange(&relay) };
    g_chainstate.Cleanup();
    {
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= N; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = static_cast<uint8_t>(ht & 0xFF);
            hh.data[1] = static_cast<uint8_t>((ht >> 8) & 0xFF);
            hh.data[2] = 0x42;
            auto idx = std::make_unique<CBlockIndex>();
            idx->pprev = parent;
            idx->nHeight = ht;
            idx->phashBlock = hh;
            idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(g_chainstate.AddBlockIndex(hh, std::move(idx)));
            parent = g_chainstate.GetBlockIndex(hh);
            BOOST_REQUIRE(parent != nullptr);
        }
        g_chainstate.SetTip(parent);
    }
    BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), N);
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    NetProtocol::CAddress addr;
    addr.SetIPv4(0x0A010900);
    addr.port = 19444;
    auto peer = pm.AddPeer(addr);
    BOOST_REQUIRE(peer != nullptr);
    const Key stranger = MakeKey();
    const uint64_t kOut = 100 * COIN - 1000000;

    // The decision function itself, per class.
    BOOST_CHECK(!CTxRelayManager::ShouldMarkRejected(TxRejectClass::MISSING_INPUTS));
    BOOST_CHECK(CTxRelayManager::ShouldMarkRejected(TxRejectClass::CONSENSUS));
    BOOST_CHECK(CTxRelayManager::ShouldMarkRejected(TxRejectClass::POLICY_ONLY));
    BOOST_CHECK(CTxRelayManager::ShouldMarkRejected(TxRejectClass::PREMATURE_SPEND));

    // The child arrives BEFORE its parent.
    const COutPoint parentOut(MakeHash(0x6A), 0);
    CTransactionRef child = Spend(parentOut, kOut, h.owner);
    BOOST_CHECK(proc.ProcessMessage(peer->id, CNetMessage("tx", child->Serialize())));
    BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(peer->id), 0);
    BOOST_CHECK(!mempool.Exists(child->GetHash()));
    BOOST_CHECK_MESSAGE(!relay.AlreadyHave(child->GetHash(), mempool),
                        "a MISSING_INPUTS refusal must not be remembered: the parent may arrive a moment later");

    // The parent arrives; the child is admitted.
    BOOST_REQUIRE(h.utxo.AddUTXO(parentOut, CTxOut(100 * COIN, h.owner.spk), 1, false));
    BOOST_CHECK(proc.ProcessMessage(peer->id, CNetMessage("tx", child->Serialize())));
    BOOST_CHECK_MESSAGE(mempool.Exists(child->GetHash()), "the child is admitted once its parent is known");

    // Control: a consensus-invalid tx (wrong signer) IS remembered.
    CTransactionRef bad = Spend(h.coins[0], kOut, stranger);
    proc.ProcessMessage(peer->id, CNetMessage("tx", bad->Serialize()));
    BOOST_CHECK_MESSAGE(relay.AlreadyHave(bad->GetHash(), mempool), "control: a consensus refusal is remembered");
    // ...and so is a policy-only one (negative version).
    CTransactionRef pol = Spend(h.coins[1], kOut, h.owner, -1);
    proc.ProcessMessage(peer->id, CNetMessage("tx", pol->Serialize()));
    BOOST_CHECK_MESSAGE(relay.AlreadyHave(pol->GetHash(), mempool), "control: a policy-only refusal is remembered");

    // A tip change clears every remembered verdict.
    relay.ClearRecentlyRejected();
    BOOST_CHECK_MESSAGE(!relay.AlreadyHave(bad->GetHash(), mempool), "tip change clears the consensus verdict");
    BOOST_CHECK_MESSAGE(!relay.AlreadyHave(pol->GetHash(), mempool), "tip change clears the policy-only verdict");
}

// ============================================================================
// L5 R4-1 reorg-identity (approved, D-DIL-2026-10-09-1): the identity verdict through
// the PRODUCTION reorg loop (ActivateBestChain's legacy path, chain.cpp reorg
// connect loop), not just ConnectTip. A heavier competing branch B1 -> B2 is
// offered while the active tip is T1 (a REGISTRATION block spending a coin).
//   VERDICT arm: B1 carries a bad identity (no MIK). The loop disconnects T1,
//     ConnectTip(B1, skipValidation=true) now returns false and stamps
//     BLOCK_FAILED_VALID on B1 only; the loop rolls back: T1 reconnected, tip
//     and UTXO as before, B2 branded FAILED_CHILD (a verdict on its parent),
//     T1 untouched. ActivateBestChain returns false, no reorg.
//   RETRYABLE arm (REFUSE_RETRYABLE): B1' is an honest REFERENCE block but the
//     identity DB is absent (a fact about this node). The reorg aborts the same
//     way, but NOTHING is branded (B1', B2' keep clean status), the tip is T1.
//     With the DB present the retry succeeds: tip B2'.
// Mutant: the loop swallows ConnectTip's false (reorg proceeds past B1).
// ============================================================================
namespace {
CTransactionRef GateMikRegistrationCoinbase(const DFMP::CMiningIdentityKey& mik, const uint256& prev, int h, uint32_t nTime) {
    std::vector<uint8_t> sig;
    BOOST_REQUIRE(mik.Sign(prev, h, nTime, sig));
    std::vector<uint8_t> data;
    BOOST_REQUIRE(DFMP::BuildMIKScriptSigRegistration(mik.pubkey, sig, data));
    CTransaction tx = *Coinbase(Subsidy(h), h);
    tx.vin[0].scriptSig = {0x04, (uint8_t)(h & 0xFF), (uint8_t)((h >> 8) & 0xFF), 0, 0};
    tx.vin[0].scriptSig.insert(tx.vin[0].scriptSig.end(), data.begin(), data.end());
    return MakeTransactionRef(tx);
}
}  // namespace

BOOST_AUTO_TEST_CASE(ag_r41_reorg_identity_through_the_production_reorg_loop) {
    ReorgIdParams gp;
    NodeContextGuard nc(false);
    DFMP::CMiningIdentityKey mikT, mikR;
    BOOST_REQUIRE(mikT.Generate());
    BOOST_REQUIRE(mikR.Generate());
    Harness h(1, 2);
    TempBlockDb tdb;
    h.cs.SetDatabase(&tdb.db);

    const CBlock probe = MakeBlock({ Coinbase(Subsidy(N), N) });   // prev / nTime are constants of MakeBlock
    auto RegBlock = [&](const DFMP::CMiningIdentityKey& k, int H, std::vector<CTransactionRef> extra) {
        std::vector<CTransactionRef> txs{ GateMikRegistrationCoinbase(k, probe.hashPrevBlock, H, probe.nTime) };
        txs.insert(txs.end(), extra.begin(), extra.end());
        return MakeBlock(txs);
    };
    auto RefBlock = [&](const DFMP::CMiningIdentityKey& k, int H) {
        return MakeBlock({ GateMikCoinbase(k, probe.hashPrevBlock, H, probe.nTime) });
    };
    auto Work = [](uint8_t w) { uint256 u; std::memset(u.data, 0, 32); u.data[0] = w; return u; };
    auto AddIdx = [&](CBlockIndex* pprev, int height, const CBlock& b, uint32_t tag, uint8_t work) {
        auto idx = std::make_unique<CBlockIndex>();
        idx->pprev = pprev; idx->nHeight = height; idx->nVersion = b.nVersion;
        idx->nTime = b.nTime; idx->nBits = b.nBits;
        idx->phashBlock = TinyPoWHash(tag);
        idx->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS | CBlockIndex::BLOCK_HAVE_DATA;
        idx->nChainWork = Work(work);
        const uint256 hh = idx->phashBlock;
        BOOST_REQUIRE(h.cs.AddBlockIndex(hh, std::move(idx)));
        CBlockIndex* p = h.cs.GetBlockIndex(hh);
        BOOST_REQUIRE(p != nullptr);
        BOOST_REQUIRE(tdb.db.WriteBlock(hh, b));
        return p;
    };

    // The fork root F (N-1) and the ACTIVE tip T1 (N): a registration block spending coins[0].
    // AddBlockIndex requires a contiguous chain from height 0: filler blocks 0..N-1.
    CBlockIndex* F = nullptr;
    for (int ht = 0; ht <= N - 1; ++ht) {
        const CBlock Fb = MakeBlock({ Coinbase(Subsidy(ht), ht) });
        F = AddIdx(F, ht, Fb, g_tag++, 1);
    }
    const CBlock T1b = RegBlock(mikT, N, { Spend(h.coins[0], 90 * COIN, h.owner) });
    CBlockIndex* T1 = AddIdx(F, N, T1b, g_tag++, 5);
    h.pprev = F;
    T1->nStatus = 0;
    BOOST_REQUIRE_MESSAGE(h.cs.ConnectTip(T1, T1b, /*skipValidation=*/true), "T1 (a registration block) connects");
    T1->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS | CBlockIndex::BLOCK_HAVE_DATA;
    h.cs.SetTipForTest(T1);
    BOOST_REQUIRE(AllOutputsPresent(h, T1b));
    BOOST_REQUIRE(!h.utxo.HaveUTXO(h.coins[0]));

    IdentityDbScope idb(/*install=*/true);
    auto StateIsT1 = [&](const char* arm) {
        BOOST_CHECK_MESSAGE(h.cs.GetTip() == T1, arm << ": the original tip is restored");
        BOOST_CHECK_MESSAGE(AllOutputsPresent(h, T1b), arm << ": T1's outputs are back");
        BOOST_CHECK_MESSAGE(!h.utxo.HaveUTXO(h.coins[0]), arm << ": the coin T1 spent is spent again (UTXO restored)");
        BOOST_CHECK_MESSAGE((T1->nStatus & CBlockIndex::BLOCK_FAILED_MASK) == 0, arm << ": the original branch is not branded");
    };

    // ---- VERDICT arm: B1 has a bad identity (no MIK).
    {
        const CBlock B1b = BadIdentityBlock(N);
        const CBlock B2b = RegBlock(mikR, N + 1, {});
        CBlockIndex* B1 = AddIdx(F, N, B1b, g_tag++, 6);
        CBlockIndex* B2 = AddIdx(B1, N + 1, B2b, g_tag++, 7);
        bool reorg = true;
        const bool ok = h.cs.ActivateBestChain(B2, B2b, reorg);
        BOOST_CHECK_MESSAGE(!ok, "verdict arm: the reorg onto a bad-identity branch is refused");
        BOOST_CHECK_MESSAGE(!reorg, "verdict arm: no reorg occurred");
        StateIsT1("verdict arm");
        BOOST_CHECK_MESSAGE(NoOutputPresent(h, B1b), "verdict arm: nothing of B1 stays connected");
        BOOST_CHECK_MESSAGE((B1->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0, "verdict arm: B1 is branded FAILED_VALID (its own verdict)");
        BOOST_CHECK_MESSAGE((B2->nStatus & CBlockIndex::BLOCK_FAILED_CHILD) != 0, "verdict arm: B2 inherits FAILED_CHILD");
        BOOST_CHECK_MESSAGE((B2->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0, "verdict arm: B2 itself was never judged");
    }

    // ---- RETRYABLE arm: an honest reference block, identity DB ABSENT.
    {
        const CBlock B1b = RefBlock(mikR, N);
        const CBlock B2b = RefBlock(mikR, N + 1);
        CBlockIndex* B1 = AddIdx(F, N, B1b, g_tag++, 6);
        CBlockIndex* B2 = AddIdx(B1, N + 1, B2b, g_tag++, 7);
        {
            IdentityDbScope none(/*install=*/false);
            bool reorg = true;
            const bool ok = h.cs.ActivateBestChain(B2, B2b, reorg);
            BOOST_CHECK_MESSAGE(!ok, "retryable arm: refused while the identity DB is absent");
            BOOST_CHECK_MESSAGE(!reorg, "retryable arm: no reorg occurred");
            StateIsT1("retryable arm");
            BOOST_CHECK_MESSAGE((B1->nStatus & CBlockIndex::BLOCK_FAILED_MASK) == 0,
                                "retryable arm: a node-state fault brands NOTHING on B1");
            BOOST_CHECK_MESSAGE((B2->nStatus & CBlockIndex::BLOCK_FAILED_MASK) == 0,
                                "retryable arm: ... nor on B2 (REFUSE_RETRYABLE)");
        }
        // The fact arrives: the same activation now succeeds.
        BOOST_REQUIRE(idb.db.SetMIKPubKey(mikR.identity, mikR.pubkey));
        bool reorg = false;
        const bool ok = h.cs.ActivateBestChain(B2, B2b, reorg);
        BOOST_CHECK_MESSAGE(ok && reorg, "retryable arm: with the identity DB present the retry reorgs");
        BOOST_CHECK_MESSAGE(h.cs.GetTip() == B2, "retryable arm: the tip is B2 after the retry");
        BOOST_CHECK_MESSAGE(h.utxo.HaveUTXO(h.coins[0]), "retryable arm: T1 was disconnected (its spent coin is back)");
    }
    h.cs.SetTipForTest(nullptr);
}


// ============================================================================
// Tier G11 rows: the reserved transaction-id range at connect (rows L4 is in
// connect_checks_tests.cpp; P, E and O7 are in reserved_range_policy_tests.cpp).
//
// Every assertion message begins with its row id; "ROW <id> done" is logged
// when a row's checks have run. The rows run on parameter copies whose
// v460ActivationHeight is N, the GateParams way.
// ============================================================================
namespace g11 {

using namespace g11_fixtures;

#define G11_ROW(id, cond, msg) BOOST_CHECK_MESSAGE((cond), id << ": " << msg)
#define G11_DONE(id) BOOST_TEST_MESSAGE("ROW " id " done")

const char* const kNotFound = "input not found";
const char* const kReservedId = "id is in the reserved range";

bool Has(const std::string& hay, const std::string& needle) { return hay.find(needle) != std::string::npos; }
size_t CountOf(const std::string& hay, const std::string& needle) {
    size_t n = 0, at = 0;
    while ((at = hay.find(needle, at)) != std::string::npos) { ++n; at += needle.size(); }
    return n;
}

// stdout and stderr into one buffer.
struct Capture {
    std::ostringstream buf;
    std::streambuf* so;
    std::streambuf* se;
    Capture() : so(std::cout.rdbuf(buf.rdbuf())), se(std::cerr.rdbuf(buf.rdbuf())) {}
    ~Capture() { std::cout.rdbuf(so); std::cerr.rdbuf(se); }
    std::string Str() const { return buf.str(); }
};

// A parameter copy of `base` with the activation height at `act`.
struct ParamsCopy {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    ParamsCopy(Dilithion::ChainParams base, int act) {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(std::move(base));
        owned->dfmpActivationHeight = 999999999;
        owned->v460ActivationHeight = act;
        owned->nBitsConnectInvariantHeight = 0;
        owned->checkpoints.clear();
        Dilithion::g_chainParams = owned;
    }
    ~ParamsCopy() { Dilithion::g_chainParams = saved; delete owned; }
};

// No parameters loaded (the UNKNOWN state).
struct NoParams {
    Dilithion::ChainParams* saved;
    NoParams() : saved(Dilithion::g_chainParams) { Dilithion::g_chainParams = nullptr; }
    ~NoParams() { Dilithion::g_chainParams = saved; }
};

struct J {
    bool ok{false};
    bool unavail{false};
    int idx{-9};
    std::string err;
};
J Run(const CBlock& b, CUTXOSet& u, int h, bool fv) {
    J j;
    j.ok = ConnectBlockChecks(b, u, h, fv, j.err, &j.unavail, &j.idx);
    return j;
}
bool OracleAccepts(const CBlock& b, CUTXOSet& u, int h, bool fv) {
    std::string e;
    return v452_oracle::ConnectBlockChecks(b, u, h, fv, e);
}

// ---- raw LevelDB access; the coin set at `path` must be closed --------------
bool RawPut(const std::string& path, const std::string& key, const std::string& val) {
    leveldb::DB* raw = nullptr;
    leveldb::Options opts; opts.create_if_missing = false;
    if (!leveldb::DB::Open(opts, path, &raw).ok()) return false;
    std::unique_ptr<leveldb::DB> own(raw);
    return own->Put(leveldb::WriteOptions(), key, val).ok();
}
std::string RecordKeyOf(const uint256& h) {
    std::string k = "undo_";
    k.append(reinterpret_cast<const char*>(h.data), 32);
    return k;
}
// An in-range outpoint derived from the 32 bytes of `h`.
COutPoint InRangeOutpointOf(const uint256& h) {
    uint256 txid;
    std::memcpy(txid.data, "ndo_", 4);
    std::memcpy(txid.data + 4, h.data, 28);
    uint32_t n = 0;
    std::memcpy(&n, h.data + 28, 4);
    return COutPoint(txid, n);
}
uint256 HashOf(uint8_t seed) {
    uint256 h;
    for (int i = 0; i < 32; i++) h.data[i] = (uint8_t)(seed + 7 * i + 1);
    return h;
}
COutPoint InRangeOutpoint(uint8_t fill, uint32_t n = 0) {
    uint256 t; std::memset(t.data, fill, 32);
    std::memcpy(t.data, "ndo_", 4);
    return COutPoint(t, n);
}
COutPoint NearMissOutpoint(uint8_t fill, uint32_t n = 0) {
    uint256 t; std::memset(t.data, fill, 32);
    std::memcpy(t.data, "ndoX", 4);
    return COutPoint(t, n);
}

// The coin set the rows read from.
//   CoinAtChainKey  a coin at an in-range outpoint derived from applied block A's hash (added after
//        ApplyBlock(A)); it holds an ordinary coin value.
//   F2   a real coin whose id is in the range.
//   F3   a near miss: a coin at ("ndoX" ...).
//   F4   an in-range outpoint derived from a block hash that is in no store; nothing is stored there.
//   F4b  as F4, another block.
//   F5   an in-range outpoint derived from applied block A5's hash; its value does not parse.
//   Fsh  an in-range outpoint whose stored value is short and does not parse (count 5000).
//   Fno  an in-range outpoint that names no block and holds nothing.
//   C    FT's coin (an OP_TRUE output); Ord an ordinary coin.
struct Fx {
    CUTXOSet utxo;
    std::string path;
    Key owner;
    uint256 hA, hA5, hS, hS2, hSh;
    COutPoint CoinAtChainKey, F2, F3, F4, F4b, F5, Fsh, Fno, Ord;

    Fx() {
        owner = MakeKey();
        path = OpenTempUTXO(utxo);
        Ord = COutPoint(MakeHash(0xB9), 0);
        const COutPoint sA(MakeHash(0xB1), 0), sA5(MakeHash(0xB2), 0);
        BOOST_REQUIRE(utxo.AddUTXO(sA, CTxOut(100 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(sA5, CTxOut(100 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(Ord, CTxOut(100 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(CoinC(), CTxOut(100 * COIN, OpTrue()), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        hA = HashOf(0xA1); hA5 = HashOf(0xA5); hS = HashOf(0x51); hS2 = HashOf(0x52); hSh = HashOf(0x5A);
        const CBlock bA  = MakeBlock({ Coinbase(Subsidy(2), 2), Spend(sA, 90 * COIN, owner) });
        const CBlock bA5 = MakeBlock({ Coinbase(Subsidy(3), 3), Spend(sA5, 90 * COIN, owner) });
        BOOST_REQUIRE(utxo.ApplyBlock(bA, 2, hA));
        BOOST_REQUIRE(utxo.ApplyBlock(bA5, 3, hA5));
        CoinAtChainKey = InRangeOutpointOf(hA);
        F2 = InRangeOutpoint(0x91);
        F3 = NearMissOutpoint(0x92);
        F4 = InRangeOutpointOf(hS);
        F4b = InRangeOutpointOf(hS2);
        F5 = InRangeOutpointOf(hA5);
        Fsh = InRangeOutpointOf(hSh);
        Fno = InRangeOutpoint(0x93);
        BOOST_REQUIRE(utxo.AddUTXO(CoinAtChainKey, CTxOut(10 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(F2, CTxOut(10 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(F3, CTxOut(10 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        utxo.Close();
        std::vector<uint8_t> v(40, 0x11);
        auto put32 = [&](size_t off, uint32_t x) { for (int i = 0; i < 4; ++i) v[off + i] = (uint8_t)(x >> (8 * i)); };
        put32(0, 5000u); put32(13, 24u);
        BOOST_REQUIRE(RawPut(path, RecordKeyOf(hSh), std::string(reinterpret_cast<const char*>(v.data()), v.size())));
        BOOST_REQUIRE(utxo.Open(path, false));
        CUTXOEntry e;
        BOOST_REQUIRE_MESSAGE(utxo.LookupUTXO(CoinAtChainKey, e) == CUTXOSet::LookupResult::FOUND, "set-up: CoinAtChainKey holds an ordinary coin");
        BOOST_REQUIRE_MESSAGE(utxo.LookupUTXO(F2, e) == CUTXOSet::LookupResult::FOUND, "set-up: F2 holds an ordinary coin");
    }
    ~Fx() { utxo.Close(); try { std::filesystem::remove_all(path); } catch (...) {} }

    CBlock SpendBlock(const COutPoint& p, int h) const {
        return MakeBlock({ Coinbase(Subsidy(h), h), Spend(p, 9 * COIN, owner) });
    }
};

CBlock FtBlock(int h) {
    return MakeBlock({ BuildHonestCoinbase(h), MakeTransactionRef(BuildT1(1, kFtCounter)) });
}
CBlock FqBlock(int h) {
    CTransactionRef t1 = MakeTransactionRef(BuildT1(1, kFtCounter));
    return MakeBlock({ BuildHonestCoinbase(h), t1, BuildT2(t1->GetHash()) });
}
CBlock FcBlock() { return MakeBlock({ BuildFC(kFcCounter) }); }

void RequireFixtures() {
    BOOST_REQUIRE(StoredPrefixIsReserved(MakeTransactionRef(BuildT1(1, kFtCounter))->GetHash()));
    BOOST_REQUIRE(StoredPrefixIsReserved(MakeTransactionRef(BuildT1(0, kFtV0Counter))->GetHash()));
    BOOST_REQUIRE(StoredPrefixIsReserved(BuildFC(kFcCounter)->GetHash()));
}

// A harness-seeded set for the ConnectTip rows: the owner's coin plus C, a
// coin at two in-range outpoints (F2-shaped and CoinAtChainKey-shaped).
const COutPoint& InRangeCoin() { static const COutPoint o = InRangeOutpoint(0x94); return o; }
COutPoint KeyRangeCoin() { return InRangeOutpointOf(HashOf(0xA9)); }
void SeedInRange(Harness& h, int) {
    BOOST_REQUIRE(h.utxo.AddUTXO(CoinC(), CTxOut(100 * COIN, OpTrue()), 1, false));
    BOOST_REQUIRE(h.utxo.AddUTXO(InRangeCoin(), CTxOut(100 * COIN, h.owner.spk), 1, false));
    BOOST_REQUIRE(h.utxo.AddUTXO(KeyRangeCoin(), CTxOut(100 * COIN, h.owner.spk), 1, false));
    BOOST_REQUIRE(h.utxo.Flush());
}
CBlock SpendInRangeBlock(Harness& h, int H) {
    return MakeBlock({ Coinbase(Subsidy(H), H), Spend(InRangeCoin(), 90 * COIN, h.owner) });
}
CBlock SpendKeyRangeBlock(Harness& h, int H) {
    return MakeBlock({ Coinbase(Subsidy(H), H), Spend(KeyRangeCoin(), 90 * COIN, h.owner) });
}
CBlock FtChainBlock(Harness&, int H) { return FtBlock(H); }
CBlock FqChainBlock(Harness&, int H) { return FqBlock(H); }
CBlock FcChainBlock(Harness&, int) { return FcBlock(); }

}  // namespace g11

// ---- S1, S13, Q4: below the height the verdicts are v4.5.2's -----------------
BOOST_AUTO_TEST_CASE(g11_inactive_below_height_matches_v452) {
    using namespace g11;
    GateParams gp;
    RequireFixtures();
    Fx f;
    {   // S1: CoinAtChainKey spent at N-1 with scripts verified: connects, as the oracle connects it.
        const CBlock b = f.SpendBlock(f.CoinAtChainKey, N - 1);
        const J j = Run(b, f.utxo, N - 1, true);
        G11_ROW("S1", j.ok && !j.unavail, "CoinAtChainKey spent at N-1 connects (" << j.err << ")");
        G11_ROW("S1", OracleAccepts(b, f.utxo, N - 1, true), "the v4.5.2 oracle accepts it");
        G11_DONE("S1");
    }
    // S13 and Q4: a differential over the two dimensions with controls, on a
    // reopened coin set. Row "S13": an input names an in-range outpoint (CoinAtChainKey,
    // F2; controls F3, F4) and a transaction id in the range (FT, FC). Row
    // "Q4": FQ's in-block chain through an in-range id.
    struct Entry { const char* row; const char* name; CBlock b; int h; bool violator; };
    std::vector<Entry> corpus;
    for (int h : {N - 1, N}) {
        corpus.push_back({"S13", "CoinAtChainKey spend", f.SpendBlock(f.CoinAtChainKey, h), h, true});
        corpus.push_back({"S13", "F2 spend", f.SpendBlock(f.F2, h), h, true});
        corpus.push_back({"S13", "F3 spend (control)", f.SpendBlock(f.F3, h), h, false});
        corpus.push_back({"S13", "F4 spend (control)", f.SpendBlock(f.F4, h), h, false});
        corpus.push_back({"S13", "FT", FtBlock(h), h, true});
        corpus.push_back({"S13", "FC", FcBlock(), h, true});
        corpus.push_back({"Q4", "FQ", FqBlock(h), h, true});
    }
    std::map<std::string, int> acceptedBelow, rejectedAt;
    for (const Entry& e : corpus) {
        for (int oracleNo = 0; oracleNo < 2; ++oracleNo) {
            std::string eo, e46;
            const bool ao = oracleNo == 0 ? v452_oracle::ConnectBlockChecks(e.b, f.utxo, e.h, true, eo)
                                          : v453_oracle::ConnectBlockChecks(e.b, f.utxo, e.h, true, eo);
            const bool a46 = ConnectBlockChecks(e.b, f.utxo, e.h, true, e46);
            if (e.h == N - 1) {
                G11_ROW(e.row, ao == a46, e.name << " at N-1: identical to v4.5." << (oracleNo == 0 ? 2 : 3)
                        << " (oracle " << (ao ? "accept" : eo) << ", v4.6.0 " << (a46 ? "accept" : e46) << ")");
                if (ao && e.violator) ++acceptedBelow[e.name];
            } else {
                const bool expect = ao && !e.violator;
                G11_ROW(e.row, a46 == expect, e.name << " at N: v4.6.0 " << (a46 ? "accepts" : "rejects")
                        << ", expected " << (expect ? "accept" : "reject") << " (oracle v4.5." << (oracleNo == 0 ? 2 : 3)
                        << (ao ? " accepts" : " rejects") << ")");
                if (ao && !a46 && e.violator) ++rejectedAt[e.name];
            }
        }
    }
    for (const Entry& e : corpus) {
        if (e.h != N) continue;
        if (!e.violator) continue;
        G11_ROW(e.row, acceptedBelow[e.name] > 0, "non-vacuity: the oracle accepts " << e.name << " below N");
        G11_ROW(e.row, rejectedAt[e.name] > 0, "non-vacuity: v4.6.0 rejects " << e.name << " at N");
    }
    G11_DONE("S13"); G11_DONE("Q4");
}

// ---- S2, S3, S4, S7, S8, X1, X2, X4, X5, X6, X8 -------------------------------
BOOST_AUTO_TEST_CASE(g11_reserved_input_refused_at_activation_height) {
    using namespace g11;
    GateParams gp;
    {
        Fx f;
        // S2: the same block as S1, at N.
        {
            const CBlock b = f.SpendBlock(f.CoinAtChainKey, N);
            const J j = Run(b, f.utxo, N, true);
            G11_ROW("S2", !j.ok && Has(j.err, kNotFound) && !j.unavail && j.idx == 1,
                    "CoinAtChainKey spent at N: refused with the not-found text, a verdict, index 1 (ok=" << j.ok << " unavail="
                    << j.unavail << " idx=" << j.idx << " err=" << j.err << ")");
            G11_DONE("S2");
        }
        // S3: and above.
        for (int h : {N + 1, N + 10000}) {
            const J j = Run(f.SpendBlock(f.CoinAtChainKey, h), f.utxo, h, true);
            G11_ROW("S3", !j.ok && Has(j.err, kNotFound) && !j.unavail, "CoinAtChainKey spent at " << h << ": refused (" << j.err << ")");
        }
        G11_DONE("S3");
        // S4: F2, a real coin with an id in the range: spendable below N, refused from N.
        {
            J j = Run(f.SpendBlock(f.F2, N - 1), f.utxo, N - 1, true);
            G11_ROW("S4", j.ok, "F2 spent at N-1 connects (" << j.err << ")");
            for (int h : {N, N + 1}) {
                j = Run(f.SpendBlock(f.F2, h), f.utxo, h, true);
                G11_ROW("S4", !j.ok && Has(j.err, kNotFound) && !j.unavail, "F2 spent at " << h << ": refused (ok=" << j.ok << " " << j.err << ")");
            }
            G11_DONE("S4");
        }
        // S7: with scripts not verified.
        {
            const J a = Run(f.SpendBlock(f.CoinAtChainKey, N), f.utxo, N, false);
            G11_ROW("S7", !a.ok && Has(a.err, kNotFound), "S2's block with fVerifyScripts=false: refused (ok=" << a.ok << " " << a.err << ")");
            const J b = Run(FtBlock(N), f.utxo, N, false);
            G11_ROW("S7", !b.ok && Has(b.err, kReservedId), "S20's block with fVerifyScripts=false: refused (ok=" << b.ok << " " << b.err << ")");
            G11_DONE("S7");
        }
        // S8: a prior read changes nothing.
        {
            CUTXOEntry e;
            (void)f.utxo.GetUTXO(f.CoinAtChainKey, e);
            const J j = Run(f.SpendBlock(f.CoinAtChainKey, N), f.utxo, N, true);
            G11_ROW("S8", !j.ok && Has(j.err, kNotFound), "after GetUTXO(CoinAtChainKey), S2's block is still refused (ok=" << j.ok << " " << j.err << ")");
            G11_DONE("S8");
        }
    }
    // X1, X2, X4, X5, X6, X8 through the real ConnectTip.
    {   // X1, X2, X4, X5: an input spending an in-range outpoint (CoinAtChainKey-shaped, F2-shaped).
        for (Path p : {Path::NORMAL, Path::REORG, Path::IBD}) {
            const char* row = p == Path::NORMAL ? "X2" : p == Path::REORG ? "X4" : "X5";
            RunArm(row, p, N - 1, true, g11::SpendKeyRangeBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
            RunArm(row, p, N, false, g11::SpendKeyRangeBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
            RunArm(row, p, N + 1, false, g11::SpendKeyRangeBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
        }
        G11_DONE("X1"); G11_DONE("X2"); G11_DONE("X4"); G11_DONE("X5");
    }
    {   // X8: a block spending F2, signature verified, on every path.
        RunBoundary("X8", g11::SpendInRangeBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
        RunArm("X8", Path::NORMAL, N + 1, false, g11::SpendInRangeBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
        G11_DONE("X8");
    }
    {   // X6: X2's block judged five times: still failed, the halt is empty, the failure counter is 0.
        NodeContextGuard nc(false);
        Harness h(1, 1);
        g11::SeedInRange(h, N);
        const CBlock b = g11::SpendKeyRangeBlock(h, N);
        CBlockIndex idx;
        bool anyTrue = false;
        for (int i = 0; i < 5; ++i) {
            if (h.Connect(b, false, idx, N, g_tag)) anyTrue = true;
        }
        ++g_tag;
        std::string why;
        G11_ROW("X6", !anyTrue, "ConnectTip is false on every call");
        G11_ROW("X6", (idx.nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0, "the block carries BLOCK_FAILED_VALID");
        G11_ROW("X6", !h.cs.IsActivationHalted() && !h.cs.GetActivationHalt(why), "the activation halt is empty");
        h.cs.RecordUTXOFailure(N);
        h.cs.RecordUTXOFailure(N);
        G11_ROW("X6", !h.cs.IsActivationHalted(), "the failure counter is 0 (two further failures do not halt)");
        G11_DONE("X6");
    }
}

// ---- S5: a near miss is an ordinary coin ---------------------------------------
BOOST_AUTO_TEST_CASE(g11_control_near_miss_spendable) {
    using namespace g11;
    GateParams gp;
    Fx f;
    const J j = Run(f.SpendBlock(f.F3, N), f.utxo, N, true);
    G11_ROW("S5", j.ok, "F3 (a near miss) spent at N connects (" << j.err << ")");
    G11_DONE("S5");
}

// ---- S6, S9: no parameters is a state, never a verdict ---------------------------
BOOST_AUTO_TEST_CASE(g11_without_params_is_not_a_verdict) {
    using namespace g11;
    GateParams gp;
    Fx f;
    const CBlock b1 = f.SpendBlock(f.F4, N);
    const CBlock b2 = f.SpendBlock(f.F4b, N);
    const CBlock b3 = f.SpendBlock(f.Fno, N);
    const CBlock bS2 = f.SpendBlock(f.CoinAtChainKey, N);
    const CBlock bFT = FtBlock(N);
    {
        NoParams np;
        J j = Run(b1, f.utxo, N, false);
        G11_ROW("S6", !j.ok && j.unavail, "(b) F4 spent with no parameters: false, state-unavailable (ok=" << j.ok << " unavail=" << j.unavail << ")");
        j = Run(b2, f.utxo, N, false);
        G11_ROW("S6", !j.ok && j.unavail, "(c) F4' spent with no parameters: false, state-unavailable (ok=" << j.ok << " unavail=" << j.unavail << ")");
        j = Run(b3, f.utxo, N, false);
        G11_ROW("S6", !j.ok && j.unavail, "(d) a key that names no block and holds nothing, no parameters: state-unavailable (ok=" << j.ok << " unavail=" << j.unavail << ")");
        j = Run(bS2, f.utxo, N, false);
        G11_ROW("S9", !j.ok && j.unavail, "S2's block with no parameters: false, state-unavailable (ok=" << j.ok << " unavail=" << j.unavail << ")");
        j = Run(bFT, f.utxo, N, false);
        G11_ROW("S9", !j.ok && j.unavail, "S20's block with no parameters: false, state-unavailable (ok=" << j.ok << " unavail=" << j.unavail << ")");
    }
    G11_DONE("S6"); G11_DONE("S9");
}

// ---- S6 (a), (c), (d), S16: decided before the coin lookup -----------------------
BOOST_AUTO_TEST_CASE(g11_decided_before_coin_lookup) {
    using namespace g11;
    GateParams gp;
    Fx f;
    {
        J j = Run(f.SpendBlock(f.F4, N), f.utxo, N, false);
        G11_ROW("S6", !j.ok && Has(j.err, kNotFound) && !j.unavail, "(a) F4 spent at N: refused, a verdict (ok=" << j.ok << " unavail=" << j.unavail << " " << j.err << ")");
        j = Run(f.SpendBlock(f.F4b, N), f.utxo, N, false);
        G11_ROW("S6", !j.ok && Has(j.err, kNotFound) && !j.unavail, "(c) F4' spent at N: refused, a verdict (ok=" << j.ok << " unavail=" << j.unavail << " " << j.err << ")");
        j = Run(f.SpendBlock(f.Fno, N), f.utxo, N, false);
        G11_ROW("S6", !j.ok && Has(j.err, kNotFound) && !j.unavail, "(d) a key that names no block and holds nothing, at N: refused, a verdict (ok=" << j.ok << " unavail=" << j.unavail << ")");
    }
    {   // S16 (a): F5, an in-range outpoint whose value does not parse, at N.
        const J j = Run(f.SpendBlock(f.F5, N), f.utxo, N, false);
        G11_ROW("S16", !j.ok && Has(j.err, kNotFound) && !j.unavail, "(a) F5 spent at N: refused as not found, a verdict (ok=" << j.ok << " unavail=" << j.unavail << " " << j.err << ")");
        // (b) at N-1: this base's own answer. The lookup fix is on this base: not found, a verdict.
        const J k = Run(f.SpendBlock(f.F5, N - 1), f.utxo, N - 1, false);
        G11_ROW("S16", !k.ok && Has(k.err, kNotFound) && !k.unavail, "(b) F5 spent at N-1: the base's own answer, not found as a verdict (ok=" << k.ok << " unavail=" << k.unavail << " " << k.err << ")");
        // (c) a short value at an in-range outpoint, at N: no damage line is printed.
        std::string s;
        J m;
        {
            Capture cap;
            m = Run(f.SpendBlock(f.Fsh, N), f.utxo, N, false);
            s = cap.Str();
        }
        G11_ROW("S16", !m.ok && Has(m.err, kNotFound) && !m.unavail, "(c) a short value at an in-range outpoint, spent at N: refused as not found (ok=" << m.ok << " unavail=" << m.unavail << " " << m.err << ")");
        G11_ROW("S16", !Has(s, "[ERROR] CUTXOSet::"), "(c) no '[ERROR] CUTXOSet::' line is printed, captured: " << s);
    }
    G11_DONE("S6"); G11_DONE("S16");
}

// ---- S20, S21, X11, X12: an id in the range --------------------------------------
BOOST_AUTO_TEST_CASE(g11_reserved_id_refused_at_activation_height) {
    using namespace g11;
    GateParams gp;
    RequireFixtures();
    {
        Fx f;
        // S20: FT's block.
        J j = Run(FtBlock(N - 1), f.utxo, N - 1, false);
        G11_ROW("S20", j.ok && OracleAccepts(FtBlock(N - 1), f.utxo, N - 1, false), "FT's block at N-1 connects, as the oracle connects it (" << j.err << ")");
        for (int h : {N, N + 1}) {
            j = Run(FtBlock(h), f.utxo, h, false);
            G11_ROW("S20", !j.ok && Has(j.err, "transaction 1 id is in the reserved range") && !j.unavail && j.idx == 1,
                    "FT's block at " << h << ": refused with the reserved-id text, index 1 (ok=" << j.ok << " unavail=" << j.unavail
                    << " idx=" << j.idx << " " << j.err << ")");
        }
        {
            NoParams np;
            j = Run(FtBlock(N), f.utxo, N, false);
            G11_ROW("S20", !j.ok && j.unavail, "FT's block with no parameters: false, state-unavailable (ok=" << j.ok << " unavail=" << j.unavail << ")");
        }
        G11_DONE("S20");
        // S21: FC's block (coinbase-only; its coinbase id is in the range).
        j = Run(FcBlock(), f.utxo, N - 1, false);
        G11_ROW("S21", j.ok, "FC's block at N-1 connects (" << j.err << ")");
        j = Run(FcBlock(), f.utxo, N, false);
        G11_ROW("S21", !j.ok && Has(j.err, "transaction 0 id is in the reserved range") && !j.unavail && j.idx == 0,
                "FC's block at N: refused with the reserved-id text, index 0 (ok=" << j.ok << " unavail=" << j.unavail
                << " idx=" << j.idx << " " << j.err << ")");
        std::string e; uint256 off;
        G11_ROW("S21", CheckBlockTemplate(FcBlock(), f.utxo, N, e, &off) == TemplateCheckResult::FAIL_BLOCK,
                "CheckBlockTemplate on FC's block at N is FAIL_BLOCK");
        G11_DONE("S21");
    }
    // X11: FT's block through ConnectTip on every path; X12: FC's.
    RunBoundary("X11", g11::FtChainBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    RunArm("X11", Path::NORMAL, N + 1, false, g11::FtChainBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    G11_DONE("X11");
    RunArm("X12", Path::NORMAL, N - 1, true, g11::FcChainBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    RunArm("X12", Path::NORMAL, N, false, g11::FcChainBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    RunArm("X12", Path::REORG, N, false, g11::FcChainBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    G11_DONE("X12");
}

// ---- Q1, Q2, Q3: an in-block chain through an id in the range --------------------
BOOST_AUTO_TEST_CASE(g11_in_block_chain_below_height_connects) {
    using namespace g11;
    GateParams gp;
    RequireFixtures();
    {   // Q1
        Fx f;
        const CBlock k1 = FqBlock(N - 1);
        J j = Run(k1, f.utxo, N - 1, false);
        G11_ROW("Q1", j.ok && !j.unavail, "FQ's block at N-1 connects (" << j.err << ")");
        G11_ROW("Q1", OracleAccepts(k1, f.utxo, N - 1, false), "the v4.5.2 oracle accepts it");
        std::string e; uint256 off;
        G11_ROW("Q1", CheckBlockTemplate(k1, f.utxo, N - 1, e, &off) == TemplateCheckResult::PASS, "CheckBlockTemplate at N-1 is PASS (" << e << ")");
        for (int h : {N, N + 1}) {
            const CBlock k = FqBlock(h);
            j = Run(k, f.utxo, h, false);
            G11_ROW("Q1", !j.ok && Has(j.err, "transaction 1 id is in the reserved range") && !j.unavail && j.idx == 1,
                    "FQ's block at " << h << ": refused with the reserved-id text, index 1 (ok=" << j.ok << " idx=" << j.idx << " " << j.err << ")");
        }
        const CBlock kN = FqBlock(N);
        const TemplateCheckResult r = CheckBlockTemplate(kN, f.utxo, N, e, &off);
        G11_ROW("Q1", r == TemplateCheckResult::FAIL_TX && off == MakeTransactionRef(BuildT1(1, kFtCounter))->GetHash(),
                "CheckBlockTemplate at N is FAIL_TX naming T1");
        G11_DONE("Q1");
    }
    // Q2: ApplyBlock at N-1, N, N+1 on fresh fixtures, then UndoBlock. ApplyBlock
    // judges nothing, so all three heights apply. The state after UndoBlock is
    // this base's own (T1:0 is back: the block-undo fix changes that column,
    // contract section 9.1; the rule changes neither).
    for (int h : {N - 1, N, N + 1}) {
        CUTXOSet u; const std::string path = OpenTempUTXO(u);
        BOOST_REQUIRE(u.AddUTXO(CoinC(), CTxOut(100 * COIN, OpTrue()), 1, false));
        BOOST_REQUIRE(u.Flush());
        const CBlock k = FqBlock(h);
        const uint256 hK = MakeHash(0x4B);
        const COutPoint t10(MakeTransactionRef(BuildT1(1, kFtCounter))->GetHash(), 0);
        const COutPoint t11(MakeTransactionRef(BuildT1(1, kFtCounter))->GetHash(), 1);
        CTransactionRef t2 = BuildT2(t10.hash);
        const COutPoint t20(t2->GetHash(), 0);
        G11_ROW("Q2", u.ApplyBlock(k, (uint32_t)h, hK), "ApplyBlock(K) at " << h << " succeeds");
        G11_ROW("Q2", !u.HaveUTXO(CoinC()) && !u.HaveUTXO(t10) && u.HaveUTXO(t11) && u.HaveUTXO(t20),
                "after ApplyBlock at " << h << ": C and T1:0 are gone, T1:1 and T2:0 are present");
        G11_ROW("Q2", u.UndoBlock(k, hK), "UndoBlock(K) at " << h << " succeeds");
        G11_ROW("Q2", u.HaveUTXO(CoinC()) && u.HaveUTXO(t10) && !u.HaveUTXO(t11) && !u.HaveUTXO(t20),
                "after UndoBlock at " << h << ": C and T1:0 are back, T1:1 and T2:0 are gone");
        u.Close(); try { std::filesystem::remove_all(path); } catch (...) {}
    }
    G11_DONE("Q2");
    // Q3: through the real ConnectTip. At N-1 connected, the failure counter 0 and the
    // state as Q2; at N and N+1 refused, BLOCK_FAILED_VALID, the set unchanged, the halt empty.
    for (Path p : {Path::NORMAL, Path::REORG}) {
        RunArm("Q3", p, N - 1, true, g11::FqChainBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    }
    for (int h : {N, N + 1}) {
        RunArm("Q3", Path::NORMAL, h, false, g11::FqChainBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    }
    {
        NodeContextGuard nc(false);
        Harness hh(1, 1);
        g11::SeedInRange(hh, N);
        const CBlock b = FqBlock(N);
        CBlockIndex idx;
        const bool ok = hh.Connect(b, false, idx, N, g_tag++);
        std::string why;
        G11_ROW("Q3", !ok && !hh.cs.IsActivationHalted() && !hh.cs.GetActivationHalt(why), "FQ's block at N through ConnectTip: refused, the halt is empty");
        hh.cs.RecordUTXOFailure(N); hh.cs.RecordUTXOFailure(N);
        G11_ROW("Q3", !hh.cs.IsActivationHalted(), "the failure counter is 0 (two further failures do not halt)");
    }
    G11_DONE("Q3");
}

// ---- S11, G1: the rule on every chain's parameters ---------------------------------
BOOST_AUTO_TEST_CASE(g11_all_chain_copies) {
    using namespace g11;
    RequireFixtures();
    struct Chain { const char* name; Dilithion::ChainParams base; };
    const Chain chains[] = {
        {"Mainnet", Dilithion::ChainParams::Mainnet()}, {"Testnet", Dilithion::ChainParams::Testnet()},
        {"DilV", Dilithion::ChainParams::DilV()}, {"Regtest", Dilithion::ChainParams::Regtest()}};
    for (const Chain& c : chains) {
        ParamsCopy pc(c.base, N);
        Fx f;
        const std::string nm = c.name;
        J j = Run(f.SpendBlock(f.CoinAtChainKey, N - 1), f.utxo, N - 1, true);
        G11_ROW("S11", j.ok, nm << ": S1 (CoinAtChainKey spent at N-1) connects (" << j.err << ")");
        j = Run(f.SpendBlock(f.CoinAtChainKey, N), f.utxo, N, true);
        G11_ROW("S11", !j.ok && Has(j.err, kNotFound) && !j.unavail, nm << ": S2 (CoinAtChainKey spent at N) is refused (ok=" << j.ok << " " << j.err << ")");
        j = Run(FtBlock(N), f.utxo, N, false);
        G11_ROW("S11", !j.ok && Has(j.err, kReservedId) && !j.unavail, nm << ": S20 (FT at N) is refused (ok=" << j.ok << " " << j.err << ")");
    }
    // Stock values: Testnet 0 and Regtest 1 refuse at every height >= 1.
    for (const Chain& c : {Chain{"stock Testnet", Dilithion::ChainParams::Testnet()}, Chain{"stock Regtest", Dilithion::ChainParams::Regtest()}}) {
        ParamsCopy pc(c.base, c.base.v460ActivationHeight);
        Fx f;
        for (int h : {1, 2, 50, N}) {
            const J j = Run(f.SpendBlock(f.CoinAtChainKey, h), f.utxo, h, false);
            G11_ROW("S11", !j.ok && Has(j.err, kNotFound) && !j.unavail, c.name << ": S2 at height " << h << " is refused (ok=" << j.ok << " " << j.err << ")");
        }
    }
    G11_DONE("S11");
}

// ---- G1: S1, S2, S20 and X2 on a Regtest() copy at N --------------------------------
BOOST_AUTO_TEST_CASE(g11_regtest_copy) {
    using namespace g11;
    RequireFixtures();
    ParamsCopy pc(Dilithion::ChainParams::Regtest(), N);
    // The copy keeps the rule code under test: legacy-format blocks stay valid at these heights so that
    // the X2 arm through ConnectTip is judged by the reserved-range rule and by nothing else.
    pc.owned->vdfActivationHeight = 999999999;
    pc.owned->vdfExclusiveHeight = 999999999;
    {
        Fx f;
        J j = Run(f.SpendBlock(f.CoinAtChainKey, N - 1), f.utxo, N - 1, true);
        G11_ROW("G1", j.ok, "S1 on a Regtest copy: CoinAtChainKey spent at N-1 connects (" << j.err << ")");
        j = Run(f.SpendBlock(f.CoinAtChainKey, N), f.utxo, N, true);
        G11_ROW("G1", !j.ok && Has(j.err, kNotFound) && !j.unavail, "S2 on a Regtest copy: refused at N (ok=" << j.ok << " " << j.err << ")");
        j = Run(FtBlock(N), f.utxo, N, false);
        G11_ROW("G1", !j.ok && Has(j.err, kReservedId) && !j.unavail, "S20 on a Regtest copy: refused at N (ok=" << j.ok << " " << j.err << ")");
    }
    RunArm("G1", Path::NORMAL, N - 1, true, g11::SpendKeyRangeBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    RunArm("G1", Path::NORMAL, N, false, g11::SpendKeyRangeBlock, [](int) { return 1u; }, 1, g11::SeedInRange);
    G11_DONE("G1");
}

// ---- S14: the template self-check ------------------------------------------------------
BOOST_AUTO_TEST_CASE(g11_template_self_check) {
    using namespace g11;
    GateParams gp;
    Fx f;
    const CTransactionRef spend = Spend(f.CoinAtChainKey, 9 * COIN, f.owner);
    auto make = [&](int h, bool withSpend) {
        std::vector<CTransactionRef> txs = { Coinbase(Subsidy(h), h) };
        if (withSpend) txs.push_back(spend);
        return MakeBlock(txs);
    };
    std::string e; uint256 off;
    G11_ROW("S14", CheckBlockTemplate(make(N - 1, true), f.utxo, N - 1, e, &off) == TemplateCheckResult::PASS, "at N-1 the template holding the CoinAtChainKey spend passes (" << e << ")");
    const TemplateCheckResult r = CheckBlockTemplate(make(N, true), f.utxo, N, e, &off);
    G11_ROW("S14", r == TemplateCheckResult::FAIL_TX && off == spend->GetHash(), "at N the self-check names the CoinAtChainKey spend (FAIL_TX)");
    TemplateBuildFn build = [&](const TemplateExclusion& ex) -> std::optional<CBlockTemplate> {
        return CBlockTemplate(make(N, !ex.Excludes(spend->GetHash())), uint256(), N);
    };
    std::string e2;
    std::optional<CBlockTemplate> t = BuildSelfCheckedTemplate(build, &f.utxo, &e2);
    G11_ROW("S14", t.has_value(), "BuildSelfCheckedTemplate at N returns a template (" << e2 << ")");
    if (t) {
        CBlockValidator v; std::vector<CTransactionRef> txs; std::string de;
        BOOST_REQUIRE(v.DeserializeBlockTransactions(t->block, txs, de));
        G11_ROW("S14", txs.size() == 1, "the template returned at N is coinbase-only: " << txs.size() << " transactions");
    }
    G11_DONE("S14");
}

// ---- S17: the log-only line, counted by shape -----------------------------------------------
BOOST_AUTO_TEST_CASE(g11_log_only_line_below_height) {
    using namespace g11;
    GateParams gp;
    RequireFixtures();
    Fx f;
    auto lines = [&](const CBlock& b, int h, bool template_path, J* out = nullptr) {
        Capture cap;
        if (template_path) {
            std::string e; uint256 off;
            (void)CheckBlockTemplate(b, f.utxo, h, e, &off);
        } else {
            // the connect path: no failed-index pointer, as ConnectTip calls it
            J j;
            j.ok = ConnectBlockChecks(b, f.utxo, h, false, j.err, &j.unavail);
            if (out) *out = j;
        }
        return cap.Str();
    };
    // One in-range spend: one line, inputs=1 ids=0.
    {
        const std::string s = lines(f.SpendBlock(f.CoinAtChainKey, N - 1), N - 1, false);
        G11_ROW("S17", CountOf(s, "[G11]") == 1 && Has(s, "inputs=1 ids=0"), "one CoinAtChainKey spend: one line inputs=1 ids=0, captured: " << s);
    }
    // Two such spends: one line, inputs=2.
    {
        const CBlock b = MakeBlock({ Coinbase(Subsidy(N - 1), N - 1), Spend(f.CoinAtChainKey, 9 * COIN, f.owner), Spend(f.F2, 9 * COIN, f.owner) });
        const std::string s = lines(b, N - 1, false);
        G11_ROW("S17", CountOf(s, "[G11]") == 1 && Has(s, "inputs=2"), "two such spends: one line inputs=2, captured: " << s);
    }
    // An F2 spend is counted (by shape).
    {
        const std::string s = lines(f.SpendBlock(f.F2, N - 1), N - 1, false);
        G11_ROW("S17", CountOf(s, "[G11]") == 1 && Has(s, "inputs=1"), "an F2 spend: one line inputs=1, captured: " << s);
    }
    // A near miss: no line.
    {
        const std::string s = lines(f.SpendBlock(f.F3, N - 1), N - 1, false);
        G11_ROW("S17", CountOf(s, "[G11]") == 0, "an F3 spend: no line, captured: " << s);
    }
    // FT's block: one line, inputs=0 ids=1. FC's block: one line, ids=1.
    {
        const std::string s = lines(FtBlock(N - 1), N - 1, false);
        G11_ROW("S17", CountOf(s, "[G11]") == 1 && Has(s, "inputs=0 ids=1"), "FT's block: one line inputs=0 ids=1, captured: " << s);
        const std::string s2 = lines(FcBlock(), N - 1, false);
        G11_ROW("S17", CountOf(s2, "[G11]") == 1 && Has(s2, "ids=1"), "FC's block: one line ids=1, captured: " << s2);
    }
    // A spend refused later in the same call (coinbase over the cap): no line.
    {
        CTransaction cb = *Coinbase(Subsidy(N - 1) + 5 * COIN, N - 1);
        const CBlock b = MakeBlock({ MakeTransactionRef(cb), Spend(f.CoinAtChainKey, 9 * COIN, f.owner) });
        J j;
        const std::string s = lines(b, N - 1, false, &j);
        G11_ROW("S17", !j.ok && CountOf(s, "[G11]") == 0, "a spend refused later in the same call: false, no line (ok=" << j.ok << ") captured: " << s);
    }
    // The template path at N-1: no line; the same block at N: refused, no line.
    {
        const CBlock one = f.SpendBlock(f.CoinAtChainKey, N - 1);
        const std::string s = lines(one, N - 1, true);
        G11_ROW("S17", CountOf(s, "[G11]") == 0, "CheckBlockTemplate on the one-spend block at N-1: no line, captured: " << s);
        J j;
        const std::string s2 = lines(f.SpendBlock(f.CoinAtChainKey, N), N, false, &j);
        G11_ROW("S17", !j.ok && CountOf(s2, "[G11]") == 0, "the same block at N: refused, no line (ok=" << j.ok << ") captured: " << s2);
    }
    G11_DONE("S17");
}

// ---- S22: the order of the checks --------------------------------------------------------------
BOOST_AUTO_TEST_CASE(g11_check_order) {
    using namespace g11;
    GateParams gp;
    RequireFixtures();
    Fx f;
    {   // (a) version out of range and an id in the range: the G1 text.
        const CBlock b = MakeBlock({ BuildHonestCoinbase(N), MakeTransactionRef(BuildT1(0, kFtV0Counter)) });
        const J j = Run(b, f.utxo, N, false);
        G11_ROW("S22", !j.ok && Has(j.err, "version out of range"), "(a) version 0 with an id in the range at N: the G1 text (ok=" << j.ok << " " << j.err << ")");
    }
    {   // (b) the same in-range outpoint twice in one transaction: the double-spend text; with no parameters, a verdict.
        CTransaction tx;
        tx.nVersion = 1; tx.nLockTime = 0;
        tx.vin.push_back(CTxIn(f.CoinAtChainKey, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        tx.vin.push_back(CTxIn(f.CoinAtChainKey, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        tx.vout.push_back(CTxOut(9 * COIN, DummyP2PKH(0x02)));
        tx.vin[0].scriptSig = SignInputLegacy(tx, 0, f.owner);
        tx.vin[1].scriptSig = tx.vin[0].scriptSig;
        const CBlock b = MakeBlock({ Coinbase(Subsidy(N), N), MakeTransactionRef(tx) });
        // Below the height the in-block double-spend check (unchanged) gives its text.
        J j = Run(b, f.utxo, N - 1, false);
        G11_ROW("S22", !j.ok && Has(j.err, "double-spend of the same outpoint"), "(b) the same in-range outpoint twice at N-1: the double-spend text (ok=" << j.ok << " " << j.err << ")");
        // At the height the first of the two inputs is refused by test (1) before the
        // second input reaches CHECK 4, so the not-found text is the answer; with no
        // parameters it is state-unavailable.
        j = Run(b, f.utxo, N, false);
        G11_ROW("S22", !j.ok && !j.unavail && Has(j.err, "input not found"), "(b) at N: refused with the not-found text, a verdict (ok=" << j.ok << " unavail=" << j.unavail << " " << j.err << ")");
        {
            NoParams np;
            j = Run(b, f.utxo, N, false);
            G11_ROW("S22", !j.ok && j.unavail && Has(j.err, "input not found"),
                    "(b) with no parameters: state-unavailable (ok=" << j.ok << " unavail=" << j.unavail << " " << j.err << ")");
        }
    }
    G11_DONE("S22");
}

BOOST_AUTO_TEST_SUITE_END()
