// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Tier G11 rows outside the connect seam: transaction acceptance (P1-P6), the
// listing and lookup routes (E1-E3) and the node's own swap commands (O7).
// The connect-seam rows are in activation_gate_tests.cpp and the shape
// predicates' truth table is in connect_checks_tests.cpp.
//
// Every assertion message begins with its row id; "ROW <id> done" is logged
// when a row's checks have run.

#include <boost/test/unit_test.hpp>

#include <amount.h>
#include <consensus/chain.h>
#include <consensus/connect_checks.h>
#include <consensus/params.h>
#include <consensus/sighash_preimage.h>
#include <consensus/tx_validation.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <crypto/sha3.h>
#include <dfmp/dfmp.h>
#include <dfmp/mik.h>
#include <miner/controller.h>
#include <net/net.h>
#include <net/peers.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <net/tx_relay.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/mempool.h>
#include <node/utxo_set.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <rpc/rest_api.h>
#include <rpc/server.h>
#include <script/htlc.h>
#include <test/connect_checks_test_util.h>
#include <test/reserved_range_fixtures.h>
#include <test/source_scan_helpers.h>
#include <3rdparty/json.hpp>
#include <uint256.h>
#include <util/strencodings.h>
#include <wallet/wallet.h>
#include <x402/vma.h>

extern "C" {
    #include <api.h>   // pqcrystals_dilithium3_ref_{keypair,signature}
}

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

extern CChainState g_chainstate;

BOOST_AUTO_TEST_SUITE(reserved_range_policy_tests)

namespace {

using namespace g11_fixtures;

constexpr int N = kActHeight;
// FT's T1 pays 50 + 49 coin; C holds a little more, so its fee is 0.01 coin.
constexpr uint64_t kCoinCValue = 99 * COIN + 1000000;

#define G11_ROW(id, cond, msg) BOOST_CHECK_MESSAGE((cond), id << ": " << msg)
#define G11_DONE(id) BOOST_TEST_MESSAGE("ROW " id " done")

bool Has(const std::string& hay, const std::string& needle) { return hay.find(needle) != std::string::npos; }
size_t CountOf(const std::string& hay, const std::string& needle) {
    size_t n = 0, at = 0;
    while ((at = hay.find(needle, at)) != std::string::npos) { ++n; at += needle.size(); }
    return n;
}

struct Capture {
    std::ostringstream buf;
    std::streambuf* so;
    std::streambuf* se;
    Capture() : so(std::cout.rdbuf(buf.rdbuf())), se(std::cerr.rdbuf(buf.rdbuf())) {}
    ~Capture() { std::cout.rdbuf(so); std::cerr.rdbuf(se); }
    std::string Str() const { return buf.str(); }
};

// A mainnet copy with the activation height at N (the GateParams way).
struct ParamsCopy {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    // scriptV2 is active from height 0 in these copies: FT's T1 carries an OP_TRUE output, which
    // the transaction policy refuses while non-P2PKH scripts are not activated.
    explicit ParamsCopy(int scriptV2 = 0) {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
        owned->dfmpActivationHeight = 999999999;
        owned->v460ActivationHeight = N;
        owned->nBitsConnectInvariantHeight = 0;
        owned->checkpoints.clear();
        if (scriptV2 >= 0) owned->scriptV2ActivationHeight = scriptV2;
        Dilithion::g_chainParams = owned;
    }
    ~ParamsCopy() { Dilithion::g_chainParams = saved; delete owned; }
};

std::string TempDir(const char* tag) {
    static unsigned long long counter = 0;
    std::string p = (std::filesystem::temp_directory_path() /
                     (std::string("g11pol_") + tag + "_" + std::to_string((unsigned long long)time(nullptr)) +
                      "_" + std::to_string(counter++))).string();
    std::filesystem::create_directories(p);
    return p;
}
void RemoveDir(const std::string& p) { try { std::filesystem::remove_all(p); } catch (...) {} }

// A chain object with a tip at `top` (heights 0..top, linked, fixed hashes).
void BuildTip(CChainState& cs, int top, uint8_t tag) {
    CBlockIndex* parent = nullptr;
    for (int ht = 0; ht <= top; ++ht) {
        uint256 hh; std::memset(hh.data, 0, 32);
        hh.data[0] = (uint8_t)(ht & 0xFF); hh.data[1] = (uint8_t)((ht >> 8) & 0xFF); hh.data[2] = tag;
        auto idx = std::make_unique<CBlockIndex>();
        idx->pprev = parent; idx->nHeight = ht; idx->phashBlock = hh;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(cs.AddBlockIndex(hh, std::move(idx)));
        parent = cs.GetBlockIndex(hh);
        BOOST_REQUIRE(parent != nullptr);
    }
    cs.SetTip(parent);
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
    k.spk = P2PKHScript(h2);
    return k;
}
std::vector<uint8_t> SignInput(const CTransaction& tx, size_t idx, const Key& k) {
    const uint32_t chain_id = Dilithion::g_chainParams ? Dilithion::g_chainParams->chainID : 1;
    uint8_t msg[32];
    Consensus::ComputeSighash(tx.GetSigningHash(), (uint32_t)idx, (uint32_t)tx.nVersion, chain_id, msg);
    std::vector<uint8_t> sig(pqcrystals_dilithium3_ref_BYTES);
    size_t siglen = 0;
    BOOST_REQUIRE_EQUAL(
        pqcrystals_dilithium3_ref_signature(sig.data(), &siglen, msg, 32, nullptr, 0, k.sk.data()), 0);
    std::vector<uint8_t> ss;
    ss.push_back((uint8_t)(siglen & 0xFF)); ss.push_back((uint8_t)((siglen >> 8) & 0xFF));
    ss.insert(ss.end(), sig.begin(), sig.begin() + siglen);
    const uint16_t pklen = (uint16_t)k.pk.size();
    ss.push_back((uint8_t)(pklen & 0xFF)); ss.push_back((uint8_t)((pklen >> 8) & 0xFF));
    ss.insert(ss.end(), k.pk.begin(), k.pk.end());
    return ss;
}
CTransactionRef SpendTx(const COutPoint& prevout, uint64_t outVal, const Key& signer, int32_t version = 1) {
    CTransaction tx;
    tx.nVersion = version; tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(prevout, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
    tx.vout.push_back(CTxOut(outVal, FillP2PKH(0x02)));
    tx.vin[0].scriptSig = SignInput(tx, 0, signer);
    return MakeTransactionRef(tx);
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
std::string RecordKeyOf(const uint256& h) {
    std::string k = "undo_";
    k.append(reinterpret_cast<const char*>(h.data), 32);
    return k;
}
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

// The coin set the policy rows read from: the owner's ordinary coin Ord, F2 (a
// real coin whose id is in the range), F3 (a near miss), C (FT's OP_TRUE coin)
// and Q (ParsingValue: an in-range outpoint whose stored value parses).
struct PFx {
    ParamsCopy pc;
    std::string path;
    CUTXOSet utxo;
    Key owner;
    COutPoint Ord, F2, F3, Absent, Q;
    PFx() {
        owner = MakeKey();
        path = TempDir("p");
        BOOST_REQUIRE(utxo.Open(path, true));
        Ord = COutPoint(FillHash(0xB9), 0);
        F2 = InRangeOutpoint(0x91);
        F3 = NearMissOutpoint(0x92);
        Absent = InRangeOutpoint(0x95);
        BOOST_REQUIRE(utxo.AddUTXO(Ord, CTxOut(100 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(F2, CTxOut(100 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(F3, CTxOut(100 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(CoinC(), CTxOut(kCoinCValue, OpTrue()), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        // ParsingValue: a 72-byte value at an in-range outpoint derived from a block hash in no store.
        const uint256 q2 = HashOf(0x60);
        std::vector<uint8_t> p(40, 0x5C);
        auto put32 = [&](size_t off, uint32_t x) { for (int i = 0; i < 4; ++i) p[off + i] = (uint8_t)(x >> (8 * i)); };
        put32(0, 1); p[4] = 0;
        for (int i = 0; i < 8; ++i) p[5 + i] = (uint8_t)((uint64_t)(10 * COIN) >> (8 * i));
        put32(13, 55);
        BOOST_REQUIRE(utxo.WriteFramedUndoForTesting(q2, p));
        Q = InRangeOutpointOf(q2);
    }
    ~PFx() { utxo.Close(); RemoveDir(path); }
    static constexpr uint64_t kOut = 100 * COIN - 1000000;
};

}  // namespace

// ---- P1: CheckTransaction and CheckTransactionBasic ---------------------------------
BOOST_AUTO_TEST_CASE(policy_reserved_range_check_transaction) {
    PFx f;
    BOOST_REQUIRE(StoredPrefixIsReserved(MakeTransactionRef(BuildT1(1, kFtCounter))->GetHash()));
    CTransactionValidator v;
    for (int h : {N - 1, N}) {
        const std::string at = " at height " + std::to_string(h);
        {   // (a) a signed spend of F2: refused, the missing-input text, class POLICY_ONLY.
            CTransactionRef t = SpendTx(f.F2, PFx::kOut, f.owner);
            CAmount fee = 0; std::string e; TxRejectClass rc = TxRejectClass::CONSENSUS;
            const bool ok = v.CheckTransaction(*t, f.utxo, h, fee, e, &rc);
            G11_ROW("P1", !ok && Has(e, "non-existent UTXO") && rc == TxRejectClass::POLICY_ONLY,
                    "(a) a signed spend of F2" << at << ": refused with the missing-input text, class POLICY_ONLY (ok=" << ok
                    << " class=" << int(rc) << " err=" << e << ")");
        }
        {   // (b) a spend of an absent in-range outpoint: refused, class MISSING_INPUTS.
            CTransactionRef t = SpendTx(f.Absent, PFx::kOut, f.owner);
            CAmount fee = 0; std::string e; TxRejectClass rc = TxRejectClass::CONSENSUS;
            const bool ok = v.CheckTransaction(*t, f.utxo, h, fee, e, &rc);
            G11_ROW("P1", !ok && rc == TxRejectClass::MISSING_INPUTS,
                    "(b) a spend of an absent in-range outpoint" << at << ": refused, class MISSING_INPUTS (ok=" << ok
                    << " class=" << int(rc) << " err=" << e << ")");
        }
        {   // (c) FT's T1 (C seeded): refused, the reserved-id text, class POLICY_ONLY.
            CTransactionRef t = MakeTransactionRef(BuildT1(1, kFtCounter));
            CAmount fee = 0; std::string e; TxRejectClass rc = TxRejectClass::CONSENSUS;
            const bool ok = v.CheckTransaction(*t, f.utxo, h, fee, e, &rc);
            G11_ROW("P1", !ok && Has(e, "Transaction id is in the reserved range") && rc == TxRejectClass::POLICY_ONLY,
                    "(c) FT's T1" << at << ": refused with the reserved-id text, class POLICY_ONLY (ok=" << ok
                    << " class=" << int(rc) << " err=" << e << ")");
        }
        {   // (d) a spend of F3 (a near miss): accepted.
            CTransactionRef t = SpendTx(f.F3, PFx::kOut, f.owner);
            CAmount fee = 0; std::string e;
            const bool ok = v.CheckTransaction(*t, f.utxo, h, fee, e);
            G11_ROW("P1", ok, "(d) a spend of F3" << at << ": accepted (" << e << ")");
        }
    }
    {   // (e) the id memo: GetHash() is called, then FT's fields are written in place so that
        // the fresh id is in the range; CheckTransactionBasic must read ComputeHash.
        CTransaction tx = BuildT1(1, kFtCounter + 1);
        BOOST_REQUIRE(!StoredPrefixIsReserved(tx.ComputeHash()));
        const uint256 stale = tx.GetHash();
        tx.vout = BuildT1(1, kFtCounter).vout;
        BOOST_REQUIRE_MESSAGE(tx.GetHash() == stale && StoredPrefixIsReserved(tx.ComputeHash()),
                              "set-up: the memo keeps the old id, the fresh id is in the range");
        std::string e;
        const bool ok = v.CheckTransactionBasic(tx, e);
        G11_ROW("P1", !ok && Has(e, "Transaction id is in the reserved range"),
                "(e) after GetHash() and an in-place write: refused with the reserved-id text (ok=" << ok << " err=" << e << ")");
    }
    G11_DONE("P1");
}

// ---- P2: the relay handler ------------------------------------------------------------
namespace {
struct RelayEnv {
    ParamsCopy pc;
    std::string path;
    CUTXOSet utxo;
    Key owner;
    COutPoint F2, Absent;
    CTxMemPool mempool;
    CTransactionValidator validator;
    CTxRelayManager relay;
    CPeerManager pm;
    CNetMessageProcessor proc;
    uint32_t ip{0x0A020100};
    struct GlobalsGuard {
        CTxMemPool* pool; CTransactionValidator* val; CUTXOSet* us; CTxRelayManager* rel;
        ~GlobalsGuard() {
            g_tx_relay_manager.store(rel);
            g_utxo_set.store(us);
            g_tx_validator.store(val);
            g_mempool.store(pool);
            g_chainstate.SetTip(nullptr);
            g_chainstate.Cleanup();
        }
    } guard;

    RelayEnv()
        : pm(""), proc(pm),
          guard{ g_mempool.exchange(&mempool), g_tx_validator.exchange(&validator),
                 g_utxo_set.exchange(&utxo), g_tx_relay_manager.exchange(&relay) } {
        owner = MakeKey();
        path = TempDir("r");
        BOOST_REQUIRE(utxo.Open(path, true));
        F2 = InRangeOutpoint(0x91);
        Absent = InRangeOutpoint(0x95);
        BOOST_REQUIRE(utxo.AddUTXO(F2, CTxOut(100 * COIN, owner.spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(CoinC(), CTxOut(kCoinCValue, OpTrue()), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        g_chainstate.Cleanup();
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= N; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = (uint8_t)(ht & 0xFF);
            hh.data[1] = (uint8_t)((ht >> 8) & 0xFF);
            hh.data[2] = 0x93;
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
        BOOST_REQUIRE_EQUAL(g_chainstate.GetHeight(), N);
    }
    ~RelayEnv() { utxo.Close(); RemoveDir(path); }

    int NewPeer() {
        NetProtocol::CAddress addr;
        addr.SetIPv4(++ip);
        addr.port = 19444;
        auto p = pm.AddPeer(addr);
        BOOST_REQUIRE(p != nullptr);
        BOOST_REQUIRE_EQUAL(pm.GetMisbehaviorScore(p->id), 0);
        return p->id;
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(policy_reserved_range_relay) {
    ResetPolicyOnlyBudgetForTest();
    const uint64_t kOut = PFx::kOut;
    {   // (a) and (c): not admitted, the peer's score unchanged, the txid marked rejected.
        RelayEnv e;
        CTransactionRef a = SpendTx(e.F2, kOut, e.owner);
        CTransactionRef c = MakeTransactionRef(BuildT1(1, kFtCounter));
        for (int arm = 0; arm < 2; ++arm) {
            const CTransactionRef& t = arm == 0 ? a : c;
            const std::string nm = arm == 0 ? "(a) the signed spend of F2" : "(c) FT's T1";
            const int p = e.NewPeer();
            e.proc.ProcessMessage(p, CNetMessage("tx", t->Serialize()));
            G11_ROW("P2", !e.mempool.Exists(t->GetHash()), nm << " from a peer is not admitted");
            G11_ROW("P2", e.pm.GetMisbehaviorScore(p) == 0, nm << ": the peer's misbehaviour score is unchanged (" << e.pm.GetMisbehaviorScore(p) << ")");
            G11_ROW("P2", e.relay.AlreadyHave(t->GetHash(), e.mempool) && !e.mempool.Exists(t->GetHash()),
                    nm << ": the txid is marked rejected");
        }
    }
    {   // (b) an absent in-range input: not admitted, unscored, NOT marked.
        RelayEnv e;
        CTransactionRef b = SpendTx(e.Absent, kOut, e.owner);
        const int p = e.NewPeer();
        e.proc.ProcessMessage(p, CNetMessage("tx", b->Serialize()));
        G11_ROW("P2", !e.mempool.Exists(b->GetHash()), "(b) a spend of an absent in-range outpoint is not admitted");
        G11_ROW("P2", e.pm.GetMisbehaviorScore(p) == 0, "(b) the peer's score is unchanged (" << e.pm.GetMisbehaviorScore(p) << ")");
        G11_ROW("P2", !e.relay.AlreadyHave(b->GetHash(), e.mempool), "(b) the txid is not marked rejected");
    }
    {   // (d) FT's T1 with its input already spent in the pool: dropped, unscored, unmarked.
        RelayEnv e;
        CTransaction conflict;
        conflict.nVersion = 1; conflict.nLockTime = 0;
        conflict.vin.push_back(CTxIn(CoinC(), std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        conflict.vout.push_back(CTxOut(99 * COIN, FillP2PKH(0x04)));
        CTransactionRef cf = MakeTransactionRef(conflict);
        std::string perr;
        BOOST_REQUIRE_MESSAGE(e.mempool.AddTx(cf, COIN, time(nullptr), N, &perr, true), "set-up: the conflicting pool entry: " << perr);
        CTransactionRef c = MakeTransactionRef(BuildT1(1, kFtCounter));
        const int p = e.NewPeer();
        e.proc.ProcessMessage(p, CNetMessage("tx", c->Serialize()));
        G11_ROW("P2", !e.mempool.Exists(c->GetHash()), "(d) FT's T1 with a pool conflict is not admitted");
        G11_ROW("P2", e.pm.GetMisbehaviorScore(p) == 0, "(d) the peer's score is unchanged (" << e.pm.GetMisbehaviorScore(p) << ")");
        G11_ROW("P2", !e.relay.AlreadyHave(c->GetHash(), e.mempool), "(d) the txid is not marked rejected (dropped at the pool-conflict pre-check)");
    }
    G11_DONE("P2");
}

// ---- P3: the template's per-transaction re-check ---------------------------------------------
namespace {
std::vector<uint8_t> MinerAddr() {
    std::vector<uint8_t> a(21, 0x1E);
    for (int i = 1; i < 21; ++i) a[i] = 0x42;
    return a;
}
CMIKCoinbaseData MinerMik() {
    CMIKCoinbaseData m;
    m.hasMIK = true;
    m.isRegistration = false;
    for (int i = 0; i < 20; ++i) m.identity.data[i] = (uint8_t)(0xA0 + i);
    m.signature.resize(DFMP::MIK_SIGNATURE_SIZE);
    for (size_t i = 0; i < m.signature.size(); ++i) m.signature[i] = (uint8_t)((i * 7 + 3) & 0xFF);
    return m;
}
size_t TemplateTxCount(CMiningController& miner, CTxMemPool& pool, CUTXOSet& utxo, int height, std::string& err) {
    CMIKCoinbaseData mik;
    std::optional<CBlockTemplate> tpl = miner.CreateBlockTemplate(
        pool, utxo, FillHash(0x44), (uint32_t)height, Dilithion::g_chainParams->genesisNBits, MinerAddr(), mik, err);
    if (!tpl.has_value()) return 0;
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    std::string de;
    if (!v.DeserializeBlockTransactions(tpl->block, txs, de)) return 0;
    return txs.size();
}
}  // namespace

BOOST_AUTO_TEST_CASE(policy_reserved_range_template) {
    // (a) controller path, behaviour: transactions that reach the pool without admission
    // (the disconnect-return route, AddTx with bypass) are left out of the template.
    for (int h : {N - 1, N}) {
        PFx f;
        CTxMemPool pool;
        CTransactionRef a = SpendTx(f.F2, PFx::kOut, f.owner);
        CTransactionRef c = MakeTransactionRef(BuildT1(1, kFtCounter));
        CTransactionRef ctl = SpendTx(f.Ord, PFx::kOut, f.owner);
        std::string e;
        BOOST_REQUIRE_MESSAGE(pool.AddTx(a, COIN / 100, time(nullptr), h, &e, true), "set-up: " << e);
        BOOST_REQUIRE_MESSAGE(pool.AddTx(c, COIN, time(nullptr), h, &e, true), "set-up: " << e);
        BOOST_REQUIRE_MESSAGE(pool.AddTx(ctl, COIN / 100, time(nullptr), h, &e, true), "set-up: " << e);
        CMiningController miner(1);
        const size_t n = TemplateTxCount(miner, pool, f.utxo, h, e);
        G11_ROW("P3", n == 2, "(a) at height " << h << " the template holds the coinbase and the honest control only (" << n
                << " transactions; " << e << ")");
        G11_ROW("P3", pool.Exists(a->GetHash()) && pool.Exists(c->GetHash()),
                "(a) the skipped transactions stay in the pool (they expire there)");
    }
    // (b) the two node builders, source guard: the call to CheckTransaction in each builder's
    // per-transaction loop is followed by a continue on failure, before the transaction is added.
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        size_t pos = code.find("validator.CheckTransaction(*tx, *utxoSet");
        if (pos == std::string::npos) pos = code.find("validator.CheckTransaction(*tx, utxoSet");
        BOOST_REQUIRE_MESSAGE(pos != std::string::npos, "P3: the builder's CheckTransaction call is in " << file);
        const size_t brace = code.find('{', pos);
        const size_t cont = code.find("continue;", brace);
        const size_t close = code.find('}', brace);
        G11_ROW("P3", brace != std::string::npos && cont != std::string::npos && cont < close,
                "(b) in " << file << " the CheckTransaction call is followed by a continue on failure");
    }
    G11_DONE("P3");
}

// ---- P4: the arrival fee path keeps v4.5.2 parity ------------------------------------------------
BOOST_AUTO_TEST_CASE(policy_reserved_range_fee_path) {
    PFx f;
    CTransactionValidator v;
    for (const char* which : {"Q", "F2"}) {
        const COutPoint& op = which[0] == 'Q' ? f.Q : f.F2;
        CTransactionRef t = SpendTx(op, (which[0] == 'Q' ? 10 * COIN : 100 * COIN) - 1000000, f.owner);
        CAmount fee = 0; std::string e;
        const bool ok = v.CheckTransactionInputs(*t, f.utxo, N, fee, e);
        G11_ROW("P4", ok, "CheckTransactionInputs on a spend of " << which << " succeeds (" << e << ")");
    }
    G11_DONE("P4");
}

// ---- P5: gettxout ----------------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(policy_reserved_range_gettxout) {
    PFx f;
    const std::string dbPath = f.path + "_rpcdb";
    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(dbPath, true));
    CChainState cs;
    CRPCServer srv(0);
    srv.RegisterBlockchain(&db);
    srv.RegisterChainState(&cs);
    srv.RegisterUTXOSet(&f.utxo);
    auto get = [&](const COutPoint& o) {
        return srv.InvokeRPCForTest("gettxout", "{\"txid\":\"" + o.hash.GetHex() + "\",\"n\":" + std::to_string(o.n) + "}");
    };
    const std::string rF2 = get(f.F2), rQ = get(f.Q), rF3 = get(f.F3);
    G11_ROW("P5", rF2 == "null", "gettxout on F2 is null, got: " << rF2);
    G11_ROW("P5", rQ == "null", "gettxout on Q is null, got: " << rQ);
    G11_ROW("P5", rF3 != "null" && !rF3.empty(), "gettxout on F3 (a near miss) finds the coin, got: " << rF3);
    db.Close();
    RemoveDir(dbPath);
    G11_DONE("P5");
}

// ---- P6: every route that runs CheckTransaction ------------------------------------------------------------
BOOST_AUTO_TEST_CASE(policy_reserved_range_routes) {
    PFx f;
    CTxMemPool pool;
    const std::string dbPath = f.path + "_rpcdb";
    CBlockchainDB db;
    BOOST_REQUIRE(db.Open(dbPath, true));
    CChainState cs;
    // A chain object with a tip at N so that GetHeight() is N.
    CBlockIndex* parent = nullptr;
    for (int ht = 0; ht <= N; ++ht) {
        uint256 hh; std::memset(hh.data, 0, 32);
        hh.data[0] = (uint8_t)(ht & 0xFF); hh.data[1] = (uint8_t)((ht >> 8) & 0xFF); hh.data[2] = 0x94;
        auto idx = std::make_unique<CBlockIndex>();
        idx->pprev = parent; idx->nHeight = ht; idx->phashBlock = hh;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        BOOST_REQUIRE(cs.AddBlockIndex(hh, std::move(idx)));
        parent = cs.GetBlockIndex(hh);
    }
    cs.SetTip(parent);
    BOOST_REQUIRE_EQUAL(cs.GetHeight(), N);

    CRPCServer srv(0);
    srv.RegisterBlockchain(&db);
    srv.RegisterChainState(&cs);
    srv.RegisterUTXOSet(&f.utxo);
    srv.RegisterMempool(&pool);
    CRestAPI rest;
    rest.RegisterUTXOSet(&f.utxo);
    rest.RegisterChainState(&cs);
    rest.RegisterMempool(&pool);
    x402::CVerifiedMempoolAcceptance vma;
    vma.RegisterUTXOSet(&f.utxo);
    vma.RegisterMempool(&pool);
    vma.RegisterChainState(&cs);

    CWallet rw;
    BOOST_REQUIRE(rw.GenerateNewKey());
    const std::string recipient = rw.GetNewAddress().ToString();
    CTransactionRef a = SpendTx(f.F2, PFx::kOut, f.owner);
    CTransactionRef c = MakeTransactionRef(BuildT1(1, kFtCounter));
    struct Arm { const char* name; CTransactionRef tx; const char* text; };
    const Arm arms[] = { {"(a) the signed spend of F2", a, "non-existent UTXO"},
                         {"(c) FT's T1", c, "Transaction id is in the reserved range"} };
    for (const Arm& m : arms) {
        const std::string hex = HexStr(m.tx->Serialize());
        bool admittedAnywhere = false;
        auto between = [&]() { if (pool.Exists(m.tx->GetHash())) { admittedAnywhere = true; pool.RemoveTx(m.tx->GetHash()); } };
        {   // raw submit
            std::string msg; bool threw = false;
            try { (void)srv.InvokeRPCForTest("sendrawtransaction", "{\"hex\":\"" + hex + "\"}"); }
            catch (const std::exception& ex) { threw = true; msg = ex.what(); }
            G11_ROW("P6", threw && Has(msg, "Transaction validation failed") && Has(msg, m.text),
                    "sendrawtransaction " << m.name << ": refused with the policy text inside its wrapper (threw=" << threw << " " << msg << ")");
        }
        between();
        {   // testmempoolaccept (server.cpp:7703)
            std::string out;
            try { out = srv.InvokeRPCForTest("testmempoolaccept", "{\"rawtxs\":[\"" + hex + "\"]}"); }
            catch (const std::exception& ex) { out = std::string("threw: ") + ex.what(); }
            G11_ROW("P6", Has(out, "\"allowed\":false") && Has(out, "Transaction validation failed") && Has(out, m.text),
                    "testmempoolaccept " << m.name << ": refused with the policy text (" << out << ")");
        }
        between();
        {   // REST broadcast
            const std::string out = rest.HandleRequest("POST", "/api/v1/broadcast", "{\"rawtx\":\"" + hex + "\"}", "127.0.0.1");
            G11_ROW("P6", Has(out, "Transaction validation failed") && Has(out, m.text),
                    "REST broadcast " << m.name << ": refused with the policy text (" << out << ")");
        }
        between();
        {   // payment verify
            x402::VerifyResult vr;
            const bool handled = vma.VerifyPayment(hex, recipient, 1, vr);
            G11_ROW("P6", handled && !vr.valid && Has(vr.reason, m.text),
                    "payment verify " << m.name << ": refused with the policy text (valid=" << vr.valid << " " << vr.reason << ")");
        }
        between();
        {   // payment settle
            x402::SettlementResult sr;
            const bool handled = vma.SettlePayment(hex, recipient, 1, sr);
            G11_ROW("P6", handled && !sr.success && Has(sr.error, m.text),
                    "payment settle " << m.name << ": refused with the policy text (success=" << sr.success << " " << sr.error << ")");
        }
        between();
        G11_ROW("P6", !admittedAnywhere, m.name << ": nothing entered the pool on any route");
    }
    db.Close();
    RemoveDir(dbPath);
    G11_DONE("P6");
}

// ---- E1-E3: enumerators --------------------------------------------------------------------------------------------
namespace {
struct EFx {
    ParamsCopy pc;
    std::string path;
    CUTXOSet utxo;
    CWallet wallet;
    CDilithiumAddress owner;
    std::set<COutPoint> ten, others;   // others: the outputs of the applied block
    COutPoint F2, F3, Q, F5;
    EFx() {
        path = TempDir("e");
        BOOST_REQUIRE(utxo.Open(path, true));
        BOOST_REQUIRE(wallet.GenerateNewKey());
        owner = wallet.GetNewAddress();
        const std::vector<uint8_t> spk = WalletCrypto::CreateScriptPubKey(CWallet::GetPubKeyHashFromAddress(owner));
        for (int i = 0; i < 10; ++i) {
            const COutPoint o(FillHash((uint8_t)(0xD0 + i)), 0);
            BOOST_REQUIRE(utxo.AddUTXO(o, CTxOut(10 * COIN, spk), 1, false));
            ten.insert(o);
        }
        F2 = InRangeOutpoint(0x91);
        F3 = NearMissOutpoint(0x92);
        BOOST_REQUIRE(utxo.AddUTXO(F2, CTxOut(10 * COIN, spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(F3, CTxOut(10 * COIN, spk), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        // ParsingValue at Q.
        const uint256 q2 = HashOf(0x60);
        std::vector<uint8_t> p(40, 0x5C);
        auto put32 = [&](size_t off, uint32_t x) { for (int i = 0; i < 4; ++i) p[off + i] = (uint8_t)(x >> (8 * i)); };
        put32(0, 1); p[4] = 0;
        for (int i = 0; i < 8; ++i) p[5 + i] = (uint8_t)((uint64_t)(10 * COIN) >> (8 * i));
        put32(13, 55);
        BOOST_REQUIRE(utxo.WriteFramedUndoForTesting(q2, p));
        Q = InRangeOutpointOf(q2);
        // F5: an in-range outpoint derived from an applied block's hash; its value does not parse.
        const COutPoint s(FillHash(0xB2), 0);
        BOOST_REQUIRE(utxo.AddUTXO(s, CTxOut(100 * COIN, spk), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        const uint256 hA5 = HashOf(0xA5);
        CTransaction cb;
        cb.nVersion = 1; cb.nLockTime = 0;
        cb.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, 3, 0, 0, 0}));
        cb.vout.push_back(CTxOut(1 * COIN, FillP2PKH(0x01)));
        CTransaction sp;
        sp.nVersion = 1; sp.nLockTime = 0;
        sp.vin.push_back(CTxIn(s, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        sp.vout.push_back(CTxOut(90 * COIN, FillP2PKH(0x02)));
        std::vector<CTransactionRef> txs = { MakeTransactionRef(cb), MakeTransactionRef(sp) };
        CBlock blk;
        blk.nVersion = 1; blk.nTime = (uint32_t)time(nullptr); blk.nBits = 0x1d00ffff; blk.nNonce = 0;
        std::vector<uint8_t> vtx;
        vtx.push_back((uint8_t)txs.size());
        for (const auto& t : txs) { const std::vector<uint8_t> td = t->Serialize(); vtx.insert(vtx.end(), td.begin(), td.end()); }
        blk.vtx = vtx;
        CBlockValidator bv;
        blk.hashMerkleRoot = bv.BuildMerkleRoot(txs);
        BOOST_REQUIRE(utxo.ApplyBlock(blk, 3, hA5));
        others.insert(COutPoint(txs[0]->GetHash(), 0));
        others.insert(COutPoint(txs[1]->GetHash(), 0));
        F5 = InRangeOutpointOf(hA5);
    }
    ~EFx() { utxo.Close(); RemoveDir(path); }

    std::set<COutPoint> YieldSet() {
        std::set<COutPoint> y;
        utxo.ForEach([&](const COutPoint& o, const CUTXOEntry&) { y.insert(o); return true; });
        return y;
    }
    std::set<COutPoint> OwnerCoins() const { std::set<COutPoint> e = ten; e.insert(F3); return e; }
    std::set<COutPoint> Expected() const { std::set<COutPoint> e = OwnerCoins(); e.insert(others.begin(), others.end()); return e; }
};
}  // namespace

BOOST_AUTO_TEST_CASE(enumerators_skip_undo_key_range) {
    EFx f;
    const std::set<COutPoint> y = f.YieldSet();
    const std::set<COutPoint> want = f.Expected();
    G11_ROW("E1", y.count(f.Q) == 0, "ForEach never yields Q (ParsingValue)");
    G11_ROW("E1", y.count(f.F2) == 0, "ForEach never yields F2");
    G11_ROW("E1", y.count(f.F5) == 0, "ForEach never yields F5");
    G11_ROW("E1", y == want, "ForEach yields the ten coins, F3 and the applied block's two outputs: yielded " << y.size() << ", expected " << want.size());
    // getholdercount and gettopholders agree with a recount.
    {
        const std::string dbPath = f.path + "_rpcdb";
        CBlockchainDB db;
        BOOST_REQUIRE(db.Open(dbPath, true));
        CChainState cs;
        CRPCServer srv(0);
        srv.RegisterBlockchain(&db);
        srv.RegisterChainState(&cs);
        srv.RegisterUTXOSet(&f.utxo);
        const std::string hc = srv.InvokeRPCForTest("getholdercount", "{}");
        nlohmann::json j = nlohmann::json::parse(hc, nullptr, false);
        G11_ROW("E1", !j.is_discarded() && j.contains("utxos") && j["utxos"].get<uint64_t>() == want.size(),
                "getholdercount's utxo total equals the recount " << want.size() << ", got: " << hc);
        const std::string th = srv.InvokeRPCForTest("gettopholders", "{}");
        nlohmann::json t = nlohmann::json::parse(th, nullptr, false);
        G11_ROW("E2", !t.is_discarded() && t.contains("utxos") && t["utxos"].get<uint64_t>() == want.size(),
                "gettopholders counts " << want.size() << " utxos (F2 absent), got: " << th);
        db.Close();
        RemoveDir(dbPath);
    }
    G11_DONE("E1");
    // E2: the REST address scan and the wallet's scan.
    {
        CRestAPI rest;
        rest.RegisterUTXOSet(&f.utxo);
        CChainState cs;
        BuildTip(cs, 5, 0x96);
        rest.RegisterChainState(&cs);
        const std::string out = rest.HandleRequest("GET", "/api/v1/utxos/" + f.owner.ToString(), "", "127.0.0.1");
        G11_ROW("E2", CountOf(out, "\"txid\"") == f.OwnerCoins().size(),
                "the REST address scan lists " << f.OwnerCoins().size() << " coins (F2 absent), got " << CountOf(out, "\"txid\"") << ": " << out);
    }
    {
        CWallet w;
        BOOST_REQUIRE(w.GenerateNewKey());
        // The wallet that owns the address scans the set: it must find the same coins.
        const bool scanned = f.wallet.ScanUTXOs(f.utxo);
        BOOST_REQUIRE(scanned);
        const CAmount bal = f.wallet.GetAvailableBalance(f.utxo, N);
        G11_ROW("E2", bal == (CAmount)(f.OwnerCoins().size() * 10 * COIN),
                "the wallet's scan balance is the " << f.OwnerCoins().size() << " listed coins, got " << bal);
    }
    G11_DONE("E2");
    {   // E3: UpdateStats, VerifyConsistency, Clear: identical before and after.
        EFx g;
        // Pinned to this base's answers, which the change must not move: UpdateStats counts every
        // parseable value (the ten coins, F2, F3, Q and the applied block's two outputs: 15);
        // VerifyConsistency is false (the value at F5 does not parse); Clear empties the set.
        const bool us = g.utxo.UpdateStats();
        G11_ROW("E3", us && g.utxo.GetUTXOCount() == 15, "UpdateStats succeeds and counts 15 (count " << g.utxo.GetUTXOCount() << ")");
        bool vc; { Capture cap; vc = g.utxo.VerifyConsistency(); }
        G11_ROW("E3", !vc, "VerifyConsistency answers false, as on the base");
        G11_ROW("E3", g.utxo.Clear() && g.utxo.GetUTXOCount() == 0, "Clear empties the set");
        G11_DONE("E3");
    }
}

// ---- O7: the node's own swap commands -----------------------------------------------------------------------------------
namespace {
struct SwapEnv {
    ParamsCopy pc{0};   // scriptV2 active from height 0
    std::string path;
    CUTXOSet utxo;
    CWallet wallet;
    CTxMemPool pool;
    CChainState cs;
    CBlockchainDB db;
    std::string dbPath;
    CRPCServer srv{0};
    CDilithiumAddress own;
    COutPoint F2h, F3h;
    SwapEnv() {
        path = TempDir("s");
        BOOST_REQUIRE(utxo.Open(path, true));
        BOOST_REQUIRE(wallet.GenerateNewKey());
        own = wallet.GetNewAddress();
        dbPath = path + "_db";
        BOOST_REQUIRE(db.Open(dbPath, true));
        CBlockIndex* parent = nullptr;
        for (int ht = 0; ht <= 20; ++ht) {
            uint256 hh; std::memset(hh.data, 0, 32);
            hh.data[0] = (uint8_t)ht; hh.data[2] = 0x95;
            auto idx = std::make_unique<CBlockIndex>();
            idx->pprev = parent; idx->nHeight = ht; idx->phashBlock = hh;
            idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
            BOOST_REQUIRE(cs.AddBlockIndex(hh, std::move(idx)));
            parent = cs.GetBlockIndex(hh);
        }
        cs.SetTip(parent);
        // F2h and F3h: F2 and F3 made as HTLC-script outputs.
        HTLCParameters hp;
        hp.hash_lock.assign(32, 0x7A);
        hp.claim_pubkey_hash = CWallet::GetPubKeyHashFromAddress(own);
        hp.refund_pubkey_hash = CWallet::GetPubKeyHashFromAddress(own);
        hp.timeout_height = 100;
        const CScript hs = CreateHTLCScript(hp);
        const std::vector<uint8_t> spk(hs.begin(), hs.end());
        F2h = InRangeOutpoint(0x91);
        F3h = NearMissOutpoint(0x92);
        BOOST_REQUIRE(utxo.AddUTXO(F2h, CTxOut(10 * COIN, spk), 1, false));
        BOOST_REQUIRE(utxo.AddUTXO(F3h, CTxOut(10 * COIN, spk), 1, false));
        BOOST_REQUIRE(utxo.Flush());
        srv.RegisterWallet(&wallet);
        srv.RegisterMempool(&pool);
        srv.RegisterUTXOSet(&utxo);
        srv.RegisterChainState(&cs);
        srv.RegisterBlockchain(&db);
    }
    ~SwapEnv() { utxo.Close(); db.Close(); RemoveDir(dbPath); RemoveDir(path); }

    // The outcome of one command: the exception text, or "returned: <result>".
    std::string Call(const std::string& method, const std::string& params) {
        try { return "returned: " + srv.InvokeRPCForTest(method, params); }
        catch (const std::exception& e) { return std::string("threw: ") + e.what(); }
    }
};
}  // namespace

BOOST_AUTO_TEST_CASE(swap_refuses_reserved_funding) {
    SwapEnv e;
    const std::string kRefusal = "HTLC funding output is in the reserved range (tier G11); it cannot be claimed or refunded";
    const std::string kBadId = "Invalid their_htlc_txid: expected 64 hex characters";
    const std::string idF2 = e.F2h.hash.GetHex();
    const std::string idF3 = e.F3h.hash.GetHex();
    const std::string preimage(64, '7');
    const size_t poolBefore = e.pool.Size();
    const std::string swapsBefore = e.Call("listswaps", "{}");

    auto refused = [&](const std::string& what, const std::string& out) {
        G11_ROW("O7", Has(out, "threw: ") && Has(out, kRefusal), what << " throws the reserved-range text, got: " << out);
    };
    refused("decodehtlc with F2h as the funding output", e.Call("decodehtlc", "{\"htlc_txid\":\"" + idF2 + "\",\"vout\":0}"));
    refused("claimhtlc with F2h", e.Call("claimhtlc", "{\"htlc_txid\":\"" + idF2 + "\",\"htlc_vout\":0,\"preimage\":\"" + preimage + "\"}"));
    refused("refundhtlc with F2h", e.Call("refundhtlc", "{\"htlc_txid\":\"" + idF2 + "\",\"htlc_vout\":0}"));
    G11_ROW("O7", e.pool.Size() == poolBefore, "nothing was built or broadcast: the pool is unchanged (" << poolBefore << " -> " << e.pool.Size() << ")");

    auto accept = [&](const std::string& theirTxid) {
        return e.Call("acceptswap",
                      "{\"hash_lock\":\"" + std::string(64, 'a') + "\",\"amount\":1.5,\"their_htlc_txid\":\"" + theirTxid +
                      "\",\"their_htlc_vout\":0,\"their_claim_address\":\"" + e.own.ToString() +
                      "\",\"timeout_blocks\":192,\"their_chain\":\"dil\",\"receive_amount\":1.0}");
    };
    refused("acceptswap with their_htlc_txid equal to F2h's id", accept(idF2));
    G11_ROW("O7", e.pool.Size() == poolBefore, "acceptswap created no HTLC: the pool is unchanged");
    G11_ROW("O7", e.Call("listswaps", "{}") == swapsBefore, "acceptswap recorded no swap");
    // The format arms.
    for (const auto& arm : std::vector<std::pair<std::string, std::string>>{
             {"a two-character prefix (66 characters)", "00" + idF2},
             {"a leading space", " " + idF2.substr(0, 63)},
             {"a 63-character string", idF2.substr(0, 63)}}) {
        const std::string out = accept(arm.second);
        G11_ROW("O7", Has(out, "threw: ") && Has(out, kBadId), "acceptswap with " << arm.first << " throws the format text, got: " << out);
    }
    {   // upper case: refused by shape.
        std::string up = idF2;
        for (char& ch : up) ch = (char)toupper((unsigned char)ch);
        refused("acceptswap with F2h's id in upper case", accept(up));
    }
    G11_ROW("O7", e.pool.Size() == poolBefore && e.Call("listswaps", "{}") == swapsBefore,
            "the format arms created no HTLC and recorded no swap");
    // F3h (a near miss): each command gives the base's own answer, never the reserved-range text.
    {
        const std::string out = e.Call("decodehtlc", "{\"htlc_txid\":\"" + idF3 + "\",\"vout\":0}");
        G11_ROW("O7", !Has(out, kRefusal) && Has(out, "returned: "), "decodehtlc with F3h gives the base's own answer, got: " << out);
        const std::string c = e.Call("claimhtlc", "{\"htlc_txid\":\"" + idF3 + "\",\"htlc_vout\":0,\"preimage\":\"" + preimage + "\"}");
        G11_ROW("O7", !Has(c, kRefusal), "claimhtlc with F3h gives the base's own answer, got: " << c);
        const std::string r = e.Call("refundhtlc", "{\"htlc_txid\":\"" + idF3 + "\",\"htlc_vout\":0}");
        G11_ROW("O7", !Has(r, kRefusal), "refundhtlc with F3h gives the base's own answer, got: " << r);
        const std::string a = accept(idF3);
        G11_ROW("O7", !Has(a, kRefusal) && !Has(a, kBadId), "acceptswap with F3h's id gives the base's own answer, got: " << a);
    }
    G11_DONE("O7");
}


// ---- I1, I5, B5: the read cache follows the undo-data writes ------------------------------------------
namespace {
CBlock BlockOfTxs(const std::vector<CTransactionRef>& txs) {
    CBlock blk;
    blk.nVersion = 1; blk.nTime = (uint32_t)time(nullptr); blk.nBits = 0x1d00ffff; blk.nNonce = 0;
    std::vector<uint8_t> vtx;
    vtx.push_back((uint8_t)txs.size());
    for (const auto& t : txs) { const std::vector<uint8_t> td = t->Serialize(); vtx.insert(vtx.end(), td.begin(), td.end()); }
    blk.vtx = vtx;
    CBlockValidator bv;
    blk.hashMerkleRoot = bv.BuildMerkleRoot(txs);
    return blk;
}
CTransactionRef CoinbaseAt(uint32_t h, uint8_t fill) {
    CTransaction cb;
    cb.nVersion = 1; cb.nLockTime = 0;
    cb.vin.push_back(CTxIn(COutPoint(), std::vector<uint8_t>{0x04, (uint8_t)h, 0, 0, 0}));
    cb.vout.push_back(CTxOut(1 * COIN, FillP2PKH(fill)));
    return MakeTransactionRef(cb);
}
// ParsingValue: a 72-byte value at the in-range outpoint derived from `hash`.
COutPoint WriteParsingValue(CUTXOSet& utxo, const uint256& hash) {
    std::vector<uint8_t> p(40, 0x5C);
    auto put32 = [&](size_t off, uint32_t x) { for (int i = 0; i < 4; ++i) p[off + i] = (uint8_t)(x >> (8 * i)); };
    put32(0, 1); p[4] = 0;
    for (int i = 0; i < 8; ++i) p[5 + i] = (uint8_t)((uint64_t)(10 * COIN) >> (8 * i));
    put32(13, 55);
    BOOST_REQUIRE(utxo.WriteFramedUndoForTesting(hash, p));
    return InRangeOutpointOf(hash);
}
}  // namespace

BOOST_AUTO_TEST_CASE(utxo_cache_follows_undo_data_writes) {
    {   // I1 (the UndoBlock arm): a cached answer at a record key does not outlive the record's delete.
        const std::string path = TempDir("i1");
        CUTXOSet u;
        BOOST_REQUIRE(u.Open(path, true));
        const uint256 q2 = HashOf(0x60);
        const COutPoint Q = WriteParsingValue(u, q2);
        CUTXOEntry e;
        BOOST_REQUIRE_MESSAGE(u.LookupUTXO(Q, e) == CUTXOSet::LookupResult::FOUND, "set-up: LookupUTXO(Q) is FOUND (cached)");
        BOOST_REQUIRE(u.WriteFramedUndoForTesting(q2, std::vector<uint8_t>{0, 0, 0, 0}));
        const CBlock bq = BlockOfTxs({CoinbaseAt(3, 0x01)});
        G11_ROW("I1", u.UndoBlock(bq, q2), "UndoBlock of a coinbase-only block succeeds");
        G11_ROW("I1", u.LookupUTXO(Q, e) == CUTXOSet::LookupResult::NOT_FOUND, "after UndoBlock, LookupUTXO(Q) is NOT_FOUND");
        u.Close();
        BOOST_REQUIRE(u.Open(path, false));
        G11_ROW("I1", u.LookupUTXO(Q, e) == CUTXOSet::LookupResult::NOT_FOUND, "after a reopen, LookupUTXO(Q) is NOT_FOUND");
        u.Close();
        RemoveDir(path);
        G11_DONE("I1");
    }
    {   // I5 (the ApplyBlock arm): applying a block overwrites the value at its record key; the cache must follow.
        const std::string path = TempDir("i5");
        CUTXOSet u;
        BOOST_REQUIRE(u.Open(path, true));
        const COutPoint ord(FillHash(0xB3), 0);
        BOOST_REQUIRE(u.AddUTXO(ord, CTxOut(100 * COIN, FillP2PKH(0x44)), 1, false));
        BOOST_REQUIRE(u.Flush());
        const uint256 hB = HashOf(0x70);
        const COutPoint PB = WriteParsingValue(u, hB);
        CUTXOEntry e;
        BOOST_REQUIRE_MESSAGE(u.LookupUTXO(PB, e) == CUTXOSet::LookupResult::FOUND, "set-up: LookupUTXO(P_B) is FOUND (cached)");
        CTransaction sp;
        sp.nVersion = 1; sp.nLockTime = 0;
        sp.vin.push_back(CTxIn(ord, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        sp.vout.push_back(CTxOut(90 * COIN, FillP2PKH(0x02)));
        const CBlock b = BlockOfTxs({CoinbaseAt(4, 0x01), MakeTransactionRef(sp)});
        BOOST_REQUIRE_MESSAGE(u.ApplyBlock(b, 4, hB), "set-up: ApplyBlock of a block spending an ordinary coin");
        G11_ROW("I5", u.LookupUTXO(PB, e) != CUTXOSet::LookupResult::FOUND,
                "after ApplyBlock, LookupUTXO(P_B) is not FOUND");
        u.Close();
        RemoveDir(path);
        G11_DONE("I5");
    }
}

namespace {
// Body of the function whose signature starts at `sig` (balanced braces).
std::string BodyOf(const std::string& code, const std::string& sig) {
    const size_t at = code.find(sig);
    BOOST_REQUIRE_MESSAGE(at != std::string::npos, "B5: found " << sig);
    const size_t open = code.find('{', at);
    int depth = 0;
    for (size_t i = open; i < code.size(); ++i) {
        if (code[i] == '{') ++depth;
        else if (code[i] == '}' && --depth == 0) return code.substr(open, i - open + 1);
    }
    BOOST_REQUIRE_MESSAGE(false, "B5: unbalanced " << sig);
    return std::string();
}
size_t CountWord(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size())) {
        const bool pre = p > 0 && (isalnum((unsigned char)hay[p - 1]) || hay[p - 1] == '_');
        if (!pre) ++n;
    }
    return n;
}
}  // namespace

// ---- B5: the source guard for I-2 --------------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(utxo_cache_drop_source_guard) {
    const std::string code = SourceScan::StripComments(SourceScan::ReadFile(SourceScan::FindSrcDir() + "/node/utxo_set.cpp"));
    const std::string upd = BodyOf(code, "void CUTXOSet::UpdateCache(");
    // (1) the read cache is written only inside UpdateCache.
    for (const char* w : {"cache[", "cache.emplace(", "cache.insert("}) {
        G11_ROW("B5", CountWord(code, w) == CountWord(upd, w),
                "(1) '" << w << "' appears only inside UpdateCache (file " << CountWord(code, w) << ", UpdateCache " << CountWord(upd, w) << ")");
    }
    // (2) UpdateCache holds no outpoint-shape test.
    G11_ROW("B5", !Has(upd, "IsUndoRange") && !Has(upd, "0x6E") && !Has(upd, "ndo_"),
            "(2) UpdateCache contains no outpoint-shape test");
    // (3) DropCachedLookupAtKey is called exactly twice, each with the undo key, after the loop of its function.
    const std::string call = "DropCachedLookupAtKey(undoKey)";
    G11_ROW("B5", CountWord(code, "DropCachedLookupAtKey(") == 3 && CountWord(code, call) == 2,
            "(3) one definition and exactly two calls with undoKey (" << CountWord(code, "DropCachedLookupAtKey(") << " mentions, "
            << CountWord(code, call) << " calls)");
    const std::string ab = BodyOf(code, "bool CUTXOSet::ApplyBlock(");
    const std::string ub = BodyOf(code, "bool CUTXOSet::UndoBlock(");
    G11_ROW("B5", CountOf(ab, call) == 1 && CountOf(ub, call) == 1, "(3) one call in ApplyBlock and one in UndoBlock");
    const size_t aCall = ab.find(call), aLast = ab.rfind("UpdateCache(");
    G11_ROW("B5", aCall != std::string::npos && aLast != std::string::npos && aCall > aLast && aCall < ab.find("batch.Put(undoKey"),
            "(3) in ApplyBlock the call follows the transaction loop's last UpdateCache and precedes the undo-data write");
    const size_t uCall = ub.find(call), uLast = ub.rfind("UpdateCache("), uDel = ub.find("batch.Delete(undoKey)");
    G11_ROW("B5", uCall != std::string::npos && uLast != std::string::npos && uCall > uLast && uCall < uDel &&
                  uCall > ub.find("Insufficient undo data (script length)"),
            "(3) in UndoBlock the call is on the main path: after the restore loop, before the undo-data delete");
    G11_DONE("B5");
}


// ---- O1-O3: the node wallet --------------------------------------------------------------------------------------------
namespace {
// A scratch wallet, UTXO set, pool and chain tip, with an RPC server over them.
struct WEnv {
    ParamsCopy pc{0};
    std::string path;
    CUTXOSet utxo;
    CWallet wallet;
    CTxMemPool pool;
    CChainState cs;
    CRPCServer srv{0};
    CDilithiumAddress own;
    static constexpr unsigned int kHeight = 20;
    WEnv() {
        path = TempDir("w");
        BOOST_REQUIRE(utxo.Open(path, true));
        BOOST_REQUIRE(wallet.GenerateNewKey());
        own = wallet.GetNewAddress();
        BuildTip(cs, (int)kHeight, 0x96);
        srv.RegisterWallet(&wallet);
        srv.RegisterMempool(&pool);
        srv.RegisterUTXOSet(&utxo);
        srv.RegisterChainState(&cs);
    }
    ~WEnv() { utxo.Close(); RemoveDir(path); }
    // A confirmed coin (height 1) that pays the wallet, in the wallet's rows and the set.
    void AddCoin(const COutPoint& op, CAmount value) {
        const std::vector<uint8_t> spk = WalletCrypto::CreateScriptPubKey(CWallet::GetPubKeyHashFromAddress(own));
        BOOST_REQUIRE(wallet.AddTxOut(op.hash, op.n, value, own, 1));
        BOOST_REQUIRE(utxo.AddUTXO(op, CTxOut(value, spk), 1, false));
        BOOST_REQUIRE(utxo.Flush());
    }
    std::string Call(const std::string& method, const std::string& params) {
        try { return "returned: " + srv.InvokeRPCForTest(method, params); }
        catch (const std::exception& e) { return std::string("threw: ") + e.what(); }
    }
};

bool Listed(const std::vector<CWalletTx>& v, const COutPoint& op) {
    for (const auto& w : v) if (w.txid == op.hash && w.vout == op.n) return true;
    return false;
}
}  // namespace

BOOST_AUTO_TEST_CASE(resign_helper_bounds) {
    const std::string kErr = "Could not sign a transaction whose id is outside the reserved range";
    CTransaction base;
    base.nVersion = 1; base.nLockTime = 0;
    base.vin.push_back(CTxIn(COutPoint(FillHash(0xB1), 0), std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
    base.vout.push_back(CTxOut(COIN, FillP2PKH(0x02)));
    for (int k = 0; k <= 4; ++k) {
        CTransaction tx = base;
        int checks = 0, signs = 0;
        auto inRange = [&](const CTransaction&) { return checks++ < k; };
        auto signAgain = [&](CTransaction& t) { ++signs; t.vin[0].scriptSig = std::vector<uint8_t>{(uint8_t)signs}; return true; };
        std::string err;
        const bool ok = ResignWhileIdReserved(tx, inRange, signAgain, err);
        if (k <= 3) {
            G11_ROW("O1", ok && err.empty(), "k=" << k << ": returns true with no error");
            G11_ROW("O1", signs == k, "k=" << k << ": signs " << k << " extra times, got " << signs);
            const std::vector<uint8_t> want = k == 0 ? std::vector<uint8_t>() : std::vector<uint8_t>{(uint8_t)k};
            G11_ROW("O1", tx.vin[0].scriptSig == want, "k=" << k << ": the transaction holds the last signing's scriptSig");
        } else {
            G11_ROW("O1", !ok && err == kErr, "k=4: returns false with the error, got '" << err << "'");
            G11_ROW("O1", signs == 3 && checks == 4, "k=4: three extra signings and four id checks (" << signs << ", " << checks << ")");
        }
    }
    {   // a failing re-sign ends the loop and keeps the callee's error.
        CTransaction tx = base;
        int signs = 0;
        std::string err;
        const bool ok = ResignWhileIdReserved(tx, [](const CTransaction&) { return true; },
                                              [&](CTransaction&) { ++signs; err = "signing failed"; return false; }, err);
        G11_ROW("O1", !ok && signs == 1 && err == "signing failed", "a failing re-sign returns false at once with its own error");
    }
    {   // the predicate is fed the id of the CURRENT bytes (ComputeHash), never the memo (GetHash).
        CTransaction tx = base;
        tx.vin[0].scriptSig = std::vector<uint8_t>{0xEE};
        const uint256 memoPrimed = tx.GetHash();
        std::vector<uint256> seen, expected;
        std::string err;
        const bool ok = ResignWhileIdReserved(tx,
            [&](const CTransaction& t) { seen.push_back(t.ComputeHash()); return seen.size() <= 2; },
            [&](CTransaction& t) { t.vin[0].scriptSig = std::vector<uint8_t>{(uint8_t)(0x10 + expected.size())}; expected.push_back(t.ComputeHash()); return true; },
            err);
        G11_ROW("O1", ok && seen.size() == 3 && expected.size() == 2, "two re-signs, three id checks");
        G11_ROW("O1", seen.size() == 3 && expected.size() == 2 && seen[0] == memoPrimed && seen[1] == expected[0] && seen[2] == expected[1],
                "each check sees the id of the bytes just signed");
        G11_ROW("O1", seen.size() == 3 && seen[1] != seen[0] && seen[2] != seen[1], "each re-sign changed the id the check sees");
        G11_ROW("O1", tx.GetHash() == memoPrimed && tx.GetHash() != tx.ComputeHash(),
                "premise: GetHash() is the memo from before the re-signs and no longer the id of the bytes");
    }
    {   // the real signer: two signings of one transaction differ in scriptSig and in id.
        WEnv e;
        const COutPoint coin(FillHash(0xB2), 0);
        e.AddCoin(coin, 50 * COIN);
        CTransaction tx;
        tx.nVersion = 1; tx.nLockTime = 0;
        tx.vin.push_back(CTxIn(coin, std::vector<uint8_t>(), CTxIn::SEQUENCE_FINAL));
        tx.vout.push_back(CTxOut(49 * COIN, FillP2PKH(0x02)));
        std::string err;
        G11_ROW("O1", e.wallet.SignTransaction(tx, e.utxo, err), "the first signing succeeds: " << err);
        const std::vector<uint8_t> s1 = tx.vin[0].scriptSig;
        const uint256 id1 = tx.ComputeHash();
        G11_ROW("O1", e.wallet.SignTransaction(tx, e.utxo, err), "the second signing succeeds: " << err);
        G11_ROW("O1", tx.vin[0].scriptSig != s1 && tx.ComputeHash() != id1,
                "two signings of one transaction give different scriptSigs and different ids");
    }
    G11_DONE("O1");
}

BOOST_AUTO_TEST_CASE(resign_wiring_source_guard) {
    const std::string src = SourceScan::FindSrcDir();
    const std::string wal = SourceScan::StripComments(SourceScan::ReadFile(src + "/wallet/wallet.cpp"));
    const std::string srv = SourceScan::StripComments(SourceScan::ReadFile(src + "/rpc/server.cpp"));
    const std::string sign = BodyOf(wal, "bool CWallet::SignTransaction(");
    const std::string claim = BodyOf(srv, "std::string CRPCServer::RPC_ClaimHTLC(");
    const std::string refund = BodyOf(srv, "std::string CRPCServer::RPC_RefundHTLC(");
    const std::string call = "ResignWhileIdReserved(";
    // (a) each of the three signing places calls the helper, once, with the production predicate.
    for (const auto& b : std::vector<std::pair<const char*, const std::string*>>{
             {"SignTransaction", &sign}, {"RPC_ClaimHTLC", &claim}, {"RPC_RefundHTLC", &refund}}) {
        const std::string& body = *b.second;
        G11_ROW("O2", CountOf(body, call) == 1, b.first << " calls ResignWhileIdReserved once (" << CountOf(body, call) << ")");
        const size_t at = body.find(call);
        const std::string args = at == std::string::npos ? std::string() : body.substr(at, 160);
        G11_ROW("O2", Has(args, "IsUndoRangeTxid(") && Has(args, ".ComputeHash()") && !Has(args, ".GetHash()"),
                b.first << ": the predicate tests IsUndoRangeTxid of ComputeHash(), never the memo");
        const size_t sig = body.find("WalletCrypto::Sign(");
        G11_ROW("O2", sig != std::string::npos && at != std::string::npos && at > sig,
                b.first << ": the helper call follows the signing step");
    }
    G11_ROW("O2", sign.find("Post-sign verification failed") < sign.find(call),
            "SignTransaction: the helper call follows the post-sign verification");
    // The whole tree: the only places that sign a transaction input are these three.
    std::map<std::string, size_t> perFile;
    for (const auto& ent : std::filesystem::recursive_directory_iterator(src)) {
        if (!ent.is_regular_file()) continue;
        const std::string ext = ent.path().extension().string();
        if (ext != ".cpp" && ext != ".h") continue;
        const std::string rel = std::filesystem::relative(ent.path(), src).generic_string();
        if (rel.rfind("test/", 0) == 0) continue;
        const size_t n = CountOf(SourceScan::StripComments(SourceScan::ReadFile(ent.path().string())), "WalletCrypto::Sign(");
        if (n) perFile[rel] = n;
    }
    // wallet.cpp: the message signer and SignTransaction's loop; server.cpp: the claim and the refund.
    G11_ROW("O2", perFile.size() == 2 && perFile["wallet/wallet.cpp"] == 2 && perFile["rpc/server.cpp"] == 2,
            "WalletCrypto::Sign( is called only at the message signer, SignTransaction, claimhtlc and refundhtlc (" << perFile.size() << " files)");
    G11_DONE("O2");
}

// ---- B7: one definition pair of the range predicate ------------------------------------------------------------------
// No other compare of the first stored byte (0x6E) and no other "ndo_" literal exists in production code (src, outside
// src/test, the bundled json library and the wasm byte table); the lookup fix's five-byte key compare spells its
// prefix "undo_", which a preceding 'u' excludes. A second, narrower shape test (for example three bytes) at a policy
// site would pass every behaviour row on the reserved ids themselves; this scan is what tells it apart.
BOOST_AUTO_TEST_CASE(range_predicate_single_definition_source_guard) {
    namespace fs = std::filesystem;
    const std::string src = SourceScan::FindSrcDir();
    size_t defTxid = 0, defOutpoint = 0, firstByteCompares = 0, ndoLiterals = 0, files = 0;
    std::string sites;
    auto IsHex = [](char c) { return isxdigit(static_cast<unsigned char>(c)) != 0; };
    for (const auto& ent : fs::recursive_directory_iterator(src)) {
        if (!ent.is_regular_file()) continue;
        const std::string ext = ent.path().extension().string();
        if (ext != ".cpp" && ext != ".h") continue;
        const std::string rel = fs::relative(ent.path(), src).generic_string();
        if (rel.rfind("test/", 0) == 0 || rel.rfind("3rdparty/", 0) == 0 || rel == "api/wallet_assets.h") continue;
        ++files;
        const std::string code = SourceScan::StripComments(SourceScan::ReadFile(ent.path().string()));
        defTxid += CountOf(code, "inline bool IsUndoRangeTxid(");
        defOutpoint += CountOf(code, "inline bool IsUndoRangeOutpoint(");
        std::string low = code;
        for (char& c : low) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
        for (size_t p = low.find("0x6e"); p != std::string::npos; p = low.find("0x6e", p + 4)) {
            if (p + 4 < low.size() && IsHex(low[p + 4])) continue;
            size_t b = p;
            while (b > 0 && (low[b - 1] == ' ' || low[b - 1] == '\t')) --b;
            const bool before = b >= 2 && (low.compare(b - 2, 2, "==") == 0 || low.compare(b - 2, 2, "!=") == 0);
            size_t a = p + 4;
            while (a < low.size() && (low[a] == ' ' || low[a] == '\t')) ++a;
            const bool after = a + 1 < low.size() && (low.compare(a, 2, "==") == 0 || low.compare(a, 2, "!=") == 0);
            if (before || after) {
                ++firstByteCompares;
                sites += " " + rel;
            }
        }
        for (size_t p = code.find("ndo_"); p != std::string::npos; p = code.find("ndo_", p + 4)) {
            if (p > 0 && code[p - 1] == 'u') continue;
            ++ndoLiterals;
            sites += " " + rel + "(ndo_)";
        }
    }
    G11_ROW("B7", files > 100, "the scan covered the production tree (" << files << " files)");
    G11_ROW("B7", defTxid == 1 && defOutpoint == 1,
            "IsUndoRangeTxid and IsUndoRangeOutpoint are each defined once (" << defTxid << ", " << defOutpoint << ")");
    G11_ROW("B7", firstByteCompares == 1,
            "exactly one compare of 0x6E in production code, the predicate's (" << firstByteCompares << "):" << sites);
    G11_ROW("B7", ndoLiterals == 0, "no \"ndo_\" literal other than the lookup fix's \"undo_\" prefix (" << ndoLiterals << "):" << sites);
    G11_DONE("B7");
}

BOOST_AUTO_TEST_CASE(wallet_skips_reserved_range_coin) {
    const std::string kBal = "Insufficient balance";
    {
        WEnv e;
        const COutPoint F2 = InRangeOutpoint(0x91), A = COutPoint(FillHash(0xA1), 0), B = COutPoint(FillHash(0xA2), 0);
        e.AddCoin(F2, 100 * COIN);
        e.AddCoin(A, 50 * COIN);
        e.AddCoin(B, 40 * COIN);
        const auto listed = e.wallet.ListUnspentOutputs(e.utxo, WEnv::kHeight);
        G11_ROW("O3", !Listed(listed, F2) && Listed(listed, A) && Listed(listed, B) && listed.size() == 2,
                "ListUnspentOutputs omits F2 and lists the ordinary coins (" << listed.size() << " listed)");
        G11_ROW("O3", e.wallet.GetAvailableBalance(e.utxo, WEnv::kHeight) == 90 * COIN,
                "GetAvailableBalance excludes F2 (" << e.wallet.GetAvailableBalance(e.utxo, WEnv::kHeight) << ")");
        G11_ROW("O3", e.wallet.GetBalance() == 190 * COIN, "GetBalance is unchanged: it still counts F2");
        const std::string lu = e.Call("listunspent", "[]");
        G11_ROW("O3", Has(lu, "returned: ") && !Has(lu, F2.hash.GetHex()) && Has(lu, A.hash.GetHex()),
                "listunspent omits F2, got: " << lu.substr(0, 120));
        const size_t poolBefore = e.pool.Size();
        const std::string cons = e.Call("consolidateutxos", "{}");
        G11_ROW("O3", Has(cons, "returned: ") && e.pool.Size() == poolBefore + 1,
                "consolidateutxos spends the two ordinary coins, got: " << cons.substr(0, 160));
        for (const auto& t : e.pool.GetOrderedTxs()) {
            for (const auto& in : t->vin) G11_ROW("O3", !IsUndoRangeOutpoint(in.prevout), "consolidateutxos never uses F2");
        }
    }
    {   // only F2 and one ordinary coin: nothing to consolidate, and a send that needs more than the ordinary coin fails.
        WEnv e;
        const COutPoint F2 = InRangeOutpoint(0x91), A = COutPoint(FillHash(0xA1), 0);
        e.AddCoin(F2, 100 * COIN);
        e.AddCoin(A, 5 * COIN);
        const std::string cons = e.Call("consolidateutxos", "{}");
        G11_ROW("O3", Has(cons, "threw: ") && Has(cons, "Nothing to consolidate") && e.pool.Size() == 0,
                "consolidateutxos with one ordinary coin and F2 finds nothing to consolidate, got: " << cons.substr(0, 160));
        const std::string send = e.Call("sendtoaddress", "{\"address\":\"" + e.own.ToString() + "\",\"amount\":50}");
        G11_ROW("O3", Has(send, "threw: ") && Has(send, kBal) && e.pool.Size() == 0,
                "a send that needs F2 fails with Insufficient balance and builds nothing, got: " << send.substr(0, 160));
    }
    {   // a wallet whose only coin is F2.
        WEnv e;
        const COutPoint F2 = InRangeOutpoint(0x91);
        e.AddCoin(F2, 100 * COIN);
        G11_ROW("O3", e.wallet.ListUnspentOutputs(e.utxo, WEnv::kHeight).empty(), "ListUnspentOutputs is empty");
        G11_ROW("O3", e.wallet.GetAvailableBalance(e.utxo, WEnv::kHeight) == 0, "GetAvailableBalance is 0");
        const std::string send = e.Call("sendtoaddress", "{\"address\":\"" + e.own.ToString() + "\",\"amount\":1}");
        // The wallet has no usable coin at all, so the node's own words are "No spendable outputs available".
        G11_ROW("O3", Has(send, "threw: ") && (Has(send, kBal) || Has(send, "No spendable outputs")) && e.pool.Size() == 0,
                "sendtoaddress fails (no spendable output) and builds nothing, got: " << send.substr(0, 160));
    }
    G11_DONE("O3");
}

// ---- O4: the miner keeps its coinbase id out of the range ----------------------------------------
namespace {
// The miner address whose controller coinbase (height 200, fee 0, MinerMik()) has an id in the range:
// the counter fills 8 bytes of the address's hash part, little-endian.
std::vector<uint8_t> O4Addr() {
    std::vector<uint8_t> a(21, 0x1E);
    for (int i = 1; i < 13; ++i) a[i] = 0x42;
    PutLE64(&a[13], kO4Counter);
    return a;
}
}  // namespace

BOOST_AUTO_TEST_CASE(miner_controller_refuses_reserved_coinbase) {
    // (a) controller path, behaviour: the template builder returns no template, with its own error,
    // when the coinbase it built has an id in the range.
    PFx f;
    CTxMemPool pool;
    CMiningController miner(1);
    std::string e;
    std::optional<CBlockTemplate> tpl = miner.CreateBlockTemplate(
        pool, f.utxo, FillHash(0x44), (uint32_t)N, Dilithion::g_chainParams->genesisNBits, O4Addr(), MinerMik(), e);
    G11_ROW("O4", !tpl.has_value(), "(a) no template is returned for a coinbase id in the reserved range");
    G11_ROW("O4", e == "coinbase id is in the reserved range", "(a) the error names the range (got: " << e << ")");
    // control: an address one byte away gives a template (the refusal is the range, not the fixture).
    std::vector<uint8_t> other = O4Addr();
    other[20] ^= 0x01;
    std::string e2;
    std::optional<CBlockTemplate> ok = miner.CreateBlockTemplate(
        pool, f.utxo, FillHash(0x44), (uint32_t)N, Dilithion::g_chainParams->genesisNBits, other, MinerMik(), e2);
    G11_ROW("O4", ok.has_value(), "(a) the control address builds a template (" << e2 << ")");
    G11_DONE("O4a");
}

BOOST_AUTO_TEST_CASE(miner_resign_source_guard) {
    // (b) the two node builders, source guard: after the coinbase is complete, a loop of at most 3
    // extra turns tests IsUndoRangeTxid(coinbaseTx.ComputeHash()), signs the MIK data again and
    // rebuilds the coinbase scriptSig, before the template is stored and returned.
    for (const char* file : {"dilithion-node.cpp", "dilv-node.cpp"}) {
        const std::string code = SourceScan::NodeCode(file);
        const std::string pred = "IsUndoRangeTxid(coinbaseTx.ComputeHash())";
        G11_ROW("O4", CountOf(code, "IsUndoRangeTxid(") == 2 && CountOf(code, pred) == 2,
                "(b) " << file << " tests the coinbase's ComputeHash() against the range twice (the loop, then the refusal)");
        const size_t at = code.find(pred);
        if (at == std::string::npos) {
            G11_ROW("O4", false, "(b) the re-sign loop is in " << file);
            continue;
        }
        const size_t forAt = code.rfind("for (", at);
        const std::string head = forAt == std::string::npos ? std::string() : code.substr(forAt, at - forAt);
        G11_ROW("O4", !head.empty() && Has(head, "< 3") && head.find(';') != std::string::npos && head.find('{') == std::string::npos,
                "(b) " << file << ": the test is the condition of a for loop bounded at 3 extra turns");
        const std::string body = BodyOf(code, pred);
        G11_ROW("O4", Has(body, "SignWithMIK(") && Has(body, "scriptSig") && Has(body, "BuildMIKScriptSig"),
                "(b) " << file << ": the loop signs the MIK data again and rebuilds the scriptSig");
        const size_t lastOut = code.rfind("coinbaseTx.vout.push_back(", at);
        const size_t store = code.find("g_currentCoinbase = ", at);
        G11_ROW("O4", lastOut != std::string::npos && store != std::string::npos,
                "(b) " << file << ": the loop follows the coinbase outputs and precedes the stored template coinbase");
        // After the loop (and whether or not MIK data was included), a coinbase id still in the range
        // drops the round: the second test sits between the loop and the stored template coinbase,
        // and its body returns no template.
        const size_t at2 = code.find(pred, at + pred.size());
        G11_ROW("O4", at2 != std::string::npos && store != std::string::npos && at2 < store,
                "(b) " << file << ": a second range test follows the loop and precedes the stored template coinbase");
        if (at2 != std::string::npos) {
            const size_t ifAt = code.rfind("if (", at2);
            const std::string ifHead = ifAt == std::string::npos ? std::string() : code.substr(ifAt, at2 - ifAt);
            const std::string refusal = BodyOf(code.substr(at + pred.size()), pred);
            G11_ROW("O4", ifHead == "if (" && Has(refusal, "return std::nullopt"),
                    "(b) " << file << ": the post-loop test is an if whose body returns no template");
            // Where it sits and what gates it: after the closing brace of the whole `if (mikDataIncluded) {`
            // block (brace-matched, so it applies whether or not MIK data was included), at the same
            // nesting level as that block (not inside the for loop or any other block), directly
            // followed by `) {` (no extra conjunct), with no height or activation name in the condition,
            // and still before the stored template coinbase.
            auto matchClose = [&code](size_t open) -> size_t {
                int depth = 0;
                for (size_t i = open; i < code.size(); ++i) {
                    if (code[i] == '{') ++depth;
                    else if (code[i] == '}' && --depth == 0) return i;
                }
                return std::string::npos;
            };
            const std::string mikHead = "if (mikDataIncluded) {";
            const size_t mikAt = code.rfind(mikHead, at);
            const size_t mikEnd = mikAt == std::string::npos ? std::string::npos : matchClose(mikAt + mikHead.size() - 1);
            G11_ROW("O4", mikAt != std::string::npos && mikEnd != std::string::npos && forAt > mikAt && at < mikEnd,
                    "(b) " << file << ": the re-sign loop sits inside the `if (mikDataIncluded) {` block");
            const size_t forOpen = code.find('{', at);
            const size_t forEnd = forOpen == std::string::npos ? std::string::npos : matchClose(forOpen);
            G11_ROW("O4", mikEnd != std::string::npos && ifAt > mikEnd,
                    "(b) " << file << ": the post-loop refusal comes after the end of the `if (mikDataIncluded) {` block");
            G11_ROW("O4", forEnd != std::string::npos && ifAt > forEnd,
                    "(b) " << file << ": the post-loop refusal is not inside the re-sign loop");
            bool sameLevel = mikEnd != std::string::npos && ifAt > mikEnd;
            if (sameLevel) {
                int depth = 0;
                for (size_t i = mikEnd + 1; i < ifAt; ++i) {
                    if (code[i] == '{') ++depth;
                    else if (code[i] == '}' && --depth < 0) { sameLevel = false; break; }
                }
                if (depth != 0) sameLevel = false;
            }
            G11_ROW("O4", sameLevel, "(b) " << file << ": the post-loop refusal is at the same nesting level as the MIK block");
            const size_t condEnd = code.find('{', at2);
            const std::string cond = condEnd == std::string::npos ? std::string() : code.substr(ifAt, condEnd - ifAt);
            G11_ROW("O4", cond == "if (" + pred + ") ",
                    "(b) " << file << ": the refusal condition is exactly the range test (got: " << cond << ")");
            bool gated = false;
            for (const char* id : {"nHeight", "Activation", "v460", "IsActive", "Height"}) gated = gated || Has(cond, id);
            G11_ROW("O4", !gated, "(b) " << file << ": the refusal condition names no height or activation");
        }
    }
    G11_DONE("O4b");
}

BOOST_AUTO_TEST_SUITE_END()
