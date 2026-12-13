// Copyright (c) 2025 The Dilithion Core developers
// Distributed under the MIT software license
//
// wallet_largesend_tests -- WALLET-LARGESEND step 1 (v4.6.0).
//
// A wallet holding hundreds of small deposits cannot fund a large send in one
// transaction: every Dilithium3 input costs 5,308 bytes, so the wallet stops
// selecting at 188 inputs (EstimateDilithiumTxSize against the 999,000 wallet
// cap). This suite pins the behaviour around that limit:
//
//   A1  the fee-adjustment re-selection keeps the caller's from-address;
//   A2  consolidateutxos clamps max_inputs to what fits the mempool limit
//       (derived, not a literal), so a request for 200 inputs still produces
//       a tx the mempool accepts;
//   A3  400 x 1 DIL: a 150 DIL send succeeds, a 300 DIL send fails with the
//       distinct "consolidate first" error and leaves no coin locked, and after
//       two consolidations the 300 DIL send succeeds;
//   A3e a send that fails after its coins were locked unlocks them again.
//
// Everything runs on scratch wallets and a scratch UTXO set under the temp dir.

#include <boost/test/unit_test.hpp>

#include <rpc/server.h>
#include <3rdparty/json.hpp>
#include <consensus/chain.h>
#include <consensus/fees.h>
#include <consensus/tx_validation.h>
#include <core/chainparams.h>
#include <node/mempool.h>
#include <node/utxo_set.h>
#include <wallet/wallet.h>
#include <primitives/transaction.h>

#include <chrono>
#include <filesystem>
#include <set>
#include <string>
#include <vector>

namespace {

using json = nlohmann::json;

constexpr CAmount ONE_DIL = 100000000LL;

std::string ScratchDir(const std::string& tag) {
    return (std::filesystem::temp_directory_path() /
            ("dil_largesend_" + tag + "_" + std::to_string(static_cast<long long>(
                 std::chrono::steady_clock::now().time_since_epoch().count())))).string();
}

// Signing and CheckTransaction read the chain parameters.
struct MainnetParamsGuard {
    Dilithion::ChainParams* saved = Dilithion::g_chainParams;
    Dilithion::ChainParams params = Dilithion::ChainParams::Mainnet();
    MainnetParamsGuard() { Dilithion::g_chainParams = &params; }
    ~MainnetParamsGuard() { Dilithion::g_chainParams = saved; }
};

// A scratch wallet + UTXO set. Coins are added to both the wallet and the set
// (as a confirmed deposit at height 1), the way a mined or received output is.
struct Env {
    std::string dir;
    CUTXOSet utxo;
    CWallet wallet;
    CTxMemPool mempool;
    CChainState chainstate;   // empty: GetHeight() is -1, so every coin is deep enough
    unsigned int height;
    uint32_t seq = 0;

    explicit Env(const std::string& tag) : dir(ScratchDir(tag)) {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        BOOST_REQUIRE(utxo.Open(dir, true));
        height = static_cast<unsigned int>(chainstate.GetHeight());
    }
    ~Env() {
        std::error_code ec;
        utxo.Close();
        std::filesystem::remove_all(dir, ec);
    }

    // Add a confirmed coin that pays `owner` (the wallet row) with the script of `script_owner`.
    void AddCoin(CAmount value, const CDilithiumAddress& owner, const CDilithiumAddress& script_owner) {
        uint256 txid;
        txid.data[0] = 0xA7;
        txid.data[1] = static_cast<uint8_t>(seq & 0xFF);
        txid.data[2] = static_cast<uint8_t>((seq >> 8) & 0xFF);
        ++seq;
        const std::vector<uint8_t> script = WalletCrypto::CreateScriptPubKey(
            CWallet::GetPubKeyHashFromAddress(script_owner));
        BOOST_REQUIRE(wallet.AddTxOut(txid, 0, value, owner, 1));
        BOOST_REQUIRE(utxo.AddUTXO(COutPoint(txid, 0), CTxOut(value, script), 1, false));
    }
    void AddCoin(CAmount value, const CDilithiumAddress& owner) { AddCoin(value, owner, owner); }
    void Flush() { utxo.Flush(); }

    CAmount InitialFee() const {
        return Consensus::CalculateMinFee(Consensus::EstimateDilithiumTxSize(2, 2));
    }

    // Mimic a block confirming `tx`: spent inputs leave the UTXO set and the wallet,
    // outputs that pay `owner` arrive as wallet coins.
    void Confirm(const CTransaction& tx, const CDilithiumAddress& owner) {
        const uint256 txid = tx.GetHash();
        for (const auto& in : tx.vin) {
            BOOST_REQUIRE(utxo.SpendUTXO(in.prevout));
            wallet.MarkSpent(in.prevout.hash, in.prevout.n);
            wallet.UnlockCoin(in.prevout);
        }
        for (uint32_t n = 0; n < tx.vout.size(); ++n) {
            BOOST_REQUIRE(utxo.AddUTXO(COutPoint(txid, n), tx.vout[n], 2, false));
            BOOST_REQUIRE(wallet.AddTxOut(txid, n, tx.vout[n].nValue, owner, 2));
        }
        utxo.Flush();
    }

    size_t CountLocked() const {
        size_t locked = 0;
        for (const auto& w : wallet.ListUnspentOutputs(const_cast<CUTXOSet&>(utxo), height)) {
            if (wallet.IsLocked(COutPoint(w.txid, w.vout))) ++locked;
        }
        return locked;
    }
};

// Address that owns the input `in` (looked up in the wallet's own rows).
std::set<CDilithiumAddress> InputOwners(Env& env, const CTransaction& tx) {
    std::set<CDilithiumAddress> owners;
    const std::vector<CWalletTx> all = env.wallet.ListUnspentOutputs(env.utxo, env.height, 0);
    for (const auto& in : tx.vin) {
        for (const auto& w : all) {
            if (w.txid == in.prevout.hash && w.vout == in.prevout.n) owners.insert(w.address);
        }
    }
    return owners;
}

// Two keys in one wallet. Returns the two addresses (x, y).
void TwoAddresses(CWallet& w, CDilithiumAddress& x, CDilithiumAddress& y) {
    BOOST_REQUIRE(w.GenerateNewKey());
    BOOST_REQUIRE(w.GenerateNewKey());
    const std::vector<CDilithiumAddress> addrs = w.GetAddresses();
    BOOST_REQUIRE(addrs.size() >= 2);
    x = addrs[0];
    y = addrs[1];
    BOOST_REQUIRE(!(x == y));
}

// The mempool size limit in bytes the clamp must respect.
constexpr size_t MEMPOOL_TX_LIMIT = TxValidation::MAX_TRANSACTION_SIZE;

// Largest n with EstimateDilithiumTxSize(n, 1) <= limit, computed independently of production code.
size_t LargestConsolidation() {
    size_t n = 1;
    while (Consensus::EstimateDilithiumTxSize(n + 1, 1) <= MEMPOOL_TX_LIMIT) ++n;
    return n;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(wallet_largesend_tests)

// Size facts the rest of the suite relies on. If EstimateDilithiumTxSize changes, this names it.
BOOST_AUTO_TEST_CASE(size_facts) {
    BOOST_CHECK_EQUAL(Consensus::EstimateDilithiumTxSize(188, 2), 997982u);
    BOOST_CHECK_EQUAL(Consensus::EstimateDilithiumTxSize(189, 2), 1003290u);
    BOOST_CHECK_EQUAL(Consensus::EstimateDilithiumTxSize(188, 1), 997948u);
    BOOST_CHECK_EQUAL(Consensus::EstimateDilithiumTxSize(189, 1), 1003256u);
    BOOST_CHECK_EQUAL(LargestConsolidation(), 188u);
}

// A1: the fee-adjustment loop re-selects coins; the re-selection must keep the from-address.
// X's three coins sum to exactly amount + the 2-input fee, so the first pick (all three) is
// fee-short once the fee is recomputed for 3 inputs, and the second pick cannot be covered by X.
// Y holds a large coin that, if the restriction is dropped, is picked first.
BOOST_AUTO_TEST_CASE(a1_fee_retry_keeps_from_address) {
    MainnetParamsGuard params;
    Env env("a1");
    CDilithiumAddress x, y;
    TwoAddresses(env.wallet, x, y);

    const CAmount amount = ONE_DIL * 5 / 2;
    const CAmount fee0 = env.InitialFee();
    env.AddCoin(ONE_DIL, x);
    env.AddCoin(ONE_DIL, x);
    env.AddCoin(ONE_DIL / 2 + fee0, x);   // X total == amount + fee0
    env.AddCoin(1000 * ONE_DIL, y);
    env.Flush();

    CTransactionRef tx;
    std::string error;
    const bool ok = env.wallet.CreateTransaction(y, amount, fee0, env.utxo, env.height, tx, error, x);
    if (ok) {
        const auto owners = InputOwners(env, *tx);
        BOOST_CHECK_MESSAGE(owners.size() == 1 && *owners.begin() == x,
                            "every input of a send from X must belong to X (the fee retry dropped the from-address)");
        BOOST_CHECK_MESSAGE(false, "X cannot cover amount + the recomputed fee; the send must fail, not borrow from Y");
    } else {
        BOOST_CHECK_MESSAGE(error.find("Insufficient balance") != std::string::npos,
                            "expected an insufficient-balance error from X alone, got: " << error);
    }
    BOOST_CHECK_EQUAL(env.CountLocked(), 0u);
}

// A1 control: with slack in X the send succeeds and every input is X's (also true before the fix).
BOOST_AUTO_TEST_CASE(a1_from_address_send_with_slack_uses_only_from_address) {
    MainnetParamsGuard params;
    Env env("a1b");
    CDilithiumAddress x, y;
    TwoAddresses(env.wallet, x, y);
    for (int i = 0; i < 6; ++i) env.AddCoin(ONE_DIL, x);
    env.AddCoin(1000 * ONE_DIL, y);
    env.Flush();

    CTransactionRef tx;
    std::string error;
    BOOST_REQUIRE_MESSAGE(env.wallet.CreateTransaction(y, 4 * ONE_DIL, env.InitialFee(), env.utxo, env.height,
                                                       tx, error, x), error);
    const auto owners = InputOwners(env, *tx);
    BOOST_CHECK(owners.size() == 1 && *owners.begin() == x);
}

// A2: consolidateutxos with max_inputs=200 and 300 small coins builds a tx of at most 188 inputs,
// at most the mempool limit, and the mempool accepts it.
BOOST_AUTO_TEST_CASE(a2_consolidate_clamp_fits_the_mempool) {
    MainnetParamsGuard params;
    Env env("a2");
    BOOST_REQUIRE(env.wallet.GenerateNewKey());
    const CDilithiumAddress own = env.wallet.GetNewAddress();
    for (int i = 0; i < 300; ++i) env.AddCoin(ONE_DIL, own);
    env.Flush();

    CRPCServer srv(0);
    srv.RegisterWallet(&env.wallet);
    srv.RegisterUTXOSet(&env.utxo);
    srv.RegisterChainState(&env.chainstate);
    srv.RegisterMempool(&env.mempool);

    std::string out;
    try {
        out = srv.InvokeRPCForTest("consolidateutxos", json{{"max_inputs", 200}}.dump());
    } catch (const std::exception& e) {
        BOOST_FAIL("consolidateutxos with max_inputs=200 failed: " << e.what());
    }
    const json r = json::parse(out);
    const size_t inputs = r.value("inputs_consolidated", 0);
    const size_t tx_size = r.value("tx_size", 0);
    BOOST_CHECK_LE(inputs, LargestConsolidation());
    BOOST_CHECK_GT(inputs, 150u);   // not clamped to something silly
    BOOST_CHECK_LE(tx_size, MEMPOOL_TX_LIMIT);

    // The mempool really holds it.
    const auto ordered = env.mempool.GetOrderedTxs();
    BOOST_REQUIRE_EQUAL(ordered.size(), 1u);
    BOOST_CHECK_LE(ordered[0]->vin.size(), LargestConsolidation());
    BOOST_CHECK_LE(ordered[0]->GetSerializedSize(), MEMPOOL_TX_LIMIT);
}

// A3: 400 x 1 DIL.
BOOST_AUTO_TEST_CASE(a3_large_send_from_hundreds_of_small_deposits) {
    MainnetParamsGuard params;
    Env env("a3");
    BOOST_REQUIRE(env.wallet.GenerateNewKey());
    const CDilithiumAddress own = env.wallet.GetNewAddress();
    CWallet other;
    BOOST_REQUIRE(other.GenerateNewKey());
    const CDilithiumAddress dest = other.GetNewAddress();
    for (int i = 0; i < 400; ++i) env.AddCoin(ONE_DIL, own);
    env.Flush();

    CRPCServer srv(0);
    srv.RegisterWallet(&env.wallet);
    srv.RegisterUTXOSet(&env.utxo);
    srv.RegisterChainState(&env.chainstate);
    srv.RegisterMempool(&env.mempool);

    // (b) 300 DIL needs more inputs than one tx can hold: distinct error, nothing built, nothing locked.
    {
        CTransactionRef tx;
        std::string error;
        const bool ok = env.wallet.CreateTransaction(dest, 300 * ONE_DIL, env.InitialFee(), env.utxo, env.height,
                                                     tx, error);
        BOOST_CHECK_MESSAGE(!ok, "300 DIL cannot fit in one transaction from 1 DIL coins");
        BOOST_CHECK_MESSAGE(error.find("onsolidate") != std::string::npos,
                            "expected the consolidate-first error, got: " << error);
        BOOST_CHECK_MESSAGE(error.find("Insufficient") == std::string::npos,
                            "the balance covers 300 DIL; this must not read as insufficient funds: " << error);
        BOOST_CHECK(!tx);
        BOOST_CHECK_EQUAL(env.CountLocked(), 0u);
    }

    // (a) 150 DIL succeeds, within the wallet cap, and the mempool takes it.
    {
        CTransactionRef tx;
        std::string error;
        BOOST_REQUIRE_MESSAGE(env.wallet.CreateTransaction(dest, 150 * ONE_DIL, env.InitialFee(), env.utxo,
                                                           env.height, tx, error), error);
        BOOST_CHECK_LE(tx->GetSerializedSize(), TxValidation::MAX_WALLET_TX_SIZE);
        BOOST_CHECK_GT(tx->vin.size(), 150u);
        BOOST_CHECK_MESSAGE(env.wallet.SendTransaction(tx, env.mempool, env.utxo, env.height, error), error);
        // Release this tx so the consolidation below starts from the full 400 coins.
        env.Confirm(*tx, own);
    }

}

BOOST_AUTO_TEST_CASE(a3c_send_succeeds_after_two_consolidations) {
    MainnetParamsGuard params;
    Env env("a3c");
    BOOST_REQUIRE(env.wallet.GenerateNewKey());
    const CDilithiumAddress own = env.wallet.GetNewAddress();
    CWallet other;
    BOOST_REQUIRE(other.GenerateNewKey());
    const CDilithiumAddress dest = other.GetNewAddress();
    for (int i = 0; i < 400; ++i) env.AddCoin(ONE_DIL, own);
    env.Flush();

    CRPCServer srv(0);
    srv.RegisterWallet(&env.wallet);
    srv.RegisterUTXOSet(&env.utxo);
    srv.RegisterChainState(&env.chainstate);
    srv.RegisterMempool(&env.mempool);

    const size_t per_tx = LargestConsolidation();
    std::vector<uint256> consolidations;
    for (int round = 0; round < 2; ++round) {
        std::string out;
        try {
            out = srv.InvokeRPCForTest("consolidateutxos", json{{"max_inputs", per_tx}}.dump());
        } catch (const std::exception& e) {
            BOOST_FAIL("consolidation " << round << " failed: " << e.what());
        }
        const json r = json::parse(out);
        BOOST_CHECK_EQUAL(r.value("inputs_consolidated", 0), per_tx);
        uint256 id;
        id.SetHex(r.value("txid", std::string()));
        consolidations.push_back(id);
    }
    BOOST_REQUIRE_EQUAL(env.mempool.GetOrderedTxs().size(), 2u);

    // A block confirms both consolidations.
    for (const auto& tx : env.mempool.GetOrderedTxs()) env.Confirm(*tx, own);

    CTransactionRef tx;
    std::string error;
    BOOST_REQUIRE_MESSAGE(env.wallet.CreateTransaction(dest, 300 * ONE_DIL, env.InitialFee(), env.utxo, env.height,
                                                       tx, error), error);
    BOOST_CHECK_LE(tx->GetSerializedSize(), TxValidation::MAX_WALLET_TX_SIZE);
    BOOST_CHECK_MESSAGE(env.wallet.SendTransaction(tx, env.mempool, env.utxo, env.height, error), error);
}

// A3(d): the from-address restriction holds on a large send, where the fee retry re-selects 150+ coins.
BOOST_AUTO_TEST_CASE(a3d_large_send_from_address_keeps_restriction) {
    MainnetParamsGuard params;
    Env env("a3d");
    CDilithiumAddress x, y;
    TwoAddresses(env.wallet, x, y);
    CWallet other;
    BOOST_REQUIRE(other.GenerateNewKey());
    const CDilithiumAddress dest = other.GetNewAddress();
    for (int i = 0; i < 400; ++i) env.AddCoin(ONE_DIL, x);
    for (int i = 0; i < 3; ++i) env.AddCoin(1000 * ONE_DIL, y);
    env.Flush();

    CTransactionRef tx;
    std::string error;
    BOOST_REQUIRE_MESSAGE(env.wallet.CreateTransaction(dest, 150 * ONE_DIL, env.InitialFee(), env.utxo, env.height,
                                                       tx, error, x), error);
    const auto owners = InputOwners(env, *tx);
    BOOST_CHECK_MESSAGE(owners.size() == 1 && *owners.begin() == x,
                        "a large send from X must spend only X's coins on the fee retry too");
    BOOST_CHECK_GT(tx->vin.size(), 150u);
    BOOST_CHECK_LE(tx->GetSerializedSize(), TxValidation::MAX_WALLET_TX_SIZE);
}

// A3(e): a build that fails after the coins were locked (here: signing, because the wallet row
// points at an address whose key this wallet does not hold) unlocks every coin it locked.
BOOST_AUTO_TEST_CASE(a3e_failed_build_after_locking_unlocks_coins) {
    MainnetParamsGuard params;
    Env env("a3e");
    BOOST_REQUIRE(env.wallet.GenerateNewKey());
    CWallet foreign;
    BOOST_REQUIRE(foreign.GenerateNewKey());
    const CDilithiumAddress fa = foreign.GetNewAddress();
    CWallet other;
    BOOST_REQUIRE(other.GenerateNewKey());
    const CDilithiumAddress dest = other.GetNewAddress();
    for (int i = 0; i < 5; ++i) env.AddCoin(ONE_DIL, fa);   // spendable by the set, not signable by us
    env.Flush();

    CTransactionRef tx;
    std::string error;
    const bool ok = env.wallet.CreateTransaction(dest, 2 * ONE_DIL, env.InitialFee(), env.utxo, env.height, tx, error);
    BOOST_CHECK_MESSAGE(!ok, "signing must fail without the key");
    BOOST_CHECK(!tx);
    BOOST_CHECK_MESSAGE(env.CountLocked() == 0u,
                        "a failed build must release every coin it locked (" << env.CountLocked() << " still locked); error: " << error);
}

BOOST_AUTO_TEST_SUITE_END()
