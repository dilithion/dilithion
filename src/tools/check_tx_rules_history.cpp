// check_tx_rules_history -- history-replay tool for the tx-validation belt
// predicates. Sibling of
// tool/nbits-history-check's check_nbits_history (c44ccc47) and of
// check_tsgap_history (fix/a01, b471a166): same node-loader-identical index
// walk, a different set of rules.
//
// THE ORDER IS THE POINT: every predicate below is machine-checked over 100% of
// a stored chain BEFORE it is wired to reject. A predicate may be wired only if
// its violation count is 0 on BOTH chains; a non-zero count means the belt would
// exile canonical history on a from-genesis sync, and the predicate must NOT
// ship without an activation height (a release decision, not for this tool).
//
// Predicates (each calls the SHIPPED single-source predicate, never a
// re-derivation):
//   R4   TxRules::IsValidTxVersion(nVersion)              every tx, coinbase included
//   X13  TxRules::TxOutValueInRange(nValue)                every output, OP_RETURN included
//   X11  TxRules::IsTimeBasedRelativeLock(version, seq)    every non-coinbase input
//   R2a  R2aCoinbaseMaturityViolation(h, coinH) (per-coin maturity) every non-coinbase input spending a coinbase
//   R2b  TxRules::RelativeBlockLockSatisfied(h, coinH, n)  every non-coinbase input with a block lock
//   X6   CBlockValidator::CoinbaseHasPinnedDevOutputs      every coinbase at h>=1 on a tax chain
//   CB   CBlockValidator::CheckCoinbase (shipped, corroboration: structure + value cap + tax)
//
// Inputs are resolved against an in-memory map txid -> {height, isCoinbase,
// vout values} built from the chain itself in block order (a tx's outputs are
// registered before the NEXT tx is judged, so in-block chains resolve exactly
// as ConnectBlockChecks' overlay does). UNRESOLVED_INPUTS must read 0 or the
// map — and therefore every R2 count — is not trustworthy.
//
// Usage: check_tx_rules_history <mainnet|dilv> <datadir> [--mutate H] [--mutate-bip68 H]
//   --mutate H : perturb, IN MEMORY ONLY and on the judged copies (the map is
//                fed the original tx), block H so that each predicate trips
//                exactly once — R4: coinbase nVersion := -1; X13: coinbase
//                vout[0].nValue := MAX_MONEY+1; X6: the dev-fund output's
//                script := P2SH-shaped {OP_HASH160 0x14 <same hash> OP_EQUAL};
//                X11: tx[1].nVersion := 2, tx[1].vin[0].nSequence := TYPE|1;
//                R2a: tx[1].vin[0]'s coin judged as a coinbase created at H+1.
//                Block H must contain a non-coinbase tx with >= 1 input. The
//                unmutated run must show 0 on every predicate; the mutated run
//                must show exactly +1 on each of R4, X13, X6, X11, R2a (and +1
//                on CB, which sees the X13/X6 perturbation of the coinbase).
//   --mutate-bip68 H : the R2b arm alone: tx[1].nVersion := 2,
//                tx[1].vin[0].nSequence := 1 (block lock, 1 block), and that
//                input's coin judged as a NON-coinbase created at H+1 (signed
//                delta -1 < 1). Must show exactly +1 on R2b and nothing else.

#include <core/chainparams.h>
#include <node/blockchain_storage.h>
#include <node/block_index.h>
#include <consensus/validation.h>
#include <consensus/tx_validation.h>
#include <consensus/params.h>
#include <tools/history_r2a.h>
#include <primitives/block.h>
#include <primitives/transaction.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct U256Hasher {
    size_t operator()(const uint256& h) const {
        size_t s = 0;
        std::memcpy(&s, h.data, sizeof(s));
        return s;
    }
};

struct TxInfo {
    uint32_t height{0};
    bool     coinbase{false};
    std::vector<uint64_t> values;
};

struct Counter {
    long long n{0};
    int highest{-1};
    std::vector<int> firstHeights;
    void hit(int h) {
        ++n;
        if (h > highest) highest = h;
        if (firstHeights.size() < 50) firstHeights.push_back(h);
    }
};

std::vector<uint8_t> P2SHShaped(const std::vector<uint8_t>& p2pkh) {
    // {OP_HASH160 0x14 <20-byte hash from the P2PKH> OP_EQUAL} = 23 bytes
    std::vector<uint8_t> s = {0xa9, 0x14};
    s.insert(s.end(), p2pkh.begin() + 3, p2pkh.begin() + 23);
    s.push_back(0x87);
    return s;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cerr << "Usage: " << argv[0] << " <mainnet|dilv> <datadir> [--mutate H] [--mutate-bip68 H]" << std::endl;
        return 2;
    }
    const std::string net = argv[1];
    const std::string datadir = argv[2];
    int mutateH = -1, mutateBip68H = -1;
    for (int i = 3; i < argc; ++i) {
        if (std::strcmp(argv[i], "--mutate") == 0 && i + 1 < argc) mutateH = std::atoi(argv[++i]);
        else if (std::strcmp(argv[i], "--mutate-bip68") == 0 && i + 1 < argc) mutateBip68H = std::atoi(argv[++i]);
        else { std::cerr << "unknown arg " << argv[i] << std::endl; return 2; }
    }

    if (net == "mainnet") {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::Mainnet());
    } else if (net == "dilv") {
        Dilithion::g_chainParams = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
    } else {
        std::cerr << "network must be mainnet|dilv" << std::endl; return 2;
    }
    // The reward-shape rule is replayed over the whole DilV chain (the live switch height is above the tip).
    if (net == "dilv") Dilithion::g_chainParams->rewardShapeHeight = 1;
    const Dilithion::ChainParams& P = *Dilithion::g_chainParams;
    const uint32_t maturity = static_cast<uint32_t>(P.coinbaseMaturity);   // legacy (coins below v460ActivationHeight)
    const uint32_t maturityV460 = static_cast<uint32_t>(P.coinbaseMaturityV460);
    const bool taxEnforced = !P.IsTestnet();   // exactly CheckCoinbase's arm

    std::cout << "network=" << net
              << " coinbaseMaturity=" << maturity
              << " coinbaseMaturityV460=" << maturityV460
              << " taxEnforced=" << (taxEnforced ? 1 : 0)
              << " initialReward=" << P.initialReward
              << " halvingInterval=" << P.halvingInterval
              << " MAX_MONEY=" << TxValidation::MAX_MONEY
              << " highestCheckpoint=" << P.GetHighestCheckpointHeight()
              << " IsDilV=" << (P.IsDilV() ? 1 : 0)
              << std::endl;

    auto t0 = std::chrono::steady_clock::now();

    CBlockchainDB db;
    if (!db.Open(datadir + "/blocks", /*create_if_missing=*/false)) {
        std::cerr << "FATAL: cannot open " << datadir << "/blocks" << std::endl; return 3;
    }
    uint256 best;
    if (!db.ReadBestBlock(best)) { std::cerr << "FATAL: no bestblock" << std::endl; return 3; }
    std::cout << "bestblock=" << best.GetHex() << std::endl;

    // Phase 1: walk tip -> genesis by hashPrevBlock (node-loader-identical).
    std::vector<uint256> chainHashes;
    {
        uint256 cur = best;
        while (true) {
            CBlockIndex idx;
            if (!db.ReadBlockIndex(cur, idx)) {
                std::cerr << "FATAL: cannot read index " << cur.GetHex() << std::endl; return 3;
            }
            chainHashes.push_back(cur);
            if (idx.header.hashPrevBlock.IsNull()) break;   // genesis
            cur = idx.header.hashPrevBlock;
        }
    }
    const int tip = static_cast<int>(chainHashes.size()) - 1;
    std::cout << "walked back " << chainHashes.size() << " index entries (genesis..tip), tip_height=" << tip << std::endl;
    auto t1 = std::chrono::steady_clock::now();

    CBlockValidator validator;
    std::unordered_map<uint256, TxInfo, U256Hasher> txmap;
    txmap.reserve(chainHashes.size() * 2);

    // Predicate counters (each is a count of VIOLATING units at height h).
    Counter cR4, cX13, cX11, cR2mat, cR2bip68, cX6, cCB, cRS;
    // Corroboration / map soundness.
    long long unresolvedInputs = 0, readFail = 0, deserFail = 0, heightMismatch = 0;
    // Informational.
    long long txs = 0, spends = 0, inputs = 0, outputs = 0;
    long long opReturnOutputs = 0, opReturnNonZero = 0;
    long long belowDustNonOpReturn = 0, zeroValueNonOpReturn = 0;
    long long txVersionGe2 = 0, seqNotFinal = 0, lockTimeNonZero = 0, blockLockInputs = 0;
    long long coinbaseSpends = 0, sameBlockSpends = 0, sameBlockCoinbaseSpends = 0, futureCoinInputs = 0;
    int32_t minVersion = INT32_MAX, maxVersion = INT32_MIN;
    int64_t minCoinbaseConfsSeen = INT64_MAX; int minCoinbaseConfsHeight = -1;
    int firstSpendHeight = -1;
    bool mutationApplied = false;

    for (int h = 0; h <= tip; ++h) {
        const uint256& hash = chainHashes[static_cast<size_t>(tip - h)];
        CBlock blk;
        if (!db.ReadBlock(hash, blk)) { ++readFail; continue; }
        {
            CBlockIndex idx;
            if (db.ReadBlockIndex(hash, idx) && idx.nHeight != h) ++heightMismatch;
        }
        std::vector<CTransactionRef> vtx;
        std::string err;
        if (!validator.DeserializeBlockTransactions(blk, vtx, err) || vtx.empty()) { ++deserFail; continue; }

        // Judged copies (mutable) vs originals (fed to the map).
        std::vector<CTransaction> judged;
        judged.reserve(vtx.size());
        for (const auto& t : vtx) judged.push_back(*t);

        // Per-block coin-height override for the R2a mutation (input 0 of tx 1).
        bool overrideCoin = false; uint32_t overrideHeight = 0; bool overrideCB = true;

        if (h == mutateH) {
            if (judged.size() < 2 || judged[1].vin.empty()) {
                std::cerr << "FATAL: --mutate " << mutateH << " needs a block with a non-coinbase tx with >=1 input" << std::endl;
                return 2;
            }
            CTransaction& cb = judged[0];
            cb.nVersion = -1;                                                        // R4
            cb.vout[0].nValue = static_cast<uint64_t>(TxValidation::MAX_MONEY) + 1;  // X13
            if (taxEnforced) {                                                       // X6
                bool swapped = false;
                for (auto& o : cb.vout) {
                    if (o.scriptPubKey == CBlockValidator::PinnedDevFundScript()) {
                        o.scriptPubKey = P2SHShaped(o.scriptPubKey); swapped = true; break;
                    }
                }
                if (!swapped) { std::cerr << "FATAL: --mutate: no dev-fund output at H to perturb" << std::endl; return 2; }
            }
            CTransaction& t1 = judged[1];
            t1.nVersion = 2;                                                         // X11
            t1.vin[0].nSequence = TxRules::SEQUENCE_LOCKTIME_TYPE_FLAG | 1u;
            overrideCoin = true; overrideHeight = static_cast<uint32_t>(h) + 1;      // R2a
            mutationApplied = true;
            std::cout << "MUTATION applied in memory at h=" << h << " (R4, X13, X6, X11, R2a)" << std::endl;
        }
        if (h == mutateBip68H) {
            if (judged.size() < 2 || judged[1].vin.empty()) {
                std::cerr << "FATAL: --mutate-bip68 " << mutateBip68H << " needs a block with a non-coinbase tx with >=1 input" << std::endl;
                return 2;
            }
            CTransaction& t1 = judged[1];
            t1.nVersion = 2;
            t1.vin[0].nSequence = 1u;                                                // block lock, 1 block
            overrideCoin = true; overrideHeight = static_cast<uint32_t>(h) + 1; overrideCB = false;  // R2b only
            mutationApplied = true;
            std::cout << "MUTATION(bip68) applied in memory at h=" << h << " (R2b)" << std::endl;
        }

        uint64_t totalFees = 0;

        for (size_t ti = 0; ti < judged.size(); ++ti) {
            const CTransaction& tx = judged[ti];
            const bool isCoinbase = (ti == 0);
            ++txs;
            if (tx.nVersion < minVersion) minVersion = tx.nVersion;
            if (tx.nVersion > maxVersion) maxVersion = tx.nVersion;
            if (tx.nVersion >= 2) ++txVersionGe2;
            if (tx.nLockTime != 0) ++lockTimeNonZero;

            // R4 — every tx, coinbase included.
            if (!TxRules::IsValidTxVersion(tx.nVersion)) cR4.hit(h);

            // X13 — every output, OP_RETURN included.
            bool x13hit = false;
            for (const auto& o : tx.vout) {
                ++outputs;
                if (!TxRules::TxOutValueInRange(o.nValue)) x13hit = true;
                const bool opret = !o.scriptPubKey.empty() && o.scriptPubKey[0] == 0x6a;
                if (opret) { ++opReturnOutputs; if (o.nValue != 0) ++opReturnNonZero; }
                else {
                    if (o.nValue == 0) ++zeroValueNonOpReturn;
                    if (o.nValue < 50000) ++belowDustNonOpReturn;
                }
            }
            if (x13hit) cX13.hit(h);

            if (!isCoinbase) {
                ++spends;
                if (firstSpendHeight < 0 && !tx.vin.empty()) firstSpendHeight = h;
                uint64_t totalIn = 0, totalOut = 0;
                bool x11hit = false, r2matHit = false, r2bipHit = false, unresolved = false;
                for (size_t ii = 0; ii < tx.vin.size(); ++ii) {
                    const CTxIn& in = tx.vin[ii];
                    ++inputs;
                    if (in.nSequence != CTxIn::SEQUENCE_FINAL) ++seqNotFinal;

                    // X11 — evaluable without the coin.
                    if (TxRules::IsTimeBasedRelativeLock(tx.nVersion, in.nSequence)) x11hit = true;

                    auto it = txmap.find(in.prevout.hash);
                    if (it == txmap.end() || in.prevout.n >= it->second.values.size()) {
                        unresolved = true; continue;
                    }
                    uint32_t coinH = it->second.height;
                    bool coinCB = it->second.coinbase;
                    if (overrideCoin && ti == 1 && ii == 0) { coinH = overrideHeight; coinCB = overrideCB; }
                    totalIn += it->second.values[in.prevout.n];

                    if (coinH == static_cast<uint32_t>(h)) { ++sameBlockSpends; if (coinCB) ++sameBlockCoinbaseSpends; }
                    if (coinH > static_cast<uint32_t>(h)) ++futureCoinInputs;

                    // R2a — coinbase maturity, signed delta.
                    if (coinCB) {
                        ++coinbaseSpends;
                        const int64_t d = TxRules::HeightDelta(static_cast<uint32_t>(h), coinH);
                        if (d < minCoinbaseConfsSeen) { minCoinbaseConfsSeen = d; minCoinbaseConfsHeight = h; }
                        if (R2aCoinbaseMaturityViolation(&P, static_cast<uint32_t>(h), coinH)) r2matHit = true;
                    }
                    // R2b — BIP-68 block-based relative lock, signed delta.
                    if (TxRules::RelativeLockApplies(tx.nVersion, in.nSequence) &&
                        (in.nSequence & TxRules::SEQUENCE_LOCKTIME_TYPE_FLAG) == 0) {
                        const uint32_t req = in.nSequence & TxRules::SEQUENCE_LOCKTIME_MASK;
                        ++blockLockInputs;
                        if (!TxRules::RelativeBlockLockSatisfied(static_cast<uint32_t>(h), coinH, req)) r2bipHit = true;
                    }
                }
                if (x11hit) cX11.hit(h);
                if (r2matHit) cR2mat.hit(h);
                if (r2bipHit) cR2bip68.hit(h);
                if (unresolved) ++unresolvedInputs;
                for (const auto& o : tx.vout) totalOut += o.nValue;
                if (!unresolved && totalIn >= totalOut) totalFees += (totalIn - totalOut);
            }

            // Register the ORIGINAL tx (never the mutated copy) for later spends.
            {
                const CTransaction& orig = *vtx[ti];
                TxInfo info;
                info.height = static_cast<uint32_t>(h);
                info.coinbase = isCoinbase;
                info.values.reserve(orig.vout.size());
                for (const auto& o : orig.vout) info.values.push_back(o.nValue);
                txmap[orig.GetHash()] = std::move(info);
            }
        }

        // X6 — the pinned dev-output predicate, on a tax chain, h >= 1.
        if (taxEnforced && h >= 1) {
            std::string e6;
            if (!CBlockValidator::CoinbaseHasPinnedDevOutputs(judged[0], static_cast<uint32_t>(h), e6)) cX6.hit(h);
        }
        // CB — the shipped CheckCoinbase (structure + value cap + tax) with the replayed fee total.
        {
            std::string ecb;
            if (!validator.CheckCoinbase(judged[0], static_cast<uint32_t>(h), static_cast<CAmount>(totalFees), ecb)) cCB.hit(h);
        }

        // RS — CBlockValidator::CheckRewardShape (DilV only: the tool switches it on from height 1).
        if (net == "dilv" && h >= 1) {
            std::string ers;
            if (!CBlockValidator::CheckRewardShape(judged[0], static_cast<uint32_t>(h), ers)) cRS.hit(h);
        }

        if ((h % 25000) == 0 && h > 0) {
            std::cout << "  progress h=" << h << " R4=" << cR4.n << " X13=" << cX13.n << " X11=" << cX11.n
                      << " R2a=" << cR2mat.n << " R2b=" << cR2bip68.n << " X6=" << cX6.n << " CB=" << cCB.n
                      << " unresolved=" << unresolvedInputs << std::endl;
        }
    }
    auto t2 = std::chrono::steady_clock::now();

    auto line = [](const char* name, const Counter& c) {
        std::cout << name << "_VIOLATIONS=" << c.n << " HIGHEST=" << c.highest;
        if (c.n > 0) { std::cout << " CLEAN_ACTIVATION_HEIGHT=" << (c.highest + 1) << " first:"; for (int h : c.firstHeights) std::cout << ' ' << h; }
        std::cout << std::endl;
    };

    std::cout << "\n===== RESULT (" << net << ") =====" << std::endl;
    std::cout << "tip_height=" << tip << " blocks_read=" << (tip + 1 - readFail) << " txs=" << txs
              << " spends=" << spends << " inputs=" << inputs << " outputs=" << outputs << std::endl;
    if (mutateH >= 0 || mutateBip68H >= 0) std::cout << "MUTATION_APPLIED=" << (mutationApplied ? 1 : 0) << " at h=" << (mutateH >= 0 ? mutateH : mutateBip68H) << std::endl;
    line("R4_VERSION", cR4);
    line("X13_VALUE_RANGE", cX13);
    line("X11_TIME_RELLOCK", cX11);
    line("R2a_COINBASE_MATURITY_SIGNED", cR2mat);
    line("R2b_BIP68_BLOCKLOCK_SIGNED", cR2bip68);
    line("X6_PINNED_DEV_OUTPUTS", cX6);
    line("CB_SHIPPED_CHECKCOINBASE", cCB);
    line("RS_REWARD_SHAPE", cRS);
    std::cout << "SOUNDNESS: unresolved_inputs=" << unresolvedInputs << " read_fail=" << readFail
              << " deser_fail=" << deserFail << " index_height_mismatch=" << heightMismatch << std::endl;
    std::cout << "INFO: version_min=" << minVersion << " version_max=" << maxVersion
              << " txs_version_ge2=" << txVersionGe2 << " inputs_seq_not_final=" << seqNotFinal
              << " txs_locktime_nonzero=" << lockTimeNonZero << " block_lock_inputs=" << blockLockInputs << std::endl;
    std::cout << "INFO: op_return_outputs=" << opReturnOutputs << " op_return_nonzero_value=" << opReturnNonZero
              << " zero_value_non_opreturn=" << zeroValueNonOpReturn
              << " below_dust_non_opreturn(<50000)=" << belowDustNonOpReturn << std::endl;
    std::cout << "INFO: coinbase_spends=" << coinbaseSpends << " same_block_spends=" << sameBlockSpends
              << " same_block_coinbase_spends=" << sameBlockCoinbaseSpends
              << " future_coin_inputs(coinH>h)=" << futureCoinInputs
              << " min_coinbase_confs_seen=" << (minCoinbaseConfsHeight >= 0 ? std::to_string(minCoinbaseConfsSeen) : std::string("n/a"))
              << " at_h=" << minCoinbaseConfsHeight
              << " first_spend_height=" << firstSpendHeight << std::endl;
    std::cout << "walk_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count()
              << " scan_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t1).count()
              << " total_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t0).count()
              << std::endl;

    db.Close();
    delete Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;

    const bool predicatesClean = cR4.n == 0 && cX13.n == 0 && cX11.n == 0 && cR2mat.n == 0 &&
                                 cR2bip68.n == 0 && cX6.n == 0 && cCB.n == 0;
    const bool sound = unresolvedInputs == 0 && readFail == 0 && deserFail == 0 && heightMismatch == 0;
    return (predicatesClean && sound) ? 0 : 1;
}
