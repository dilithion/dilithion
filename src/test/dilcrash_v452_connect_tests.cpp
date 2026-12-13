// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Coinbase-form regression harness, SITE C.
// Standalone (non-Boost) executable, one mode per OS process (driver:
// scripts/dilcrash_v452_arms.sh).
//
// SITE C: the node block-connect callback. dilithion-node.cpp and dilv-node.cpp
// register a callback that decodes the block and reads coinbaseTx.vin[0].
// CChainState::ConnectTip fires it after
// ConnectBlockChecks and ApplyBlock. The shared decoder rule, ConnectBlockChecks'
// CHECK 0 (coinbase form) and CHECK 3 (CBlockValidator::CheckCoinbase, which
// also requires coinbase form) each refuse an empty-vin first transaction
// before the callbacks run; the first of them present sets the refusal text.
//
// This harness drives the REAL ConnectTip(skipValidation=true) with a real,
// freshly opened CBlockchainDB and CUTXOSet, and a callback whose body is
// copied from the production lambda (dilithion-node.cpp / dilv-node.cpp: the
// two bodies are identical up to and including the ParseMIKFromScriptSig call).
//
// Modes (argv[1]); argv[2] = a fresh, empty temp directory for the two DBs:
//   empty-vin               DIL params, nVersion 1, empty vin.
//   control-honest          DIL params, nVersion 1, well-formed coinbase:
//                           connects and fires the callback on every tree.
//   dilv-empty-vin-ibd      DilV params, nVersion 4, empty vin, node in IBD at
//                           a height <= vdfAssumeValidHeight, so the connect-path
//                           VDF verify is skipped (ConnectPathMaySkipVDFVerify).
//   dilv-control-honest-ibd DilV params, nVersion 4, well-formed coinbase, same
//                           IBD window: connects and fires the callback.
//   dilv-empty-vin-live     DilV params, nVersion 4, empty vin, NOT in IBD, so
//                           the connect-path VDF verify runs.
//
// Evidence lines (all output is unbuffered, so every line written before an
// abnormal termination survives it):
//   ARM-START site=C mode=<m>     first line, before the DBs are opened;
//   DECODE ok=<0|1> err=<...>     the shared decoder's verdict on the block;
//   CRASH-SITE site=C ...         written inside the callback immediately before
//                                 its vin[0] access (the access is in this file);
//   RESULT ... NO_CRASH           written only if ConnectTip returned.
// Exit 0 = connected, 1 = refused, 2 = usage, 3 = setup failure; an abnormal
// termination never prints RESULT.

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <dfmp/dfmp.h>
#include <dfmp/mik.h>
#include <net/port/sync_coordinator.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/utxo_set.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

// Hex into a local buffer, so this line never changes the stream's format state.
static std::string Hex32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%x", static_cast<unsigned int>(v));
    return buf;
}

namespace {

void MakeOutputUnbuffered() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;
}

void WriteCompactSize(std::vector<uint8_t>& d, uint64_t s) {
    if (s < 253) {
        d.push_back(static_cast<uint8_t>(s));
    } else if (s <= 0xFFFF) {
        d.push_back(253);
        d.push_back(static_cast<uint8_t>(s & 0xFF));
        d.push_back(static_cast<uint8_t>((s >> 8) & 0xFF));
    }
}

std::vector<uint8_t> P2PKH20(uint8_t fill) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; i++) spk.push_back(fill);
    spk.push_back(0x88);
    spk.push_back(0xac);
    return spk;
}

// The outputs a valid coinbase at `height` carries: the miner output plus the
// pinned dev-fund and dev-reward outputs at their required amounts, totalling
// exactly the subsidy (CBlockValidator::CoinbaseHasPinnedDevOutputs and the
// value cap, both enforced at connect by CHECK 3). Both the empty-vin and the
// honest first transaction carry them, so the only difference between the
// two is the input vector.
std::vector<CTxOut> CoinbaseOutputs(uint32_t height) {
    const uint64_t subsidy = CBlockValidator::CalculateBlockSubsidy(height);
    uint64_t devFund = 0, devReward = 0;
    CBlockValidator::RequiredDevTax(height, devFund, devReward);
    const uint64_t miner = (subsidy >= devFund + devReward) ? (subsidy - devFund - devReward) : 0;
    return {CTxOut(miner, P2PKH20(2)),
            CTxOut(devFund, CBlockValidator::PinnedDevFundScript()),
            CTxOut(devReward, CBlockValidator::PinnedDevRewardScript())};
}

CTransaction MakeEmptyVin(uint32_t height) {
    CTransaction t;
    t.nVersion = 1;
    t.vout = CoinbaseOutputs(height);
    return t; // vin left empty
}

CTransaction MakeGoodCoinbase(uint32_t height) {
    CTransaction t;
    t.nVersion = 1;
    CTxIn in;
    in.prevout.SetNull();
    in.scriptSig = std::vector<uint8_t>{0x03, 0x01, 0x02};
    t.vin.push_back(in);
    t.vout = CoinbaseOutputs(height);
    return t;
}

std::vector<uint8_t> Body(const CTransaction& tx) {
    std::vector<uint8_t> v;
    WriteCompactSize(v, 1);
    auto r = tx.Serialize();
    v.insert(v.end(), r.begin(), r.end());
    return v;
}

// Minimal sync coordinator: reports IBD so the connect-path VDF verify takes
// its assume-valid skip (height <= vdfAssumeValidHeight).
class IbdStub : public dilithion::net::port::ISyncCoordinator {
public:
    bool IsInitialBlockDownload() const override { return true; }
    bool IsSynced() const override { return false; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
};

std::string g_mode;

} // namespace

int main(int argc, char** argv) {
    MakeOutputUnbuffered();
    std::string mode = argc > 1 ? argv[1] : "empty-vin";
    if (argc < 3) {
        std::cerr << "usage: " << argv[0] << " <mode> <fresh-temp-dir>\n";
        return 2;
    }
    std::string tmp = argv[2];
    const bool dilv = (mode.rfind("dilv-", 0) == 0);
    const bool ibd = (mode == "dilv-empty-vin-ibd" || mode == "dilv-control-honest-ibd");
    const bool honest = (mode == "control-honest" || mode == "dilv-control-honest-ibd");
    if (mode != "empty-vin" && mode != "control-honest" && mode != "dilv-empty-vin-ibd" &&
        mode != "dilv-control-honest-ibd" && mode != "dilv-empty-vin-live") {
        std::cerr << "unknown mode " << mode << "\n";
        return 2;
    }
    g_mode = mode;
    std::cout << "ARM-START site=C mode=" << mode << "\n";

    Dilithion::ChainParams params = dilv ? Dilithion::ChainParams::DilV()
                                         : Dilithion::ChainParams::Mainnet();
    params.checkpoints.clear();
    params.dfmpActivationHeight = 0;       // callback body runs for height >= 0
    params.dfmpAssumeValidHeight = 100000; // height 1 <= this: the reorg-safe
                                           // MIK/attestation checks take their
                                           // assume-valid skip, as in IBD.
    // The DilV window rules (D-DIL-2026-09-24-4) are off here: lookback 0 (DIL
    // ships 0 already). This harness measures the coinbase-form refusal at
    // ConnectTip's CHECK 0, and it keeps the outcome it had before that rule
    // existed: then, the window/cooldown/consecutive checks read the cooldown
    // tracker, which is cleared below, so none ran. Lookback 0 sends ConnectTip
    // down that same tracker-gated path, still with no tracker. With the rule
    // on, its arm runs before CHECK 0 and needs the candidate's own fact; the
    // block is indexed under a synthetic key that is not its header hash, so
    // that fact is MISMATCH and the block is refused unjudged first.
    params.vdfWindowCapLookback = 0;
    Dilithion::g_chainParams = &params;

    // Neutralise node-context consensus dependencies this harness does not
    // model (cooldown tracker, DNA registry); install the IBD stub if asked.
    g_node_context.cooldown_tracker = nullptr;
    g_node_context.dna_registry.reset();
    g_node_context.sync_coordinator.reset();
    if (ibd) {
        g_node_context.sync_coordinator = std::make_unique<IbdStub>();
    }

    CBlockchainDB db;
    if (!db.Open(tmp + "/blocks", true)) { std::cerr << "FATAL: db open failed\n"; return 3; }
    CUTXOSet utxo;
    if (!utxo.Open(tmp + "/utxo", true)) { std::cerr << "FATAL: utxo open failed\n"; return 3; }

    CChainState cs;
    cs.SetDatabase(&db);
    cs.SetUTXOSet(&utxo);

    // Production block-connect callback body (dilithion-node.cpp /
    // dilv-node.cpp), up to the vin[0] read and the MIK parse. The CRASH-SITE
    // line is the one statement added ahead of the read.
    cs.RegisterBlockConnectCallback([](const CBlock& block, int height, const uint256&) {
        int activationHeight = Dilithion::g_chainParams ? Dilithion::g_chainParams->dfmpActivationHeight : 0;
        if (height >= activationHeight && !block.vtx.empty()) {
            CBlockValidator validator;
            std::vector<CTransactionRef> transactions;
            std::string error;
            if (validator.DeserializeBlockTransactions(block, transactions, error) && !transactions.empty()) {
                const CTransaction& coinbaseTx = *transactions[0];
                std::cout << "CRASH-SITE site=C mode=" << g_mode
                          << " next=block-connect-callback read=coinbaseTx.vin[0].scriptSig vin.size()="
                          << coinbaseTx.vin.size() << "\n";
                const std::vector<uint8_t>& scriptSig = coinbaseTx.vin[0].scriptSig; // site C
                DFMP::CMIKScriptData mikData;
                bool parsed = DFMP::ParseMIKFromScriptSig(scriptSig, mikData);
                std::cout << "[callback] fired: scriptSig.size()=" << scriptSig.size()
                          << " mikParsed=" << (parsed ? 1 : 0) << "\n";
            }
        }
    });

    const int32_t shapeVersion = dilv ? CBlockHeader::VDF_VERSION : 1;
    const uint32_t kNBits = dilv ? params.genesisNBits : 0x1d00ffff;

    // Genesis-like parent (height 0), made the tip.
    CBlockHeader gh;
    gh.nVersion = shapeVersion; gh.nTime = 1700000000; gh.nBits = kNBits; gh.nNonce = 0;
    auto genesis = std::make_unique<CBlockIndex>(gh);
    uint256 gHash; std::memset(gHash.data, 0, 32); gHash.data[0] = 0x01;
    genesis->phashBlock = gHash; genesis->nHeight = 0;
    genesis->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
    CBlockIndex* pgen = genesis.get();
    if (!cs.AddBlockIndex(gHash, std::move(genesis))) { std::cerr << "FATAL: AddBlockIndex(genesis) failed\n"; return 3; }
    pgen->BuildChainWork();
    cs.SetTip(pgen);

    const uint32_t kHeight = 1;
    CTransaction cb = honest ? MakeGoodCoinbase(kHeight) : MakeEmptyVin(kHeight);

    CBlock block;
    block.nVersion = shapeVersion;
    block.hashPrevBlock = gHash;
    block.nTime = 1700000120;
    // The value the connect-time nBits gates expect (DilV: the fixed genesis
    // nBits; DIL: 0x1d00ffff is a valid encoding).
    block.nBits = dilv ? GetNextWorkRequired(pgen, static_cast<int64_t>(block.nTime)) : kNBits;
    block.nNonce = 0;
    block.vtx = Body(cb);
    // Merkle root from the transaction itself (not through the decoder under
    // test), so the merkle check passes and the decisive gate is the tx0 form.
    {
        CBlockValidator v;
        std::vector<CTransactionRef> txs{MakeTransactionRef(cb)};
        block.hashMerkleRoot = v.BuildMerkleRoot(txs);
    }

    {
        CBlockValidator v;
        std::vector<CTransactionRef> txs;
        std::string err;
        bool ok = v.DeserializeBlockTransactions(block, txs, err);
        std::cout << "DECODE ok=" << (ok ? 1 : 0) << " err=" << err << "\n";
    }

    CBlockHeader eh = block;
    auto idx = std::make_unique<CBlockIndex>(eh);
    // Non-null (a null phashBlock reads back as "unset"), and below any target.
    uint256 eHash; std::memset(eHash.data, 0, 32); eHash.data[0] = 0x02;
    idx->phashBlock = eHash; idx->nHeight = kHeight; idx->pprev = pgen;
    idx->nStatus = CBlockIndex::BLOCK_HAVE_DATA;
    CBlockIndex* pidx = idx.get();
    if (!cs.AddBlockIndex(eHash, std::move(idx))) { std::cerr << "FATAL: AddBlockIndex(block) failed\n"; return 3; }
    pidx->BuildChainWork();
    if (!db.WriteBlock(eHash, block)) { std::cerr << "FATAL: WriteBlock failed\n"; return 3; }

    std::cout << "[connect] site=C mode=" << mode
              << " params=" << (dilv ? "DilV" : "DIL")
              << " nVersion=" << block.nVersion
              << " nBits=0x" << Hex32(block.nBits)
              << " ibd=" << (ibd ? 1 : 0)
              << " cb.vin.size()=" << cb.vin.size()
              << " cb.vout.size()=" << cb.vout.size()
              << " calling ConnectTip(skipValidation=true)...\n";

    bool ok = cs.ConnectTip(pidx, block, /*skipValidation=*/true);

    std::cout << "RESULT site=C mode=" << mode << " connected=" << (ok ? "true" : "false")
              << " failedValid=" << ((pidx->nStatus & CBlockIndex::BLOCK_FAILED_VALID) ? 1 : 0)
              << " NO_CRASH\n";
    return ok ? 0 : 1;
}
