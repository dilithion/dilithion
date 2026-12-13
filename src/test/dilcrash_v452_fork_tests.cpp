// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Coinbase-form regression harness, SITE B.
// Standalone (non-Boost) executable, one mode per OS process (driver:
// scripts/dilcrash_v452_arms.sh).
//
// SITE B: the fork-staging path. ForkManager::PreValidateBlock() runs
// ValidateBlockStructure, ValidatePoW, the first-fork-block nBits equality,
// then ValidateMIK, which reads coinbaseTx.vin[0].scriptSig and does not
// branch on IsVDFBlock(). The ValidateMIK guard (IsCoinBase() ahead of the
// read) and the shared decoder rule both refuse an empty-vin first
// transaction before that read.
//
// Modes (argv[1]):
//   correct-nbits        DIL params, nVersion 1, empty vin.
//   wrong-nbits          DIL params, nVersion 1, empty vin, wrong nBits:
//                        refused by the nBits gate on every tree.
//   control-honest       DIL params, nVersion 1, well-formed coinbase: passes
//                        the form checks and is refused later ("Invalid MIK
//                        signature") on every tree.
//   correct-nbits-vdf    DIL params, nVersion 4 (VDF shape), empty vin.
//   dilv-empty-vin       DilV params, nVersion 4, empty vin.
//   dilv-control-honest  DilV params, nVersion 4, well-formed coinbase.
//   two-input-cb         DIL params, nVersion 1, first transaction with two
//                        inputs, each with a null prevout.
//   nonnull-prevout-cb   DIL params, nVersion 1, first transaction with one
//                        input whose prevout is not null.
//   mik-control-cb       DIL params, nVersion 1, well-formed coinbase: the
//                        control for the two modes above, differing from them
//                        only in the first transaction's inputs.
// In these three modes vin[0].scriptSig carries a MIK registration signed for
// this block (parent hash, height 2, nTime), so ValidateMIK accepts the MIK
// once it reads vin[0], and the block is pre-validated unless a form check
// refuses it first. The first two are not coinbase-form but have a vin[0], so
// with the decoder rule absent only the ValidateMIK guard's IsCoinBase()
// predicate refuses them; a vin.empty() predicate passes them.
// ValidatePoW verifies a VDF block's proof at staging only above the network's
// vdfAssumeValidHeight; at this harness's height (2) both the DIL and the DilV
// parameters take that historical skip, so the nVersion 4 modes reach
// ValidateMIK like the legacy ones (dilv-control-honest shows the path: it is
// refused inside ValidateMIK, not by ValidatePoW).
//
// Evidence lines (all output is unbuffered, so every line written before an
// abnormal termination survives it):
//   ARM-START site=B mode=<m>     first line, before any chain state is built;
//   FIRST-TX coinbase_form=<0|1> vin.size()=<n> mik=<none|signed>
//                                 the first transaction's form as built;
//   MIK-SELFCHECK parse=<0|1> verify=<0|1>
//                                 (MIK modes) the scriptSig parses and its
//                                 signature verifies for this block;
//   DECODE ok=<0|1> err=<...>     the shared decoder's verdict on the block;
//   CRASH-SITE site=B ...         written immediately before the call that
//                                 contains the vin[0] read (the read itself is
//                                 inside ForkManager::ValidateMIK);
//   RESULT ... NO_CRASH           written only if PreValidateBlock returned.
// Exit 0/1 = returned true/false; 2 = usage; 3 = setup failure. An abnormal termination never
// prints RESULT.

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <dfmp/mik.h>
#include <node/block_index.h>
#include <node/blockchain_storage.h>
#include <node/fork_candidate.h>
#include <node/fork_manager.h>
#include <core/node_context.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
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

// ForkManager::PreValidateBlock reads g_chainstate.GetTip() directly, so this
// harness drives the production singleton.
extern CChainState g_chainstate;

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

uint256 MakeHash(uint8_t seed) {
    uint256 h;
    std::memset(h.data, 0, 32);
    h.data[0] = seed;
    return h;
}

std::vector<uint8_t> P2PKH20(uint8_t fill) {
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; i++) spk.push_back(fill);
    spk.push_back(0x88);
    spk.push_back(0xac);
    return spk;
}

CTransaction MakeEmptyVinFirstTx() {
    CTransaction tx;
    tx.nVersion = 1;
    tx.vout.push_back(CTxOut(5000000000ULL, P2PKH20(0x01)));
    return tx; // vin left empty
}

CTransaction MakeWellFormedCoinbase() {
    CTransaction tx;
    tx.nVersion = 1;
    CTxIn in;
    in.prevout.SetNull();
    in.scriptSig = std::vector<uint8_t>{0x03, 0x01, 0x02};
    tx.vin.push_back(in);
    tx.vout.push_back(CTxOut(5000000000ULL, P2PKH20(0x02)));
    return tx;
}

// A scriptSig carrying a height push and a MIK registration signed for
// (prevHash, height, nTime). Exits 3 unless it parses and verifies here, so a
// later refusal cannot come from the MIK construction.
std::vector<uint8_t> MakeSignedMIKScriptSig(const uint256& prevHash, int height, uint32_t nTime) {
    DFMP::CMiningIdentityKey mik;
    std::vector<uint8_t> sig;
    std::vector<uint8_t> mikBytes;
    if (!mik.Generate() || !mik.Sign(prevHash, height, nTime, sig) ||
        !DFMP::BuildMIKScriptSigRegistration(mik.pubkey, sig, mikBytes)) {
        std::cerr << "[dilcrash-fork] FATAL: MIK construction failed\n";
        std::exit(3);
    }
    std::vector<uint8_t> scriptSig = {0x01, static_cast<uint8_t>(height)};
    scriptSig.insert(scriptSig.end(), mikBytes.begin(), mikBytes.end());

    DFMP::CMIKScriptData parsed;
    const bool parseOk = DFMP::ParseMIKFromScriptSig(scriptSig, parsed);
    const bool verifyOk = parseOk && parsed.isRegistration &&
        DFMP::VerifyMIKSignature(parsed.pubkey, parsed.signature, prevHash, height, nTime,
                                 parsed.identity);
    std::cout << "MIK-SELFCHECK parse=" << (parseOk ? 1 : 0)
              << " verify=" << (verifyOk ? 1 : 0) << "\n";
    if (!verifyOk) {
        std::cerr << "[dilcrash-fork] FATAL: MIK self-check failed\n";
        std::exit(3);
    }
    return scriptSig;
}

CTxIn MakeInput(const COutPoint& prevout, const std::vector<uint8_t>& scriptSig) {
    CTxIn in;
    in.prevout = prevout;
    in.scriptSig = scriptSig;
    return in;
}

// mode is one of the three MIK modes; vin[0] always carries mikScriptSig.
CTransaction MakeMIKFirstTx(const std::string& mode, const std::vector<uint8_t>& mikScriptSig) {
    COutPoint nullPrevout;
    nullPrevout.SetNull();
    CTransaction tx;
    tx.nVersion = 1;
    if (mode == "nonnull-prevout-cb") {
        tx.vin.push_back(MakeInput(COutPoint(MakeHash(0x33), 0), mikScriptSig));
    } else {
        tx.vin.push_back(MakeInput(nullPrevout, mikScriptSig));
        if (mode == "two-input-cb") {
            tx.vin.push_back(MakeInput(nullPrevout, std::vector<uint8_t>{0x01, 0x02}));
        }
    }
    tx.vout.push_back(CTxOut(5000000000ULL, P2PKH20(0x03)));
    return tx;
}

std::vector<uint8_t> SerializeSingleTxBlockBody(const CTransaction& tx) {
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    std::vector<uint8_t> raw = tx.Serialize();
    vtx.insert(vtx.end(), raw.begin(), raw.end());
    return vtx;
}

CBlockIndex* AddIndex(CChainState& cs, CBlockIndex* pprev, int height,
                       const uint256& hash, uint32_t nBits, uint32_t nTime,
                       int32_t nVersion) {
    CBlockHeader hdr;
    hdr.nVersion = nVersion;
    hdr.hashPrevBlock = pprev ? pprev->GetBlockHash() : uint256();
    hdr.nTime = nTime;
    hdr.nBits = nBits;
    hdr.nNonce = 0;

    auto idx = std::make_unique<CBlockIndex>(hdr);
    idx->pprev = pprev;
    idx->nHeight = height;
    idx->phashBlock = hash;
    idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;

    CBlockIndex* raw = idx.get();
    if (!cs.AddBlockIndex(hash, std::move(idx))) {
        std::cerr << "[dilcrash-fork] FATAL: AddBlockIndex failed at height " << height << "\n";
        std::exit(3);
    }
    raw->BuildChainWork();
    return raw;
}

void PrintDecodeVerdict(const CBlock& block) {
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    std::string err;
    bool ok = v.DeserializeBlockTransactions(block, txs, err);
    std::cout << "DECODE ok=" << (ok ? 1 : 0) << " err=" << err << "\n";
}

} // namespace

int main(int argc, char** argv) {
    MakeOutputUnbuffered();
    std::string mode = (argc > 1) ? argv[1] : "correct-nbits";
    const bool dilvParams = (mode == "dilv-empty-vin" || mode == "dilv-control-honest");
    const bool vdfShape = dilvParams || (mode == "correct-nbits-vdf");
    const bool honest = (mode == "control-honest" || mode == "dilv-control-honest");
    // Fold R7e: wrong-nbits needs a body that commits to its header (a well-formed coinbase) so Step 2b is reached.
    const bool wellFormedBody = honest || mode == "wrong-nbits";
    const bool mikSigned = (mode == "two-input-cb" || mode == "nonnull-prevout-cb" ||
                            mode == "mik-control-cb");
    if (mode != "correct-nbits" && mode != "wrong-nbits" && mode != "control-honest" &&
        mode != "correct-nbits-vdf" && mode != "dilv-empty-vin" && mode != "dilv-control-honest" &&
        !mikSigned) {
        std::cerr << "unknown mode " << mode << "\n";
        return 2;
    }
    std::cout << "ARM-START site=B mode=" << mode << "\n";

    Dilithion::ChainParams params = dilvParams ? Dilithion::ChainParams::DilV()
                                               : Dilithion::ChainParams::Mainnet();
    params.checkpoints.clear();
    params.dfmpActivationHeight = 0;
    params.dfmpAssumeValidHeight = 0; // do not skip MIK validation via assume-valid
    Dilithion::g_chainParams = &params;

    auto& fm = ForkManager::GetInstance();
    if (fm.HasActiveFork()) {
        fm.CancelActive(g_node_context, CancelReason::Operator, "test reset");
    }

    const int32_t shapeVersion = vdfShape ? CBlockHeader::VDF_VERSION : 1;
    const uint32_t kNBits = dilvParams ? params.genesisNBits : 0x1d00ffff;
    const uint32_t kBaseTime = 1700000000;

    uint256 genesisHash = MakeHash(0x11);
    CBlockIndex* genesis = AddIndex(g_chainstate, nullptr, 0, genesisHash, kNBits, kBaseTime, shapeVersion);
    uint256 tipHash = MakeHash(0x12);
    CBlockIndex* tip = AddIndex(g_chainstate, genesis, 1, tipHash, kNBits, kBaseTime + 60, shapeVersion);
    g_chainstate.SetTip(tip);

    const uint32_t newTime = kBaseTime + 120;
    uint32_t correctNBits = GetNextWorkRequired(tip, static_cast<int64_t>(newTime));
    uint32_t chosenNBits = correctNBits;
    if (mode == "wrong-nbits") {
        chosenNBits = (correctNBits ^ 0x01000000u);
    }

    CBlock block;
    block.nVersion = shapeVersion;
    block.hashPrevBlock = tipHash;
    block.nTime = newTime;
    block.nBits = chosenNBits;
    block.nNonce = 0;

    const int32_t kForkHeight = 2; // parent resolves to g_chainstate.GetTip()

    CTransaction firstTx;
    if (mikSigned) {
        firstTx = MakeMIKFirstTx(mode, MakeSignedMIKScriptSig(tipHash, kForkHeight, newTime));
    } else {
        firstTx = wellFormedBody ? MakeWellFormedCoinbase() : MakeEmptyVinFirstTx();
    }
    block.vtx = SerializeSingleTxBlockBody(firstTx);
    // Fold R7e: prevalidation binds the body to the header first, so the header must commit to this body.
    block.hashMerkleRoot = CBlockValidator().BuildMerkleRoot({std::make_shared<const CTransaction>(firstTx)});
    std::cout << "FIRST-TX coinbase_form=" << (firstTx.IsCoinBase() ? 1 : 0)
              << " vin.size()=" << firstTx.vin.size()
              << " mik=" << (mikSigned ? "signed" : "none") << "\n";

    // An all-zero hash is below any non-zero target.
    uint256 blockHash;
    std::memset(blockHash.data, 0, 32);

    ForkBlock fb(block, blockHash, kForkHeight);

    std::cout << "[dilcrash-fork] site=B mode=" << mode
              << " params=" << (dilvParams ? "DilV" : "DIL")
              << " nVersion=" << block.nVersion
              << " correctNBits=0x" << Hex32(correctNBits)
              << " chosenNBits=0x" << Hex32(chosenNBits)
              << " firstTx.vin.size()=" << firstTx.vin.size() << "\n";
    PrintDecodeVerdict(block);

    CBlockchainDB db;
    std::cout << "CRASH-SITE site=B mode=" << mode
              << " next=ForkManager::PreValidateBlock->ValidateMIK"
              << " read=coinbaseTx.vin[0].scriptSig vin.size()=" << firstTx.vin.size() << "\n";

    // R5: the kernel takes its candidate; a standalone one (parent on our chain) stands in for "no active fork".
    ForkCandidate kernelFork(fm.StageMutex(), blockHash, kForkHeight - 1, kForkHeight);
    bool ok = fm.PreValidateBlock(fb, db, kernelFork);

    std::cout << "RESULT site=B mode=" << mode << " ok=" << (ok ? "true" : "false")
              << " status=" << ForkBlockStatusToString(fb.status)
              << " reason=\"" << fb.invalidReason << "\" NO_CRASH\n";
    return ok ? 0 : 1;
}
