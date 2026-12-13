// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Coinbase-form regression harness, SITE A.
// Standalone (non-Boost) executable. scripts/dilcrash_v452_arms.sh runs each
// mode as its own OS process, so an abnormal exit in one mode cannot affect the driver.
//
// SITE A: CBlockValidationQueue::QueueBlock(), the block-arrival entry
// point, reaches CheckProofOfWorkDFMP() when the block's parent is the active
// tip. CheckProofOfWorkDFMP reads the first transaction's vin[0].scriptSig;
// pow.cpp guards that read with an IsCoinBase() check. With the decoder rule in place the
// shared decoder (CBlockValidator::DeserializeBlockTransactions) refuses the
// block first, and the pow.cpp guard stays behind it.
//
// Modes (argv[1]):
//   correct-nbits   DIL-shaped (nVersion 1, mainnet params), empty-vin first tx,
//                   nBits equal to GetNextWorkRequired(). The DFMP check
//                   refuses it (the pow.cpp guard's line, or the decoder
//                   rule's line where that rule is present). Under the v4.6.0
//                   activation discipline (D-DIL-2026-09-24-7, D-15) the
//                   IDENTITY half of that verdict is authoritative at arrival,
//                   so this tree refuses it (exit 1). The refusal line is the
//                   evidence the site was reached.
//   wrong-nbits     Same block with a wrong nBits. Refused by the difficulty
//                   gate ahead of the site on every tree (exit 1).
//   control-honest  DIL-shaped, well-formed coinbase. Accepted (exit 0) on
//                   every tree: any refusal above is caused by the empty vin,
//                   not by the harness. Since D-15 the identity half of the
//                   DFMP verdict is authoritative here, so the honest coinbase
//                   carries what an honest DIL miner's does: a reference MIK,
//                   signed for this block and registered in a temporary
//                   identity DB.
//   dilv-empty-vin  DilV-shaped (nVersion 4, DilV params), empty-vin first tx.
//                   CheckProofOfWorkDFMP returns before it decodes any
//                   transaction for a VDF block, so QueueBlock defers the block
//                   (exit 0). The DECODE line records the shared decoder's
//                   verdict on the same bytes.
//
// Evidence lines (all output is unbuffered, so every line written before an
// abnormal termination survives it):
//   ARM-START site=A mode=<m>     first line, before any chain state is built;
//   DECODE ok=<0|1> err=<...>     the shared decoder's verdict on the block;
//   CRASH-SITE site=A ...         written immediately before the call under
//                                 test (the checked code is inside
//                                 CheckProofOfWorkDFMP, not in this file);
//   RESULT ... NO_CRASH           written only if QueueBlock returned.
// Exit codes: 0 = QueueBlock returned true; 1 = returned false; 2 = usage;
// 3 = setup failure. An abnormal termination never prints RESULT.

#include <consensus/chain.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <node/block_index.h>
#include <node/block_validation_queue.h>
#include <node/blockchain_storage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <dfmp/dfmp.h>          // DFMP::g_identityDb (control-honest)
#include <dfmp/identity_db.h>
#include <dfmp/mik.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <random>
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

// Unbuffered stdout/stderr: a line written before an abnormal termination is
// already in the capture file when the process dies.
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
    } else {
        d.push_back(254);
        for (int i = 0; i < 4; i++) d.push_back(static_cast<uint8_t>((s >> (i * 8)) & 0xFF));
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

// First transaction with an empty vin and one output.
CTransaction MakeEmptyVinFirstTx() {
    CTransaction tx;
    tx.nVersion = 1;
    tx.vout.push_back(CTxOut(5000000000ULL, P2PKH20(0x01)));
    return tx;
}

// Positive control: a well-formed coinbase (one input, null prevout,
// >= 2-byte scriptSig, one output).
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

std::vector<uint8_t> SerializeSingleTxBlockBody(const CTransaction& tx) {
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    std::vector<uint8_t> raw = tx.Serialize();
    vtx.insert(vtx.end(), raw.begin(), raw.end());
    return vtx;
}

// Build a CBlockIndex directly (no RandomX, no DB).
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
        std::cerr << "[dilcrash] FATAL: AddBlockIndex failed at height " << height << "\n";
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
    const bool dilv = (mode == "dilv-empty-vin");
    if (mode != "correct-nbits" && mode != "wrong-nbits" &&
        mode != "control-honest" && mode != "dilv-empty-vin") {
        std::cerr << "unknown mode " << mode << "\n";
        return 2;
    }
    std::cout << "ARM-START site=A mode=" << mode << "\n";

    Dilithion::ChainParams params = dilv ? Dilithion::ChainParams::DilV()
                                         : Dilithion::ChainParams::Mainnet();
    params.checkpoints.clear();       // no checkpoint short-circuit in QueueBlock
    params.dfmpActivationHeight = 0;  // DFMP path active, as on live DIL mainnet
    Dilithion::g_chainParams = &params;

    CChainState cs;
    CBlockchainDB db; // default ctor: null handle, no disk I/O.

    const int32_t shapeVersion = dilv ? CBlockHeader::VDF_VERSION : 1;
    const uint32_t kNBits = dilv ? params.genesisNBits : 0x1d00ffff;
    const uint32_t kBaseTime = 1700000000;

    uint256 genesisHash = MakeHash(0x01);
    CBlockIndex* genesis = AddIndex(cs, nullptr, 0, genesisHash, kNBits, kBaseTime, shapeVersion);
    uint256 tipHash = MakeHash(0x02);
    CBlockIndex* tip = AddIndex(cs, genesis, 1, tipHash, kNBits, kBaseTime + 60, shapeVersion);
    cs.SetTip(tip);

    const uint32_t newTime = kBaseTime + 120;
    // The production function supplies the value the difficulty gate demands.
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

    CTransaction firstTx = (mode == "control-honest") ? MakeWellFormedCoinbase()
                                                       : MakeEmptyVinFirstTx();
    // control-honest: an honest DIL coinbase carries a registered reference MIK
    // signed for (parent, height, time) (D-15: the identity verdict is
    // authoritative at this site). The DB lives in a temp dir for this process.
    DFMP::CIdentityDB identityDb;
    std::filesystem::path identityDir;
    if (mode == "control-honest") {
        DFMP::CMiningIdentityKey mik;
        std::vector<uint8_t> sig, mikData;
        std::random_device rd;
        identityDir = std::filesystem::temp_directory_path() /
                      ("dilcrash_site_a_idb_" + std::to_string(static_cast<unsigned long long>(rd())) + "_" +
                       std::to_string(static_cast<unsigned long long>(
                           std::chrono::steady_clock::now().time_since_epoch().count())));
        std::error_code ec;
        std::filesystem::create_directories(identityDir, ec);
        if (!mik.Generate() || !mik.Sign(tipHash, 2, newTime, sig) ||
            !DFMP::BuildMIKScriptSigReference(mik.identity, sig, mikData) ||
            !identityDb.Open(identityDir.string()) || !identityDb.SetMIKPubKey(mik.identity, mik.pubkey)) {
            std::cerr << "[dilcrash] FATAL: could not build the control's registered MIK\n";
            std::exit(3);
        }
        DFMP::g_identityDb = &identityDb;
        std::vector<uint8_t> ss{0x04, 0x02, 0x00, 0x00, 0x00};
        ss.insert(ss.end(), mikData.begin(), mikData.end());
        firstTx.vin[0].scriptSig = ss;
    }
    block.vtx = SerializeSingleTxBlockBody(firstTx);

    uint256 blockHash = MakeHash(0x03); // QueueBlock takes the hash as a parameter.

    std::cout << "[dilcrash] site=A mode=" << mode
              << " shape=" << (dilv ? "DilV" : "DIL")
              << " nVersion=" << block.nVersion
              << " correctNBits=0x" << Hex32(correctNBits)
              << " chosenNBits=0x" << Hex32(chosenNBits)
              << " firstTx.vin.size()=" << firstTx.vin.size() << "\n";
    PrintDecodeVerdict(block);

    CBlockValidationQueue queue(cs, db); // worker thread NOT started; the
                                          // pre-checks run synchronously here.
    std::cout << "CRASH-SITE site=A mode=" << mode
              << " next=CBlockValidationQueue::QueueBlock->CheckProofOfWorkDFMP"
              << " read=coinbaseTx.vin[0].scriptSig vin.size()=" << firstTx.vin.size() << "\n";

    bool queued = queue.QueueBlock(/*peer_id=*/7, block, /*expected_height=*/2, blockHash, nullptr);
    if (DFMP::g_identityDb == &identityDb) {
        DFMP::g_identityDb = nullptr;
        identityDb.Close();
        std::error_code ec;
        std::filesystem::remove_all(identityDir, ec);
    }

    std::cout << "RESULT site=A mode=" << mode << " queued=" << (queued ? "true" : "false") << " NO_CRASH\n";
    return queued ? 0 : 1;
}
