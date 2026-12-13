// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Coinbase-form regression harness: the decoder rule itself
// Standalone (non-Boost) executable.
//
// CBlockValidator::DeserializeBlockTransactions is the one decoder every
// block-parsing caller goes through. The rule makes it refuse a block whose
// first transaction is not coinbase-form (exactly one input with a null
// prevout: hash 0 AND n 0xffffffff) or has no outputs. Each arm below feeds
// the decoder one crafted block and checks the verdict:
//   refuse arms  - empty vin; two inputs; a non-null prevout; a null hash with
//                  n != 0xffffffff; a coinbase-form tx0 with zero outputs.
//   accept arms  - a well-formed coinbase followed by an ordinary spend; a
//                  well-formed coinbase followed by an empty-vin tx (the rule
//                  constrains tx0 only; later transactions keep their existing
//                  handling); the production genesis blocks of DIL mainnet,
//                  DilV and testnet (DilV genesis hash is compared to the
//                  pinned chainparams value).
//
// The rule carries no network and no height condition. The five refuse arms
// therefore run a second time under each network's parameters (DIL mainnet,
// testnet, DilV, regtest) with the global chainstate tip at height 1, and
// under DIL mainnet parameters with the tip at height 24,499 (below DIL's
// nBitsConnectInvariantHeight). A rule wrapped in a network gate fails the
// DIL / testnet cells; a rule wrapped in a tip-height gate fails the
// low-height cells.
//
// Exit 0 only if every arm matches the expectation with the rule present
// (RESULT ... ALL_PASS). On a tree without the rule the refuse arms FAIL
// (the decoder accepts them) and the harness exits 1 (SOME_FAIL).

#include <consensus/chain.h>
#include <consensus/validation.h>
#include <core/chainparams.h>
#include <node/block_index.h>
#include <node/genesis.h>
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

// The global chainstate: a height-conditioned rule would read its tip.
extern CChainState g_chainstate;

namespace {

int g_failures = 0;
int g_arms = 0;

void MakeOutputUnbuffered() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::setvbuf(stderr, nullptr, _IONBF, 0);
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;
}

void WriteCompactSize(std::vector<uint8_t>& d, uint64_t s) {
    if (s < 253) {
        d.push_back(static_cast<uint8_t>(s));
    } else {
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

CTxIn CoinbaseInput() {
    CTxIn in;
    in.prevout.SetNull();
    in.scriptSig = std::vector<uint8_t>{0x03, 0x01, 0x02};
    return in;
}

CTransaction WellFormedCoinbase() {
    CTransaction t;
    t.nVersion = 1;
    t.vin.push_back(CoinbaseInput());
    t.vout.push_back(CTxOut(5000000000ULL, P2PKH20(0x02)));
    return t;
}

CTransaction OrdinarySpend() {
    CTransaction t;
    t.nVersion = 1;
    CTxIn in;
    std::memset(in.prevout.hash.data, 0, 32);
    in.prevout.hash.data[0] = 0x42;
    in.prevout.n = 0;
    in.scriptSig = std::vector<uint8_t>{0x01, 0x02};
    t.vin.push_back(in);
    t.vout.push_back(CTxOut(1000ULL, P2PKH20(0x03)));
    return t;
}

CBlock BlockOf(const std::vector<CTransaction>& txs) {
    CBlock b;
    b.nVersion = 1;
    WriteCompactSize(b.vtx, txs.size());
    for (const auto& tx : txs) {
        std::vector<uint8_t> raw = tx.Serialize();
        b.vtx.insert(b.vtx.end(), raw.begin(), raw.end());
    }
    return b;
}

void Arm(const std::string& name, const CBlock& block, bool expectAccept,
         const std::string& expectErr = "") {
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    std::string err;
    bool ok = v.DeserializeBlockTransactions(block, txs, err);
    bool pass = (ok == expectAccept) &&
                (expectAccept || expectErr.empty() || err == expectErr);
    g_arms++;
    if (!pass) g_failures++;
    std::cout << "ARM " << name << " expect=" << (expectAccept ? "accept" : "reject")
              << " got=" << (ok ? "accept" : "reject")
              << " err=\"" << err << "\" " << (pass ? "PASS" : "FAIL") << "\n";
}

// The five refuse arms. `suffix` names the network / tip-height cell.
void RefuseArms(const std::string& suffix) {
    const std::string kForm = "First transaction is not coinbase-form";
    {
        CTransaction t;
        t.nVersion = 1;
        t.vout.push_back(CTxOut(5000000000ULL, P2PKH20(0x01))); // vin empty
        Arm("tx0-empty-vin" + suffix, BlockOf({t}), false, kForm);
    }
    {
        CTransaction t = WellFormedCoinbase();
        t.vin.push_back(CoinbaseInput()); // two null-prevout inputs
        Arm("tx0-two-inputs" + suffix, BlockOf({t}), false, kForm);
    }
    {
        CTransaction t = WellFormedCoinbase();
        t.vin[0].prevout.hash.data[0] = 0x01; // non-null hash, n 0xffffffff
        Arm("tx0-nonnull-prevout-hash" + suffix, BlockOf({t}), false, kForm);
    }
    {
        CTransaction t = WellFormedCoinbase();
        t.vin[0].prevout.n = 0; // null hash, n != 0xffffffff
        Arm("tx0-null-hash-n0" + suffix, BlockOf({t}), false, kForm);
    }
    {
        CTransaction t = WellFormedCoinbase();
        t.vout.clear(); // coinbase-form, zero outputs
        Arm("tx0-coinbase-zero-outputs" + suffix, BlockOf({t}), false, "Coinbase has no outputs");
    }
}

// A genesis-rooted chain of index entries in the global chainstate
// (AddBlockIndex requires a parentless entry to be at height 0 and every other
// entry to sit at its parent's height + 1). Extended on demand.
std::vector<CBlockIndex*> g_chain;

bool ExtendGlobalChainTo(int height) {
    while (static_cast<int>(g_chain.size()) <= height) {
        const int h = static_cast<int>(g_chain.size());
        CBlockIndex* parent = g_chain.empty() ? nullptr : g_chain.back();
        CBlockHeader hdr;
        hdr.nVersion = 1;
        hdr.hashPrevBlock = parent ? parent->GetBlockHash() : uint256();
        hdr.nTime = 1700000000u + static_cast<uint32_t>(h) * 60u;
        hdr.nBits = 0x1d00ffff;
        hdr.nNonce = 0;
        auto idx = std::make_unique<CBlockIndex>(hdr);
        uint256 hash;
        std::memset(hash.data, 0, 32);
        hash.data[0] = 0xc0; // never null
        for (int i = 0; i < 4; i++) hash.data[1 + i] = static_cast<uint8_t>((h >> (8 * i)) & 0xFF);
        idx->phashBlock = hash;
        idx->nHeight = h;
        idx->pprev = parent;
        idx->nStatus = CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
        CBlockIndex* raw = idx.get();
        if (!g_chainstate.AddBlockIndex(hash, std::move(idx))) return false;
        raw->BuildChainWork();
        g_chain.push_back(raw);
    }
    return true;
}

// Put the global chainstate's tip at `height`.
bool SetGlobalTipAt(int height) {
    if (!ExtendGlobalChainTo(height)) return false;
    g_chainstate.SetTip(g_chain[height]);
    return g_chainstate.GetHeight() == height;
}

struct NetCell {
    const char* name;
    Dilithion::ChainParams (*make)();
    int tipHeight;
};

} // namespace

int main() {
    MakeOutputUnbuffered();
    std::cout << "ARM-START site=choke mode=-\n";

    // Arms that need no chain parameters.
    RefuseArms("");
    Arm("tx0-coinbase-plus-spend", BlockOf({WellFormedCoinbase(), OrdinarySpend()}), true);
    {
        CTransaction t1;
        t1.nVersion = 1;
        t1.vout.push_back(CTxOut(1ULL, P2PKH20(0x04))); // empty vin, index 1
        Arm("tx1-empty-vin-unchanged-scope", BlockOf({WellFormedCoinbase(), t1}), true);
    }

    // The refuse arms per network, at a low tip height (no network or height
    // condition may exempt any of them).
    const NetCell cells[] = {
        {"DIL", &Dilithion::ChainParams::Mainnet, 1},
        {"testnet", &Dilithion::ChainParams::Testnet, 1},
        {"DilV", &Dilithion::ChainParams::DilV, 1},
        {"regtest", &Dilithion::ChainParams::Regtest, 1},
        {"DIL", &Dilithion::ChainParams::Mainnet, 24499},
    };
    for (const NetCell& c : cells) {
        Dilithion::ChainParams p = c.make();
        Dilithion::g_chainParams = &p;
        const std::string suffix = std::string("@") + c.name + "/tip" + std::to_string(c.tipHeight);
        if (!SetGlobalTipAt(c.tipHeight)) {
            g_failures++;
            std::cout << "ARM setup" << suffix << " could not place the chainstate tip FAIL\n";
            Dilithion::g_chainParams = nullptr;
            continue;
        }
        std::cout << "CELL network=" << c.name << " IsDilV=" << (p.IsDilV() ? 1 : 0)
                  << " IsRegtest=" << (p.IsRegtest() ? 1 : 0)
                  << " IsTestnet=" << (p.IsTestnet() ? 1 : 0)
                  << " tipHeight=" << g_chainstate.GetHeight() << "\n";
        RefuseArms(suffix);
        Dilithion::g_chainParams = nullptr;
    }

    // Production genesis blocks, built by the same functions the nodes use.
    {
        Dilithion::ChainParams p = Dilithion::ChainParams::Mainnet();
        Dilithion::g_chainParams = &p;
        Arm("genesis-DIL-mainnet", Genesis::CreateGenesisBlock(), true);
    }
    {
        Dilithion::ChainParams p = Dilithion::ChainParams::DilV();
        Dilithion::g_chainParams = &p;
        CBlock g = Genesis::CreateDilVGenesisBlock();
        Arm("genesis-DilV", g, true);
        const std::string h = g.GetHash().GetHex();
        const bool match = (h == p.genesisHash);
        g_arms++;
        if (!match) g_failures++;
        std::cout << "ARM genesis-DilV-hash-pinned got=" << h << " pinned=" << p.genesisHash
                  << " " << (match ? "PASS" : "FAIL") << "\n";
    }
    {
        Dilithion::ChainParams p = Dilithion::ChainParams::Testnet();
        Dilithion::g_chainParams = &p;
        Arm("genesis-testnet", Genesis::CreateGenesisBlockForChain(), true);
    }
    Dilithion::g_chainParams = nullptr;

    std::cout << "RESULT choke arms=" << g_arms << " failures=" << g_failures << " "
              << (g_failures == 0 ? "ALL_PASS" : "SOME_FAIL") << "\n";
    return g_failures == 0 ? 0 : 1;
}
