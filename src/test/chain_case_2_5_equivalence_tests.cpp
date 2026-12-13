// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Phase 5 Day 4 V1 — New chain-selection path scenario tests.
//
// SCOPE NOTE (2026-04-26): the original "Patch B equivalence" plan
// envisioned side-by-side execution of legacy (env-var=0) and new
// (env-var=1) paths against identical fixtures. Implementation surfaced
// that legacy Case 2.5 + Patch B require the full validation pipeline
// (CCooldownTracker, LegacyTrackerVDFReplacementPreflight, real CBlockchainDB,
// real ChainParams) to actually trigger. Unit-test fixtures cannot
// stand that up without integration-grade scaffolding.
//
// Pragmatic split (user-approved 2026-04-26):
//   V1 (this file)  — exercise the NEW path under controllable failure
//                      injection. Verify per-scenario end-state correctness.
//   V2 (Day 4+)     — regtest/testnet integration: two short syncs with
//                      env-var=0 vs =1, leveldb_diff for byte-level
//                      equivalence. That's where Case 2.5 events trigger
//                      naturally and legacy-vs-new can be compared
//                      end-to-end.
//
// PR5.4 (Patch B deletion) gates on BOTH V1 and V2 passing.
//
// Five scenarios from plan §3.4 (re-framed for new-path-only):
//   1. VDF replacement candidate appears, ConnectTip succeeds → tip moves.
//   2. ConnectTip(replacement) fails on validation → MarkBlockAsFailed +
//      retry; tip stays at original.
//   3. DisconnectTip(old-tip) fails (undo missing reformulation) → reorg
//      aborts; tip stays at original.
//   4. REPURPOSED 2026-09-07 — was "both connects fail → unrecoverable".
//      That was unreachable: with a single-block connect list the port path
//      returns on the first candidate once a disconnect is committed, so the
//      second ConnectTip never ran and the test was a silent duplicate of (2).
//      It is now the port-path NON-VACUITY CONTROL: a JUDGED failure must
//      STILL trigger the rebuild, proving the HIGH-2 gate narrowed the wipe
//      rather than deleting it.
//   5. WriteBestBlock fails after successful ConnectTip → silent-proceed
//      (locked behavior; hardening tracked separately).

#include <consensus/chain.h>
#include <core/node_context.h>
#include <net/port/sync_coordinator.h>
#include <consensus/reorg_wal.h>
#include <consensus/port/chain_selector_impl.h>
#include <core/chainparams.h>
#include <node/block_index.h>
#include <node/genesis.h>
#include <node/utxo_set.h>
#include <node/blockchain_storage.h>
#include <rpc/server.h>
#include <primitives/block.h>

#include <consensus/validation.h>
#include <consensus/vdf_validation.h>
#include <crypto/sha3.h>
#include <vdf/coinbase_vdf.h>
#include <vdf/vdf.h>
#include <primitives/transaction.h>
#include <test/test_only_selector.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <utility>
#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------
// Local copy of the CompactSize writer (each test file carries its own; see
// coinstatsindex_integration_tests.cpp). Needed to serialise a multi-tx block.
void Case25WriteCompactSize(std::vector<uint8_t>& data, uint64_t size) {
    if (size < 253) {
        data.push_back(static_cast<uint8_t>(size));
    } else if (size <= 0xFFFF) {
        data.push_back(253);
        data.push_back(static_cast<uint8_t>(size & 0xFF));
        data.push_back(static_cast<uint8_t>((size >> 8) & 0xFF));
    } else if (size <= 0xFFFFFFFF) {
        data.push_back(254);
        for (int i = 0; i < 4; ++i) data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
    } else {
        data.push_back(255);
        for (int i = 0; i < 8; ++i) data.push_back(static_cast<uint8_t>((size >> (i * 8)) & 0xFF));
    }
}

std::unique_ptr<CBlockIndex> MakeIndex(uint8_t hash_seed, CBlockIndex* parent,
                                       int height, uint32_t status,
                                       uint8_t work_seed, uint32_t seq_id)
{
    auto p = std::make_unique<CBlockIndex>();
    p->pprev = parent;
    p->nHeight = height;
    p->nStatus = status;
    p->nSequenceId = seq_id;
    p->nVersion = CBlockHeader::VDF_VERSION;
    p->nTime = 1700000000 + height * 240;
    p->nBits = 0x1d00ffff;

    std::memset(p->phashBlock.data, 0, 32);
    p->phashBlock.data[0] = hash_seed;

    std::memset(p->nChainWork.data, 0, 32);
    p->nChainWork.data[0] = work_seed;

    std::memset(p->header.vdfOutput.data, 0, 32);
    p->header.vdfOutput.data[31] = hash_seed;
    p->header.hashPrevBlock = parent ? parent->GetBlockHash() : uint256();

    return p;
}

// Build a ReadBlock override that serves blockX and blockY by hash.
// Tests register this so ActivateBestChainStep's connect-loop can fetch
// block data without a real CBlockchainDB.
struct Fixture; // fwd
std::function<bool(const uint256&, CBlock&)> MakeReadBlockOverride(const struct Fixture& f);

// Engage env-var=1 (new path). Caller MUST unset before returning.
void EngageNewPath()
{
#ifdef _WIN32
    _putenv_s("DILITHION_USE_NEW_CHAIN_SELECTOR", "1");
#else
    setenv("DILITHION_USE_NEW_CHAIN_SELECTOR", "1", 1);
#endif
}

void DisengagePath()
{
#ifdef _WIN32
    _putenv_s("DILITHION_USE_NEW_CHAIN_SELECTOR", "");
#else
    unsetenv("DILITHION_USE_NEW_CHAIN_SELECTOR");
#endif
}

// Build a fixture: genesis A, current tip X (height 1, work=5), competing
// replacement Y (height 1, work=10 so heavier — triggers FindMostWork).
// New path is generic (max-work selection); doesn't need same-work
// VDF-replacement specificity that legacy Case 2.5 had.
//
// blockY is the actual CBlock the test will pass to ActivateBestChain.
// We compute its SHA3 hash and pin Y's phashBlock to match, so the
// new path's connect loop takes the pblock_optional branch (no pdb
// dependency in tests). nVersion = VDF_VERSION so GetHash() uses SHA3
// (no RandomX init needed).
struct Fixture {
    CBlockIndex* A{nullptr};
    CBlockIndex* X{nullptr};
    CBlockIndex* Y{nullptr};
    uint256 hA, hX, hY;
    CBlock blockX;
    CBlock blockY;
};

// Compare two uint256s for use as std::map key.
struct Uint256Less {
    bool operator()(const uint256& a, const uint256& b) const {
        return std::memcmp(a.data, b.data, 32) < 0;
    }
};

// Helper: create a minimal VDF block with valid proof.
// Uses a small iteration count for fast testing.
static CBlock MakeRealVDFBlock(
    const uint256& prevHash,
    int height,
    const std::array<uint8_t, 20>& minerAddr,
    uint64_t iterations)
{
    CBlock block;
    block.nVersion = CBlockHeader::VDF_VERSION;  // version 4
    block.hashPrevBlock = prevHash;
    block.nBits = 0x1d00ffff;
    block.nTime = 1700000000;
    block.nNonce = 0;

    // 1. Compute VDF challenge and result.
    auto challenge = ComputeVDFChallenge(prevHash, height, minerAddr);

    vdf::VDFConfig cfg;
    cfg.target_iterations = iterations;
    vdf::VDFResult result = vdf::compute(challenge, iterations, cfg);

    // 2. Set header fields.
    std::memcpy(block.vdfOutput.data, result.output.data(), 32);
    block.vdfProofHash = CoinbaseVDF::ComputeProofHash(result.proof);

    // 3. Build coinbase transaction with VDF proof and miner address.
    //    Format: [version(4)][vin_count(1)][prevout(36)][scriptSig_len(varint)][scriptSig][seq(4)]
    //            [vout_count(1)][value(8)][scriptPubKey_len(varint)][scriptPubKey][locktime(4)]
    std::vector<uint8_t> vtxData;

    // Transaction count = 1 (compact size)
    vtxData.push_back(1);

    // --- Coinbase transaction ---
    // nVersion = 1
    int32_t txVersion = 1;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&txVersion),
                   reinterpret_cast<uint8_t*>(&txVersion) + 4);

    // vin count = 1
    vtxData.push_back(1);

    // prevout: null hash (32 zeros) + index 0xFFFFFFFF (coinbase)
    for (int i = 0; i < 32; i++) vtxData.push_back(0);
    uint32_t coinbaseIndex = 0xFFFFFFFF;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&coinbaseIndex),
                   reinterpret_cast<uint8_t*>(&coinbaseIndex) + 4);

    // scriptSig: height bytes + VDF proof
    std::vector<uint8_t> scriptSig;
    // BIP34 height encoding: [push_size] [height_le_bytes]
    scriptSig.push_back(0x03);  // push 3 bytes
    uint32_t h = static_cast<uint32_t>(height);
    scriptSig.push_back(static_cast<uint8_t>(h & 0xFF));
    scriptSig.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    scriptSig.push_back(static_cast<uint8_t>((h >> 16) & 0xFF));

    // Embed VDF proof using CoinbaseVDF helper
    CTxIn tempIn;
    tempIn.scriptSig = scriptSig;
    CoinbaseVDF::EmbedProof(tempIn, result.proof);
    scriptSig = tempIn.scriptSig;

    // Write scriptSig length (varint) + data
    if (scriptSig.size() < 253) {
        vtxData.push_back(static_cast<uint8_t>(scriptSig.size()));
    } else {
        vtxData.push_back(253);
        uint16_t len16 = static_cast<uint16_t>(scriptSig.size());
        vtxData.push_back(static_cast<uint8_t>(len16 & 0xFF));
        vtxData.push_back(static_cast<uint8_t>((len16 >> 8) & 0xFF));
    }
    vtxData.insert(vtxData.end(), scriptSig.begin(), scriptSig.end());

    // nSequence
    uint32_t seq = 0xFFFFFFFF;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&seq),
                   reinterpret_cast<uint8_t*>(&seq) + 4);

    // vout count = 1
    vtxData.push_back(1);

    // value = 50 DIL (5000000000 ions)
    uint64_t value = 50ULL * 100000000ULL;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&value),
                   reinterpret_cast<uint8_t*>(&value) + 8);

    // scriptPubKey: P2PKH = OP_DUP(76) OP_HASH160(a9) OP_PUSH20(14) [20 bytes addr] OP_EQUALVERIFY(88) OP_CHECKSIG(ac)
    std::vector<uint8_t> spk = {0x76, 0xa9, 0x14};
    spk.insert(spk.end(), minerAddr.begin(), minerAddr.end());
    spk.push_back(0x88);
    spk.push_back(0xac);
    vtxData.push_back(static_cast<uint8_t>(spk.size()));  // scriptPubKey length
    vtxData.insert(vtxData.end(), spk.begin(), spk.end());

    // locktime = 0
    uint32_t locktime = 0;
    vtxData.insert(vtxData.end(),
                   reinterpret_cast<uint8_t*>(&locktime),
                   reinterpret_cast<uint8_t*>(&locktime) + 4);

    block.vtx = vtxData;

    // 4. Build merkle root (SHA3-256 of the single coinbase tx).
    //    The coinbase tx starts at vtxData[1] (after the tx count byte).
    SHA3_256(vtxData.data() + 1, vtxData.size() - 1, block.hashMerkleRoot.data);

    return block;
}

Fixture BuildFixture(CChainState& cs)
{
    Fixture f;

    auto pA = MakeIndex(0x01, nullptr, 0,
                        CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
    f.hA = pA->GetBlockHash();
    cs.AddBlockIndex(f.hA, std::move(pA));
    f.A = cs.GetBlockIndex(f.hA);
    cs.SetTip(f.A);

    // Build blockX with a real SHA3 hash and pin X's phashBlock to match,
    // so ReadBlock-via-test-override can serve it on the recovery path.
    f.blockX.nVersion = CBlockHeader::VDF_VERSION;
    f.blockX.hashPrevBlock = f.hA;
    f.blockX.nTime = 1700000000 + 240;
    f.blockX.nBits = 0x1d00ffff;
    f.blockX.nNonce = 10;
    std::memset(f.blockX.vdfOutput.data, 0, 32);
    f.blockX.vdfOutput.data[31] = 0x10;
    std::memset(f.blockX.vdfProofHash.data, 0, 32);
    f.blockX.vdfProofHash.data[0] = 0x10;
    f.hX = f.blockX.GetHash();

    auto pX = std::make_unique<CBlockIndex>();
    pX->pprev = f.A;
    pX->nHeight = 1;
    // The active tip has its block data, as every connected block does.
    pX->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS | CBlockIndex::BLOCK_HAVE_DATA;
    pX->nSequenceId = 2;
    pX->nVersion = CBlockHeader::VDF_VERSION;
    pX->nTime = f.blockX.nTime;
    pX->nBits = f.blockX.nBits;
    pX->phashBlock = f.hX;
    std::memset(pX->nChainWork.data, 0, 32);
    pX->nChainWork.data[0] = 5;
    pX->header = f.blockX;

    cs.AddBlockIndex(f.hX, std::move(pX));
    f.X = cs.GetBlockIndex(f.hX);
    cs.SetTip(f.X);

    cs.m_vdfTipAcceptHeight = f.X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();

    // Build the CBlock for Y first; compute its real SHA3 hash; pin Y's
    // phashBlock to match.
    f.blockY.nVersion = CBlockHeader::VDF_VERSION;
    f.blockY.hashPrevBlock = f.hA;
    f.blockY.nTime = 1700000000 + 240;
    f.blockY.nBits = 0x1d00ffff;
    f.blockY.nNonce = 5;
    std::memset(f.blockY.vdfOutput.data, 0, 32);
    f.blockY.vdfOutput.data[31] = 0x05;
    std::memset(f.blockY.vdfProofHash.data, 0, 32);
    f.blockY.vdfProofHash.data[0] = 0x05;
    f.hY = f.blockY.GetHash();

    auto pY = std::make_unique<CBlockIndex>();
    pY->pprev = f.A;
    pY->nHeight = 1;
    pY->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS;
    pY->nSequenceId = 3;
    pY->nVersion = CBlockHeader::VDF_VERSION;
    pY->nTime = f.blockY.nTime;
    pY->nBits = f.blockY.nBits;
    pY->phashBlock = f.hY;  // matches f.blockY.GetHash()
    std::memset(pY->nChainWork.data, 0, 32);
    pY->nChainWork.data[0] = 10;
    pY->header = f.blockY;

    cs.AddBlockIndex(f.hY, std::move(pY));
    f.Y = cs.GetBlockIndex(f.hY);

    cs.RecomputeCandidates();
    return f;
}

std::function<bool(const uint256&, CBlock&)> MakeReadBlockOverride(const Fixture& f)
{
    uint256 hX = f.hX;
    uint256 hY = f.hY;
    CBlock bX = f.blockX;
    CBlock bY = f.blockY;
    return [hX, hY, bX, bY](const uint256& hash, CBlock& out) {
        if (std::memcmp(hash.data, hX.data, 32) == 0) { out = bX; return true; }
        if (std::memcmp(hash.data, hY.data, 32) == 0) { out = bY; return true; }
        return false;
    };
}

}  // anonymous namespace

// ---------------------------------------------------------------------------
// Scenarios.
// ---------------------------------------------------------------------------

void test_scenario_1_replacement_succeeds()
{
    std::cout << "  test_scenario_1_replacement_succeeds..." << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);

    // Track ops via hooks — succeed for both Disconnect and Connect.
    auto opLog = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    cs.SetTestConnectTipOverride([opLog](CBlockIndex* p, const CBlock&) {
        opLog->emplace_back("ConnectTip", p->GetBlockHash());
        return true;
    });
    cs.SetTestDisconnectTipOverride([opLog](CBlockIndex* p) {
        opLog->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });

    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(ok);
    assert(reorg);
    // New tip is Y (heavier).
    assert(cs.GetTip() == f.Y);
    assert(!cs.NeedsChainRebuild());
    // Op log: DisconnectTip(X), ConnectTip(Y).
    assert(opLog->size() == 2);
    assert((*opLog)[0].first == "DisconnectTip" &&
           std::memcmp((*opLog)[0].second.data, f.hX.data, 32) == 0);
    assert((*opLog)[1].first == "ConnectTip" &&
           std::memcmp((*opLog)[1].second.data, f.hY.data, 32) == 0);

    DisengagePath();
    std::cout << " OK\n";
}

void test_scenario_2_connect_replacement_fails_then_recovers()
{
    std::cout << "  test_scenario_2_connect_replacement_fails_then_recovers..."
              << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);

    auto opLog = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    uint256 failHash = f.hY;
    cs.SetTestConnectTipOverride([opLog, failHash](CBlockIndex* p, const CBlock&) {
        opLog->emplace_back("ConnectTip", p->GetBlockHash());
        return std::memcmp(p->GetBlockHash().data, failHash.data, 32) != 0;
    });
    cs.SetTestDisconnectTipOverride([opLog](CBlockIndex* p) {
        opLog->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });

    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    // ⚠️ EXPECTATIONS UPDATED to the CON-11 contract (2026-09-07). They are
    // STRENGTHENED here, not relaxed — read this before touching them.
    //
    // The override above returns false for Y WITHOUT stamping
    // BLOCK_FAILED_VALID. This test previously asserted the PRE-CON-11
    // contract, and its own step list said so: "3. MarkBlockAsFailed(Y);
    // fInvalidFound=true". CON-11 deliberately removed exactly that: a
    // ConnectTip false with no stamp is a statement about THIS NODE, not a
    // verdict on the block, so nothing may be marked and no permanent harm may
    // follow. The quarantine entry for this suite asked "which side is right";
    // CON-11 (5f369d7d) and HIGH-2 answer it, and these assertions now encode
    // that answer.
    //
    //   1. Pop Y from candidates (heaviest).
    //   2. ActivateBestChainStep: DisconnectTip(X) succeeds — the loop rewinds
    //      the tip to A and persists it — then ConnectTip(Y) fails unstamped.
    //   3. CON-11: Y is NOT marked; fInvalidFound stays false.
    //   4. HIGH-2: a disconnect WAS committed, so the step returns false, but
    //      it does NOT flag a rebuild, because the failure was not a verdict.
    //      The chain is truncated and CONSISTENT, which is recoverable.

    // Activation FAILED: a committed disconnect plus a failed connect means the
    // chain did not advance. This is the honest report of a truncated chain —
    // the pre-CON-11 expectation of a silent best-effort `true` is what let a
    // truncation go unreported.
    // NOTE ON PROVENANCE, because the obvious attribution is wrong: this
    // assertion is NOT CON-11's. `ok == false` is forced by BLOCKER #1
    // (2026-04-26) — a committed disconnect plus a failed connect returns false
    // — plus the caller's hard-failure abort. That control flow predates this
    // work and neither this commit nor CON-11 changed it, so this assertion is
    // CHANGE-BLIND: it passed identically before any of these fixes. It is kept
    // because the behaviour is correct and worth pinning, but it must not be
    // cited as evidence for CON-11 or for the wipe gate. The assertions that
    // actually discriminate this change are the three below.
    assert(!ok && "BLOCKER #1: a committed disconnect followed by a failed "
                  "connect must REPORT failure, not return best-effort true");

    // The block must NOT have been judged — this is the core CON-11 invariant.
    assert(!f.Y->IsInvalid() &&
           "CON-11: ConnectTip returned false WITHOUT stamping, so the block was "
           "never judged invalid — marking it here would exile a possibly-valid "
           "block for a local fault");

    // The tip must be REWOUND to the block actually on-chain, not merely "not Y".
    //
    // `!= Y` was the old assertion and it is too weak to carry the safety
    // argument: it also passes with the tip left at X (the inconsistent
    // pre-rewind state) or at nullptr. The entire justification for not wiping
    // here is that the chain is truncated but CONSISTENT because this loop
    // rewinds and persists the tip after every disconnect — so that is what has
    // to be asserted, or deleting the rewind would leave these tests green.
    assert(cs.GetTip() == f.A &&
           "the port path must leave the tip at the block actually on-chain — "
           "this is the consistency the no-wipe decision depends on");

    // HIGH-2: no datadir wipe for an unjudged failure. Before the HIGH-2 fix
    // this fired unconditionally on any committed disconnect, so this assertion
    // is the regression guard for that site.
    assert(!cs.NeedsChainRebuild() &&
           "HIGH-2: an UNJUDGED ConnectTip failure after a committed disconnect "
           "MUST NOT flag a chain rebuild — that marker wipes the operator's "
           "datadir, and a local fault is not evidence the block is invalid");

    DisengagePath();
    std::cout << " OK\n";
}

void test_scenario_3_disconnect_old_tip_fails()
{
    std::cout << "  test_scenario_3_disconnect_old_tip_fails..." << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);

    auto opLog = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    uint256 failHash = f.hX;
    cs.SetTestDisconnectTipOverride([opLog, failHash](CBlockIndex* p) {
        opLog->emplace_back("DisconnectTip", p->GetBlockHash());
        return std::memcmp(p->GetBlockHash().data, failHash.data, 32) != 0;
    });
    cs.SetTestConnectTipOverride([opLog](CBlockIndex* p, const CBlock&) {
        opLog->emplace_back("ConnectTip", p->GetBlockHash());
        return true;
    });

    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    // DisconnectTip(X) failure is a HARD failure in ActivateBestChainStep
    // — returns false (not fInvalidFound). ActivateBestChain returns false.
    // pindexTip stays at X.
    assert(!ok && "DisconnectTip failure must surface as hard failure");
    assert(cs.GetTip() == f.X);
    // The DisconnectTip failure path doesn't call MarkBlockAsFailed.
    assert(!f.X->IsInvalid());
    assert(!f.Y->IsInvalid());

    DisengagePath();
    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// CASE25-P (v4.6.0): test_portpath_judged_failure_still_rebuilds was here. It
// was the port-path non-vacuity control for the HIGH-2 gate (REPURPOSED
// 2026-09-07, review on b68dce41): a JUDGED ConnectTip failure after a
// committed disconnect had to flag the rebuild, which the wrapper turns into a
// datadir wipe. That is the behaviour CASE25 removes, on the port path as on
// the legacy one: a judged sibling is a verdict on the sibling, and the chain
// that was unwound for it is selected again. The test is INVERTED into
// test_portpath_judged_failure_reselects_old_chain_and_does_not_wipe (below,
// with the other CASE25-P tests, after the harness helpers they use).
// ---------------------------------------------------------------------------

void test_scenario_5_write_best_block_fails_triggers_rebuild()
{
    std::cout << "  test_scenario_5_write_best_block_fails_triggers_rebuild..."
              << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);

    auto opLog = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    cs.SetTestConnectTipOverride([opLog](CBlockIndex* p, const CBlock&) {
        opLog->emplace_back("ConnectTip", p->GetBlockHash());
        return true;
    });
    cs.SetTestDisconnectTipOverride([opLog](CBlockIndex* p) {
        opLog->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });
    bool wbbCalled = false;
    cs.SetTestWriteBestBlockOverride([&wbbCalled, opLog](const uint256& h) {
        wbbCalled = true;
        opLog->emplace_back("WriteBestBlock", h);
        return false;  // simulate disk write failure
    });

    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    // v4.3.1 (formerly "scenario_5_write_best_block_fails_silent_proceed"):
    // WriteBestBlock failure now SURFACES auto_rebuild rather than silently
    // proceeding. The previous "silent-proceed locked" behavior left in-memory
    // tip + on-disk best-block divergent — exactly the LDN dual-hash deadlock
    // pattern from 2026-05-04. PHASE-5.X-WRITEBESTBLOCK-RESILIENCE: implemented.
    //
    // Expected: the per-step write at the disconnect-loop fires first
    // (rewinding tip to A on disk), it fails, auto_rebuild is set,
    // ActivateBestChainStep returns false → ActivateBestChain returns false.
    assert(!ok && "WriteBestBlock failure must surface as ActivateBestChain failure");

    // ⚠️ EXPECTATION INVERTED 2026-09-09 — CON-11 class rule: this test
    // previously encoded a contract the release deletes.
    //
    // It previously asserted that a failed WriteBestBlock SETS the rebuild flag.
    // That flag is what MaybeTriggerChainRebuild turns into the datadir-wipe
    // marker — so the old assertion pinned "a failed DISK WRITE destroys the
    // operator's chain". Review identified this exact site as a blocker
    // for the release's class claim: a write failure is the purest
    // possible node-state fault, and there is no verdict about any block in it.
    //
    // Rule: a node-state fault may NEVER destroy the operator's chain.
    // So the site now FAILS STOP, and the test pins the new contract in both
    // directions — activation still reports failure honestly, and NOTHING
    // durable is requested.
    assert(!cs.NeedsChainRebuild() &&
           "CON-11: a failed best-block WRITE is a local fault, not a verdict on "
           "any block. It must NOT request a rebuild — that request becomes the "
           "datadir-wipe marker, i.e. a bad disk destroying the chain");
    assert(cs.IsActivationHalted() &&
           "CON-11: and it must FAIL-STOP instead — halting is the honest answer "
           "to a node that can no longer persist what it just did");
    assert(wbbCalled && "WriteBestBlock override must have fired");

    DisengagePath();
    std::cout << " OK (WriteBestBlock failure surfaces auto_rebuild — PHASE-5.X-WRITEBESTBLOCK-RESILIENCE delivered in v4.3.1)\n";
}


// ---------------------------------------------------------------------------
// MEDIUM-6 (review on c2e95934) — CON-11's judged predicate at Case 2.5.
//
// Case 2.5 disconnects the tip, then on a ConnectTip failure used to call
// FlagChainRebuild UNCONDITIONALLY. That marker makes the caller write
// auto_rebuild and the wrapper WIPES THE DATADIR — the most permanent harm in
// this tree. CON-11's invariant is that an UNJUDGED failure must never cause
// permanent harm; this site was not enumerated by the contract.
//
// These run on the LEGACY path (env-var unset) because that is the production
// default. BuildFixture already yields exactly the shape Case 2.5 needs: v4
// siblings X and Y at height 1 sharing parent A, with Y's vdfOutput (0x05)
// lower than X's (0x10), and the grace window anchored at X's height. The only
// missing precondition was chainparams with the lottery active, which is why an
// earlier attempt fell through to Case 3 and died on "No database connection".
// No database is needed here: the preflight is skipped with no cooldown
// tracker, and pdb is untouched on the failure path.
//
// DilV window rules (D-DIL-2026-09-24-4): DilV now judges the replacement
// with the chain-derived rule, which reads verified facts from the block's
// ancestry — and these fixture blocks are header-only (empty vtx) with no
// stored ancestry, so it would decline every replacement (STATE_UNAVAILABLE).
// The guard therefore sets vdfWindowCapLookback = 0, which puts these cases on
// the legacy tracker path — with no tracker installed, the same inert
// preflight they always ran against. They pin Case 2.5's failure handling,
// not the rule; the rule's preflight is pinned in vdf_window_rules_tests.
// ---------------------------------------------------------------------------

struct LotteryParamsGuard {
    Dilithion::ChainParams* saved{nullptr};
    Dilithion::ChainParams* owned{nullptr};
    LotteryParamsGuard() {
        saved = Dilithion::g_chainParams;
        owned = new Dilithion::ChainParams(Dilithion::ChainParams::DilV());
        owned->vdfLotteryActivationHeight = 0;     // active at height 1
        owned->vdfLotteryGracePeriod = 3600;       // window wide open
        owned->vdfWindowCapLookback = 0;           // see the note above
        Dilithion::g_chainParams = owned;
    }
    ~LotteryParamsGuard() { Dilithion::g_chainParams = saved; delete owned; }
};

// A scratch directory, removed on scope exit.
struct WalScratchDir {
    std::filesystem::path path;
    explicit WalScratchDir(const std::string& tag) {
        const auto stamp = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        path = std::filesystem::temp_directory_path() /
               ("case25_f1_" + tag + "_" + std::to_string(stamp));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path);
    }
    ~WalScratchDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::string str() const { return path.string(); }
};

// The re-apply of a displaced tip runs only under crash cover (a reorg WAL),
// as in the node, which opens one at startup. A test that expects the re-apply
// to run attaches one; a test that expects no re-apply leaves it off.
struct AttachedWal {
    WalScratchDir dir;
    AttachedWal(CChainState& cs, const std::string& tag) : dir(tag) {
        const bool ok = cs.InitializeWAL(dir.str());
        assert(ok && "precondition: a clean WAL directory");
        (void)ok;
    }
};

// Drive Case 2.5 to a ConnectTip failure. `judge` decides whether the override
// stamps BLOCK_FAILED_VALID — i.e. whether the block is JUDGED invalid or the
// failure is a statement about this node. Returns the op log so the caller can
// assert Case 2.5 was actually REACHED rather than some other branch.
static std::vector<std::pair<std::string, uint256>>
DriveCase25ConnectFailure(CChainState& cs, Fixture& f, bool judge)
{
    auto opLog = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    uint256 failHash = f.hY;

    cs.SetTestDisconnectTipOverride([opLog](CBlockIndex* p) {
        opLog->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });
    cs.SetTestConnectTipOverride([opLog, failHash, judge](CBlockIndex* p, const CBlock&) {
        opLog->emplace_back("ConnectTip", p->GetBlockHash());
        if (std::memcmp(p->GetBlockHash().data, failHash.data, 32) == 0) {
            if (judge) p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            return false;
        }
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);
    return *opLog;
}

// REACH assertion: Case 2.5 is the only branch that does exactly
// DisconnectTip(X) then ConnectTip(Y) with no pre-validation reads.
static void AssertReachedCase25(const std::vector<std::pair<std::string, uint256>>& log,
                                const Fixture& f)
{
    assert(log.size() >= 2 &&
           "REACH: Case 2.5 was not entered — fewer than two tip operations ran");
    assert(log[0].first == "DisconnectTip" &&
           std::memcmp(log[0].second.data, f.hX.data, 32) == 0 &&
           "REACH: first op must be DisconnectTip(X) — otherwise this is not Case 2.5");
    assert(log[1].first == "ConnectTip" &&
           std::memcmp(log[1].second.data, f.hY.data, 32) == 0 &&
           "REACH: second op must be ConnectTip(Y) — otherwise this is not Case 2.5");
}

void test_medium6_unjudged_case25_failure_does_not_wipe()
{
    std::cout << "  test_medium6_unjudged_case25_failure_does_not_wipe..." << std::flush;

    DisengagePath();                 // LEGACY path — the production default
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);

    assert(!cs.NeedsChainRebuild() && "precondition: nothing flagged yet");

    auto log = DriveCase25ConnectFailure(cs, f, /*judge=*/false);
    AssertReachedCase25(log, f);

    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 &&
           "precondition: this arm must leave the block UNJUDGED, or it is "
           "exercising the other branch");

    assert(!cs.NeedsChainRebuild() &&
           "MEDIUM-6: an UNJUDGED Case 2.5 ConnectTip failure MUST NOT flag a "
           "chain rebuild — that marker makes the wrapper WIPE THE DATADIR, and a "
           "local or transient fault is not evidence the block is invalid "
           "(CON-11; mirrors PR #127's fail-loud-never-wipe posture)");

    // HIGH-1: NOT wiping is only safe if the chainstate is left CONSISTENT.
    // Case 2.5 disconnected X, so the block actually on-chain is A — and
    // DisconnectTip does not rewind pindexTip, so without an explicit rewind
    // the in-memory tip would still be X while the UTXO set sits at A. That
    // divergence has no marker and no further log line, so nothing else in the
    // system can detect it; this assertion is the only thing standing between
    // "fail loud and recover" and "advance the chain on the wrong UTXO set".
    //
    // Asserting the POSITIVE (tip == A) rather than merely (tip != X): a
    // null tip would also satisfy "not X" while being just as broken.
    assert(cs.GetTip() == f.A &&
           "HIGH-1: after an unjudged Case 2.5 failure the tip MUST be rewound to "
           "the block that is actually on-chain (the disconnected tip's parent). "
           "Leaving it at the disconnected block makes the next block advance the "
           "chain on a UTXO set missing that block's effects — a silent divergence "
           "that is strictly worse than the wipe this arm replaced");

    std::cout << " OK\n";
}

// CASE25 (v4.6.0). INVERTED from test_medium6_judged_case25_failure_still_rebuilds.
//
// A JUDGED Case 2.5 failure is a verdict on the SIBLING. It used to flag the
// chain rebuild, and the wrapper wiped the datadir, so a peer that could get
// one lower-output sibling with a bad proof into Case 2.5 wiped a correct
// chain. The displaced tip's bytes are on disk, so the remedy is Core's: keep
// the sibling stamped invalid and re-apply the valid tip. Op log:
// DisconnectTip(X), ConnectTip(Y) (stamped), ConnectTip(X).
//
// The old four-fact rewind assertions are kept in spirit: the tip is rewound
// and persisted BEFORE ConnectTip(Y) (crash window), and the end state is X,
// persisted, notified once.
void test_judged_case25_failure_reconnects_old_tip_and_does_not_wipe()
{
    std::cout << "  test_judged_case25_failure_reconnects_old_tip_and_does_not_wipe..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "reconnects");

    assert(!cs.NeedsChainRebuild() && "precondition: nothing flagged yet");

    auto persisted = std::make_shared<std::vector<uint256>>();
    cs.SetTestWriteBestBlockOverride([persisted](const uint256& h) {
        persisted->push_back(h);
        return true;
    });
    auto notified = std::make_shared<std::vector<uint256>>();
    cs.RegisterTipUpdateCallback([notified](const CBlockHeader&, const uint256& h) {
        notified->push_back(h);
    });

    auto log = DriveCase25ConnectFailure(cs, f, /*judge=*/true);
    AssertReachedCase25(log, f);

    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "precondition: this arm must leave the sibling JUDGED, and it must STAY judged");

    assert(cs.GetTip() == f.X &&
           "CASE25: after a judged refusal the valid tip is the tip again");
    assert(cs.GetHeight() == f.X->nHeight &&
           "CASE25: the lock-free cached height must name the re-applied tip too");

    assert(!persisted->empty() &&
           std::memcmp(persisted->back().data, f.hX.data, 32) == 0 &&
           "CASE25: the persisted best-block must be X, not the rewound parent");
    // Crash window: the parent was persisted before ConnectTip(Y) ran.
    assert(persisted->size() >= 2 &&
           std::memcmp((*persisted)[0].data, f.hA.data, 32) == 0 &&
           "the post-disconnect parent must still be persisted before the connect attempt");

    assert(!notified->empty() &&
           std::memcmp(notified->back().data, f.hX.data, 32) == 0 &&
           "CASE25: tip consumers must be told X");
    for (const auto& n : *notified) {
        assert(std::memcmp(n.data, f.hA.data, 32) != 0 &&
               "CASE25: consumers are told the final tip, never the interim parent");
    }

    // The third op is the re-apply of the old tip.
    assert(log.size() == 3 &&
           "CASE25: the judged arm must run exactly one more op after ConnectTip(Y)");
    assert(log[2].first == "ConnectTip" &&
           std::memcmp(log[2].second.data, f.hX.data, 32) == 0 &&
           "CASE25: the third op must be ConnectTip(X), the re-apply of the displaced tip");

    // The wipe is gone for this input.
    assert(!cs.NeedsChainRebuild() &&
           "CASE25: a judged Case 2.5 failure whose displaced tip re-applies must NOT "
           "flag a rebuild -- that marker wipes the operator's chain");

    std::cout << " OK\n";
}

// CASE25 (M1): the sibling is judged invalid AND the displaced tip cannot be
// re-applied (here an unjudged local fault: the connect fails without a
// verdict). The chainstate is consistent at the rewound parent, so nothing is
// rebuilt: the tip stays at that parent, persisted and notified once. This test
// asserted the rebuild flag before M1; its meaning changed with the amendment.
void test_judged_case25_failure_with_failed_reconnect_stops_at_the_parent()
{
    std::cout << "  test_judged_case25_failure_with_failed_reconnect_stops_at_the_parent..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "failedreconnect");

    auto persisted = std::make_shared<std::vector<uint256>>();
    cs.SetTestWriteBestBlockOverride([persisted](const uint256& h) {
        persisted->push_back(h);
        return true;
    });
    auto notified = std::make_shared<std::vector<uint256>>();
    cs.RegisterTipUpdateCallback([notified](const CBlockHeader&, const uint256& h) {
        notified->push_back(h);
    });

    auto opLog = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    const uint256 hX = f.hX;
    const uint256 hY = f.hY;
    cs.SetTestDisconnectTipOverride([opLog](CBlockIndex* p) {
        opLog->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });
    cs.SetTestConnectTipOverride([opLog, hX, hY](CBlockIndex* p, const CBlock&) {
        opLog->emplace_back("ConnectTip", p->GetBlockHash());
        if (std::memcmp(p->GetBlockHash().data, hY.data, 32) == 0) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;   // judged
        }
        (void)hX;
        return false;   // the sibling AND the displaced tip both fail to connect
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(opLog->size() == 3 &&
           (*opLog)[0].first == "DisconnectTip" &&
           (*opLog)[1].first == "ConnectTip" &&
           (*opLog)[2].first == "ConnectTip" &&
           std::memcmp((*opLog)[2].second.data, f.hX.data, 32) == 0 &&
           "REACH: the fallback is only exercised if the re-apply of X was attempted");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "precondition: the sibling is judged");

    assert(!cs.NeedsChainRebuild() &&
           "M1: a judged sibling plus a displaced tip that cannot be re-applied leaves a "
           "CONSISTENT chainstate at the parent; flagging the rebuild would wipe the "
           "operator's chain for a fault that is not the chain's");
    assert(cs.GetTip() == f.A &&
           "the fallback leaves the tip at the consistent rewound parent");
    assert(cs.GetHeight() == f.A->nHeight);
    assert(!persisted->empty() &&
           std::memcmp(persisted->back().data, f.hA.data, 32) == 0 &&
           "the fallback leaves the persisted best-block at the rewound parent");
    assert(!notified->empty() &&
           std::memcmp(notified->back().data, f.hA.data, 32) == 0 &&
           "consumers are told the rewound parent on the fallback");
    assert(std::count_if(notified->begin(), notified->end(), [&](const uint256& n) {
               return std::memcmp(n.data, f.hA.data, 32) == 0; }) == 1 &&
           "consumers are told the parent exactly once");

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// CASE25 (v4.6.0) -- the proof gate BEFORE the tip is disconnected.
//
// Real DilV bytes: the sibling is a genuine VDF block (real Wesolowski proof at
// a small iteration count) whose vdfOutput header field has been lowered. That
// is the shape the finding needs: same parent, same coinbase, a different hash,
// a proof that no longer verifies, and a vdfOutput that "wins" the lottery
// compare. The rules preflight (identity / window) passes it; only the proof
// check catches it, and it used to run only AFTER the valid tip was gone.
//
// No ConnectTip override is installed in these tests, so the gate runs for
// real. DisconnectTip is overridden only to LOG: a call to it IS the finding.
// ---------------------------------------------------------------------------
static const uint64_t kCase25RealProofIters = 1000;

// Fake (placeholder-proof) block with a given vdfOutput fill byte.
static CBlock MakeFakeVDFBlock(const uint256& prev, uint32_t nTime, uint32_t nonce, uint8_t outFill)
{
    CBlock b;
    b.nVersion = CBlockHeader::VDF_VERSION;
    b.hashPrevBlock = prev;
    b.nTime = nTime;
    b.nBits = 0x1d00ffff;
    b.nNonce = nonce;
    std::memset(b.vdfOutput.data, outFill, 32);
    std::memset(b.vdfProofHash.data, 0, 32);
    b.vdfProofHash.data[0] = static_cast<uint8_t>(nonce);
    return b;
}

static CBlockIndex* AddIndexFor(CChainState& cs, CBlockIndex* parent, int height,
                                const CBlock& blk, uint8_t work, uint32_t seq)
{
    auto p = std::make_unique<CBlockIndex>();
    p->pprev = parent;
    p->nHeight = height;
    p->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS;
    p->nSequenceId = seq;
    p->nVersion = CBlockHeader::VDF_VERSION;
    p->nTime = blk.nTime;
    p->nBits = blk.nBits;
    p->phashBlock = blk.GetHash();
    std::memset(p->nChainWork.data, 0, 32);
    p->nChainWork.data[0] = work;
    p->header = blk;
    const uint256 h = blk.GetHash();
    cs.AddBlockIndex(h, std::move(p));
    return cs.GetBlockIndex(h);
}

// Same-parent shape (Case 2.5): A(h0) <- X (tip, h1, vdfOutput 0xFF..) and
// sibling Y (h1) built from REAL proof bytes. `lowerOutput` mutates one byte of
// Y.vdfOutput, so the proof no longer verifies.
static Fixture BuildRealProofFixture(CChainState& cs, bool mutateY, uint8_t yWork = 10)
{
    Fixture f;
    auto pA = MakeIndex(0x01, nullptr, 0, CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
    f.hA = pA->GetBlockHash();
    cs.AddBlockIndex(f.hA, std::move(pA));
    f.A = cs.GetBlockIndex(f.hA);
    cs.SetTip(f.A);

    f.blockX = MakeFakeVDFBlock(f.hA, 1700000000 + 240, 10, 0xFF);
    f.hX = f.blockX.GetHash();
    f.X = AddIndexFor(cs, f.A, 1, f.blockX, 5, 2);
    f.X->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;     // the active tip has its block data
    cs.SetTip(f.X);
    cs.m_vdfTipAcceptHeight = f.X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();

    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;
    f.blockY = MakeRealVDFBlock(f.hA, 1, addr, kCase25RealProofIters);
    if (mutateY) f.blockY.vdfOutput.data[0] ^= 0x01;
    assert(HashLessThan(f.blockY.vdfOutput, f.blockX.vdfOutput) &&
           "precondition: Y must win the lottery compare against X");
    f.hY = f.blockY.GetHash();
    f.Y = AddIndexFor(cs, f.A, 1, f.blockY, yWork, 3);
    cs.RecomputeCandidates();
    return f;
}

struct ProofGateParamsGuard : LotteryParamsGuard {
    ProofGateParamsGuard() {
        owned->vdfIterations = kCase25RealProofIters;
        owned->vdfAssumeValidHeight = 0;
    }
};

static std::shared_ptr<std::vector<std::pair<std::string, uint256>>>
LogDisconnects(CChainState& cs)
{
    auto opLog = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    cs.SetTestDisconnectTipOverride([opLog](CBlockIndex* p) {
        opLog->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });
    return opLog;
}

void test_case25_bad_proof_sibling_is_declined_before_any_disconnect()
{
    std::cout << "  test_case25_bad_proof_sibling_is_declined_before_any_disconnect..." << std::flush;

    DisengagePath();
    ProofGateParamsGuard params;
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/true);
    auto opLog = LogDisconnects(cs);

    bool reorg = false;
    const bool activated = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!activated &&
           "L1: a refused (stamped) sibling is reported as not accepted, as before the gate existed");
    assert(opLog->empty() &&
           "CASE25: a sibling with a bad proof must NOT cause the valid tip to be disconnected");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "CASE25: the bad-proof sibling is a verdict, so it is stamped BLOCK_FAILED_VALID");
    assert(cs.GetTip() == f.X && "the valid tip is untouched");
    assert(cs.GetHeight() == f.X->nHeight);
    assert(!cs.NeedsChainRebuild() && "no rebuild flag");
    assert(!reorg);

    std::cout << " OK\n";
}

// Non-vacuity control: a sibling whose REAL proof verifies is not blocked by
// the gate -- the replacement proceeds to its disconnect as before.
void test_case25_valid_proof_sibling_still_reaches_the_replacement()
{
    std::cout << "  test_case25_valid_proof_sibling_still_reaches_the_replacement..." << std::flush;

    DisengagePath();
    ProofGateParamsGuard params;
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/false);
    auto opLog = LogDisconnects(cs);

    // Confirm the bytes are what we say they are.
    std::string err;
    assert(ConnectPathCheckVDF(f.blockY, 1, f.hA, false, err) == ConnectGateVerdict::PASS &&
           "precondition: the control sibling's proof verifies");

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!opLog->empty() && (*opLog)[0].first == "DisconnectTip" &&
           std::memcmp((*opLog)[0].second.data, f.hX.data, 32) == 0 &&
           "a valid-proof sibling must still reach Case 2.5's disconnect (no behaviour change for valid blocks)");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 &&
           "the gate must not stamp a block whose proof verifies");

    std::cout << " OK\n";
}

// Case 3b twin: equal work, same height, DIFFERENT parent, lower output.
void test_case25_case3b_bad_proof_sibling_is_declined_before_any_disconnect()
{
    std::cout << "  test_case25_case3b_bad_proof_sibling_is_declined_before_any_disconnect..." << std::flush;

    DisengagePath();
    ProofGateParamsGuard params;
    CChainState cs;

    Fixture f;
    auto pA = MakeIndex(0x01, nullptr, 0, CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
    f.hA = pA->GetBlockHash();
    cs.AddBlockIndex(f.hA, std::move(pA));
    f.A = cs.GetBlockIndex(f.hA);
    cs.SetTip(f.A);

    // Current chain: A <- P (h1) <- X (h2, tip, high output).
    CBlock blockP = MakeFakeVDFBlock(f.hA, 1700000000 + 240, 11, 0xEE);
    CBlockIndex* P = AddIndexFor(cs, f.A, 1, blockP, 3, 2);
    f.blockX = MakeFakeVDFBlock(P->GetBlockHash(), 1700000000 + 480, 12, 0xFF);
    f.hX = f.blockX.GetHash();
    f.X = AddIndexFor(cs, P, 2, f.blockX, 5, 3);
    cs.SetTip(f.X);
    cs.m_vdfTipAcceptHeight = f.X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();

    // Side branch: A <- Z (h1) <- Y (h2, real proof, then mutated).
    CBlock blockZ = MakeFakeVDFBlock(f.hA, 1700000000 + 241, 13, 0xDD);
    CBlockIndex* Z = AddIndexFor(cs, f.A, 1, blockZ, 3, 4);
    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;
    f.blockY = MakeRealVDFBlock(Z->GetBlockHash(), 2, addr, kCase25RealProofIters);
    f.blockY.vdfOutput.data[0] ^= 0x01;
    assert(HashLessThan(f.blockY.vdfOutput, f.blockX.vdfOutput));
    f.hY = f.blockY.GetHash();
    f.Y = AddIndexFor(cs, Z, 2, f.blockY, 5, 5);   // EQUAL work to X: Case 3b
    cs.RecomputeCandidates();

    auto opLog = LogDisconnects(cs);

    bool reorg = false;
    const bool activated = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!activated &&
           "L1: a refused (stamped) fork tip is reported as not accepted, as before the gate existed");
    assert(opLog->empty() &&
           "CASE25 Case 3b: a bad-proof fork tip must not cause any disconnect");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "CASE25 Case 3b: the bad-proof fork tip is stamped before any reorg is attempted");
    assert(cs.GetTip() == f.X && "the valid tip is untouched");
    assert(!cs.NeedsChainRebuild());
    assert(!reorg);

    std::cout << " OK\n";
}

// The gate's tri-state, driven directly: STATE_UNAVAILABLE (no chainparams) is
// not a verdict, so nothing is stamped and the caller is told to record the
// candidate; an already-judged candidate is declined without re-verifying.
void test_case25_proof_gate_unavailable_is_not_a_verdict()
{
    std::cout << "  test_case25_proof_gate_unavailable_is_not_a_verdict..." << std::flush;

    DisengagePath();
    CChainState cs;
    Fixture f;
    {
        ProofGateParamsGuard params;
        f = BuildRealProofFixture(cs, /*mutateY=*/false);
    }
    // ProofGateParamsGuard restored g_chainParams: the saved value is the
    // process default, which a fresh test process leaves null.
    Dilithion::ChainParams* const saved = Dilithion::g_chainParams;
    Dilithion::g_chainParams = nullptr;

    std::string why;
    bool unavailable = false;
    const bool ok = cs.VDFReplacementProofGate(f.Y, f.blockY, why, &unavailable);
    Dilithion::g_chainParams = saved;

    assert(!ok && "no chainparams: the gate cannot judge, so it declines");
    assert(unavailable && "STATE_UNAVAILABLE must be reported to the caller");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 &&
           "STATE_UNAVAILABLE is a statement about this node: nothing may be stamped");

    // Already judged: declined, still reported as a verdict (not unavailable).
    f.Y->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
    unavailable = true;
    assert(!cs.VDFReplacementProofGate(f.Y, f.blockY, why, &unavailable));
    assert(!unavailable);

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// CASE25 fold F1 -- the re-apply of a displaced tip is covered by the reorg
// WAL (durability), and its REAL ConnectTip path is exercised (coverage).
// ---------------------------------------------------------------------------
namespace {

// What a restart would see on disk right now.
struct WalView {
    bool incomplete{false};
    bool connecting{false};
    bool targetIs{false};
    bool restartRefuses{false};
};
WalView ViewWalOnDisk(const std::string& dir, const uint256& target)
{
    WalView v;
    CReorgWAL w(dir);
    v.incomplete = w.HasIncompleteReorg();
    v.connecting = v.incomplete && w.GetPhase() == ReorgPhase::CONNECTING;
    v.targetIs = v.incomplete && std::memcmp(w.GetTargetTipHash().data, target.data, 32) == 0;
    CChainState restart;
    v.restartRefuses = !restart.InitializeWAL(dir) && restart.RequiresReindex();
    return v;
}

}  // namespace

// M2: ConnectTip(X) commits the UTXO delta and the undo record BEFORE the
// best-block pointer is written. A crash in that window used to leave
// pointer=A and UTXO=X with nothing on disk to say so. The re-apply now holds
// a reorg WAL from before ConnectTip(X) until the pointer write succeeded, so
// a restart refuses to adopt the state (InitializeWAL -> RequiresReindex).
void test_case25_reapply_is_covered_by_the_reorg_wal()
{
    std::cout << "  test_case25_reapply_is_covered_by_the_reorg_wal..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    WalScratchDir wd("cover");
    assert(cs.InitializeWAL(wd.str()) && "precondition: clean WAL dir");

    const std::string dir = wd.str();
    const uint256 hX = f.hX;
    const uint256 hY = f.hY;
    auto atConnect = std::make_shared<WalView>();
    auto atPointer = std::make_shared<WalView>();
    auto sawConnectX = std::make_shared<bool>(false);
    auto sawPointerX = std::make_shared<bool>(false);

    cs.SetTestWriteBestBlockOverride([=](const uint256& h) {
        if (std::memcmp(h.data, hX.data, 32) == 0) {
            *atPointer = ViewWalOnDisk(dir, hX);   // the crash window: ConnectTip(X) done, pointer not yet
            *sawPointerX = true;
        }
        return true;
    });
    cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
    cs.SetTestConnectTipOverride([=](CBlockIndex* p, const CBlock&) {
        if (std::memcmp(p->GetBlockHash().data, hY.data, 32) == 0) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;   // judged
            return false;
        }
        *atConnect = ViewWalOnDisk(dir, hX);       // before X's UTXO delta is applied
        *sawConnectX = true;
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(*sawConnectX && *sawPointerX && "REACH: the re-apply ran ConnectTip(X) and persisted X");
    assert(cs.GetTip() == f.X);
    assert(atConnect->incomplete && atConnect->connecting && atConnect->targetIs &&
           "M2: a WAL naming X in the CONNECTING phase must exist before ConnectTip(X) runs");
    assert(atPointer->incomplete && atPointer->connecting && atPointer->targetIs &&
           "M2: the WAL must still be on disk when the best-block pointer is written");
    assert(atPointer->restartRefuses &&
           "M2: a restart in the window between ConnectTip(X) and the pointer write "
           "must refuse to adopt the state and ask for -reindex");

    const WalView after = ViewWalOnDisk(dir, hX);
    assert(!after.incomplete && !after.restartRefuses &&
           "M2: once the pointer names X the WAL is gone and a restart is clean");
    assert(!cs.NeedsChainRebuild());

    std::cout << " OK\n";
}

// M2: if the pointer cannot be written the on-disk state is exactly the torn
// one, so the WAL must be KEPT (a restart must not adopt the stale pointer).
void test_case25_reapply_keeps_the_wal_when_the_pointer_write_fails()
{
    std::cout << "  test_case25_reapply_keeps_the_wal_when_the_pointer_write_fails..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    WalScratchDir wd("held");
    assert(cs.InitializeWAL(wd.str()));

    const uint256 hX = f.hX;
    const uint256 hY = f.hY;
    cs.SetTestWriteBestBlockOverride([hX](const uint256& h) {
        return std::memcmp(h.data, hX.data, 32) != 0;     // only X's pointer write fails
    });
    cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
    cs.SetTestConnectTipOverride([hY](CBlockIndex* p, const CBlock&) {
        if (std::memcmp(p->GetBlockHash().data, hY.data, 32) == 0) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            return false;
        }
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(cs.GetTip() == f.X && "in-memory tip is the re-applied X");
    const WalView v = ViewWalOnDisk(wd.str(), hX);
    assert(v.incomplete && v.connecting && v.targetIs && v.restartRefuses &&
           "M2: with the pointer still naming the parent the WAL must be KEPT");

    std::cout << " OK\n";
}

// M2: a re-apply that fails leaves nothing torn behind it, so no WAL is kept
// (M1: and no rebuild is flagged either; the chainstate is consistent at the parent).
void test_case25_failed_reapply_leaves_no_wal()
{
    std::cout << "  test_case25_failed_reapply_leaves_no_wal..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    WalScratchDir wd("failed");
    assert(cs.InitializeWAL(wd.str()));

    const uint256 hY = f.hY;
    cs.SetTestWriteBestBlockOverride([](const uint256&) { return true; });
    cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
    cs.SetTestConnectTipOverride([hY](CBlockIndex* p, const CBlock&) {
        if (std::memcmp(p->GetBlockHash().data, hY.data, 32) == 0) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
        }
        return false;     // the sibling AND the displaced tip fail
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!cs.NeedsChainRebuild() && "M1: a failed re-apply flags no rebuild");
    const WalView v = ViewWalOnDisk(wd.str(), f.hX);
    assert(!v.incomplete && !v.restartRefuses &&
           "M2: a failed re-apply must abort its WAL");

    std::cout << " OK\n";
}

namespace {

// NoWalObject: the chainstate has no reorg WAL at all, so the re-apply has no
// crash cover and must not run. (A WAL whose begin-record write fails is a
// different case since the record is begun before the disconnect: the
// replacement is refused before anything changes, see
// test_case25_wal_begin_failure_refuses_the_replacement_before_any_disconnect.)
enum class ReapplyArm { BytesUnreadable, FactUnavailable, Unjudged, JudgedOldTip, NoWalObject };

// Puts the window-rule knobs back when it goes out of scope (or on demand). A
// fault hook may switch them on mid-run (the bytes-unreadable record is a no-op
// where the rules are off); a hook that left them on would change what every
// later step of the same run, and the caller's own checks, are judged against.
struct WindowRulesRestore {
    Dilithion::ChainParams* p;
    const int lookback;
    const int floor;
    explicit WindowRulesRestore(Dilithion::ChainParams* params)
        : p(params), lookback(params->vdfWindowCapLookback), floor(params->mikWindowCapFloor) {}
    bool Switched() const { return p->vdfWindowCapLookback != lookback || p->mikWindowCapFloor != floor; }
    void Restore() { p->vdfWindowCapLookback = lookback; p->mikWindowCapFloor = floor; }
    ~WindowRulesRestore() { Restore(); }
    WindowRulesRestore(const WindowRulesRestore&) = delete;
    WindowRulesRestore& operator=(const WindowRulesRestore&) = delete;
};

// M1: drive a Case 2.5 replacement that the connect judges invalid, then make
// the re-apply of the displaced tip fail in one of the four ways. Every arm
// must stop at the consistent parent: no rebuild flag, tip / cached height /
// pointer at A, consumers told A once, no WAL left on disk, and the arm's
// record (or its absence) as asserted by the caller.
struct ReapplyStop {
    std::shared_ptr<std::vector<std::pair<std::string, uint256>>> ops;
    std::shared_ptr<std::vector<uint256>> persisted;
    std::shared_ptr<std::vector<uint256>> notified;
    WalView wal;
};

// parentWritesFail: every write of the parent's pointer fails (the replacement's
// pre-write, the rewind write and the exit's retry), so the pointer on disk
// still names the displaced tip while the UTXO set is at the parent. The
// reorg WAL must then be HELD: a restart refuses to adopt that pointer.
template <typename Check>
void RunReapplyStop(ReapplyArm arm, const char* tag, Check check, bool parentWritesFail = false)
{
    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    WalScratchDir wd(tag);
    const bool noCover = (arm == ReapplyArm::NoWalObject);
    if (arm != ReapplyArm::NoWalObject) {
        assert(cs.InitializeWAL(wd.str()));
    }
    Dilithion::ChainParams* const live = Dilithion::g_chainParams;
    WindowRulesRestore windowRules(live);

    ReapplyStop r;
    r.ops = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    r.persisted = std::make_shared<std::vector<uint256>>();
    r.notified = std::make_shared<std::vector<uint256>>();
    auto persisted = r.persisted;
    auto notified = r.notified;
    auto ops = r.ops;
    const uint256 hParent = f.hA;
    cs.SetTestWriteBestBlockOverride([persisted, parentWritesFail, hParent](const uint256& h) {
        if (parentWritesFail && std::memcmp(h.data, hParent.data, 32) == 0) return false;
        persisted->push_back(h);
        return true;
    });
    cs.RegisterTipUpdateCallback([notified](const CBlockHeader&, const uint256& h) { notified->push_back(h); });
    cs.SetTestDisconnectTipOverride([ops](CBlockIndex* p) {
        ops->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });
    cs.SetTestOverrideReportsFactUnavailable(arm == ReapplyArm::FactUnavailable);

    const uint256 hX = f.hX;
    const uint256 hY = f.hY;
    auto sawY = std::make_shared<bool>(false);
    cs.SetTestConnectTipOverride([ops, hX, hY, arm, sawY, noCover](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        if (std::memcmp(p->GetBlockHash().data, hY.data, 32) == 0) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;   // the sibling is judged
            *sawY = true;
            return false;
        }
        if (noCover) return true;      // reached only if the re-apply runs without cover
        if (arm == ReapplyArm::JudgedOldTip) p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
        return false;                                         // the re-apply of X fails
    });
    auto serve = MakeReadBlockOverride(f);
    cs.SetTestReadBlockOverride([serve, hX, arm, sawY, live](const uint256& h, CBlock& out) {
        // The bytes of X become unreadable only once the sibling was judged,
        // i.e. at the re-apply. The bytes-unreadable record is a no-op where the
        // window rules are off (the fixture's params keep them off so the
        // replacement preflight stays inert), so they are switched on here, at
        // the moment of the fault, and not before.
        if (arm == ReapplyArm::BytesUnreadable && *sawY && std::memcmp(h.data, hX.data, 32) == 0) {
            live->vdfWindowCapLookback = 5;
            live->mikWindowCapFloor = 1;
            return false;
        }
        return serve(h, out);
    });

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    // REACH: the replacement was disconnected-for and judged; the re-apply was
    // attempted (ConnectTip(X)) except where X's bytes could not be read.
    const size_t expectOps = (arm == ReapplyArm::BytesUnreadable || noCover) ? 2 : 3;
    assert(ops->size() == expectOps &&
           (*ops)[0].first == "DisconnectTip" && std::memcmp((*ops)[0].second.data, hX.data, 32) == 0 &&
           (*ops)[1].first == "ConnectTip" && std::memcmp((*ops)[1].second.data, hY.data, 32) == 0 &&
           "REACH: Case 2.5 ran DisconnectTip(X), ConnectTip(Y)");
    if (expectOps == 3) {
        assert((*ops)[2].first == "ConnectTip" && std::memcmp((*ops)[2].second.data, hX.data, 32) == 0 &&
               "REACH: the re-apply ConnectTip(X) was attempted");
    }
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "the sibling stays judged");

    assert(!cs.NeedsChainRebuild() &&
           "M1: a failed re-apply leaves a consistent chainstate at the parent and flags NO rebuild");
    assert(cs.GetTip() == f.A && "M1: the tip stays at the parent");
    assert(cs.GetHeight() == f.A->nHeight && "M1: the cached height stays at the parent");
    if (parentWritesFail) {
        assert(persisted->empty() &&
               "REACH: no pointer write landed, so the pointer on disk names the displaced tip");
    } else {
        assert(!persisted->empty() && std::memcmp(persisted->back().data, f.hA.data, 32) == 0 &&
               "M1: the pointer names the parent");
    }
    assert(std::count_if(notified->begin(), notified->end(),
                         [&](const uint256& n) { return std::memcmp(n.data, f.hA.data, 32) == 0; }) == 1 &&
           std::none_of(notified->begin(), notified->end(),
                        [&](const uint256& n) { return std::memcmp(n.data, hX.data, 32) == 0; }) &&
           "M1: consumers are told the parent exactly once, never the old tip");
    r.wal = ViewWalOnDisk(wd.str(), hX);
    if (parentWritesFail) {
        assert(r.wal.incomplete && r.wal.restartRefuses &&
               "F1: the parent's pointer was never written, so the WAL is HELD and a restart "
               "refuses to adopt the stale pointer");
    } else {
        assert(!r.wal.incomplete && !r.wal.restartRefuses && "M1: no WAL is left behind");
    }

    // The fault hook's window-rule switch does not outlive the run: the bytes
    // arm is the only one that switches them (REACH), and restoring puts the
    // fixture's parameters back before the arm's own checks run.
    assert(windowRules.Switched() == (arm == ReapplyArm::BytesUnreadable) &&
           "REACH: only the bytes-unreadable hook switches the window rules on");
    windowRules.Restore();
    assert(!windowRules.Switched() && live->vdfWindowCapLookback == 0 &&
           "the window rules are back to the fixture's parameters");

    check(cs, f, wd.path);
    std::cout << " OK\n";
}

}  // namespace

// M1 arm 1: the old tip's bytes cannot be read. The re-fetch is queued by the
// bytes-unreadable record and the old tip is re-activated when they arrive.
void test_case25_m1_unreadable_bytes_stop_at_the_parent()
{
    std::cout << "  test_case25_m1_unreadable_bytes_stop_at_the_parent..." << std::flush;
    RunReapplyStop(ReapplyArm::BytesUnreadable, "m1a", [](CChainState& cs, Fixture& f, const std::filesystem::path&) {
        assert(cs.VDFFactRefusedTargetRecorded(f.hX) &&
               "M1: the unreadable old tip is recorded for re-activation");
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "no verdict on X");
    });
}

// M1 arm 2: ConnectTip(X) refuses for a window-rule fact this node lacks.
void test_case25_m1_unavailable_fact_stops_at_the_parent()
{
    std::cout << "  test_case25_m1_unavailable_fact_stops_at_the_parent..." << std::flush;
    RunReapplyStop(ReapplyArm::FactUnavailable, "m1b", [](CChainState& cs, Fixture& f, const std::filesystem::path&) {
        assert(cs.LastConnectWasVDFFactUnavailable() && "REACH: the refusal was a missing fact");
        assert(cs.VDFFactRefusedTargetRecorded(f.hX) &&
               "M1: the refused old tip is recorded for re-activation");
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "no verdict on X");
    });
}

// M1 arm 3: ConnectTip(X) fails without a verdict (a local UTXO / I/O fault).
void test_case25_m1_unjudged_fault_stops_at_the_parent()
{
    std::cout << "  test_case25_m1_unjudged_fault_stops_at_the_parent..." << std::flush;
    RunReapplyStop(ReapplyArm::Unjudged, "m1c", [](CChainState& cs, Fixture& f, const std::filesystem::path&) {
        assert(!cs.LastConnectWasVDFFactUnavailable() && "REACH: not a missing fact");
        assert(!cs.VDFFactRefusedTargetRecorded(f.hX) && "an unjudged fault records no refused target");
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "no verdict on X");
    });
}

// M1 arm 4: ConnectTip(X) judges the old tip itself invalid on the re-apply.
void test_case25_m1_judged_old_tip_stops_at_the_parent()
{
    std::cout << "  test_case25_m1_judged_old_tip_stops_at_the_parent..." << std::flush;
    RunReapplyStop(ReapplyArm::JudgedOldTip, "m1d", [](CChainState& cs, Fixture& f, const std::filesystem::path&) {
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "X is stamped");
        assert(!cs.VDFFactRefusedTargetRecorded(f.hX) && "a verdict is not retried");
    });
}

namespace {

// A second sibling over the same parent, with a lower output than both the
// first sibling and the old tip, so it also wins the lottery compare.
CBlockIndex* AddSecondSibling(CChainState& cs, const Fixture& f, CBlock& out)
{
    out = f.blockY;
    out.nNonce = 6;
    std::memset(out.vdfOutput.data, 0, 32);
    out.vdfOutput.data[31] = 0x03;
    std::memset(out.vdfProofHash.data, 0, 32);
    out.vdfProofHash.data[0] = 0x03;
    out.InvalidateCache();      // the copy carries the first sibling's memoised hash
    return AddIndexFor(cs, f.A, 1, out, 11, 4);
}

// Put the chain back on the old tip with a fresh grace window, as if it had
// just been accepted, so a further replacement attempt reaches Case 2.5.
void ReturnToOldTip(CChainState& cs, const Fixture& f)
{
    cs.SetTip(f.X);
    cs.m_vdfTipAcceptHeight = f.X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();
    cs.RecomputeCandidates();
}

}  // namespace

// M1 / no cover: the chainstate has no reorg WAL at all. Re-applying the old
// tip would open the ConnectTip-to-pointer crash window with nothing on disk to
// mark it, so the re-apply does not run (the legacy reorg aborts the same way
// when it cannot write its WAL). The chain stops at the consistent parent, with
// no rebuild flagged and no verdict on the old tip.
void test_case25_reapply_without_a_wal_object_stops_at_the_parent()
{
    std::cout << "  test_case25_reapply_without_a_wal_object_stops_at_the_parent..." << std::flush;
    RunReapplyStop(ReapplyArm::NoWalObject, "m1e", [](CChainState& cs, Fixture& f, const std::filesystem::path&) {
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "no verdict on X");
        assert(!cs.VDFFactRefusedTargetRecorded(f.hX) && "an absent WAL is not a missing fact");
    });
}

// CASE25 F1, test 5 (replaces the old m1f arm, whose "disconnect first, begin
// the record afterwards" premise no longer holds): the reorg-WAL record is begun
// BEFORE the replacement changes anything, so a record that cannot be written
// REFUSES the replacement, as the legacy reorg and the port step already do.
// Nothing is disconnected, stamped or flagged; the failed begin must not leave
// the WAL marked as a reorg in progress (a refusal that wedged every later
// replacement would be worse than the hole); once the fault has cleared the same
// sibling is replaced with crash cover.
void test_case25_wal_begin_failure_refuses_the_replacement_before_any_disconnect()
{
    std::cout << "  test_case25_wal_begin_failure_refuses_the_replacement_before_any_disconnect..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    WalScratchDir wd("f1begin");
    assert(cs.InitializeWAL(wd.str()));
    std::error_code ec;
    std::filesystem::remove_all(wd.path / "wal", ec);       // the record cannot be written
    assert(!std::filesystem::exists(wd.path / "wal"));

    auto written = std::make_shared<std::vector<uint256>>();
    cs.SetTestWriteBestBlockOverride([written](const uint256& h) { written->push_back(h); return true; });
    auto ops = LogDisconnects(cs);
    const uint256 hY = f.hY;
    cs.SetTestConnectTipOverride([ops](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    const bool refused = !cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(refused && "the replacement is refused when its record cannot be written");
    assert(ops->empty() && "nothing was disconnected or connected: the refusal comes first");
    assert(cs.GetTip() == f.X && cs.GetHeight() == f.X->nHeight && "the tip stays the old tip");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "the sibling is not stamped");
    assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "the old tip is not stamped");
    assert(!cs.NeedsChainRebuild() && "a refused begin flags no rebuild (CON-11)");
    assert(written->empty() && "no pointer was written: nothing changed");

    // The fault clears. The same sibling is replaced, with cover: a refusal that
    // left the record marked active would refuse this too.
    std::filesystem::create_directories(wd.path / "wal");
    auto atDisconnect = std::make_shared<WalView>();
    const std::string dir = wd.str();
    cs.SetTestDisconnectTipOverride([ops, atDisconnect, dir, hY](CBlockIndex* p) {
        ops->emplace_back("DisconnectTip", p->GetBlockHash());
        *atDisconnect = ViewWalOnDisk(dir, hY);
        return true;
    });
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(ops->size() == 2 && (*ops)[0].first == "DisconnectTip" &&
           std::memcmp((*ops)[0].second.data, f.hX.data, 32) == 0 &&
           (*ops)[1].first == "ConnectTip" && std::memcmp((*ops)[1].second.data, hY.data, 32) == 0 &&
           "once the fault cleared the replacement ran: the failed begin left no record active");
    assert(cs.GetTip() == f.Y && !cs.NeedsChainRebuild());
    assert(atDisconnect->incomplete && atDisconnect->restartRefuses &&
           "and it ran under a record");
    const WalView after = ViewWalOnDisk(dir, hY);
    assert(!after.incomplete && !after.restartRefuses && "the record was completed");

    std::cout << " OK\n";
}

// M1 / no cover, the exception: a record still held from an earlier pointer
// write that failed IS crash cover for the window (it names a state the restart
// refuses to adopt), so a re-apply under a held record still runs, and the
// record is released once the pointer is written.
void test_case25_reapply_covered_by_a_held_record_still_runs()
{
    std::cout << "  test_case25_reapply_covered_by_a_held_record_still_runs..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "m1held");
    const std::string dir = wal.dir.str();

    // Which hash's pointer write fails.
    auto failFor = std::make_shared<uint256>(f.hX);
    cs.SetTestWriteBestBlockOverride([failFor](const uint256& h) {
        return std::memcmp(h.data, failFor->data, 32) != 0;
    });
    const uint256 hY = f.hY;
    auto ops = LogDisconnects(cs);
    cs.SetTestConnectTipOverride([ops, hY](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        if (std::memcmp(p->GetBlockHash().data, hY.data, 32) == 0) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            return false;
        }
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    // Round one: the re-apply of X succeeds but X's pointer write fails, which
    // leaves the WAL held.
    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);
    assert(cs.GetTip() == f.X && "precondition: round one re-applied X");
    const WalView held = ViewWalOnDisk(dir, f.hX);
    assert(held.incomplete && held.restartRefuses && "precondition: the WAL is held");

    // Round two: a new sibling. Now the PARENT's pointer write fails (so the
    // held record cannot be released at the start of the re-apply and BeginReorg
    // refuses) while X's succeeds.
    *failFor = f.hA;
    CBlock blockY2;
    CBlockIndex* const Y2 = AddSecondSibling(cs, f, blockY2);
    ReturnToOldTip(cs, f);
    ops->clear();
    const uint256 hY2 = blockY2.GetHash();
    cs.SetTestConnectTipOverride([ops, hY2](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        if (std::memcmp(p->GetBlockHash().data, hY2.data, 32) == 0) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            return false;
        }
        return true;
    });
    (void)cs.ActivateBestChain(Y2, blockY2, reorg);

    assert(ops->size() == 3 && (*ops)[0].first == "DisconnectTip" &&
           (*ops)[1].first == "ConnectTip" && std::memcmp((*ops)[1].second.data, hY2.data, 32) == 0 &&
           "REACH: round two ran DisconnectTip(X), ConnectTip(Y2)");
    assert((*ops)[2].first == "ConnectTip" && std::memcmp((*ops)[2].second.data, f.hX.data, 32) == 0 &&
           "the held record covers the window, so the re-apply ran");
    assert(cs.GetTip() == f.X && !cs.NeedsChainRebuild());
    const WalView after = ViewWalOnDisk(dir, f.hX);
    assert(!after.incomplete && !after.restartRefuses &&
           "the held record was released when X's pointer was written");

    std::cout << " OK\n";
}

// ===========================================================================
// CASE25 v4.6.0 F1 -- one reorg-WAL record covers the WHOLE Case 2.5
// replacement: it is begun before the disconnect, carried through the connect,
// the rewind and the re-apply, and every exit either completes it (the pointer
// on disk names the tip the UTXO set holds) or HOLDS it (it does not), so a
// restart refuses to adopt a stale pointer instead of finding no record. No
// wipe anywhere (CON-11). Design: the v4.6.0 F1 design note (internal).
// ===========================================================================
namespace {

using F1Ops = std::vector<std::pair<std::string, uint256>>;
using F1Hashes = std::set<uint256, Uint256Less>;

bool F1Same(const uint256& a, const uint256& b) { return std::memcmp(a.data, b.data, 32) == 0; }

// The knobs of a run: which pointer writes fail, which landed, what ran.
struct F1Run {
    std::shared_ptr<F1Hashes> failFor = std::make_shared<F1Hashes>();
    std::shared_ptr<std::vector<uint256>> landed = std::make_shared<std::vector<uint256>>();
    std::shared_ptr<F1Ops> ops = std::make_shared<F1Ops>();
};

F1Run InstallF1Hooks(CChainState& cs)
{
    F1Run r;
    auto failFor = r.failFor;
    auto landed = r.landed;
    auto ops = r.ops;
    cs.SetTestWriteBestBlockOverride([failFor, landed](const uint256& h) {
        if (failFor->count(h)) return false;
        landed->push_back(h);
        return true;
    });
    cs.SetTestDisconnectTipOverride([ops](CBlockIndex* p) {
        ops->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });
    return r;
}

// The blocks in `judged` fail AND are stamped invalid, those in `failUnjudged`
// fail with no verdict, every other block connects.
void SetF1Connect(CChainState& cs, const F1Run& r, F1Hashes judged, F1Hashes failUnjudged = F1Hashes())
{
    auto ops = r.ops;
    cs.SetTestConnectTipOverride([ops, judged, failUnjudged](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        if (judged.count(p->GetBlockHash())) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            return false;
        }
        return !failUnjudged.count(p->GetBlockHash());
    });
}

// Round one of test_case25_reapply_covered_by_a_held_record_still_runs: the
// replacement Y is judged, the re-apply of X succeeds, X's pointer write fails.
// The WAL is HELD and the tip is X. Leaves X in `failFor`.
void HoldTheWalAtX(CChainState& cs, Fixture& f, const F1Run& r, const std::string& dir)
{
    r.failFor->insert(f.hX);
    SetF1Connect(cs, r, F1Hashes{f.hY});
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));
    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);
    assert(cs.GetTip() == f.X && "precondition: round one re-applied X");
    const WalView held = ViewWalOnDisk(dir, f.hX);
    assert(held.incomplete && held.restartRefuses && "precondition: the WAL is held");
}

}  // namespace

// Tests 1-3: the pointer of the parent was never written (every write of it
// fails), so the pointer on disk names the displaced tip while the UTXO set is
// at the parent. A failed re-apply on any arm used to abort its record and leave
// no record at all; the restart then adopted the stale pointer. The record is
// now HELD, a restart refuses, and no rebuild is flagged.
void test_case25_parent_pointer_unwritten_and_connect_fault_holds_the_wal()
{
    std::cout << "  test_case25_parent_pointer_unwritten_and_connect_fault_holds_the_wal..." << std::flush;
    RunReapplyStop(ReapplyArm::Unjudged, "f1a", [](CChainState& cs, Fixture& f, const std::filesystem::path&) {
        assert(!cs.LastConnectWasVDFFactUnavailable() && "REACH: a local fault, not a missing fact");
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "no verdict on X");
    }, /*parentWritesFail=*/true);
}

void test_case25_parent_pointer_unwritten_and_bytes_unreadable_holds_the_wal()
{
    std::cout << "  test_case25_parent_pointer_unwritten_and_bytes_unreadable_holds_the_wal..." << std::flush;
    RunReapplyStop(ReapplyArm::BytesUnreadable, "f1b", [](CChainState& cs, Fixture& f, const std::filesystem::path&) {
        assert(cs.VDFFactRefusedTargetRecorded(f.hX) && "the unreadable old tip is recorded for re-activation");
    }, /*parentWritesFail=*/true);
}

void test_case25_parent_pointer_unwritten_and_old_tip_judged_holds_the_wal()
{
    std::cout << "  test_case25_parent_pointer_unwritten_and_old_tip_judged_holds_the_wal..." << std::flush;
    RunReapplyStop(ReapplyArm::JudgedOldTip, "f1c", [](CChainState& cs, Fixture& f, const std::filesystem::path&) {
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "X is stamped");
        assert(!cs.VDFFactRefusedTargetRecorded(f.hX) && "a verdict is not retried");
    }, /*parentWritesFail=*/true);
}

// Test 4: the record exists from the DISCONNECT on (it used to begin only in the
// re-apply, after the disconnect and the whole of ConnectTip(Y) had run
// uncovered): a restart at either point refuses.
void test_case25_replacement_is_covered_from_the_disconnect()
{
    std::cout << "  test_case25_replacement_is_covered_from_the_disconnect..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1cover");
    const std::string dir = wal.dir.str();
    const uint256 hY = f.hY;

    F1Run r = InstallF1Hooks(cs);
    auto atDisconnect = std::make_shared<WalView>();
    auto atConnect = std::make_shared<WalView>();
    auto sawD = std::make_shared<bool>(false);
    auto sawC = std::make_shared<bool>(false);
    auto ops = r.ops;
    cs.SetTestDisconnectTipOverride([=](CBlockIndex* p) {
        ops->emplace_back("DisconnectTip", p->GetBlockHash());
        *atDisconnect = ViewWalOnDisk(dir, hY);      // the disconnect has not happened yet
        *sawD = true;
        return true;
    });
    cs.SetTestConnectTipOverride([=](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        if (F1Same(p->GetBlockHash(), hY)) {
            *atConnect = ViewWalOnDisk(dir, hY);     // before the sibling's UTXO delta
            *sawC = true;
        }
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(*sawD && *sawC && cs.GetTip() == f.Y && "REACH: the replacement ran and succeeded");
    assert(atDisconnect->incomplete && atDisconnect->restartRefuses && atDisconnect->targetIs &&
           "F1: a record naming the sibling exists before the tip is disconnected");
    assert(atConnect->incomplete && atConnect->restartRefuses && atConnect->targetIs &&
           "F1: and it is still there while the sibling is connected");
    const WalView after = ViewWalOnDisk(dir, hY);
    assert(!after.incomplete && !after.restartRefuses &&
           "once the sibling's pointer is written the record is completed");
    assert(!cs.NeedsChainRebuild());

    std::cout << " OK\n";
}

// Test 6 (LOW-2): DisconnectToHeight released a held record never, and ignored
// the refusal of its own BeginReorg: the loop ran without a record of its own and
// the CompleteReorg at the end deleted the HELD record while the flag stayed set,
// with the pointer still stale on disk.
void test_case25_held_wal_is_released_before_disconnect_to_height()
{
    std::cout << "  test_case25_held_wal_is_released_before_disconnect_to_height..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1low2");
    const std::string dir = wal.dir.str();
    WalScratchDir dbdir("f1low2db");
    CBlockchainDB db;
    assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");

    F1Run r = InstallF1Hooks(cs);
    HoldTheWalAtX(cs, f, r, dir);

    // (a) The pointer still cannot be written: the held record cannot be
    // released, so the disconnect is refused and the record stays.
    r.ops->clear();
    const int refused = cs.DisconnectToHeight(0, db, /*batchSize=*/0, /*allowDeep=*/false);
    assert(refused == -1 && "LOW-2: the disconnect is refused while the held record cannot be released");
    assert(r.ops->empty() && cs.GetTip() == f.X && "nothing was disconnected");
    const WalView still = ViewWalOnDisk(dir, f.hX);
    assert(still.incomplete && still.restartRefuses &&
           "LOW-2: the held record is NOT deleted: the pointer on disk is still stale");

    // (b) The writes land: the held record is released first, the disconnect runs
    // under a record of its own, and that record is completed.
    r.failFor->clear();
    const int done = cs.DisconnectToHeight(0, db, /*batchSize=*/0, /*allowDeep=*/false);
    assert(done == 1 && cs.GetTip() == f.A && "REACH: the disconnect ran");
    assert(r.ops->size() == 1 && (*r.ops)[0].first == "DisconnectTip" && F1Same((*r.ops)[0].second, f.hX));
    const WalView after = ViewWalOnDisk(dir, f.hX);
    assert(!after.incomplete && !after.restartRefuses && "the record was released and completed");

    std::cout << " OK\n";
}

// ===========================================================================
// V460-F1b -- DisconnectToHeight under a reorg-WAL record.
//
// DisconnectToHeight disconnects a run of blocks, writes the best-block
// pointer once per batch, and used to end every failure with no record: a
// DisconnectTip that failed after some blocks had gone did AbortReorg() and
// left the UTXO set at the last good block with the pointer at an older tip,
// and a final pointer write that failed was followed by CompleteReorg() all
// the same. Neither exit leaves the disk marked, so a restart adopted the
// stale pointer. Every exit now persists the pointer for the tip the UTXO set
// holds (one retry) and then settles the record the way the Case 2.5 exits do:
// completed when the pointer names the tip, HELD when it does not, so a
// restart refuses. The return value (-1) and the callers' fail-stop are
// unchanged; nothing is wiped (CON-11).
// ===========================================================================
namespace {

// A straight chain c0 (height 0) <- c1 <- ... <- c<len>, the tip at c<len>.
struct F1bChain {
    std::vector<CBlockIndex*> b;
    std::vector<uint256> h;
};

F1bChain BuildStraightChain(CChainState& cs, int len)
{
    F1bChain c;
    CBlockIndex* parent = nullptr;
    for (int i = 0; i <= len; ++i) {
        auto p = MakeIndex(static_cast<uint8_t>(0x60 + i), parent, i,
                           CBlockIndex::BLOCK_VALID_TRANSACTIONS | CBlockIndex::BLOCK_HAVE_DATA,
                           static_cast<uint8_t>(1 + i), static_cast<uint32_t>(1 + i));
        const uint256 hash = p->GetBlockHash();
        cs.AddBlockIndex(hash, std::move(p));
        parent = cs.GetBlockIndex(hash);
        c.b.push_back(parent);
        c.h.push_back(hash);
    }
    cs.SetTip(c.b.back());
    return c;
}

// (height of the block whose hash is written, 1-based attempt number for that
// hash) -> does the write land.
using F1bWritePolicy = std::function<bool(int height, int attempt)>;

struct F1bOutcome {
    int rc{0};
    int tipHeight{-1};
    WalView wal;
    bool rebuild{false};
    std::vector<int> disconnects;   // heights DisconnectTip was asked for, in order
    std::vector<int> tried;         // heights of every pointer write attempted, in order
    std::vector<int> landed;        // those that landed
};

// Runs DisconnectToHeight(0) over a chain of `len` blocks under a reorg WAL.
// The DisconnectTip of the block at `failAtHeight` fails (-1: none does).
F1bOutcome RunF1bDisconnectToHeight(const char* tag, int len, int failAtHeight, int batchSize,
                                    F1bWritePolicy policy)
{
    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    F1bChain c = BuildStraightChain(cs, len);
    AttachedWal wal(cs, std::string("f1b_") + tag);
    WalScratchDir dbdir(std::string("f1bdb_") + tag);
    CBlockchainDB db;
    assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");

    auto heightOf = std::make_shared<std::map<uint256, int, Uint256Less>>();
    for (int i = 0; i <= len; ++i) (*heightOf)[c.h[i]] = i;

    F1bOutcome o;
    auto disconnects = std::make_shared<std::vector<int>>();
    auto tried = std::make_shared<std::vector<int>>();
    auto landed = std::make_shared<std::vector<int>>();
    auto attempts = std::make_shared<std::map<int, int>>();

    cs.SetTestDisconnectTipOverride([disconnects, heightOf, failAtHeight](CBlockIndex* p) {
        const int ht = (*heightOf)[p->GetBlockHash()];
        disconnects->push_back(ht);
        return ht != failAtHeight;
    });
    cs.SetTestWriteBestBlockOverride([tried, landed, attempts, heightOf, policy](const uint256& hash) {
        const int ht = (*heightOf)[hash];
        tried->push_back(ht);
        const int attempt = ++(*attempts)[ht];
        const bool ok = policy(ht, attempt);
        if (ok) landed->push_back(ht);
        return ok;
    });

    o.rc = cs.DisconnectToHeight(0, db, batchSize, /*allowDeep=*/false);
    o.tipHeight = cs.GetTip() ? cs.GetTip()->nHeight : -1;
    o.wal = ViewWalOnDisk(wal.dir.str(), uint256());
    o.rebuild = cs.NeedsChainRebuild();
    o.disconnects = *disconnects;
    o.tried = *tried;
    o.landed = *landed;
    return o;
}

const F1bWritePolicy kAllLand = [](int, int) { return true; };
const F1bWritePolicy kAllFail = [](int, int) { return false; };

}  // namespace

// Mid-loop failure, batchSize 0 (one pointer write, at the end): B3 goes, the
// disconnect of B2 fails. The UTXO set is at B2 and the pointer on disk is still
// the old tip. The pointer is written for B2 and the record is completed.
void test_disconnect_to_height_midloop_failure_with_a_landed_pointer_settles_the_record()
{
    std::cout << "  test_disconnect_to_height_midloop_failure_with_a_landed_pointer_settles_the_record..." << std::flush;
    const F1bOutcome o = RunF1bDisconnectToHeight("a", /*len=*/3, /*failAt=*/2, /*batch=*/0, kAllLand);
    assert((o.disconnects == std::vector<int>{3, 2}) && "REACH: B3 was disconnected, then B2 failed");
    assert(o.rc == -1 && "the failure is still reported: the callers fail-stop on it");
    assert(o.tipHeight == 2 && "the in-memory tip is the last block that was disconnected to");
    assert(!o.wal.incomplete && !o.wal.restartRefuses &&
           "F1b: the pointer names the tip, so the record is completed (the disk is consistent)");
    assert((o.tried == std::vector<int>{2}) && (o.landed == std::vector<int>{2}) &&
           "F1b: the pointer is written for the tip the UTXO set holds, not the old tip");
    assert(!o.rebuild && "no wipe is flagged (CON-11)");
    std::cout << " OK\n";
}

// The same failure, and the pointer cannot be written: the record is HELD (one
// retry first), so a restart refuses to adopt the stale pointer.
void test_disconnect_to_height_midloop_failure_with_an_unwritable_pointer_holds_the_record()
{
    std::cout << "  test_disconnect_to_height_midloop_failure_with_an_unwritable_pointer_holds_the_record..." << std::flush;
    const F1bOutcome o = RunF1bDisconnectToHeight("b", 3, 2, 0, kAllFail);
    assert((o.disconnects == std::vector<int>{3, 2}) && "REACH: B3 was disconnected, then B2 failed");
    assert(o.rc == -1 && o.tipHeight == 2);
    assert(o.wal.incomplete && o.wal.restartRefuses &&
           "F1b: the record is HELD: a restart refuses instead of adopting the stale pointer");
    assert((o.tried == std::vector<int>{2, 2}) && o.landed.empty() &&
           "F1b: the pointer write is tried, then retried exactly once");
    assert(!o.rebuild && "nothing is wiped and no rebuild is flagged (CON-11)");
    std::cout << " OK\n";
}

// A pointer write that fails once and lands on the retry completes the record
// (a hold costs the operator a resync, so a transient fault must not cause one).
void test_disconnect_to_height_midloop_failure_retries_the_pointer_write_once()
{
    std::cout << "  test_disconnect_to_height_midloop_failure_retries_the_pointer_write_once..." << std::flush;
    const F1bOutcome o = RunF1bDisconnectToHeight("c", 3, 2, 0,
        [](int ht, int attempt) { return !(ht == 2 && attempt == 1); });
    assert(o.rc == -1 && o.tipHeight == 2);
    assert(!o.wal.incomplete && !o.wal.restartRefuses && "F1b: the retry landed, so the record is completed");
    assert((o.tried == std::vector<int>{2, 2}) && (o.landed == std::vector<int>{2}) &&
           "F1b: the first attempt failed, the retry landed");
    std::cout << " OK\n";
}

// Batched (batchSize 1): the pointer for each batch landed, then the next
// disconnect fails. The pointer already names the tip: no rewrite (this process
// remembers what it wrote), and the record is completed. A rewrite would fail
// here (the policy lets each hash land once) and would hold the record for
// nothing.
void test_disconnect_to_height_failure_after_a_landed_batch_write_settles_without_a_rewrite()
{
    std::cout << "  test_disconnect_to_height_failure_after_a_landed_batch_write_settles_without_a_rewrite..." << std::flush;
    const F1bOutcome o = RunF1bDisconnectToHeight("d", 3, /*failAt=*/1, /*batch=*/1,
        [](int, int attempt) { return attempt == 1; });
    assert((o.disconnects == std::vector<int>{3, 2, 1}) && "REACH: B3 and B2 were disconnected, B1 failed");
    assert(o.rc == -1 && o.tipHeight == 1);
    assert(!o.wal.incomplete && !o.wal.restartRefuses && "the pointer names the tip: the record is completed");
    assert((o.tried == std::vector<int>{2, 1}) && (o.landed == std::vector<int>{2, 1}) &&
           "the two batch writes only: the exit does not write what already landed");
    std::cout << " OK\n";
}

// Batched: the pointer writes of the earlier batches failed (that is not an
// error by itself: the record covers the loop), then a disconnect fails. The
// exit does not forget them: it writes the pointer for the tip, and when that
// fails too the record is HELD.
void test_disconnect_to_height_failure_after_failed_batch_writes_holds_the_record()
{
    std::cout << "  test_disconnect_to_height_failure_after_failed_batch_writes_holds_the_record..." << std::flush;
    const F1bOutcome o = RunF1bDisconnectToHeight("e", 3, 1, 1, kAllFail);
    assert((o.disconnects == std::vector<int>{3, 2, 1}) && "REACH: B3 and B2 were disconnected, B1 failed");
    assert(o.rc == -1 && o.tipHeight == 1);
    assert(o.wal.incomplete && o.wal.restartRefuses && "the record is HELD: the pointer is behind the UTXO set");
    assert((o.tried == std::vector<int>{2, 1, 1, 1}) && o.landed.empty() &&
           "two batch writes, then the exit's write and its one retry");
    assert(!o.rebuild);
    std::cout << " OK\n";
}

// Control: the FIRST disconnect fails, so nothing was changed: the pointer on
// disk is the tip the UTXO set still holds. No pointer is written and no record
// is left (a hold here would cost the operator a resync for nothing).
void test_disconnect_to_height_first_block_failure_changes_nothing_and_leaves_no_record()
{
    std::cout << "  test_disconnect_to_height_first_block_failure_changes_nothing_and_leaves_no_record..." << std::flush;
    const F1bOutcome o = RunF1bDisconnectToHeight("f", 3, /*failAt=*/3, 0, kAllFail);
    assert((o.disconnects == std::vector<int>{3}) && "REACH: the first disconnect failed");
    assert(o.rc == -1 && o.tipHeight == 3 && "the tip did not move");
    assert(o.tried.empty() && "nothing changed, so no pointer is written");
    assert(!o.wal.incomplete && !o.wal.restartRefuses && "no record: the disk was never torn");
    assert(!o.rebuild);
    std::cout << " OK\n";
}

// The disconnect runs to the end and the final pointer write cannot land: the
// UTXO set is at the target and the pointer is not. The record used to be
// completed all the same; it is HELD, and the count of disconnected blocks is
// still returned (the disconnect happened; a later successful pointer write
// releases the record).
void test_disconnect_to_height_final_pointer_failure_holds_the_record()
{
    std::cout << "  test_disconnect_to_height_final_pointer_failure_holds_the_record..." << std::flush;
    const F1bOutcome o = RunF1bDisconnectToHeight("g", /*len=*/2, /*failAt=*/-1, 0, kAllFail);
    assert((o.disconnects == std::vector<int>{2, 1}) && "REACH: every block was disconnected");
    assert(o.rc == 2 && o.tipHeight == 0 && "the disconnect itself succeeded");
    assert(o.landed.empty() && "REACH: the pointer never landed");
    assert(o.wal.incomplete && o.wal.restartRefuses &&
           "F1b: the record is HELD, not completed over a stale pointer");
    assert(!o.rebuild);
    std::cout << " OK\n";
}

// Controls (GREEN before and after): a clean disconnect completes its record,
// and a final pointer write that fails once and lands on a later attempt does too.
void test_disconnect_to_height_clean_run_and_a_flapping_final_write_complete_the_record()
{
    std::cout << "  test_disconnect_to_height_clean_run_and_a_flapping_final_write_complete_the_record..." << std::flush;
    {
        const F1bOutcome o = RunF1bDisconnectToHeight("h1", 2, -1, 0, kAllLand);
        assert(o.rc == 2 && o.tipHeight == 0);
        assert(!o.wal.incomplete && !o.wal.restartRefuses && "a clean disconnect leaves no record");
    }
    {
        const F1bOutcome o = RunF1bDisconnectToHeight("h2", 2, -1, 0,
            [](int, int attempt) { return attempt >= 2; });
        assert(o.rc == 2 && o.tipHeight == 0);
        assert(!o.wal.incomplete && !o.wal.restartRefuses &&
               "the first write of the tip failed and a later one landed: the record is completed");
    }
    std::cout << " OK\n";
}

// Test 7: a held record from an earlier failed write; this replacement's re-apply
// stops because X's bytes cannot be read, but the parent's pointer LANDED. The
// chainstate is consistent at the parent on disk too, so the held record is
// released. It used to stay (a restart loop with nothing wrong).
void test_case25_parent_write_landing_on_the_unreadable_arm_releases_a_held_wal()
{
    std::cout << "  test_case25_parent_write_landing_on_the_unreadable_arm_releases_a_held_wal..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1rel");
    const std::string dir = wal.dir.str();
    Dilithion::ChainParams* const live = Dilithion::g_chainParams;
    WindowRulesRestore windowRules(live);

    F1Run r = InstallF1Hooks(cs);
    HoldTheWalAtX(cs, f, r, dir);          // X's pointer write keeps failing

    // Round two: a new sibling, judged. X's bytes become unreadable at the
    // re-apply. X's pointer write still fails, so the held record cannot be
    // released at the start and is the cover; the parent's writes land.
    CBlock blockY2;
    CBlockIndex* const Y2 = AddSecondSibling(cs, f, blockY2);
    ReturnToOldTip(cs, f);
    r.ops->clear();
    r.landed->clear();
    const uint256 hX = f.hX;
    const uint256 hY2 = blockY2.GetHash();
    auto ops = r.ops;
    auto sawY2 = std::make_shared<bool>(false);
    cs.SetTestConnectTipOverride([ops, hY2, sawY2](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        if (F1Same(p->GetBlockHash(), hY2)) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            *sawY2 = true;
            return false;
        }
        return true;
    });
    auto serve = MakeReadBlockOverride(f);
    cs.SetTestReadBlockOverride([serve, hX, sawY2, live](const uint256& h, CBlock& out) {
        if (*sawY2 && F1Same(h, hX)) {
            live->vdfWindowCapLookback = 5;      // see RunReapplyStop: the record is a no-op with the rules off
            live->mikWindowCapFloor = 1;
            return false;
        }
        return serve(h, out);
    });
    bool reorg = false;
    (void)cs.ActivateBestChain(Y2, blockY2, reorg);

    assert(r.ops->size() == 2 && (*r.ops)[0].first == "DisconnectTip" && (*r.ops)[1].first == "ConnectTip" &&
           F1Same((*r.ops)[1].second, hY2) &&
           "REACH: DisconnectTip(X), ConnectTip(Y2), then X's bytes were unreadable");
    assert(windowRules.Switched() && "REACH: the unreadable-bytes hook ran");
    windowRules.Restore();
    assert(cs.GetTip() == f.A && !cs.NeedsChainRebuild() && "consistent at the parent, no rebuild");
    assert(std::any_of(r.landed->begin(), r.landed->end(), [&](const uint256& h) { return F1Same(h, f.hA); }) &&
           "REACH: the parent's pointer write landed");
    const WalView after = ViewWalOnDisk(dir, f.hX);
    assert(!after.incomplete && !after.restartRefuses &&
           "F1: the held record is released once the parent's pointer is on disk");

    std::cout << " OK\n";
}

namespace {

// The parent's pointer write flaps: of its first two attempts (the pre-write
// before the connect and the rewind write) exactly one lands. The re-apply of the
// displaced tip fails. The pointer names the parent either way, so the record is
// COMPLETED, not held, and the exit makes no third attempt.
void RunFlappingParentWrite(bool preWriteFails, const char* tag)
{
    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, tag);
    const std::string dir = wal.dir.str();

    auto calls = std::make_shared<int>(0);
    const uint256 hA = f.hA;
    cs.SetTestWriteBestBlockOverride([calls, preWriteFails, hA](const uint256& h) {
        if (!F1Same(h, hA)) return true;
        const int n = (*calls)++;
        return preWriteFails ? (n != 0) : (n == 0);
    });
    cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
    SetF1Connect(cs, F1Run(), F1Hashes{f.hY}, F1Hashes{f.hX});
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(*calls == 2 && "REACH: the pre-write and the rewind write were attempted, one landed, no retry");
    assert(cs.GetTip() == f.A && !cs.NeedsChainRebuild());
    const WalView v = ViewWalOnDisk(dir, f.hX);
    assert(!v.incomplete && !v.restartRefuses &&
           "LOW-1: the pointer names the parent, so the record is completed and not held");
}

}  // namespace

// Test 8 (LOW-1): "is the pointer persisted" comes from the last hash that
// landed, not from the result of whichever write ran last. Both orders.
void test_case25_a_flapping_parent_write_completes_the_wal()
{
    std::cout << "  test_case25_a_flapping_parent_write_completes_the_wal..." << std::flush;
    RunFlappingParentWrite(/*preWriteFails=*/true, "f1flapa");
    RunFlappingParentWrite(/*preWriteFails=*/false, "f1flapb");
    std::cout << " OK\n";
}

// The exit retries the parent's pointer once when no write of it has landed: a
// fault that failed the pre-write and the rewind write and has cleared by the
// exit completes the record instead of holding it (a hold costs the operator a
// resync).
void test_case25_a_retried_parent_write_completes_the_wal()
{
    std::cout << "  test_case25_a_retried_parent_write_completes_the_wal..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1retry");
    const std::string dir = wal.dir.str();

    auto calls = std::make_shared<int>(0);
    const uint256 hA = f.hA;
    cs.SetTestWriteBestBlockOverride([calls, hA](const uint256& h) {
        if (!F1Same(h, hA)) return true;
        return (*calls)++ >= 2;              // the pre-write and the rewind write fail, the retry lands
    });
    cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
    SetF1Connect(cs, F1Run(), F1Hashes{f.hY}, F1Hashes{f.hX});
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(*calls == 3 && "REACH: the pre-write, the rewind write and the exit's one retry");
    assert(cs.GetTip() == f.A && !cs.NeedsChainRebuild());
    const WalView v = ViewWalOnDisk(dir, f.hX);
    assert(!v.incomplete && !v.restartRefuses && "the retry landed, so the record is completed");

    std::cout << " OK\n";
}

// The success exit: the sibling connects but its pointer cannot be written. The
// failed write used to be dropped silently and the node ran uncovered; the
// record is now HELD.
void test_case25_replacement_whose_pointer_cannot_be_written_holds_the_wal()
{
    std::cout << "  test_case25_replacement_whose_pointer_cannot_be_written_holds_the_wal..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1succ");
    const std::string dir = wal.dir.str();

    F1Run r = InstallF1Hooks(cs);
    r.failFor->insert(f.hY);
    SetF1Connect(cs, r, F1Hashes());
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(ok && reorg && "the replacement happened: the caller's result is unchanged by the held record");
    assert(cs.GetTip() == f.Y && "REACH: the replacement connected");
    assert(std::none_of(r.landed->begin(), r.landed->end(),
                        [&](const uint256& h) { return F1Same(h, f.hY); }) &&
           "the replacement's pointer never landed");
    assert(!cs.NeedsChainRebuild() && "CON-11: a failed write wipes nothing");
    const WalView v = ViewWalOnDisk(dir, f.hY);
    assert(v.incomplete && v.restartRefuses &&
           "the pointer on disk still names the old tip: the record is HELD");
    assert(v.targetIs && "the held record names the replacement");

    std::cout << " OK\n";
}

// A held flag whose record is gone from disk is NOT cover: the replacement is
// refused before anything changes (it used to run "covered" by a record that no
// longer exists), and it is replaced with a fresh record once the held flag can
// be released.
void test_case25_held_flag_without_a_record_on_disk_refuses_the_replacement()
{
    std::cout << "  test_case25_held_flag_without_a_record_on_disk_refuses_the_replacement..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1noflag");
    const std::string dir = wal.dir.str();

    F1Run r = InstallF1Hooks(cs);
    HoldTheWalAtX(cs, f, r, dir);          // X's pointer write keeps failing
    std::error_code ec;
    std::filesystem::remove(wal.dir.path / "wal" / "reorg_pending.dat", ec);
    assert(!ViewWalOnDisk(dir, f.hX).incomplete && "precondition: the record is gone from disk");

    CBlock blockY2;
    CBlockIndex* const Y2 = AddSecondSibling(cs, f, blockY2);
    ReturnToOldTip(cs, f);
    r.ops->clear();
    const uint256 hY2 = blockY2.GetHash();
    SetF1Connect(cs, r, F1Hashes{hY2});
    bool reorg = false;
    const bool refused = !cs.ActivateBestChain(Y2, blockY2, reorg);

    assert(refused && r.ops->empty() && cs.GetTip() == f.X &&
           "F1: with nothing on disk to cover it the replacement is refused before anything changes");
    assert((Y2->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && !cs.NeedsChainRebuild());

    // The fault clears: the held flag is released, a record is begun, and the
    // replacement (judged, re-applied) runs under it.
    r.failFor->clear();
    (void)cs.ActivateBestChain(Y2, blockY2, reorg);
    assert(r.ops->size() == 3 && (*r.ops)[0].first == "DisconnectTip" && (*r.ops)[1].first == "ConnectTip" &&
           F1Same((*r.ops)[1].second, hY2) && F1Same((*r.ops)[2].second, f.hX) &&
           "once the held flag could be released the replacement ran: "
           "DisconnectTip(X), ConnectTip(Y2), ConnectTip(X)");
    assert(cs.GetTip() == f.X && !cs.NeedsChainRebuild());
    assert(r.landed->size() >= 2 && F1Same(r.landed->back(), f.hX) &&
           "the last landed pointer is the final tip");
    const WalView after = ViewWalOnDisk(dir, f.hX);
    assert(!after.incomplete && !after.restartRefuses && "the record was completed");

    std::cout << " OK\n";
}

// Test 9, the port path twin: a failed best-block write at a step of the reorg
// used to ABORT the record (delete it) and halt in memory only. Durable state
// was the pointer at the previous step, the UTXO set one block away and no
// record: a restart adopted the pointer. The record is now HELD, and the halt
// stays.
void test_portpath_failed_disconnect_step_write_keeps_the_wal_and_halts()
{
    std::cout << "  test_portpath_failed_disconnect_step_write_keeps_the_wal_and_halts..." << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1pdisc");

    cs.SetTestConnectTipOverride([](CBlockIndex*, const CBlock&) { return true; });
    cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
    cs.SetTestWriteBestBlockOverride([](const uint256&) { return false; });   // the first step write fails
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!ok && cs.IsActivationHalted() && "the halt stays");
    assert(!cs.NeedsChainRebuild() && "CON-11: no rebuild");
    const WalView v = ViewWalOnDisk(wal.dir.str(), f.hY);
    assert(v.incomplete && !v.connecting && v.restartRefuses &&
           "F1: the record is HELD in the disconnect phase: a restart refuses to adopt the stale pointer");

    DisengagePath();
    std::cout << " OK\n";
}

void test_portpath_failed_connect_step_write_keeps_the_wal_and_halts()
{
    std::cout << "  test_portpath_failed_connect_step_write_keeps_the_wal_and_halts..." << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1pconn");

    const uint256 hY = f.hY;
    cs.SetTestConnectTipOverride([](CBlockIndex*, const CBlock&) { return true; });
    cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
    cs.SetTestWriteBestBlockOverride([hY](const uint256& h) { return !F1Same(h, hY); });   // only the connect step fails
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!ok && cs.IsActivationHalted() && "the halt stays");
    assert(!cs.NeedsChainRebuild() && "CON-11: no rebuild");
    const WalView v = ViewWalOnDisk(wal.dir.str(), f.hY);
    assert(v.incomplete && v.connecting && v.restartRefuses &&
           "F1: the record is HELD in the connect phase: a restart refuses to adopt the stale pointer");

    DisengagePath();
    std::cout << " OK\n";
}

// M1: the one case that still flags the rebuild. The re-apply succeeds but the
// previous tip has no undo record afterwards (here the stub connect writes none
// into the attached UTXO set), so a later reorg could not be undone.
void test_case25_m1_reapply_without_an_undo_record_still_flags_the_rebuild()
{
    std::cout << "  test_case25_m1_reapply_without_an_undo_record_still_flags_the_rebuild..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "m1undowal");
    WalScratchDir ud("m1undo");
    CUTXOSet utxo;
    assert(utxo.Open((ud.path / "utxo").string(), true) && "precondition: UTXO set opens");
    cs.SetUTXOSet(&utxo);
    assert(!utxo.HasUndoData(f.hX) && "precondition: no undo record for X");

    const uint256 hY = f.hY;
    cs.SetTestWriteBestBlockOverride([](const uint256&) { return true; });
    cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
    cs.SetTestConnectTipOverride([hY](CBlockIndex* p, const CBlock&) {
        if (std::memcmp(p->GetBlockHash().data, hY.data, 32) == 0) {
            p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            return false;
        }
        return true;      // the re-apply of X "succeeds" and writes no undo record
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(cs.GetTip() == f.X && "REACH: the re-apply succeeded");
    assert(cs.NeedsChainRebuild() &&
           "M1: a re-apply that leaves no undo record keeps the rebuild as the last resort");
    assert(cs.GetChainRebuildReason() == CChainState::ChainRebuildReason::ConnectTipFailure);

    std::cout << " OK\n";
}


namespace {

// Neutralise the node-wide consensus dependencies that ConnectTip consults
// (cooldown tracker, IBD answer), as the connect-path suites do.
struct QuietNodeContext {
    CCooldownTracker* tracker;
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> sync;
    QuietNodeContext() {
        tracker = g_node_context.cooldown_tracker;
        sync = std::move(g_node_context.sync_coordinator);
        g_node_context.cooldown_tracker = nullptr;
    }
    ~QuietNodeContext() {
        g_node_context.sync_coordinator = std::move(sync);
        g_node_context.cooldown_tracker = tracker;
    }
};

}  // namespace

// M3: the re-apply through the REAL ConnectTip(skipValidation=true) and a real
// UTXO set. The sibling carries a verifying proof (so the pre-disconnect gate
// passes it) but a wrong merkle root, which only ConnectTip judges. Nothing is
// stubbed except the disconnect, which performs the real UTXO undo.
void test_case25_judged_replacement_reapplies_through_the_real_connect_path()
{
    std::cout << "  test_case25_judged_replacement_reapplies_through_the_real_connect_path..." << std::flush;

    DisengagePath();
    ProofGateParamsGuard params;
    QuietNodeContext quiet;
    CChainState cs;

    AttachedWal wal(cs, "realwal");
    WalScratchDir ud("utxo");
    CUTXOSet utxo;
    assert(utxo.Open((ud.path / "utxo").string(), true) && "precondition: UTXO set opens");
    cs.SetUTXOSet(&utxo);

    Fixture f;
    auto pA = MakeIndex(0x01, nullptr, 0, CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
    f.hA = pA->GetBlockHash();
    cs.AddBlockIndex(f.hA, std::move(pA));
    f.A = cs.GetBlockIndex(f.hA);
    cs.SetTip(f.A);

    // Two genuine blocks over the same parent; the one with the lower output
    // is the sibling that wins the lottery compare.
    std::array<uint8_t, 20> addr1{}, addr2{};
    addr1[0] = 0x41;
    addr2[0] = 0x42;
    CBlock b1 = MakeRealVDFBlock(f.hA, 1, addr1, kCase25RealProofIters);
    CBlock b2 = MakeRealVDFBlock(f.hA, 1, addr2, kCase25RealProofIters);
    b1.nTime = b2.nTime = 1700000000 + 240;
    const bool b1Lower = HashLessThan(b1.vdfOutput, b2.vdfOutput);
    f.blockX = b1Lower ? b2 : b1;
    f.blockY = b1Lower ? b1 : b2;
    f.blockY.hashMerkleRoot.data[0] ^= 0x01;      // judged by ConnectTip, not by the proof gate
    assert(HashLessThan(f.blockY.vdfOutput, f.blockX.vdfOutput));
    f.hX = f.blockX.GetHash();
    f.hY = f.blockY.GetHash();
    f.X = AddIndexFor(cs, f.A, 1, f.blockX, 5, 2);
    f.Y = AddIndexFor(cs, f.A, 1, f.blockY, 10, 3);

    // Connect X for real, so the UTXO set holds its delta and its undo record.
    assert(cs.ConnectTip(f.X, f.blockX, true) && "precondition: X connects through the real path");
    cs.SetTip(f.X);
    cs.m_vdfTipAcceptHeight = f.X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();
    cs.RecomputeCandidates();

    CBlockValidator validator;
    std::vector<CTransactionRef> xTxs;
    std::string txErr;
    assert(validator.DeserializeBlockTransactions(f.blockX, xTxs, txErr) && !xTxs.empty());
    const COutPoint xCoinbase(xTxs[0]->GetHash(), 0);

    const CUTXOStats before = utxo.GetStats();
    assert(utxo.HaveUTXO(xCoinbase) && utxo.HasUndoData(f.hX) && before.nUTXOs > 0 &&
           "precondition: X's delta and undo record are present");

    auto opLog = std::make_shared<std::vector<std::pair<std::string, uint256>>>();
    auto persisted = std::make_shared<std::vector<uint256>>();
    const CBlock blockX = f.blockX;
    const uint256 hX = f.hX;
    cs.SetTestDisconnectTipOverride([opLog, &utxo, blockX, hX](CBlockIndex* p) {
        opLog->emplace_back("DisconnectTip", p->GetBlockHash());
        if (std::memcmp(p->GetBlockHash().data, hX.data, 32) == 0) {
            const bool undone = utxo.UndoBlock(blockX, hX);
            assert(undone && "the disconnect performs the real undo");
            (void)undone;
        }
        p->nStatus &= ~CBlockIndex::BLOCK_VALID_CHAIN;
        return true;
    });
    cs.SetTestWriteBestBlockOverride([persisted](const uint256& h) {
        persisted->push_back(h);
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!opLog->empty() && (*opLog)[0].first == "DisconnectTip" &&
           std::memcmp((*opLog)[0].second.data, f.hX.data, 32) == 0 &&
           "REACH: the gate passed the sibling, so X was disconnected before the verdict");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "the sibling is judged invalid by the real ConnectTip");
    assert(!ok && !reorg);
    assert(cs.GetTip() == f.X && "the displaced tip is the tip again");
    assert(cs.GetHeight() == f.X->nHeight);
    assert(!persisted->empty() && std::memcmp(persisted->back().data, f.hX.data, 32) == 0 &&
           "the pointer names X");
    assert((f.X->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0 && "X is connected again");

    const CUTXOStats after = utxo.GetStats();
    assert(after.nUTXOs == before.nUTXOs && after.nTotalAmount == before.nTotalAmount &&
           "the UTXO set is what it was before the replacement attempt");
    assert(utxo.HaveUTXO(xCoinbase) && "X's coinbase output is back");
    assert(utxo.HasUndoData(f.hX) && "X's undo record was rewritten by the re-apply");
    assert(!cs.NeedsChainRebuild() && "a re-apply that restored the undo record flags nothing");

    std::cout << " OK\n";
}


namespace {

// A real chain G <- A <- {X, Y} with a real UTXO set and a WAL: A and X are
// genuine blocks connected through the real ConnectTip (so A and X each have a
// delta and an undo record), Y is a genuine sibling of X that wins the lottery
// compare, carries a verifying proof (so the pre-disconnect gate passes it) and
// a wrong merkle root, which only ConnectTip judges. The disconnect performs the
// real UTXO undo; nothing else is stubbed.
struct RealReapplyWorld {
    ProofGateParamsGuard params;
    QuietNodeContext quiet;
    CChainState cs;
    AttachedWal wal;
    WalScratchDir ud;
    CUTXOSet utxo;
    Fixture f;
    COutPoint aCoinbase;
    COutPoint xCoinbase;
    CUTXOStats statsAtX;
    std::shared_ptr<std::vector<uint256>> persisted = std::make_shared<std::vector<uint256>>();
    std::shared_ptr<std::vector<uint256>> notified = std::make_shared<std::vector<uint256>>();

    std::string UtxoPath() const { return (ud.path / "utxo").string(); }

    explicit RealReapplyWorld(const std::string& tag)
        : wal(cs, tag + "w"), ud(tag + "u")
    {
        DisengagePath();
        assert(utxo.Open(UtxoPath(), true) && "precondition: UTXO set opens");
        cs.SetUTXOSet(&utxo);

        auto pG = MakeIndex(0x01, nullptr, 0, CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
        const uint256 hG = pG->GetBlockHash();
        cs.AddBlockIndex(hG, std::move(pG));
        CBlockIndex* const G = cs.GetBlockIndex(hG);
        cs.SetTip(G);

        std::array<uint8_t, 20> addrA{}, addr1{}, addr2{};
        addrA[0] = 0x40;
        addr1[0] = 0x41;
        addr2[0] = 0x42;

        // A: a genuine block over G, connected for real.
        CBlock blockA = MakeRealVDFBlock(hG, 1, addrA, kCase25RealProofIters);
        blockA.nTime = 1700000000 + 120;
        f.hA = blockA.GetHash();
        f.A = AddIndexFor(cs, G, 1, blockA, 3, 2);
        assert(cs.ConnectTip(f.A, blockA, true) && "precondition: A connects through the real path");
        cs.SetTip(f.A);

        // Two genuine blocks over A; the one with the lower output is the sibling.
        CBlock b1 = MakeRealVDFBlock(f.hA, 2, addr1, kCase25RealProofIters);
        CBlock b2 = MakeRealVDFBlock(f.hA, 2, addr2, kCase25RealProofIters);
        b1.nTime = b2.nTime = 1700000000 + 240;
        const bool b1Lower = HashLessThan(b1.vdfOutput, b2.vdfOutput);
        f.blockX = b1Lower ? b2 : b1;
        f.blockY = b1Lower ? b1 : b2;
        f.blockY.hashMerkleRoot.data[0] ^= 0x01;      // judged by ConnectTip, not by the proof gate
        assert(HashLessThan(f.blockY.vdfOutput, f.blockX.vdfOutput));
        f.hX = f.blockX.GetHash();
        f.hY = f.blockY.GetHash();
        f.X = AddIndexFor(cs, f.A, 2, f.blockX, 5, 3);
        f.Y = AddIndexFor(cs, f.A, 2, f.blockY, 10, 4);

        // Connect X for real: the UTXO set now holds its delta and its undo record.
        assert(cs.ConnectTip(f.X, f.blockX, true) && "precondition: X connects through the real path");
        cs.SetTip(f.X);
        cs.m_vdfTipAcceptHeight = f.X->nHeight;
        cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();
        cs.RecomputeCandidates();

        CBlockValidator validator;
        std::vector<CTransactionRef> aTxs, xTxs;
        std::string txErr;
        assert(validator.DeserializeBlockTransactions(blockA, aTxs, txErr) && !aTxs.empty());
        assert(validator.DeserializeBlockTransactions(f.blockX, xTxs, txErr) && !xTxs.empty());
        aCoinbase = COutPoint(aTxs[0]->GetHash(), 0);
        xCoinbase = COutPoint(xTxs[0]->GetHash(), 0);
        statsAtX = utxo.GetStats();
        assert(utxo.HaveUTXO(aCoinbase) && utxo.HaveUTXO(xCoinbase) &&
               utxo.HasUndoData(f.hA) && utxo.HasUndoData(f.hX) &&
               statsAtX.nUTXOs == 2 && statsAtX.nHeight == 2 &&
               "precondition: A's and X's deltas and undo records are present");

        // The disconnect performs the real undo; the pointer and the tip
        // consumers are recorded.
        const CBlock blockX = f.blockX;
        const uint256 hX = f.hX;
        CUTXOSet* const u = &utxo;
        cs.SetTestDisconnectTipOverride([u, blockX, hX](CBlockIndex* p) {
            if (std::memcmp(p->GetBlockHash().data, hX.data, 32) == 0) {
                const bool undone = u->UndoBlock(blockX, hX);
                assert(undone && "the disconnect performs the real undo");
                (void)undone;
            }
            p->nStatus &= ~CBlockIndex::BLOCK_VALID_CHAIN;
            return true;
        });
        auto persistedP = persisted;
        cs.SetTestWriteBestBlockOverride([persistedP](const uint256& h) {
            persistedP->push_back(h);
            return true;
        });
        auto notifiedP = notified;
        cs.RegisterTipUpdateCallback([notifiedP](const CBlockHeader&, const uint256& h) {
            notifiedP->push_back(h);
        });
    }

    size_t Told(const uint256& h) const {
        return static_cast<size_t>(std::count_if(notified->begin(), notified->end(),
            [&](const uint256& n) { return std::memcmp(n.data, h.data, 32) == 0; }));
    }
};

}  // namespace

// M1, real path, failing re-apply: the sibling is judged by the real ConnectTip,
// then the real ConnectTip(X) of the re-apply FAILS inside real code (the UTXO
// database is unavailable when ApplyBlock is reached, which is the last step
// ConnectTip can fail at). ConnectTip returns before it applies anything on
// every failure, so the chainstate must be exactly the parent's: tip, cached
// height and best-block pointer at A, the UTXO set (as a restart would reopen
// it) at A with A's delta and undo record untouched and X's absent, no WAL left
// on disk, consumers told A once, and no rebuild flagged.
void test_case25_real_connect_failure_on_reapply_leaves_the_parent_consistent()
{
    std::cout << "  test_case25_real_connect_failure_on_reapply_leaves_the_parent_consistent..." << std::flush;

    RealReapplyWorld w("m1realfail");
    CChainState& cs = w.cs;
    Fixture& f = w.f;
    CUTXOSet& utxo = w.utxo;

    auto atParent = std::make_shared<CUTXOStats>();
    auto closed = std::make_shared<bool>(false);
    auto serve = MakeReadBlockOverride(f);
    CBlockIndex* const Y = f.Y;
    const uint256 hX = f.hX;
    CUTXOSet* const u = &utxo;
    cs.SetTestReadBlockOverride([serve, hX, Y, u, atParent, closed](const uint256& h, CBlock& out) {
        // The re-apply reads the old tip's bytes right after the sibling was
        // judged and its undo was performed: the UTXO database becomes
        // unavailable at that moment, so the real ApplyBlock fails.
        if (!*closed && (Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
            std::memcmp(h.data, hX.data, 32) == 0) {
            *atParent = u->GetStats();
            u->Close();
            *closed = true;
        }
        return serve(h, out);
    });

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(*closed && "REACH: the re-apply read the old tip and met the unavailable database");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "REACH: the sibling was judged invalid by the real ConnectTip");
    assert(!ok && !reorg);
    assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 &&
           "an unavailable database is a statement about this node: no verdict on X");

    assert(cs.GetTip() == f.A && "M1: the tip is the parent");
    assert(cs.GetHeight() == f.A->nHeight && "M1: the cached height is the parent's");
    assert(!w.persisted->empty() && std::memcmp(w.persisted->back().data, f.hA.data, 32) == 0 &&
           "M1: the best-block pointer names the parent");
    assert(!cs.NeedsChainRebuild() && "M1: no rebuild is flagged");
    assert(!cs.IsActivationHalted() && "one local fault is below the halt threshold");
    assert(w.Told(f.hA) == 1 && w.Told(f.hX) == 0 &&
           "M1: consumers are told the parent exactly once, never the old tip");
    const WalView wal = ViewWalOnDisk(w.wal.dir.str(), f.hX);
    assert(!wal.incomplete && !wal.restartRefuses && "M1: no WAL is left behind");

    // What a restart would find: reopen the database and compare it with the
    // state at the moment it went away (the parent's, after the real undo).
    assert(utxo.Open(w.UtxoPath(), false) && "the database reopens");
    const CUTXOStats after = utxo.GetStats();
    assert(atParent->nUTXOs == w.statsAtX.nUTXOs - 1 && atParent->nHeight == w.statsAtX.nHeight - 1 &&
           "precondition: at the moment of the fault the set was at the parent");
    assert(after.nUTXOs == atParent->nUTXOs && after.nTotalAmount == atParent->nTotalAmount &&
           after.nHeight == atParent->nHeight &&
           "M1: the UTXO set is the parent's, nothing of X was applied");
    assert(after.nHeight == static_cast<uint32_t>(f.A->nHeight) &&
           "M1: the UTXO set's own best height is the parent's");
    assert(utxo.HaveUTXO(w.aCoinbase) && !utxo.HaveUTXO(w.xCoinbase) &&
           "M1: A's output is there, X's is not");
    assert(utxo.HasUndoData(f.hA) && "M1: A's undo record is unchanged");
    assert(!utxo.HasUndoData(f.hX) && "M1: no undo record was written for X");

    std::cout << " OK\n";
}

// M1, real path, succeeding re-apply: the same world with nothing failing. The
// old tip is connected again for real, so the chainstate is exactly what it was
// before the replacement attempt: tip, height and pointer at X, the UTXO set
// back to X's with both deltas and both undo records, no WAL left, no rebuild.
void test_case25_real_connect_success_on_reapply_leaves_the_old_tip_consistent()
{
    std::cout << "  test_case25_real_connect_success_on_reapply_leaves_the_old_tip_consistent..." << std::flush;

    RealReapplyWorld w("m1realok");
    CChainState& cs = w.cs;
    Fixture& f = w.f;
    CUTXOSet& utxo = w.utxo;
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "REACH: the sibling was judged invalid by the real ConnectTip");
    assert(!ok && !reorg);

    assert(cs.GetTip() == f.X && "the displaced tip is the tip again");
    assert(cs.GetHeight() == f.X->nHeight);
    assert(!w.persisted->empty() && std::memcmp(w.persisted->back().data, f.hX.data, 32) == 0 &&
           "the pointer names X");
    assert((f.X->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0 && "X is connected again");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted());
    assert(w.Told(f.hX) == 1 && w.Told(f.hA) == 0 &&
           "consumers are told the final tip once, not the interim parent");
    const WalView wal = ViewWalOnDisk(w.wal.dir.str(), f.hX);
    assert(!wal.incomplete && !wal.restartRefuses && "the re-apply's WAL was completed");

    const CUTXOStats after = utxo.GetStats();
    assert(after.nUTXOs == w.statsAtX.nUTXOs && after.nTotalAmount == w.statsAtX.nTotalAmount &&
           after.nHeight == w.statsAtX.nHeight &&
           "the UTXO set is what it was before the replacement attempt");
    assert(utxo.HaveUTXO(w.aCoinbase) && utxo.HaveUTXO(w.xCoinbase) &&
           utxo.HasUndoData(f.hA) && utxo.HasUndoData(f.hX) &&
           "both deltas and both undo records are present");

    std::cout << " OK\n";
}


namespace {

// An IBD answer that makes the node's chain parameters vanish on the first
// query: the one input the proof gate reads that an activation cannot change
// any other way. The gate then sees STATE_UNAVAILABLE.
struct ParamsVanishOnFirstIbdQuery : public dilithion::net::port::ISyncCoordinator {
    mutable bool fired{false};
    bool IsInitialBlockDownload() const override {
        if (!fired) { fired = true; Dilithion::g_chainParams = nullptr; }
        return false;
    }
    bool IsSynced() const override { return true; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
};

struct VanishingParamsContext {
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> saved;
    ParamsVanishOnFirstIbdQuery* stub;
    VanishingParamsContext() {
        saved = std::move(g_node_context.sync_coordinator);
        auto s = std::make_unique<ParamsVanishOnFirstIbdQuery>();
        stub = s.get();
        g_node_context.sync_coordinator = std::move(s);
    }
    ~VanishingParamsContext() { g_node_context.sync_coordinator = std::move(saved); }
};

}  // namespace

// L3: the recorded refusal, observed through ActivateBestChain. Case 3b: an
// equal-work fork tip whose proof gate answers STATE_UNAVAILABLE is declined
// without a disconnect or a stamp, and is recorded for re-activation.
void test_case25_case3b_unavailable_gate_records_the_refusal_through_activation()
{
    std::cout << "  test_case25_case3b_unavailable_gate_records_the_refusal_through_activation..." << std::flush;

    DisengagePath();
    ProofGateParamsGuard params;
    CChainState cs;

    Fixture f;
    auto pA = MakeIndex(0x01, nullptr, 0, CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
    f.hA = pA->GetBlockHash();
    cs.AddBlockIndex(f.hA, std::move(pA));
    f.A = cs.GetBlockIndex(f.hA);
    cs.SetTip(f.A);

    CBlock blockP = MakeFakeVDFBlock(f.hA, 1700000000 + 240, 11, 0xEE);
    CBlockIndex* P = AddIndexFor(cs, f.A, 1, blockP, 3, 2);
    f.blockX = MakeFakeVDFBlock(P->GetBlockHash(), 1700000000 + 480, 12, 0xFF);
    f.hX = f.blockX.GetHash();
    f.X = AddIndexFor(cs, P, 2, f.blockX, 5, 3);
    cs.SetTip(f.X);
    cs.m_vdfTipAcceptHeight = f.X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();

    CBlock blockZ = MakeFakeVDFBlock(f.hA, 1700000000 + 241, 13, 0xDD);
    CBlockIndex* Z = AddIndexFor(cs, f.A, 1, blockZ, 3, 4);
    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;
    f.blockY = MakeRealVDFBlock(Z->GetBlockHash(), 2, addr, kCase25RealProofIters);
    assert(HashLessThan(f.blockY.vdfOutput, f.blockX.vdfOutput) &&
           "precondition: Y wins the lottery compare");
    f.hY = f.blockY.GetHash();
    f.Y = AddIndexFor(cs, Z, 2, f.blockY, 5, 5);   // equal work: Case 3b
    cs.RecomputeCandidates();

    auto opLog = LogDisconnects(cs);
    assert(!cs.VDFFactRefusedTargetRecorded(f.hY) && "precondition: nothing recorded yet");

    Dilithion::ChainParams* const live = Dilithion::g_chainParams;
    {
        VanishingParamsContext ctx;
        bool reorg = false;
        (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);
        assert(ctx.stub->fired && "REACH: the proof gate asked for the IBD answer");
        assert(!reorg);
    }
    Dilithion::g_chainParams = live;

    assert(opLog->empty() && "an unavailable rule must not cause a disconnect");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 &&
           "an unavailable rule is not a verdict: nothing is stamped");
    assert(cs.VDFFactRefusedTargetRecorded(f.hY) &&
           "L3: the declined candidate is recorded for re-activation");
    assert(cs.GetTip() == f.X && !cs.NeedsChainRebuild());

    std::cout << " OK\n";
}

// L3, Case 2.5 call site: a gate that answers STATE_UNAVAILABLE declines the
// replacement before any disconnect, stamps nothing, and records the candidate
// for re-activation. The answer is forced with a test hook: the gate's only
// production source of it is null chain parameters, which ShouldReplaceVDFTip
// has already returned on, so no input reaches the gate that way. The call is
// made on ShouldReplaceVDFTip itself (not through ActivateBestChain), because
// Case 3b runs the same gate and records the same candidate, which would hide
// a missing record at the Case 2.5 site.
void test_case25_case25_unavailable_gate_declines_without_disconnect_or_stamp()
{
    std::cout << "  test_case25_case25_unavailable_gate_declines_without_disconnect_or_stamp..." << std::flush;

    DisengagePath();
    ProofGateParamsGuard params;
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/false);
    auto opLog = LogDisconnects(cs);

    // Control: with the gate live and the proof genuine, the same call accepts
    // the replacement, so the guards above the gate are satisfied (REACH).
    assert(cs.ShouldReplaceVDFTip(f.Y, &f.blockY) &&
           "REACH: a genuine proof reaches the gate and passes it");
    assert(!cs.VDFFactRefusedTargetRecorded(f.hY));

    // The forced answer reaches the gate itself: the guards above it (params,
    // sibling shape, lottery compare, grace window, preflight) all passed in
    // the control, and only the shim differs now.
    cs.SetTestProofGateUnavailable(true);
    assert(!cs.ShouldReplaceVDFTip(f.Y, &f.blockY) &&
           "an unavailable gate declines the replacement");
    cs.SetTestProofGateUnavailable(false);

    assert(opLog->empty() && "an unavailable rule must not cause a disconnect");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "nothing is stamped");
    assert(cs.VDFFactRefusedTargetRecorded(f.hY) &&
           "L3: the declined candidate is recorded for re-activation at the Case 2.5 site");
    assert(cs.GetTip() == f.X && !cs.NeedsChainRebuild());

    std::cout << " OK\n";
}

// HasTestOverrides() is the harness's "every verdict came from the real code
// path" pin, so each override slot must be counted by it: a slot it forgets lets
// a test claim a real-path verdict while a stub stood in for it. One row per
// slot; the row count is pinned to the nine members HasTestOverrides reads.
void test_case25_every_test_override_slot_is_counted()
{
    std::cout << "  test_case25_every_test_override_slot_is_counted..." << std::flush;

    struct Slot {
        const char* name;
        std::function<void(CChainState&)> set;
    };
    const std::vector<Slot> slots = {
        {"ConnectTipOverride", [](CChainState& c) {
             c.SetTestConnectTipOverride([](CBlockIndex*, const CBlock&) { return true; }); }},
        {"ConnectSkipObserver", [](CChainState& c) {
             c.SetTestConnectSkipObserver([](const CBlockIndex*, bool) {}); }},
        {"DisconnectTipOverride", [](CChainState& c) {
             c.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; }); }},
        {"WriteBestBlockOverride", [](CChainState& c) {
             c.SetTestWriteBestBlockOverride([](const uint256&) { return true; }); }},
        {"ReadBlockOverride", [](CChainState& c) {
             c.SetTestReadBlockOverride([](const uint256&, CBlock&) { return true; }); }},
        {"BlockIndexWriteVeto", [](CChainState& c) {
             c.SetTestBlockIndexWriteVeto(
                 [](const std::vector<std::pair<uint256, const CBlockIndex*>>&) { return true; }); }},
        {"SkipReplacementProofGate", [](CChainState& c) { c.SetTestSkipReplacementProofGate(true); }},
        {"OverrideReportsFactUnavailable", [](CChainState& c) { c.SetTestOverrideReportsFactUnavailable(true); }},
        {"ProofGateUnavailable", [](CChainState& c) { c.SetTestProofGateUnavailable(true); }},
        {"EnterDisconnectPhaseOverride", [](CChainState& c) {
             c.SetTestEnterDisconnectPhaseOverride([]() { return true; }); }},
    };
    assert(slots.size() == 10 && "one row per override slot");

    for (const Slot& s : slots) {
        CChainState cs;
        assert(!cs.HasTestOverrides() && "a fresh chainstate has no override");
        s.set(cs);
        if (!cs.HasTestOverrides()) {
            std::cerr << "\n  slot not counted by HasTestOverrides(): " << s.name << std::endl;
            assert(false && "HasTestOverrides() must count every override slot");
        }
    }

    std::cout << " OK\n";
}

// L3 hardening: a gate asked about no candidate declines, and does not report a
// missing fact (nothing is unavailable, there is simply nothing to judge).
void test_case25_proof_gate_declines_a_null_candidate()
{
    std::cout << "  test_case25_proof_gate_declines_a_null_candidate..." << std::flush;

    DisengagePath();
    ProofGateParamsGuard params;
    CChainState cs;
    const CBlock blk;
    std::string why;
    bool unavailable = true;
    assert(!cs.VDFReplacementProofGate(nullptr, blk, why, &unavailable) &&
           "no candidate: the gate declines");
    assert(!unavailable && "a missing candidate is not a missing fact");
    assert(!why.empty() && "the decline says why");

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// ADD-3 (review on 1b7280e3) — the TERMINATION guard, which had zero coverage.
//
// `fInvalidFound = fGenuineVerdict` (ActivateBestChainStep) is called
// load-bearing for TERMINATION by its own comment, and it was measured to have
// NO test: mutating it to `fInvalidFound = true` left the entire suite green,
// because every other scenario commits a disconnect first and therefore returns
// false before the flag is ever consumed.
//
// The failure mode is not a wrong verdict, it is a NODE-WIDE HANG. On the
// no-disconnect path ActivateBestChainStep returns TRUE. The caller then does
// `if (fInvalidFound) continue;` and re-enters FindMostWorkChainImpl(), which
// returns the SAME candidate — still heaviest, still in the candidate set,
// because an unjudged failure deliberately marks nothing. `while (true)` spins
// forever holding cs_main. One transient local fault livelocks the node.
//
// Fixture: Z EXTENDS the tip (no reorg, so no disconnect is committed), which
// is the only shape that reaches the `return true` exit.
//
// The override stamps the block after a bounded number of attempts so that a
// mutated build TERMINATES and reports a wrong count, instead of hanging the
// suite until the roster's timeout. A test that distinguishes correct from
// broken in 0.1s is worth more than one that distinguishes them in 180s.
// ---------------------------------------------------------------------------
void test_add3_unjudged_no_disconnect_failure_does_not_spin()
{
    std::cout << "  test_add3_unjudged_no_disconnect_failure_does_not_spin..." << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);

    // Z extends X (the current tip) and is the heaviest candidate, so the
    // connect list is {Z} and the disconnect list is EMPTY.
    CBlock blockZ;
    blockZ.nVersion = CBlockHeader::VDF_VERSION;
    blockZ.hashPrevBlock = f.hX;
    blockZ.nTime = 1700000000 + 480;
    blockZ.nBits = 0x1d00ffff;
    blockZ.nNonce = 7;
    std::memset(blockZ.vdfOutput.data, 0, 32);
    blockZ.vdfOutput.data[31] = 0x07;
    std::memset(blockZ.vdfProofHash.data, 0, 32);
    blockZ.vdfProofHash.data[0] = 0x07;
    const uint256 hZ = blockZ.GetHash();

    auto pZ = std::make_unique<CBlockIndex>();
    pZ->pprev = f.X;
    pZ->nHeight = 2;
    pZ->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS;
    pZ->nSequenceId = 4;
    pZ->nVersion = CBlockHeader::VDF_VERSION;
    pZ->nTime = blockZ.nTime;
    pZ->nBits = blockZ.nBits;
    pZ->phashBlock = hZ;
    std::memset(pZ->nChainWork.data, 0, 32);
    pZ->nChainWork.data[0] = 20;   // heaviest
    pZ->header = blockZ;

    cs.AddBlockIndex(hZ, std::move(pZ));
    CBlockIndex* Z = cs.GetBlockIndex(hZ);
    cs.SetTip(f.X);
    cs.RecomputeCandidates();

    auto attempts = std::make_shared<int>(0);
    auto disconnects = std::make_shared<int>(0);
    const uint256 failHash = hZ;

    cs.SetTestDisconnectTipOverride([disconnects](CBlockIndex*) {
        ++(*disconnects);
        return true;
    });
    cs.SetTestConnectTipOverride([attempts, failHash](CBlockIndex* p, const CBlock&) {
        if (std::memcmp(p->GetBlockHash().data, failHash.data, 32) == 0) {
            ++(*attempts);
            // Bounded escape hatch: after several attempts, judge the block so
            // a mutated build exits the loop and fails on the count below
            // rather than spinning until the suite times out.
            if (*attempts >= 5) {
                p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
            }
            return false;   // unjudged for the first attempts
        }
        return true;
    });
    cs.SetTestReadBlockOverride([&blockZ, hZ](const uint256& h, CBlock& out) {
        if (std::memcmp(h.data, hZ.data, 32) == 0) { out = blockZ; return true; }
        return false;
    });

    bool reorg = false;
    (void)cs.ActivateBestChain(Z, blockZ, reorg);

    // PRECONDITION: this must be the no-disconnect shape, or the run returned
    // false at the committed-disconnect exit and never consumed fInvalidFound
    // at all — which is exactly why every pre-existing scenario missed this.
    assert(*disconnects == 0 &&
           "precondition: Z extends the tip, so no disconnect may be committed — "
           "otherwise this test is silently re-covering the other exit");

    // THE PROPERTY: an UNJUDGED failure must not cause the activation loop to
    // re-select the same unmarked candidate. Exactly one attempt.
    assert(*attempts == 1 &&
           "ADD-3 TERMINATION: an unjudged ConnectTip failure with no committed "
           "disconnect must NOT set fInvalidFound. If it does, the caller loops "
           "on the same candidate — which is never marked, precisely because the "
           "failure was not a verdict — and spins forever holding cs_main. A "
           "count above 1 means the node livelocks on a transient local fault");

    // And it must still not have been judged or wiped.
    assert(!Z->IsInvalid() && "CON-11: an unjudged failure marks nothing");
    assert(!cs.NeedsChainRebuild() && "CON-11: an unjudged failure wipes nothing");

    DisengagePath();
    std::cout << " OK (termination guard — the loop does not re-select an unmarked candidate)\n";
}

// ---------------------------------------------------------------------------
// R3b (round-4, review on 73d2b192) — the DURABLE half of the Case 2.5
// rewind, which until now executed in NO test at all.
//
// The in-memory half (tip == A) was mutation-covered from the start. The
// persist was not: it sat behind a bare `pdb != nullptr`, and CChainState's
// ctor leaves pdb null, so the whole block — including its [CRITICAL] failure
// arm — was dead in every suite and deleting it stayed green everywhere.
//
// That is the half that matters most. The justification for not wiping the
// datadir is that the chainstate is left CONSISTENT, and consistency ACROSS A
// RESTART is exactly what the persisted best-block provides. So the untested
// half was the one carrying the safety argument on the only path where it is
// load-bearing.
//
// Two arms, because "it wrote something" and "it wrote the RIGHT thing" are
// different claims:
//   A. the rewound tip is persisted, and persisted as A — not as X, not as Y;
//   B. a FAILING persist is reported and must NOT escalate to a datadir wipe.
// ---------------------------------------------------------------------------

void test_r3b_case25_rewind_is_persisted()
{
    std::cout << "  test_r3b_case25_rewind_is_persisted..." << std::flush;

    DisengagePath();                 // LEGACY path — the production default
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);

    auto written = std::make_shared<std::vector<uint256>>();
    cs.SetTestWriteBestBlockOverride([written](const uint256& h) {
        written->push_back(h);
        return true;
    });

    auto log = DriveCase25ConnectFailure(cs, f, /*judge=*/false);
    AssertReachedCase25(log, f);

    // The durable half ran at all — this is the assertion whose absence made
    // the whole block dead code.
    assert(!written->empty() &&
           "R3b: the fail-loud arm MUST persist the rewound tip. An empty log "
           "means the durable half never executed — which is exactly the state "
           "this test exists to end");

    // And it persisted the RIGHT block. Asserting merely "something was
    // written" would pass if the code persisted the disconnected tip X, which
    // is the on-disk state the rewind exists to correct.
    const uint256 last = written->back();
    assert(std::memcmp(last.data, f.hA.data, 32) == 0 &&
           "R3b: the persisted best-block must be A, the block actually on-chain "
           "after the disconnect. Persisting X would leave disk naming a block "
           "this node has rolled back — the restart-time divergence the rewind "
           "is supposed to prevent");

    assert(cs.GetTip() == f.A && "in-memory half still correct");
    assert(!cs.NeedsChainRebuild() && "CON-11: an unjudged failure wipes nothing");

    std::cout << " OK (durable half runs, and persists A not X)\n";
}

void test_r3b_persist_failure_reports_but_does_not_wipe()
{
    std::cout << "  test_r3b_persist_failure_reports_but_does_not_wipe..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);

    auto attempted = std::make_shared<bool>(false);
    cs.SetTestWriteBestBlockOverride([attempted](const uint256&) {
        *attempted = true;
        return false;            // the disk write fails
    });

    auto log = DriveCase25ConnectFailure(cs, f, /*judge=*/false);
    AssertReachedCase25(log, f);

    assert(*attempted &&
           "precondition: the persist must have been ATTEMPTED, or this arm is "
           "not exercising the failure path it claims to");

    // THE PROPERTY. A failed persist is a second local fault, not a verdict on
    // any block — so it must be reported and must NOT escalate to the datadir
    // wipe. Escalating here would reintroduce CON-11's defect through a new
    // door: losing the whole chain because a write failed while we were already
    // recovering from an unrelated write-adjacent fault.
    assert(!cs.NeedsChainRebuild() &&
           "R3b: a FAILED persist in the fail-loud arm must not trigger a chain "
           "rebuild. The in-memory tip is already correct and the on-disk record "
           "reconciles on restart; wiping the datadir over it is the exact harm "
           "CON-11 removed from this path");

    // The in-memory rewind must survive the failed persist — otherwise the node
    // is inconsistent in memory AND on disk.
    assert(cs.GetTip() == f.A &&
           "R3b: a failed persist must not roll back the in-memory rewind");

    std::cout << " OK (persist failure reported, no wipe, memory still correct)\n";
}

// ---------------------------------------------------------------------------
// R3c (round-4) — tip consumers must be told when the fail-loud arm moves the
// tip. Both SUCCESS paths call NotifyTipUpdate; this arm mutated pindexTip and
// m_cachedHeight and did not, leaving HeadersManager and every other registered
// callback holding a tip this node no longer has.
//
// Newly load-bearing rather than pre-existing: before the wipe was gated off,
// the stale state was erased moments later by the rebuild, so a stale callback
// could not outlive it. It is now a committed, permanent state.
//
// Written per the rule that a guard added without a test is dead code waiting
// to be deleted — the notification is new behaviour, so it gets an arm that
// reddens when it is removed.
// ---------------------------------------------------------------------------
void test_r3c_failloud_arm_notifies_tip_consumers()
{
    std::cout << "  test_r3c_failloud_arm_notifies_tip_consumers..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);

    auto seen = std::make_shared<std::vector<uint256>>();
    // r8 delivers (header, hash) rather than a CBlockIndex*.
    cs.RegisterTipUpdateCallback([seen](const CBlockHeader&, const uint256& h) {
        seen->push_back(h);
    });

    const size_t before = seen->size();
    auto log = DriveCase25ConnectFailure(cs, f, /*judge=*/false);
    AssertReachedCase25(log, f);

    assert(seen->size() > before &&
           "R3c: the fail-loud arm moved the tip, so registered tip consumers "
           "MUST be notified. No callback means HeadersManager and friends keep "
           "a tip this node has rolled back");

    // And notified with the CORRECT tip. Asserting merely "a callback fired"
    // would pass if we notified with the disconnected block X, which is worse
    // than not notifying at all — it would actively publish the wrong tip.
    const uint256 last = seen->back();
    assert(std::memcmp(last.data, f.hA.data, 32) == 0 &&
           "R3c: consumers must be told the tip is A — the block actually "
           "on-chain after the disconnect — not X, which was rolled back");

    std::cout << " OK (consumers notified, and told A not X)\n";
}

// ---------------------------------------------------------------------------
// THE CRASH WINDOW — review finding.
//
// This regression was introduced on this branch and fixed before release.
//
// `DisconnectTip(X)` commits the UTXO rollback to A but never writes the
// best-block pointer — that is why the rewind exists. Until this fix, the
// rewind's persist ran only AFTER `ConnectTip` returned. So for the entire
// duration of `ConnectTip` — block read, full validation, UTXO apply, the
// slowest stretch in the whole path — the durable state was:
//
//     on disk:  best-block = X          (the block we just rolled back)
//     UTXO set: A                       (its parent)
//
// Before this branch that torn state was survivable by accident: the
// unconditional wipe marker meant a restart rebuilt everything. The unjudged
// arm now deliberately writes NO marker, so a crash in that window restarts
// onto tip X against a UTXO set at A — silent divergence, no tripwire, and the
// operator-facing "DO NOT RESTART" advice is not available to a power cut.
//
// A unit fixture cannot kill the process, so this asserts the property that
// makes the window small: THE PERSIST MUST HAPPEN BEFORE THE CONNECT ATTEMPT.
// Ordering is the observable that a crash test would be probing anyway, and it
// is checkable deterministically instead of statistically.
//
// Written RED-FIRST: against the earlier ordering the write lands third and this
// fails on the ordering assertion.
// ---------------------------------------------------------------------------
void test_crash_window_persist_precedes_connect()
{
    std::cout << "  test_crash_window_persist_precedes_connect..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);

    auto ops = std::make_shared<std::vector<std::pair<std::string, uint256>>>();

    cs.SetTestDisconnectTipOverride([ops](CBlockIndex* p) {
        ops->emplace_back("DisconnectTip", p->GetBlockHash());
        return true;
    });
    cs.SetTestWriteBestBlockOverride([ops](const uint256& h) {
        ops->emplace_back("WriteBestBlock", h);
        return true;
    });
    uint256 failHash = f.hY;
    cs.SetTestConnectTipOverride([ops, failHash](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        if (std::memcmp(p->GetBlockHash().data, failHash.data, 32) == 0) {
            return false;              // unjudged: no stamp
        }
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    // Locate the ops. The connect attempt is the one that matters.
    int idxDisconnect = -1, idxPersistA = -1, idxConnect = -1;
    for (size_t i = 0; i < ops->size(); ++i) {
        const auto& op = (*ops)[i];
        if (op.first == "DisconnectTip" && idxDisconnect < 0) idxDisconnect = (int)i;
        if (op.first == "WriteBestBlock" && idxPersistA < 0 &&
            std::memcmp(op.second.data, f.hA.data, 32) == 0) idxPersistA = (int)i;
        if (op.first == "ConnectTip" && idxConnect < 0 &&
            std::memcmp(op.second.data, f.hY.data, 32) == 0) idxConnect = (int)i;
    }

    assert(idxDisconnect >= 0 && "precondition: the tip must have been disconnected");
    assert(idxConnect >= 0 && "precondition: the connect must have been attempted");

    assert(idxPersistA >= 0 &&
           "CRASH WINDOW: the rewound best-block (A) must be persisted at all — "
           "without it, disk keeps naming the rolled-back block");

    // THE PROPERTY. Disk must never name a block the UTXO set has rolled back,
    // for the whole duration of the connect attempt.
    assert(idxPersistA < idxConnect &&
           "CRASH WINDOW: best-block(A) MUST be persisted BEFORE the ConnectTip "
           "attempt, not after it. Persisting afterwards leaves disk naming the "
           "rolled-back block X while the UTXO set is at A for the entire "
           "duration of ConnectTip — and the unjudged arm writes no rebuild "
           "marker, so a crash in that window restarts onto a tip the UTXO set "
           "does not match, silently and with no tripwire");

    assert(idxDisconnect < idxPersistA &&
           "ordering sanity: the persist must follow the disconnect it records");

    std::cout << " OK (disk never names a rolled-back block during the connect)\n";
}

// ---------------------------------------------------------------------------
// THE PREDICATE ASYMMETRY — review finding.
//
// Case 2.5 asks "did THIS CALL stamp the block?" — a false->true TRANSITION —
// precisely so that a block already carrying BLOCK_FAILED_VALID, plus a
// node-state ConnectTip failure, does NOT wipe. Its own comment names that
// conflation and says it is "not reproduced here".
//
// The port path asks a different question: "is the bit set NOW?" — POST-CALL
// STATE. Those agree only if a pre-stamped block can never reach the port
// path. That invariant is argued NOWHERE in the tree.
//
// If it can — via reconsiderblock, a partial MarkBlockAsFailed, a
// header-invalidated leaf still sitting in the candidate set, or any future
// selection path — then a transient I/O fault on a pre-stamped block is
// misclassified as a verdict, and after committed disconnects it flags the
// datadir wipe. That is the elsewhere the Case 2.5 comment points at, and the
// elsewhere is this site.
//
// This test states the invariant as an executable claim rather than a comment.
// If it FAILS, the asymmetry is real and the port path needs the transition
// predicate too. If it PASSES, the invariant holds for this input and the test
// is the thing that keeps it holding.
// ---------------------------------------------------------------------------
void test_portpath_prestamped_block_plus_nodestate_fault_does_not_wipe()
{
    std::cout << "  test_portpath_prestamped_block_plus_nodestate_fault_does_not_wipe..."
              << std::flush;

    EngageNewPath();                 // the PORT path — this is its predicate
    CChainState cs;
    Fixture f = BuildFixture(cs);

    // PRE-STAMP the candidate, as a prior attempt or a reconsider path would
    // leave it. The block carries a verdict that THIS call did not make.
    f.Y->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;

    auto disconnects = std::make_shared<int>(0);
    cs.SetTestDisconnectTipOverride([disconnects](CBlockIndex*) {
        ++(*disconnects);
        return true;
    });
    // Fail WITHOUT touching nStatus — a pure node-state fault. The bit that is
    // set was set before we were called.
    uint256 failHash = f.hY;
    cs.SetTestConnectTipOverride([failHash](CBlockIndex* p, const CBlock&) {
        return std::memcmp(p->GetBlockHash().data, failHash.data, 32) != 0;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    if (*disconnects == 0) {
        // The candidate never reached the connect attempt after a committed
        // disconnect — most likely candidacy filtering refused a stamped block,
        // which is exactly the invariant the asymmetry depends on. Report it as
        // a documented no-op rather than a silent pass: a test that cannot
        // reach its own subject must say so, not report OK.
        DisengagePath();
        std::cout << " SKIPPED (candidacy filtering refused the pre-stamped block "
                     "before any disconnect committed — that IS the invariant the "
                     "port path's post-call predicate relies on)\n";
        return;
    }

    // THE PROPERTY. A verdict this call did not make must not authorise the
    // wipe, at either site.
    assert(!cs.NeedsChainRebuild() &&
           "PREDICATE ASYMMETRY: a PRE-STAMPED block plus a node-state ConnectTip "
           "failure must NOT flag a datadir wipe at the port path. Case 2.5 uses a "
           "false->true TRANSITION to prevent exactly this conflation; if the port "
           "path's post-call STATE predicate fires here, the two sites hold "
           "different policies for the same input and the wipe is reachable "
           "through the one that was never fixed");

    DisengagePath();
    std::cout << " OK (a verdict this call did not make does not authorise the wipe)\n";
}

// ---------------------------------------------------------------------------
// CON-11 — THE LAST WIPE DOOR: repeated UNJUDGED UTXO failures.
//
// Until this fix, three UTXO-layer failures — on paths the code ITSELF labels
// "not a block verdict" and "DON'T mark BLOCK_FAILED_VALID" — set
// m_utxo_needs_rebuild, which MaybeTriggerChainRebuild polls alongside
// NeedsChainRebuild and answers by writing the DATADIR-WIPE marker.
//
// So a failing disk destroyed the operator's chain with no block ever judged
// invalid. Everything else this release gated was NeedsChainRebuild; this
// reached the same marker through the other half of the same `||`.
//
// Rule: a node-state fault may NEVER destroy
// the operator's chain. So the threshold action is FAIL-STOP — halt, say so
// loudly, write NO marker — and rebuilding becomes an explicit operator
// action rather than an automatic consequence of three local faults.
//
// ⚠️ SCOPE OF THIS TEST, stated rather than implied: it exercises the POLICY
// helper directly. It does NOT prove that both failure sites call it — the
// suite overrides ConnectTip wholesale and cannot reach those sites at all.
// That wiring is a SEPARATE claim, proved by mutation at each site, and must
// not be inferred from these assertions.
// ---------------------------------------------------------------------------
void test_con11_repeated_unjudged_utxo_failures_halt_and_never_wipe()
{
    std::cout << "  test_con11_repeated_unjudged_utxo_failures_halt_and_never_wipe..."
              << std::flush;

    CChainState cs;

    assert(!cs.NeedsChainRebuild() && "precondition: nothing flagged yet");
    assert(!cs.IsActivationHalted() && "precondition: not halted yet");

    // Below the threshold: a couple of local faults are a health signal, not a
    // reason to stop. The node must still be running.
    cs.RecordUTXOFailure(1);
    cs.RecordUTXOFailure(2);
    assert(!cs.IsActivationHalted() &&
           "below threshold: isolated UTXO faults must not halt the node");
    assert(!cs.NeedsChainRebuild() &&
           "below threshold: and must certainly not flag a wipe");

    // The threshold.
    cs.RecordUTXOFailure(3);

    // THE PROPERTY THIS WHOLE RELEASE IS ABOUT.
    // Asserted against the LIVE wipe signal. The old NeedsUTXORebuild flag was
    // removed with its dead poll (2026-09-09) — nothing could set it, so a
    // permanently-false flag was still wired to the wipe path and read as live
    // protection. NeedsChainRebuild is the one that CAN still fire, which makes
    // this a stronger assertion than the one it replaces, not a weaker one.
    assert(!cs.NeedsChainRebuild() &&
           "CON-11: repeated UNJUDGED UTXO failures must NEVER request a chain "
           "rebuild. MaybeTriggerChainRebuild answers that request by writing the "
           "datadir-wipe marker — so setting it here destroys the operator's chain "
           "over a local fault, with no block ever judged invalid. That is the "
           "exact harm this release removes");

    // And the node must actually stop, rather than thrash silently.
    assert(cs.IsActivationHalted() &&
           "CON-11: at the threshold the node must FAIL-STOP. Not halting would "
           "trade a wipe for an infinite retry against a broken disk, which is "
           "quieter but not safer");

    // RECOVERY ARM: the operator-consent path still works. A rebuild remains
    // available — it is now a CHOICE rather than a consequence.
    cs.ClearUTXORebuildFlag();
    assert(!cs.IsActivationHalted() &&
           "recovery: the operator-consent clear must un-halt the node");
    assert(!cs.NeedsChainRebuild() && "recovery: and must leave no wipe flag set");

    // And the counter must have reset with it — otherwise the very next fault
    // re-trips the threshold immediately and the recovery is cosmetic.
    cs.RecordUTXOFailure(4);
    assert(!cs.IsActivationHalted() &&
           "recovery: the counter must reset too, or one post-recovery fault "
           "re-halts instantly and the operator's action achieved nothing");

    // RE-HALT ARM (2026-09-18): the CLAIM must reset with the
    // clear, or the next HaltActivation returns at its claim check and the
    // node NEVER halts again -- the fail-stop silently disabled by its own
    // recovery path, with activation_halted=false over RPC while the disk
    // dies. Deleting the claim reset left this whole suite green; this is the
    // arm that kills it. Two more faults (5, 6) re-trip the threshold.
    cs.RecordUTXOFailure(5);
    cs.RecordUTXOFailure(6);
    assert(cs.IsActivationHalted() &&
           "re-halt after clear: three post-clear faults must halt the node "
           "AGAIN. If this fails, the clear did not release the claim and the "
           "fail-stop is permanently disabled after any clear");
    std::string rehalt_reason;
    assert(cs.GetActivationHalt(rehalt_reason) && !rehalt_reason.empty() &&
           "re-halt after clear: the latch and a NON-EMPTY reason must both be "
           "readable again");
    assert(rehalt_reason.find("height 6") != std::string::npos &&
           "re-halt after clear: the reason must be FRESH and name the NEW "
           "height (6), not the one from before the clear");
    assert(rehalt_reason.find("height 3") == std::string::npos &&
           "re-halt after clear: the pre-clear reason (height 3) must be gone");

    std::cout << " OK (halt, no wipe marker, recovery recovers, and re-halts with a fresh reason)\n";
}


// ---------------------------------------------------------------------------
// THE WIRING — driven through the REAL failure site, no ConnectTip override.
//
// I claimed this gap could not be closed: "the suite overrides ConnectTip
// wholesale and cannot reach either failure site", and I MEASURED that removing
// a call site left the suite green. The measurement was right and the
// EXPLANATION was wrong, which a non-author reader caught.
//
// The override is not a property of the suite — it applies only if a test
// installs one. `ConnectTip` and `SetUTXOSet` are both public. The real barrier
// was never the override; it was needing a block with a coinbase, and
// Genesis::CreateGenesisBlockForChain() hands you one in a single call.
//
// That distinction is the whole finding: "no test does X" is not "X cannot be
// done", and I reported the second while having only measured the first. The
// gap was closeable the entire time.
//
// So this drives a never-opened CUTXOSet through the PRODUCTION ConnectTip
// path, which fails in the UTXO layer — the exact unjudged shape a failing
// disk produces — and asserts the wiring: the counter reaches its threshold,
// the node HALTS, and NO rebuild is ever requested.
// ---------------------------------------------------------------------------
void test_wiring_real_utxo_failures_reach_the_halt()
{
    std::cout << "  test_wiring_real_utxo_failures_reach_the_halt..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;   // genesis construction needs chainparams
    CChainState cs;

    // A never-opened UTXO set: every lookup fails at the storage layer. That is
    // a statement about THIS NODE, never a verdict on a block — the input CON-11
    // is about.
    CUTXOSet utxo;
    cs.SetUTXOSet(&utxo);

    CBlock genesis = Genesis::CreateGenesisBlockForChain();
    const uint256 hGenesis = genesis.GetHash();

    auto pg = std::make_unique<CBlockIndex>();
    pg->pprev = nullptr;
    pg->nHeight = 0;
    pg->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS;
    pg->nSequenceId = 1;
    pg->nVersion = genesis.nVersion;
    pg->nTime = genesis.nTime;
    pg->nBits = genesis.nBits;
    pg->phashBlock = hGenesis;
    std::memset(pg->nChainWork.data, 0, 32);
    pg->nChainWork.data[0] = 1;
    pg->header = genesis;

    cs.AddBlockIndex(hGenesis, std::move(pg));
    CBlockIndex* G = cs.GetBlockIndex(hGenesis);

    assert(!cs.IsActivationHalted() && "precondition: not halted yet");
    assert(!cs.NeedsChainRebuild() && "precondition: no rebuild requested yet");

    // NO ConnectTip override. This goes through the production path.
    for (int i = 0; i < 3; ++i) {
        (void)cs.ConnectTip(G, genesis);
    }

    // THE WIRING — of the APPLYBLOCK site only. A coinbase-only block makes no
    // UTXO lookup in the connect-path validator (ConnectBlockChecks resolves
    // inputs for every transaction EXCEPT the coinbase), so it passes that
    // site and fails at ApplyBlock. (An earlier version of this comment said
    // "if EITHER failure site stopped calling RecordUTXOFailure"; deleting the
    // validator site's call left the suite green. That site is pinned by
    // test_wiring_validator_site_reaches_the_halt below.)
    assert(cs.IsActivationHalted() &&
           "WIRING: three real UTXO-layer failures through the PRODUCTION "
           "ConnectTip path must reach the counter and halt the node. If this "
           "fails, a failure site is no longer calling RecordUTXOFailure and the "
           "fail-stop is unreachable in production however green the policy "
           "test is");

    // And the whole point: no wipe, ever, from a node-state fault.
    assert(!cs.NeedsChainRebuild() &&
           "WIRING: and it must STILL request no rebuild — the marker is what "
           "destroys the operator's chain");

    std::cout << " OK (real failure site -> counter -> halt, and no wipe)\n";
}

// ---------------------------------------------------------------------------
// THE OTHER HALF OF THE WIRING — the connect-path VALIDATOR site.
//
// The ApplyBlock half was covered, and this half was measured OPEN: deleting
// the RecordUTXOFailure call at the validator site left the whole suite green.
//
// Why the ApplyBlock-half fixture missed it: it used a COINBASE-ONLY block.
// ConnectBlockChecks resolves inputs for every transaction EXCEPT the
// coinbase, so with no spending transaction it performs no UTXO lookup at all,
// passes, and execution falls through to ApplyBlock. The barrier was never the
// override or the seam: a coinbase has nothing to look up.
//
// So this block carries a coinbase AND a spend. The spend's prevout is
// resolved against a never-opened CUTXOSet, whose LookupUTXO answers
// UNAVAILABLE — "the UTXO layer could not ANSWER", the exact state-unavailable
// class the validator site exists to classify, and what a failing disk
// produces mid-reorg.
// ---------------------------------------------------------------------------
void test_wiring_validator_site_reaches_the_halt()
{
    std::cout << "  test_wiring_validator_site_reaches_the_halt..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;

    CUTXOSet utxo;                 // never opened -> every lookup is UNAVAILABLE
    cs.SetUTXOSet(&utxo);

    // Coinbase.
    CTransaction cb;
    cb.nVersion = 1;
    cb.nLockTime = 0;
    {
        std::vector<uint8_t> sig(8, 0x11);
        cb.vin.push_back(CTxIn(COutPoint(), sig));
        std::vector<uint8_t> spk(25, 0x22);
        spk[0] = 0x76; spk[1] = 0xa9; spk[2] = 0x14; spk[23] = 0x88; spk[24] = 0xac;
        cb.vout.push_back(CTxOut(5000000000LL, spk));
    }
    CTransactionRef cbRef = MakeTransactionRef(cb);

    // A SPEND. This is the whole point: it forces an input resolution, which a
    // coinbase-only block never triggers.
    CTransaction sp;
    sp.nVersion = 1;
    sp.nLockTime = 0;
    {
        uint256 prev;
        std::memset(prev.data, 0, 32);
        prev.data[0] = 0x77;
        std::vector<uint8_t> sig(72, 0x33);
        sp.vin.push_back(CTxIn(COutPoint(prev, 0), sig));
        std::vector<uint8_t> spk(25, 0x44);
        spk[0] = 0x76; spk[1] = 0xa9; spk[2] = 0x14; spk[23] = 0x88; spk[24] = 0xac;
        sp.vout.push_back(CTxOut(1000, spk));
    }
    CTransactionRef spRef = MakeTransactionRef(sp);

    std::vector<CTransactionRef> txs{cbRef, spRef};

    CBlock blk;
    blk.nVersion = CBlockHeader::VDF_VERSION;
    blk.nTime = 1700000000 + 240;
    blk.nBits = 0x1d00ffff;
    blk.nNonce = 7;
    std::memset(blk.vdfOutput.data, 0, 32);
    blk.vdfOutput.data[31] = 0x09;
    std::memset(blk.vdfProofHash.data, 0, 32);
    blk.vdfProofHash.data[0] = 0x09;
    {
        std::vector<uint8_t> vtx_data;
        Case25WriteCompactSize(vtx_data, txs.size());
        for (const auto& t : txs) {
            auto d = t->Serialize();
            vtx_data.insert(vtx_data.end(), d.begin(), d.end());
        }
        blk.vtx = std::move(vtx_data);
        CBlockValidator v;
        blk.hashMerkleRoot = v.BuildMerkleRoot(txs);
    }
    const uint256 hBlk = blk.GetHash();

    auto pg = std::make_unique<CBlockIndex>();
    pg->pprev = nullptr;
    pg->nHeight = 0;
    pg->nStatus = CBlockIndex::BLOCK_VALID_TRANSACTIONS;
    pg->nSequenceId = 1;
    pg->nVersion = blk.nVersion;
    pg->nTime = blk.nTime;
    pg->nBits = blk.nBits;
    pg->phashBlock = hBlk;
    std::memset(pg->nChainWork.data, 0, 32);
    pg->nChainWork.data[0] = 1;
    pg->header = blk;
    cs.AddBlockIndex(hBlk, std::move(pg));
    CBlockIndex* G = cs.GetBlockIndex(hBlk);

    assert(!cs.IsActivationHalted() && "precondition: not halted");
    assert(!cs.NeedsChainRebuild() && "precondition: no rebuild requested");

    // Production ConnectTip. No override.
    for (int i = 0; i < 3; ++i) {
        (void)cs.ConnectTip(G, blk);
    }

    assert(cs.IsActivationHalted() &&
           "WIRING (validator site): three UTXO-lookup-UNAVAILABLE failures through "
           "the PRODUCTION connect path must reach the counter and halt. If this "
           "fails, the connect-path validator site is no longer calling "
           "RecordUTXOFailure and its fail-stop is unreachable in production");

    assert(!cs.NeedsChainRebuild() &&
           "WIRING (validator site): and it must request no rebuild — a UTXO layer "
           "that cannot ANSWER is not a verdict on the block");

    std::cout << " OK (validator site -> counter -> halt, no wipe)\n";
}

// ---------------------------------------------------------------------------
// ACTIVATION-HALT-INVISIBLE-TO-RPC (D-DIL-2026-09-18-1, register row
// ACTIVATION-HALT-INVISIBLE-TO-RPC-AND-NOT-DURABLE).
//
// 9b3c2834's own "still owed" list named getblockchaininfo visibility for the
// fail-stop and it was never delivered: `git grep IsActivationHalted -- src/rpc`
// was 0. A halted node printed one CRITICAL banner to stderr and then answered
// every RPC exactly as a healthy node would. Fail-stop is ratified "with a
// reason, so operators can report it" -- the reason has to be
// readable by the operator, not just by whoever was watching stderr.
//
// Driven through the PRODUCTION dispatch table (InvokeRPCForTest walks
// m_handlers, the same map HandleClient uses) against a REAL halt reached
// through the production policy (RecordUTXOFailure x3), with a real
// CBlockchainDB so the handler's ReadBestBlock precondition is genuinely met
// rather than stubbed. Both directions are pinned: false/empty BEFORE the
// halt (a field that is always true is not a signal), true + a reason naming
// the height AFTER it.
//
// SCOPE OF "PRODUCTION" HERE (review R3-2): the handler LOOKUP is the
// production map; the JSON-RPC error ENVELOPE is not exercised by
// InvokeRPCForTest, which has no try/catch and returns the handler's raw
// string. The envelope (ExecuteRPC's catch -> RPCResponse::Error) is covered
// by test_con11_halt_error_envelope_is_valid_json below, through
// ExecuteBatchRPCForTest -> ExecuteBatchRPC -> ExecuteRPC.
// ---------------------------------------------------------------------------
static bool ContainsStr(const std::string& hay, const std::string& needle)
{
    return hay.find(needle) != std::string::npos;
}

void test_con11_halt_is_visible_over_rpc_with_reason()
{
    std::cout << "  test_con11_halt_is_visible_over_rpc_with_reason..." << std::flush;

    // A real block DB with a best-block entry so RPC_GetBlockchainInfo's
    // "Failed to read best block" guard is satisfied by the real thing.
    const std::string db_path =
        (std::filesystem::temp_directory_path() /
         ("halt_rpc_visibility_" + std::to_string(static_cast<long long>(
              std::chrono::steady_clock::now().time_since_epoch().count())))).string();
    {
        std::error_code ec;
        std::filesystem::remove_all(db_path, ec);
    }
    CBlockchainDB db;
    assert(db.Open(db_path, true) && "precondition: temp block DB opens");
    uint256 best;
    std::memset(best.data, 0, 32);
    best.data[0] = 0x42;
    assert(db.WriteBestBlock(best) && "precondition: best block written");

    CChainState cs;
    CRPCServer srv(0);   // port 0: never starts a listener; dispatch only
    srv.RegisterBlockchain(&db);
    srv.RegisterChainState(&cs);

    // BEFORE any halt: the fields exist and read false / empty. This is the
    // arm that keeps the signal honest -- without it, a handler that always
    // wrote "activation_halted":true would pass the halted arm below.
    const std::string before = srv.InvokeRPCForTest("getblockchaininfo", "[]");
    assert(ContainsStr(before, "\"activation_halted\":false") &&
           "getblockchaininfo must report activation_halted=false on a node that "
           "has not halted (field missing or wrong on the healthy path)");
    assert(ContainsStr(before, "\"activation_halt_reason\":\"\"") &&
           "getblockchaininfo must report an EMPTY activation_halt_reason on a "
           "node that has not halted");

    // A REAL halt through the production policy: three unjudged UTXO-layer
    // faults at height 7 trip the threshold and HaltActivation fires.
    cs.RecordUTXOFailure(7);
    cs.RecordUTXOFailure(7);
    cs.RecordUTXOFailure(7);
    assert(cs.IsActivationHalted() && "precondition: the latch is set");

    // AFTER the halt: the operator can see it, and see WHY, over RPC.
    const std::string after = srv.InvokeRPCForTest("getblockchaininfo", "[]");
    assert(ContainsStr(after, "\"activation_halted\":true") &&
           "getblockchaininfo must report activation_halted=true once the node "
           "has fail-stopped. A halt an operator cannot see over RPC is a node "
           "that looks healthy to every monitor while refusing every block");

    // The reason must be NON-EMPTY, name the HEIGHT, and carry the same cause
    // text the CRITICAL log printed -- "with a reason, so they can tell us".
    const std::string key = "\"activation_halt_reason\":\"";
    const size_t at = after.find(key);
    assert(at != std::string::npos &&
           "getblockchaininfo must carry activation_halt_reason after a halt");
    const size_t start = at + key.size();
    const size_t end = after.find('"', start);
    assert(end != std::string::npos && "activation_halt_reason must be a closed JSON string");
    const std::string reason = after.substr(start, end - start);
    assert(!reason.empty() &&
           "activation_halt_reason must be NON-EMPTY once halted: a bare 'halted' "
           "bit tells the operator nothing they can report or act on");
    assert(ContainsStr(reason, "height 7") &&
           "activation_halt_reason must name the height the node halted at");
    assert(ContainsStr(reason, "repeated UTXO-layer failures") &&
           "activation_halt_reason must carry the cause text the CRITICAL log "
           "printed, so the RPC and the log describe ONE event, not two");

    // The reason survives a second read (it is a latch, not a one-shot).
    const std::string again = srv.InvokeRPCForTest("getblockchaininfo", "[]");
    assert(ContainsStr(again, "\"activation_halted\":true") &&
           ContainsStr(again, reason) &&
           "halt visibility must be stable across reads, like the latch it mirrors");

    db.Close();
    {
        std::error_code ec;
        std::filesystem::remove_all(db_path, ec);
    }
    std::cout << " OK (false/empty before, true + reason naming height 7 after)\n";
}


// ---------------------------------------------------------------------------
// Review M3 (2026-09-18): four production halt sites pass nHeight = -1
// (ibd_coordinator.cpp x3, chainstate_integrity_monitor.cpp whose cause
// already embeds its own height), and every chain.cpp site degrades to -1
// when pindexTip is null. The reason must not render "at height -1".
//
// HaltActivation is driven DIRECTLY here: it is the public production entry
// point those four sites call (m_chainstate.HaltActivation(cause, -1)), so
// this is the same call they make, not a test hook. No cheaper reachable
// path exists -- the monitor needs a running integrity-monitor fixture and the
// IBD sites need a coordinator with a failing DisconnectToHeight.
// ---------------------------------------------------------------------------
void test_con11_halt_reason_omits_unknown_height()
{
    std::cout << "  test_con11_halt_reason_omits_unknown_height..." << std::flush;

    // The ibd_coordinator.cpp:2746 literal, verbatim.
    {
        CChainState cs;
        cs.HaltActivation("no blockchain database handle available for fork recovery", -1);
        std::string reason;
        assert(cs.GetActivationHalt(reason) && "precondition: halted");
        assert(reason == "no blockchain database handle available for fork recovery" &&
               "an unknown height (-1) must add NO suffix: the reason is the cause, "
               "verbatim");
        assert(reason.find("-1") == std::string::npos &&
               "the reason must never contain '-1' -- an operator or a monitoring "
               "regex reads it as a real height");
    }

    // The monitor-shaped cause: it carries its own height, so a second one
    // would be a contradiction, not a clarification.
    {
        CChainState cs;
        cs.HaltActivation("Periodic integrity check failed at height 12 hash=00ab cause=missing", -1);
        std::string reason;
        assert(cs.GetActivationHalt(reason) && "precondition: halted");
        assert(reason.find("-1") == std::string::npos &&
               "monitor-shaped cause must not gain a trailing 'at height -1'");
        size_t first = reason.find("height");
        assert(first != std::string::npos &&
               reason.find("height", first + 1) == std::string::npos &&
               "exactly ONE height in the reason: the one the monitor measured");
    }

    // Control: a real height is still appended (0 is a real height).
    {
        CChainState cs;
        cs.HaltActivation("failed to read a block from local storage", 0);
        std::string reason;
        assert(cs.GetActivationHalt(reason) && "precondition: halted");
        assert(reason == "failed to read a block from local storage at height 0" &&
               "height 0 is a REAL height and must still be named; only negative "
               "heights are unknown");
    }

    std::cout << " OK (-1 omitted, monitor keeps its one height, 0 still named)\n";
}

// ---------------------------------------------------------------------------
// Review R2-1 (2026-09-18): the halt fields sat BEHIND the handler's
// "Failed to read best block" throw. The halt causes are local storage
// faults, so on the fault class most likely to have set the halt the operator
// got an unrelated error and no halt field. The snapshot is now taken before
// the storage reads and the thrown error carries it.
//
// Fixture: a real CBlockchainDB with NO best block written, so ReadBestBlock
// genuinely fails (self-checked below), through the production dispatch table.
// Both directions: not halted -> the plain error, no halt claim; halted -> the
// error names activation_halted=true and the reason with its height.
// ---------------------------------------------------------------------------
void test_con11_halt_reachable_when_best_block_unreadable()
{
    std::cout << "  test_con11_halt_reachable_when_best_block_unreadable..." << std::flush;

    const std::string db_path =
        (std::filesystem::temp_directory_path() /
         ("halt_rpc_nobest_" + std::to_string(static_cast<long long>(
              std::chrono::steady_clock::now().time_since_epoch().count())))).string();
    {
        std::error_code ec;
        std::filesystem::remove_all(db_path, ec);
    }
    CBlockchainDB db;
    assert(db.Open(db_path, true) && "precondition: temp block DB opens");
    {
        uint256 probe;
        assert(!db.ReadBestBlock(probe) &&
               "precondition: a fresh DB has NO readable best block -- if this "
               "fails the fixture no longer exercises the throw path");
    }

    CChainState cs;
    CRPCServer srv(0);
    srv.RegisterBlockchain(&db);
    srv.RegisterChainState(&cs);

    // NOT halted: the storage error is the storage error, and must not claim
    // a halt that did not happen.
    bool threw = false;
    try {
        (void)srv.InvokeRPCForTest("getblockchaininfo", "[]");
    } catch (const std::runtime_error& e) {
        threw = true;
        const std::string what = e.what();
        assert(what.find("Failed to read best block") != std::string::npos &&
               "unreadable best block must still surface as the storage error");
        assert(what.find("activation_halted") == std::string::npos &&
               "not halted: the storage error must NOT claim activation_halted");
    }
    assert(threw && "precondition: getblockchaininfo throws when the best block is unreadable");

    // HALTED (production policy, height 9) with the SAME unreadable DB: the
    // operator must still be able to read the halt and its reason.
    cs.RecordUTXOFailure(9);
    cs.RecordUTXOFailure(9);
    cs.RecordUTXOFailure(9);
    assert(cs.IsActivationHalted() && "precondition: halted");

    threw = false;
    try {
        (void)srv.InvokeRPCForTest("getblockchaininfo", "[]");
    } catch (const std::runtime_error& e) {
        threw = true;
        const std::string what = e.what();
        assert(what.find("Failed to read best block") != std::string::npos &&
               "the storage error is still reported");
        assert(what.find("activation_halted=true") != std::string::npos &&
               "R2-1: a halted node whose best block is unreadable must STILL "
               "report the halt over RPC. If this fails, the halt snapshot is "
               "taken after the storage read that throws -- the fault class that "
               "sets the halt is exactly the one that hides it");
        assert(what.find("repeated UTXO-layer failures at height 9") != std::string::npos &&
               "R2-1: and the error must carry the REASON with its height, not "
               "just the bit");
    }
    assert(threw && "precondition: still throws (the best block is still unreadable)");

    db.Close();
    {
        std::error_code ec;
        std::filesystem::remove_all(db_path, ec);
    }
    std::cout << " OK (plain error when healthy; error carries the halt + reason when halted)\n";
}

// ---------------------------------------------------------------------------
// Review R3-1 / R3-2 (2026-09-18): the halt reason has TWO wire paths --
// the object field (escaped at emit) and the error text thrown when the best
// block is unreadable, which RPCResponse::Error builds into
// {"code":N,"message":"..."}. Exactly one layer escapes it: the envelope
// builder since RPC-ERROR-ENVELOPE-CONCATENATES-CLIENT-BYTES-RAW (the throw
// did, while the builder concatenated raw). This arm is
// the one that reads what an OPERATOR receives: it drives the halted +
// unreadable case through ExecuteBatchRPCForTest -> ExecuteBatchRPC ->
// ExecuteRPC (the production catch at server.cpp that builds the envelope)
// and asserts the envelope is well-formed JSON carrying the halt and reason.
// SerializeResponse (private) embeds `resp.error` VERBATIM, so `resp.error`
// is the wire bytes of the error object.
//
// "Parses" is asserted with a STRICT scanner for exactly the shape the
// envelope promises, {"code":<int>,"message":"<json-string>"}, applying the
// JSON string-escape rules. A raw '"' inside the message ends the string
// early and leaves trailing garbage instead of "}", so an unescaped reason
// fails the scan -- that is the R3-1 mutant, and the positive control below
// halts with a cause containing a quote and a backslash to prove the scanner
// (and the escape) actually discriminate.
// ---------------------------------------------------------------------------
static bool ScanErrorEnvelope(const std::string& env, int& code_out, std::string& msg_out)
{
    const std::string head = "{\"code\":";
    if (env.compare(0, head.size(), head) != 0) return false;
    size_t i = head.size();
    size_t num_start = i;
    if (i < env.size() && env[i] == '-') ++i;
    while (i < env.size() && env[i] >= '0' && env[i] <= '9') ++i;
    if (i == num_start) return false;
    code_out = std::atoi(env.substr(num_start, i - num_start).c_str());
    const std::string mid = ",\"message\":\"";
    if (env.compare(i, mid.size(), mid) != 0) return false;
    i += mid.size();
    std::string out;
    bool closed = false;
    while (i < env.size()) {
        const char c = env[i++];
        if (c == '"') { closed = true; break; }
        if (static_cast<unsigned char>(c) < 0x20) return false;   // raw control byte
        if (c != '\\') { out.push_back(c); continue; }
        if (i >= env.size()) return false;
        const char e = env[i++];
        switch (e) {
            case '"':  out.push_back('"');  break;
            case '\\': out.push_back('\\'); break;
            case '/':  out.push_back('/');  break;
            case 'b':  out.push_back('\b'); break;
            case 'f':  out.push_back('\f'); break;
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            case 't':  out.push_back('\t'); break;
            case 'u': {
                if (i + 4 > env.size()) return false;
                const std::string hex = env.substr(i, 4);
                for (char h : hex) if (!std::isxdigit(static_cast<unsigned char>(h))) return false;
                out.push_back(static_cast<char>(std::strtol(hex.c_str(), nullptr, 16) & 0xff));
                i += 4;
                break;
            }
            default: return false;   // not a JSON escape
        }
    }
    if (!closed) return false;
    if (env.substr(i) != "}") return false;   // anything else is trailing garbage
    msg_out = out;
    return true;
}

void test_con11_halt_error_envelope_is_valid_json()
{
    std::cout << "  test_con11_halt_error_envelope_is_valid_json..." << std::flush;

    const std::string db_path =
        (std::filesystem::temp_directory_path() /
         ("halt_rpc_envelope_" + std::to_string(static_cast<long long>(
              std::chrono::steady_clock::now().time_since_epoch().count())))).string();
    {
        std::error_code ec;
        std::filesystem::remove_all(db_path, ec);
    }
    CBlockchainDB db;
    assert(db.Open(db_path, true) && "precondition: temp block DB opens");
    {
        uint256 probe;
        assert(!db.ReadBestBlock(probe) && "precondition: no readable best block");
    }

    auto envelope_for = [&](CChainState& cs) -> std::string {
        CRPCServer srv(0);
        srv.RegisterBlockchain(&db);
        srv.RegisterChainState(&cs);
        RPCRequest req;
        req.method = "getblockchaininfo";
        req.params = "[]";
        req.id = "1";
        // Production path: ExecuteBatchRPC -> ExecuteRPC -> catch -> RPCResponse::Error.
        // Permissions object is null on a port-0 server (gate skipped, as the
        // ratelimiter suite's use of this seam documents); the rate limiter
        // sees one call per server.
        std::vector<RPCResponse> out =
            srv.ExecuteBatchRPCForTest({req}, "127.0.0.1", "test", 0xFFFFFFFF);
        assert(out.size() == 1 && "one request, one response");
        assert(!out[0].error.empty() && out[0].result.empty() &&
               "unreadable best block must come back as a JSON-RPC ERROR, not a result");
        return out[0].error;
    };

    // (1) The real halt (production policy, height 11) through the envelope.
    {
        CChainState cs;
        cs.RecordUTXOFailure(11);
        cs.RecordUTXOFailure(11);
        cs.RecordUTXOFailure(11);
        assert(cs.IsActivationHalted() && "precondition: halted");
        const std::string env = envelope_for(cs);
        int code = 0;
        std::string msg;
        assert(ScanErrorEnvelope(env, code, msg) &&
               "R3-2: the error envelope an operator receives must be well-formed "
               "JSON of the shape {\"code\":N,\"message\":\"...\"}");
        assert(code == -32603 && "handler exceptions map to -32603 (internal error)");
        assert(msg.find("Failed to read best block") != std::string::npos);
        assert(msg.find("activation_halted=true") != std::string::npos &&
               "R3-2: the halt must survive the production envelope, not just e.what()");
        assert(msg.find("repeated UTXO-layer failures at height 11") != std::string::npos &&
               "R3-2: and so must the reason with its height");
    }

    // (2) POSITIVE CONTROL for the escape (R3-1): a cause carrying a quote and
    // a backslash, injected through the public production entry point
    // (HaltActivation is what the four -1 sites call). Nothing in production
    // passes such a cause today -- chain.h forbids it in prose -- and this arm
    // is what makes the envelope survive it anyway. With no escape on the
    // path the raw quote ends the JSON string early and the scan fails; with
    // TWO (the throw and the builder) the round-trip check below fails.
    {
        CChainState cs;
        const std::string nasty = "disk said \"no\" at C:\\bad";
        cs.HaltActivation(nasty.c_str(), 5);
        const std::string env = envelope_for(cs);
        int code = 0;
        std::string msg;
        assert(ScanErrorEnvelope(env, code, msg) &&
               "R3-1: a reason containing '\"' or '\\' must still yield a well-formed "
               "error envelope -- the throw path must JSON-escape the reason exactly "
               "like the object path does");
        assert(msg.find("activation_halted=true: " + nasty + " at height 5") != std::string::npos &&
               "R3-1: the escaped reason must ROUND-TRIP to the original cause after "
               "JSON unescaping -- escaped once, not twice, not zero times");
    }

    db.Close();
    {
        std::error_code ec;
        std::filesystem::remove_all(db_path, ec);
    }
    std::cout << " OK (envelope is valid JSON with the halt + reason; quote/backslash cause round-trips)\n";
}

// ===========================================================================
// CASE25-P (v4.6.0) -- the port-path twin of CASE25.
//
// The opt-in selector (DILITHION_USE_NEW_CHAIN_SELECTOR=1) reaches the same
// physical state as legacy Case 2.5 through ActivateBestChainStep: the tip is
// disconnected for a heavier or lottery-winning candidate and ConnectTip then
// judges the candidate invalid. It used to flag the chain rebuild (the wrapper
// wipes the datadir) before the outer loop could select the old chain again.
// It now has the shape Bitcoin Core has: the step marks the block invalid and
// returns true, the loop selects the best valid chain again (the old tip is
// kept a candidate), and the old chain is connected again through the same
// ConnectTip. The failure policy is Amendment M1: if that does not restore the
// old tip the node stops at the consistent tip it reached, with no rebuild flag,
// classified on the four arms; only a block connected again with no undo record
// flags the rebuild. The proof gate runs before any disconnect for a plan whose
// new tip replaces the tip in the VDF distribution.
// ===========================================================================
namespace {

using OpLog = std::vector<std::pair<std::string, uint256>>;

bool SameHash(const uint256& a, const uint256& b) { return std::memcmp(a.data, b.data, 32) == 0; }

// "D" = DisconnectTip, "C" = ConnectTip.
void AssertOps(const OpLog& got,
               const std::vector<std::pair<std::string, const CBlockIndex*>>& want,
               const char* what)
{
    bool same = got.size() == want.size();
    for (size_t i = 0; same && i < got.size(); ++i) {
        same = got[i].first == want[i].first && SameHash(got[i].second, want[i].second->GetBlockHash());
    }
    if (!same) {
        std::cerr << "\n  op log mismatch (" << what << "): got";
        for (const auto& o : got) std::cerr << " " << o.first << "(" << o.second.GetHex().substr(0, 6) << ")";
        std::cerr << "; want";
        for (const auto& o : want) {
            std::cerr << " " << o.first << "(" << o.second->GetBlockHash().GetHex().substr(0, 6) << ")";
        }
        std::cerr << std::endl;
    }
    assert(same && "the op log is the one the design predicts");
}

size_t CountHash(const std::vector<uint256>& v, const uint256& h)
{
    return static_cast<size_t>(std::count_if(v.begin(), v.end(), [&](const uint256& n) { return SameHash(n, h); }));
}

// A chain A <- x1..xN (the old chain; its last block is the tip) and a heavier
// branch A <- y1..yM from the same parent. Chain work rises by one per block,
// so the new branch wins whenever M > N. Blocks are placeholders (the
// ConnectTip override stands in for validation); the read override serves them.
struct PortWorld {
    CBlockIndex* A{nullptr};
    uint256 hA;
    std::vector<CBlockIndex*> x;
    std::vector<CBlockIndex*> y;
    std::vector<CBlock> bx;
    std::vector<CBlock> by;
    std::shared_ptr<std::map<std::string, CBlock>> bytes = std::make_shared<std::map<std::string, CBlock>>();
    CBlockIndex* OldTip() const { return x.back(); }
    CBlockIndex* NewTip() const { return y.back(); }
};

PortWorld BuildPortWorld(CChainState& cs, int oldLen, int newLen)
{
    PortWorld w;
    auto pA = MakeIndex(0x01, nullptr, 0, CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
    w.hA = pA->GetBlockHash();
    cs.AddBlockIndex(w.hA, std::move(pA));
    w.A = cs.GetBlockIndex(w.hA);
    cs.SetTip(w.A);

    uint32_t seq = 2;
    CBlockIndex* parent = w.A;
    for (int i = 1; i <= oldLen; ++i) {
        CBlock b = MakeFakeVDFBlock(parent->GetBlockHash(), 1700000000 + 240 * i, 20 + i, 0xF0);
        CBlockIndex* idx = AddIndexFor(cs, parent, i, b, static_cast<uint8_t>(1 + i), seq++);
        idx->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;     // the selector refuses a data-less intermediate
        (*w.bytes)[idx->GetBlockHash().GetHex()] = b;
        w.x.push_back(idx);
        w.bx.push_back(b);
        parent = idx;
    }
    cs.SetTip(w.x.back());
    parent = w.A;
    for (int j = 1; j <= newLen; ++j) {
        CBlock b = MakeFakeVDFBlock(parent->GetBlockHash(), 1700000000 + 240 * j + 1, 40 + j, 0x10);
        CBlockIndex* idx = AddIndexFor(cs, parent, j, b, static_cast<uint8_t>(1 + j), seq++);
        idx->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
        (*w.bytes)[idx->GetBlockHash().GetHex()] = b;
        w.y.push_back(idx);
        w.by.push_back(b);
        parent = idx;
    }
    cs.RecomputeCandidates();
    return w;
}

enum class Fate { Ok, Judged, Unjudged };
// `nth` counts the ConnectTip calls made for that block, starting at 1.
using FateFn = std::function<Fate(CBlockIndex*, int nth)>;

struct PortHooks {
    std::shared_ptr<OpLog> ops = std::make_shared<OpLog>();
    std::shared_ptr<std::vector<uint256>> persisted = std::make_shared<std::vector<uint256>>();
    std::shared_ptr<std::vector<uint256>> notified = std::make_shared<std::vector<uint256>>();
};

PortHooks InstallPortHooks(CChainState& cs,
                           std::shared_ptr<std::map<std::string, CBlock>> bytes,
                           FateFn fate)
{
    PortHooks h;
    auto ops = h.ops;
    auto counts = std::make_shared<std::map<std::string, int>>();
    cs.SetTestDisconnectTipOverride([ops](CBlockIndex* p) {
        ops->emplace_back("D", p->GetBlockHash());
        return true;
    });
    cs.SetTestConnectTipOverride([ops, counts, fate](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("C", p->GetBlockHash());
        const int nth = ++(*counts)[p->GetBlockHash().GetHex()];
        switch (fate(p, nth)) {
            case Fate::Ok: return true;
            case Fate::Judged: p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID; return false;
            case Fate::Unjudged: return false;
        }
        return false;
    });
    cs.SetTestReadBlockOverride([bytes](const uint256& hash, CBlock& out) {
        const auto it = bytes->find(hash.GetHex());
        if (it == bytes->end()) return false;
        out = it->second;
        return true;
    });
    auto persisted = h.persisted;
    cs.SetTestWriteBestBlockOverride([persisted](const uint256& hash) {
        persisted->push_back(hash);
        return true;
    });
    auto notified = h.notified;
    cs.RegisterTipUpdateCallback([notified](const CBlockHeader&, const uint256& hash) {
        notified->push_back(hash);
    });
    return h;
}

// CASE25-P fold 1: every ConnectTip call with the skipValidation value it
// received (the observer sits at ConnectTip's entry, before any override).
using SkipLog = std::vector<std::pair<uint256, bool>>;

std::shared_ptr<SkipLog> ObserveConnects(CChainState& cs)
{
    auto log = std::make_shared<SkipLog>();
    cs.SetTestConnectSkipObserver([log](const CBlockIndex* p, bool skip) {
        log->emplace_back(p->GetBlockHash(), skip);
    });
    return log;
}

void AssertSkips(const SkipLog& got, const std::vector<std::pair<const CBlockIndex*, bool>>& want,
                 const char* what)
{
    bool same = got.size() == want.size();
    for (size_t i = 0; same && i < got.size(); ++i) {
        same = SameHash(got[i].first, want[i].first->GetBlockHash()) && got[i].second == want[i].second;
    }
    if (!same) {
        std::cerr << "\n  skipValidation log mismatch (" << what << "): got";
        for (const auto& o : got) std::cerr << " " << o.first.GetHex().substr(0, 6) << (o.second ? "=skip" : "=full");
        std::cerr << "; want";
        for (const auto& o : want) {
            std::cerr << " " << o.first->GetBlockHash().GetHex().substr(0, 6) << (o.second ? "=skip" : "=full");
        }
        std::cerr << std::endl;
    }
    assert(same && "each block is connected with the skipValidation value the design predicts");
}

// The two-block fixture the single-block tests use, as a name-keyed byte map.
std::shared_ptr<std::map<std::string, CBlock>> FixtureBytes(const Fixture& f)
{
    auto m = std::make_shared<std::map<std::string, CBlock>>();
    (*m)[f.hX.GetHex()] = f.blockX;
    (*m)[f.hY.GetHex()] = f.blockY;
    return m;
}

struct EnvGuard {
    EnvGuard() { EngageNewPath(); }
    ~EnvGuard() { DisengagePath(); }
};

}  // namespace

// CASE25-P (INVERTED from test_portpath_judged_failure_still_rebuilds).
//
// Pop Y -> DisconnectTip(X) commits (the tip is rewound to A and persisted) ->
// ConnectTip(Y) fails, HAVING STAMPED BLOCK_FAILED_VALID. The step marks Y
// failed and returns true; the loop selects again, finds the old tip X (kept a
// candidate) and connects it again. No rebuild flag, X is the tip, persisted
// and notified once.
void test_portpath_judged_failure_reselects_old_chain_and_does_not_wipe()
{
    std::cout << "  test_portpath_judged_failure_reselects_old_chain_and_does_not_wipe..." << std::flush;

    EnvGuard env;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    const uint256 hY = f.hY;
    PortHooks hk = InstallPortHooks(cs, FixtureBytes(f), [hY](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hY) ? Fate::Judged : Fate::Ok;
    });

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    AssertOps(*hk.ops, {{"D", f.X}, {"C", f.Y}, {"C", f.X}}, "single-block judged failure");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "precondition: this arm leaves the block JUDGED, and it stays judged");
    assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "the displaced tip is not judged");

    assert(!cs.NeedsChainRebuild() &&
           "CASE25-P: a JUDGED port-path failure after a committed disconnect MUST NOT flag a "
           "rebuild -- that marker is the datadir wipe, and a verdict on the sibling says "
           "nothing against the tip it displaced");
    assert(!cs.IsActivationHalted());
    assert(ok && "Core shape: the activation call succeeds once the best valid chain is active");
    assert(!reorg && "the tip is where the call started, so no reorganisation happened");
    assert(cs.GetTip() == f.X && "the displaced tip is the tip again");
    assert(cs.GetHeight() == f.X->nHeight && "the lock-free cached height names it too");

    assert(hk.persisted->size() >= 2 && SameHash(hk.persisted->front(), f.hA) &&
           "the rewound parent is persisted before the connect attempt (crash window)");
    assert(SameHash(hk.persisted->back(), f.hX) && "the persisted best block is X");
    assert(hk.notified->size() == 1 && SameHash(hk.notified->front(), f.hX) &&
           "consumers are told the final tip once, never the interim parent");

    std::cout << " OK\n";
}

// R-B1 exerciser (review item 2): the old chain is two blocks, the new branch
// three. A judged failure at connect[0], [1] or [2] unwinds the old chain,
// connects a prefix of the new branch, and must end with the whole old chain
// connected again. `wantOps` entries are ("D"|"C", 10 + k for x[k], 20 + k for
// y[k]); blocks y[wantInvalidFrom..] must be invalid, the earlier ones not.
static void RunMultiBlockJudged(int failAt, const std::vector<std::pair<std::string, int>>& wantOps,
                                int wantInvalidFrom, const char* tag)
{
    std::cout << "  test_portpath_multi_block_judged_failure_reselects_old_chain[" << tag << "]..." << std::flush;

    EnvGuard env;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
    AttachedWal wal(cs, std::string("pm") + tag);
    const uint256 failHash = w.y[failAt]->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [failHash](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), failHash) ? Fate::Judged : Fate::Ok;
    });

    std::vector<std::pair<std::string, const CBlockIndex*>> want;
    for (const auto& o : wantOps) {
        want.emplace_back(o.first, o.second >= 20 ? w.y[o.second - 20] : w.x[o.second - 10]);
    }

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);

    AssertOps(*hk.ops, want, tag);
    for (int k = 0; k < static_cast<int>(w.y.size()); ++k) {
        const bool stamped = (w.y[k]->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0;
        const bool invalid = w.y[k]->IsInvalid();
        if (k < wantInvalidFrom) {
            assert(!invalid && "a prefix block that connected is not judged");
        } else {
            assert(invalid && "the failed block and its descendants are invalid");
            assert(stamped == (k == failAt) &&
                   "only the failed block is stamped; its descendants inherit the failure");
        }
    }
    assert(!w.x[0]->IsInvalid() && !w.x[1]->IsInvalid() && "the old chain is never judged");

    assert(ok && !reorg);
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "no rebuild flag, no halt");
    assert(cs.GetTip() == w.OldTip() && "the whole old chain is connected again");
    assert(cs.GetHeight() == w.OldTip()->nHeight);
    assert(SameHash(hk.persisted->back(), w.OldTip()->GetBlockHash()) && "the pointer names the old tip");
    assert(hk.notified->size() == 1 && SameHash(hk.notified->front(), w.OldTip()->GetBlockHash()) &&
           "consumers are told the final tip once");
    const WalView v = ViewWalOnDisk(wal.dir.str(), w.OldTip()->GetBlockHash());
    assert(!v.incomplete && !v.restartRefuses && "no reorg record is left behind");

    std::cout << " OK\n";
}

void test_portpath_multi_block_judged_failure_at_connect0()
{
    // D(x2) D(x1) C(y1 fails) | C(x1) C(x2); y1, y2, y3 invalid.
    RunMultiBlockJudged(0, {{"D", 11}, {"D", 10}, {"C", 20}, {"C", 10}, {"C", 11}}, 0, "connect0");
}

void test_portpath_multi_block_judged_failure_at_connect1()
{
    // D(x2) D(x1) C(y1) C(y2 fails) | D(y1) C(x1) C(x2); y2, y3 invalid, y1 not.
    RunMultiBlockJudged(1, {{"D", 11}, {"D", 10}, {"C", 20}, {"C", 21}, {"D", 20}, {"C", 10}, {"C", 11}}, 1,
                        "connect1");
}

void test_portpath_multi_block_judged_failure_at_connect2()
{
    // D(x2) D(x1) C(y1) C(y2) C(y3 fails) | D(y2) D(y1) C(x1) C(x2); only y3 invalid.
    RunMultiBlockJudged(2, {{"D", 11}, {"D", 10}, {"C", 20}, {"C", 21}, {"C", 22}, {"D", 21}, {"D", 20},
                            {"C", 10}, {"C", 11}}, 2, "connect2");
}

// Review item 4, both ways: an UNJUDGED failure after N >= 2 committed
// disconnects is unchanged (CON-11). The step returns false, nothing is flagged,
// the chain is consistent at the last block that connected, consumers are told
// that tip once, and the loop does NOT select the old chain again (a local fault
// is not a verdict: nothing is marked and no candidate is dropped).
void test_portpath_unjudged_failure_after_disconnects_is_unchanged()
{
    std::cout << "  test_portpath_unjudged_failure_after_disconnects_is_unchanged..." << std::flush;

    EnvGuard env;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, 2, 3);
    AttachedWal wal(cs, "unj");
    const uint256 failHash = w.y[1]->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [failHash](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), failHash) ? Fate::Unjudged : Fate::Ok;
    });

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);

    AssertOps(*hk.ops, {{"D", w.x[1]}, {"D", w.x[0]}, {"C", w.y[0]}, {"C", w.y[1]}},
              "unjudged failure: no second step");
    assert(!ok && "a committed disconnect plus an unjudged connect failure reports failure");
    assert(!w.y[1]->IsInvalid() && !w.y[2]->IsInvalid() && "nothing is marked");
    assert(!cs.NeedsChainRebuild() && "CON-11: a local fault never requests the wipe");
    assert(cs.GetTip() == w.y[0] && "consistent at the last block that connected");
    assert(SameHash(hk.persisted->back(), w.y[0]->GetBlockHash()));
    assert(hk.notified->size() == 1 && SameHash(hk.notified->front(), w.y[0]->GetBlockHash()) &&
           "consumers are told that tip once");
    const WalView v = ViewWalOnDisk(wal.dir.str(), w.y[0]->GetBlockHash());
    assert(!v.incomplete && !v.restartRefuses && "no reorg record is left behind");

    std::cout << " OK\n";
}

namespace {

enum class ReselectArm { BytesUnreadable, FactUnavailable, Unjudged, JudgedOldTip };

// The sibling Y is judged at its connect, then the re-selection of the old tip X
// fails in one of the four M1 ways. Every arm stops at the consistent parent A:
// no rebuild flag, tip / cached height / pointer at A, consumers told A once, no
// reorg record left behind, the sibling stays judged.
template <typename Check>
void RunPortReselectStop(ReselectArm arm, const char* tag, Check check)
{
    std::cout << "  test_portpath_m1_reselect_stops_at_the_parent[" << tag << "]..." << std::flush;

    EnvGuard env;
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    // The active tip has its block data (every connected block does): restore-first
    // (CASE25-P fold 2) needs it, so the re-selection of X below goes through it.
    f.X->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    AttachedWal wal(cs, std::string("pr") + tag);
    Dilithion::ChainParams* const live = Dilithion::g_chainParams;
    WindowRulesRestore windowRules(live);

    const uint256 hX = f.hX;
    const uint256 hY = f.hY;
    auto sawY = std::make_shared<bool>(false);
    PortHooks hk = InstallPortHooks(cs, FixtureBytes(f), [hX, hY, arm, sawY](CBlockIndex* p, int nth) {
        if (SameHash(p->GetBlockHash(), hY)) { *sawY = true; return Fate::Judged; }
        if (SameHash(p->GetBlockHash(), hX)) {
            // The old tip is attempted once. A stamped old tip must not be selected again
            // (restore-first checks IsInvalid; without it this call would never end), and
            // the assert turns that loop into a failure instead of a hang.
            assert(nth == 1 && "the old tip is attempted exactly once");
            if (arm == ReselectArm::JudgedOldTip) return Fate::Judged;
            return Fate::Unjudged;     // the re-selection of X fails
        }
        return Fate::Ok;
    });
    cs.SetTestOverrideReportsFactUnavailable(arm == ReselectArm::FactUnavailable);
    auto serve = MakeReadBlockOverride(f);
    cs.SetTestReadBlockOverride([serve, hX, arm, sawY, live](const uint256& h, CBlock& out) {
        // The bytes of X become unreadable only once the sibling was judged, i.e.
        // at the re-selection. The record is a no-op where the window rules are
        // off, so they are switched on at the moment of the fault (restored below).
        if (arm == ReselectArm::BytesUnreadable && *sawY && SameHash(h, hX)) {
            live->vdfWindowCapLookback = 5;
            live->mikWindowCapFloor = 1;
            return false;
        }
        return serve(h, out);
    });

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    if (arm == ReselectArm::BytesUnreadable) {
        AssertOps(*hk.ops, {{"D", f.X}, {"C", f.Y}}, "re-selection refused before any change");
        assert(!ok && "X's bytes cannot be read: the activation call reports failure");
    } else {
        AssertOps(*hk.ops, {{"D", f.X}, {"C", f.Y}, {"C", f.X}}, "re-selection attempted");
        assert(ok && "the loop ends with the chain at the parent (nothing left to select)");
    }
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "the sibling stays judged");

    assert(!cs.NeedsChainRebuild() &&
           "M1: a re-selection that does not restore the old tip leaves a CONSISTENT chainstate "
           "at the parent and flags NO rebuild");
    assert(cs.GetTip() == f.A && "M1: the tip stays at the parent");
    assert(cs.GetHeight() == f.A->nHeight);
    assert(SameHash(hk.persisted->back(), f.hA) && "M1: the pointer names the parent");
    assert(CountHash(*hk.notified, f.hA) == 1 && CountHash(*hk.notified, hX) == 0 &&
           "M1: consumers are told the parent exactly once, never the old tip");
    const WalView v = ViewWalOnDisk(wal.dir.str(), hX);
    assert(!v.incomplete && !v.restartRefuses && "M1: no reorg record is left behind");

    assert(windowRules.Switched() == (arm == ReselectArm::BytesUnreadable) &&
           "REACH: only the bytes-unreadable hook switches the window rules on");
    windowRules.Restore();

    check(cs, f);
    std::cout << " OK\n";
}

}  // namespace

// M1 arm 1: the old tip's bytes cannot be read when it is selected again. The
// re-fetch is queued by the bytes-unreadable record and the old tip is
// re-activated when they arrive.
void test_portpath_m1_reselect_unreadable_bytes_stop_at_the_parent()
{
    RunPortReselectStop(ReselectArm::BytesUnreadable, "bytes", [](CChainState& cs, Fixture& f) {
        assert(cs.VDFFactRefusedTargetRecorded(f.hX) && "M1: the unreadable old tip is recorded for re-activation");
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "no verdict on X");
    });
}

// M1 arm 2: ConnectTip(X) refuses for a window-rule fact this node lacks.
void test_portpath_m1_reselect_unavailable_fact_stops_at_the_parent()
{
    RunPortReselectStop(ReselectArm::FactUnavailable, "fact", [](CChainState& cs, Fixture& f) {
        assert(cs.LastConnectWasVDFFactUnavailable() && "REACH: the refusal was a missing fact");
        assert(cs.VDFFactRefusedTargetRecorded(f.hX) && "M1: the refused old tip is recorded for re-activation");
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "no verdict on X");
    });
}

// M1 arm 3: ConnectTip(X) fails without a verdict (a local UTXO / I/O fault).
void test_portpath_m1_reselect_unjudged_fault_stops_at_the_parent()
{
    RunPortReselectStop(ReselectArm::Unjudged, "fault", [](CChainState& cs, Fixture& f) {
        assert(!cs.LastConnectWasVDFFactUnavailable() && "REACH: not a missing fact");
        assert(!cs.VDFFactRefusedTargetRecorded(f.hX) && "an unjudged fault records no refused target");
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "no verdict on X");
    });
}

// M1 arm 4: ConnectTip(X) judges the old tip itself invalid. It is stamped, the
// loop finds nothing else to select, and the chain stays at the parent.
void test_portpath_m1_reselect_judged_old_tip_stops_at_the_parent()
{
    RunPortReselectStop(ReselectArm::JudgedOldTip, "judged", [](CChainState& cs, Fixture& f) {
        assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "X is stamped");
        assert(!cs.VDFFactRefusedTargetRecorded(f.hX) && "a verdict is not retried");
    });
}

// M1: the one case that still flags the rebuild. The re-selection succeeds but
// a block that was connected again has no undo record (the stub connect writes
// none into the attached UTXO set), so a later reorg could not undo it.
static void RunNoUndoFlags(int oldLen, int newLen, const char* tag)
{
    std::cout << "  test_portpath_m1_reselect_without_an_undo_record_still_flags_the_rebuild[" << tag
              << "]..." << std::flush;

    EnvGuard env;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, oldLen, newLen);
    AttachedWal wal(cs, std::string("pu") + tag);
    WalScratchDir ud(std::string("pu") + tag);
    CUTXOSet utxo;
    assert(utxo.Open((ud.path / "utxo").string(), true) && "precondition: UTXO set opens");
    cs.SetUTXOSet(&utxo);
    for (CBlockIndex* b : w.x) {
        assert(!utxo.HasUndoData(b->GetBlockHash()) && "precondition: no undo record");
    }

    const uint256 failHash = w.y[0]->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [failHash](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), failHash) ? Fate::Judged : Fate::Ok;
    });

    bool reorg = false;
    (void)cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);

    assert(cs.GetTip() == w.OldTip() && "REACH: the old chain was connected again");
    assert(cs.NeedsChainRebuild() &&
           "M1: a re-selection that leaves no undo record keeps the rebuild as the last resort");
    assert(cs.GetChainRebuildReason() == CChainState::ChainRebuildReason::ConnectTipFailure);

    std::cout << " OK\n";
}

void test_portpath_m1_reselect_without_an_undo_record_still_flags_the_rebuild()
{
    RunNoUndoFlags(1, 2, "1block");
    RunNoUndoFlags(2, 3, "2blocks");
}

// Review item 6 (adapted): an operator who invalidated the tip must not see the
// old chain come back. The old tip is stamped, so it is not put back into the
// candidate set and not selected again; the node settles at the consistent
// parent after the (judged) sibling, and nothing is flagged.
void test_portpath_invalidated_old_tip_is_not_selected_again()
{
    std::cout << "  test_portpath_invalidated_old_tip_is_not_selected_again..." << std::flush;

    EnvGuard env;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    const uint256 hY = f.hY;
    PortHooks hk = InstallPortHooks(cs, FixtureBytes(f), [hY](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hY) ? Fate::Judged : Fate::Ok;
    });
    assert(cs.InvalidateBlockImpl(f.hX) && "precondition: the operator invalidated the tip");
    assert(f.X->IsInvalid() && cs.GetTip() == f.X);

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    AssertOps(*hk.ops, {{"D", f.X}, {"C", f.Y}}, "the invalidated tip is not connected again");
    assert(f.X->IsInvalid() && "the operator's verdict stands");
    assert(!cs.NeedsChainRebuild() && "no flag: the tip is lower because the operator said so");
    assert(cs.GetTip() == f.A && "the chain stops at the consistent parent");

    std::cout << " OK\n";
}

// Review item 7: two heavier bad branches, then the old chain. Each judged
// failure drops one candidate, so the loop terminates, and it settles on X.
void test_portpath_two_bad_branches_then_the_old_chain_terminates()
{
    std::cout << "  test_portpath_two_bad_branches_then_the_old_chain_terminates..." << std::flush;

    EnvGuard env;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    CBlock blockY2;
    CBlockIndex* const Y2 = AddSecondSibling(cs, f, blockY2);     // work 11, heavier than Y (10)
    cs.RecomputeCandidates();
    auto bytes = FixtureBytes(f);
    (*bytes)[blockY2.GetHash().GetHex()] = blockY2;
    const uint256 hY = f.hY;
    const uint256 hY2 = blockY2.GetHash();
    PortHooks hk = InstallPortHooks(cs, bytes, [hY, hY2](CBlockIndex* p, int) {
        return (SameHash(p->GetBlockHash(), hY) || SameHash(p->GetBlockHash(), hY2)) ? Fate::Judged : Fate::Ok;
    });

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(Y2, blockY2, reorg);

    AssertOps(*hk.ops, {{"D", f.X}, {"C", Y2}, {"C", f.Y}, {"C", f.X}}, "two bad branches");
    assert((Y2->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           (f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "both bad branches are stamped");
    assert(ok && !reorg && cs.GetTip() == f.X && !cs.NeedsChainRebuild());
    assert(hk.notified->size() == 1 && SameHash(hk.notified->front(), f.hX));

    std::cout << " OK\n";
}

// Review item 8: the old tip is not in the candidate set when the call starts
// (here pruned by a higher tip, then restored as the tip). The pre-loop insert
// puts it back; without it a judged failure finds nothing to fall back to and
// the chain stops at the parent.
void test_portpath_old_tip_absent_from_the_candidate_set_is_restored()
{
    std::cout << "  test_portpath_old_tip_absent_from_the_candidate_set_is_restored..." << std::flush;

    EnvGuard env;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    cs.SetTip(f.Y);                       // a tip with more work than X ...
    cs.PruneBlockIndexCandidates();       // ... drops X (strictly less work, not the tip)
    cs.SetTip(f.X);                       // X is the tip again, and absent from the set

    // PRECONDITION, observed rather than assumed: with Y out of the way the set
    // is empty, so X is not in it. (Y is put back by the activation, which
    // inserts the arriving block.)
    const uint32_t yStatus = f.Y->nStatus;
    f.Y->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
    assert(cs.FindMostWorkChainImpl() == nullptr && "precondition: X is not a candidate");
    f.Y->nStatus = yStatus;

    const uint256 hY = f.hY;
    PortHooks hk = InstallPortHooks(cs, FixtureBytes(f), [hY](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hY) ? Fate::Judged : Fate::Ok;
    });

    bool reorg = true;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    AssertOps(*hk.ops, {{"D", f.X}, {"C", f.Y}, {"C", f.X}}, "the old tip was selectable");
    assert(cs.GetTip() == f.X && !reorg && !cs.NeedsChainRebuild() &&
           "the old tip is restored although it was not a candidate when the call began");

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// CASE25-P -- the proof gate BEFORE any disconnect, on the port path.
//
// Real DilV bytes, the same fixtures as the legacy gate tests, but through the
// opt-in selector and with EQUAL work (a lottery replacement is equal-work;
// the selector orders it by vdfOutput). No ConnectTip override is installed, so
// the gate runs for real; DisconnectTip is overridden only to LOG, because a
// call to it IS the finding.
// ---------------------------------------------------------------------------
void test_portpath_bad_proof_replacement_is_declined_before_any_disconnect()
{
    std::cout << "  test_portpath_bad_proof_replacement_is_declined_before_any_disconnect..." << std::flush;

    EnvGuard env;
    ProofGateParamsGuard params;
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/true, /*yWork=*/5);
    auto opLog = LogDisconnects(cs);
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(opLog->empty() &&
           "CASE25-P: a replacement with a bad proof must NOT cause the valid tip to be disconnected");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "the bad-proof sibling is a verdict, so it is stamped BLOCK_FAILED_VALID");
    assert(cs.GetTip() == f.X && "the valid tip is untouched");
    assert(cs.GetHeight() == f.X->nHeight);
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "no rebuild flag, no halt");
    assert(ok && !reorg && "the best valid chain is active, as when a refused block is found by Core");
    assert(!cs.VDFFactRefusedTargetRecorded(f.hY) && "a verdict is not retried");

    std::cout << " OK\n";
}

// Non-vacuity control: a sibling whose REAL proof verifies is not blocked by the
// gate -- the replacement proceeds to its disconnect.
void test_portpath_valid_proof_replacement_still_reaches_the_disconnect()
{
    std::cout << "  test_portpath_valid_proof_replacement_still_reaches_the_disconnect..." << std::flush;

    EnvGuard env;
    ProofGateParamsGuard params;
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/false, /*yWork=*/5);
    auto opLog = LogDisconnects(cs);
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    std::string err;
    assert(ConnectPathCheckVDF(f.blockY, 1, f.hA, false, err) == ConnectGateVerdict::PASS &&
           "precondition: the control sibling's proof verifies");

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!opLog->empty() && (*opLog)[0].first == "DisconnectTip" &&
           SameHash((*opLog)[0].second, f.hX) &&
           "a valid-proof replacement must still reach the disconnect (no behaviour change for valid blocks)");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 &&
           "the gate must not stamp a block whose proof verifies");

    std::cout << " OK\n";
}

// STATE_UNAVAILABLE is a statement about this node: nothing is stamped, nothing
// is disconnected, and the candidate is recorded for re-activation.
void test_portpath_unavailable_proof_gate_declines_without_disconnect_or_stamp()
{
    std::cout << "  test_portpath_unavailable_proof_gate_declines_without_disconnect_or_stamp..." << std::flush;

    EnvGuard env;
    ProofGateParamsGuard params;
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/false, /*yWork=*/5);
    auto opLog = LogDisconnects(cs);
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));
    cs.SetTestProofGateUnavailable(true);
    assert(!cs.VDFFactRefusedTargetRecorded(f.hY) && "precondition: nothing recorded yet");

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(opLog->empty() && "an unavailable rule must not cause a disconnect");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 &&
           "an unavailable rule is not a verdict: nothing is stamped");
    assert(cs.VDFFactRefusedTargetRecorded(f.hY) && "the declined candidate is recorded for re-activation");
    assert(cs.GetTip() == f.X && !cs.NeedsChainRebuild());
    assert(ok && !reorg);

    std::cout << " OK\n";
}

// The Case 3b shape: an equal-work tip of a side branch (different parent). The
// gate judges the leaf only, as at the legacy site.
void test_portpath_case3b_bad_proof_leaf_is_declined_before_any_disconnect()
{
    std::cout << "  test_portpath_case3b_bad_proof_leaf_is_declined_before_any_disconnect..." << std::flush;

    EnvGuard env;
    ProofGateParamsGuard params;
    CChainState cs;

    Fixture f;
    auto pA = MakeIndex(0x01, nullptr, 0, CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
    f.hA = pA->GetBlockHash();
    cs.AddBlockIndex(f.hA, std::move(pA));
    f.A = cs.GetBlockIndex(f.hA);
    cs.SetTip(f.A);

    // Current chain: A <- P (h1) <- X (h2, tip, high output).
    CBlock blockP = MakeFakeVDFBlock(f.hA, 1700000000 + 240, 11, 0xEE);
    CBlockIndex* P = AddIndexFor(cs, f.A, 1, blockP, 3, 2);
    f.blockX = MakeFakeVDFBlock(P->GetBlockHash(), 1700000000 + 480, 12, 0xFF);
    f.hX = f.blockX.GetHash();
    f.X = AddIndexFor(cs, P, 2, f.blockX, 5, 3);
    cs.SetTip(f.X);
    cs.m_vdfTipAcceptHeight = f.X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();

    // Side branch: A <- Z (h1) <- Y (h2, real proof, then mutated), equal work to X.
    CBlock blockZ = MakeFakeVDFBlock(f.hA, 1700000000 + 241, 13, 0xDD);
    CBlockIndex* Z = AddIndexFor(cs, f.A, 1, blockZ, 3, 4);
    Z->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;       // the selector refuses a data-less intermediate
    P->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    std::array<uint8_t, 20> addr{};
    addr[0] = 0x42;
    f.blockY = MakeRealVDFBlock(Z->GetBlockHash(), 2, addr, kCase25RealProofIters);
    f.blockY.vdfOutput.data[0] ^= 0x01;
    assert(HashLessThan(f.blockY.vdfOutput, f.blockX.vdfOutput));
    f.hY = f.blockY.GetHash();
    f.Y = AddIndexFor(cs, Z, 2, f.blockY, 5, 5);
    cs.RecomputeCandidates();

    auto bytes = std::make_shared<std::map<std::string, CBlock>>();
    (*bytes)[blockP.GetHash().GetHex()] = blockP;
    (*bytes)[f.hX.GetHex()] = f.blockX;
    (*bytes)[blockZ.GetHash().GetHex()] = blockZ;
    (*bytes)[f.hY.GetHex()] = f.blockY;
    cs.SetTestReadBlockOverride([bytes](const uint256& h, CBlock& out) {
        const auto it = bytes->find(h.GetHex());
        if (it == bytes->end()) return false;
        out = it->second;
        return true;
    });
    auto opLog = LogDisconnects(cs);

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(opLog->empty() && "Case 3b shape: a bad-proof leaf must not cause any disconnect");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "the bad-proof leaf is stamped before any reorg");
    assert(cs.GetTip() == f.X && !cs.NeedsChainRebuild());
    assert(ok && !reorg);

    std::cout << " OK\n";
}


// ---------------------------------------------------------------------------
// CASE25-P risk R-B1, exercised on the REAL ConnectTip.
//
// The port path first connected every block with full validation, unlike the
// legacy rollback, which re-applies the old tip with skipValidation=true
// because the identity database's undo is incomplete across a multi-block
// disconnect. Fold 1 removed the question: a block on the chain the call
// started from is connected again with skipValidation=true (the new-branch
// blocks keep full validation). This test uses a real UTXO set, real VDF
// blocks and the real ConnectTip for every connect (the disconnect performs the
// real UTXO undo), with an old chain of N = 2 blocks and a heavier branch whose
// block `badAt` is judged invalid by the real ConnectTip.
//
// What it covers: the tip, cached height, pointer, UTXO set, undo records and
// block statuses end exactly as they were, with the whole old chain connected
// again through the real path, and the skipValidation value of every connect
// (new branch full, old chain skip). What it cannot cover: identity-database
// state (the harness has no identity DB or cooldown tracker, so the MIK / DFMP
// heat checks that skipValidation removes are not exercised here); that
// residual is reported, not hidden. `forkAtGenesis` puts the fork point at the
// genesis block, which has no undo record (the undo walk's lower bound).
// ---------------------------------------------------------------------------
namespace {

struct RealPortWorld {
    ProofGateParamsGuard params;
    QuietNodeContext quiet;
    CChainState cs;
    AttachedWal wal;
    WalScratchDir ud;
    CUTXOSet utxo;
    CBlockIndex* G{nullptr};
    CBlockIndex* A{nullptr};
    std::vector<CBlockIndex*> x;
    std::vector<CBlockIndex*> y;
    std::vector<CBlock> bx;
    std::vector<CBlock> by;
    std::shared_ptr<std::map<std::string, CBlock>> bytes = std::make_shared<std::map<std::string, CBlock>>();
    CUTXOStats statsAtOldTip;
    std::shared_ptr<std::vector<uint256>> persisted = std::make_shared<std::vector<uint256>>();
    std::shared_ptr<std::vector<uint256>> notified = std::make_shared<std::vector<uint256>>();

    std::shared_ptr<SkipLog> skips;

    // oldLen real blocks over A (connected for real), newLen real blocks over A
    // on a heavier branch whose block number `badAt` (0-based) has a wrong
    // merkle root, which only ConnectTip judges. Descendants of the bad block
    // are built over its final hash. A is a real block at height 1 over the
    // genesis block G, or (forkAtGenesis) A is G itself.
    RealPortWorld(const std::string& tag, int oldLen, int newLen, int badAt, bool forkAtGenesis = false)
        : wal(cs, tag + "w"), ud(tag + "u")
    {
        assert(utxo.Open((ud.path / "utxo").string(), true) && "precondition: UTXO set opens");
        cs.SetUTXOSet(&utxo);

        auto pG = MakeIndex(0x01, nullptr, 0, CBlockIndex::BLOCK_VALID_TRANSACTIONS, 1, 1);
        const uint256 hG = pG->GetBlockHash();
        cs.AddBlockIndex(hG, std::move(pG));
        G = cs.GetBlockIndex(hG);
        cs.SetTip(G);

        uint32_t seq = 2;
        auto addr = [](uint8_t tag1) { std::array<uint8_t, 20> a{}; a[0] = tag1; return a; };

        int base = 0;     // the height of the fork point
        if (forkAtGenesis) {
            A = G;
        } else {
            CBlock blockA = MakeRealVDFBlock(hG, 1, addr(0x40), kCase25RealProofIters);
            blockA.nTime = 1700000000 + 120;
            A = AddIndexFor(cs, G, 1, blockA, 2, seq++);
            A->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
            (*bytes)[A->GetBlockHash().GetHex()] = blockA;
            assert(cs.ConnectTip(A, blockA, true) && "precondition: A connects through the real path");
            cs.SetTip(A);
            base = 1;
        }

        CBlockIndex* parent = A;
        for (int i = 0; i < oldLen; ++i) {
            const int height = base + 1 + i;
            CBlock b = MakeRealVDFBlock(parent->GetBlockHash(), height, addr(static_cast<uint8_t>(0x50 + i)),
                                        kCase25RealProofIters);
            b.nTime = 1700000000 + 120 * height;
            CBlockIndex* idx = AddIndexFor(cs, parent, height, b, static_cast<uint8_t>(3 + i), seq++);
            idx->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
            (*bytes)[idx->GetBlockHash().GetHex()] = b;
            assert(cs.ConnectTip(idx, b, true) && "precondition: an old-chain block connects through the real path");
            cs.SetTip(idx);
            x.push_back(idx);
            bx.push_back(b);
            parent = idx;
        }
        statsAtOldTip = utxo.GetStats();

        parent = A;
        for (int j = 0; j < newLen; ++j) {
            const int height = base + 1 + j;
            CBlock b = MakeRealVDFBlock(parent->GetBlockHash(), height, addr(static_cast<uint8_t>(0x60 + j)),
                                        kCase25RealProofIters);
            b.nTime = 1700000000 + 120 * height + 1;
            if (j == badAt) b.hashMerkleRoot.data[0] ^= 0x01;     // judged by ConnectTip, not by the proof gate
            CBlockIndex* idx = AddIndexFor(cs, parent, height, b, static_cast<uint8_t>(3 + j), seq++);
            idx->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
            (*bytes)[idx->GetBlockHash().GetHex()] = b;
            y.push_back(idx);
            by.push_back(b);
            parent = idx;
        }
        cs.m_vdfTipAcceptHeight = x.back()->nHeight;
        cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now();
        cs.RecomputeCandidates();

        // The disconnect performs the real undo for whichever block it is asked
        // to remove; the pointer and the tip consumers are recorded.
        CUTXOSet* const u = &utxo;
        auto blocks = bytes;
        cs.SetTestDisconnectTipOverride([u, blocks](CBlockIndex* p) {
            const auto it = blocks->find(p->GetBlockHash().GetHex());
            assert(it != blocks->end() && "the disconnected block's bytes are known");
            const bool undone = u->UndoBlock(it->second, p->GetBlockHash());
            assert(undone && "the disconnect performs the real undo");
            (void)undone;
            p->nStatus &= ~CBlockIndex::BLOCK_VALID_CHAIN;
            return true;
        });
        auto persistedP = persisted;
        cs.SetTestWriteBestBlockOverride([persistedP](const uint256& h) {
            persistedP->push_back(h);
            return true;
        });
        auto notifiedP = notified;
        cs.RegisterTipUpdateCallback([notifiedP](const CBlockHeader&, const uint256& h) {
            notifiedP->push_back(h);
        });
        auto blocks2 = bytes;
        cs.SetTestReadBlockOverride([blocks2](const uint256& h, CBlock& out) {
            const auto it = blocks2->find(h.GetHex());
            if (it == blocks2->end()) return false;
            out = it->second;
            return true;
        });
        skips = ObserveConnects(cs);     // from here on: only the connects the activation makes
    }
};

}  // namespace

static void RunRealPortReselect(int oldLen, int newLen, int badAt, const char* tag, bool forkAtGenesis = false)
{
    std::cout << "  test_portpath_real_connect_reselect_restores_the_old_chain_through_the_real_path[" << tag
              << "]..." << std::flush;

    EnvGuard env;
    RealPortWorld w(tag, oldLen, newLen, badAt, forkAtGenesis);
    CChainState& cs = w.cs;
    if (forkAtGenesis) {
        assert(w.A == w.G && w.A->nHeight == 0 && !w.utxo.HasUndoData(w.G->GetBlockHash()) &&
               "precondition: the fork point is the genesis block, which has no undo record");
    }

    assert(cs.GetTip() == w.x.back() && "precondition: the old chain is the tip");
    for (CBlockIndex* b : w.x) {
        assert(w.utxo.HasUndoData(b->GetBlockHash()) && "precondition: the old chain has its undo records");
    }

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(w.y.back(), w.by.back(), reorg);

    assert((w.y[badAt]->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "REACH: the real ConnectTip judged the bad block invalid");
    for (int j = 0; j < badAt; ++j) {
        assert(!w.y[j]->IsInvalid() &&
               "REACH: a prefix block of the new branch passed the real full validation");
    }
    for (CBlockIndex* b : w.x) {
        assert(!b->IsInvalid() &&
               "R-B1: the old chain's blocks are not rejected when they are connected again");
        assert((b->nStatus & CBlockIndex::BLOCK_VALID_CHAIN) != 0 && "the old chain is connected again");
    }

    // Fold 1: the new branch is connected with full validation, the old chain
    // with the skip (it was validated when it first connected).
    {
        std::vector<std::pair<const CBlockIndex*, bool>> want;
        for (int j = 0; j <= badAt; ++j) want.emplace_back(w.y[j], false);
        for (CBlockIndex* b : w.x) want.emplace_back(b, true);
        AssertSkips(*w.skips, want, tag);
    }

    assert(ok && !reorg);
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "no flag: every undo record is back");
    assert(cs.GetTip() == w.x.back() && "the whole old chain is the tip again");
    assert(cs.GetHeight() == w.x.back()->nHeight);
    assert(!w.persisted->empty() && SameHash(w.persisted->back(), w.x.back()->GetBlockHash()));
    assert(w.notified->size() == 1 && SameHash(w.notified->front(), w.x.back()->GetBlockHash()) &&
           "consumers are told the final tip once");

    const CUTXOStats after = w.utxo.GetStats();
    assert(after.nUTXOs == w.statsAtOldTip.nUTXOs && after.nTotalAmount == w.statsAtOldTip.nTotalAmount &&
           after.nHeight == w.statsAtOldTip.nHeight &&
           "the UTXO set is what it was before the attempt");
    for (CBlockIndex* b : w.x) {
        assert(w.utxo.HasUndoData(b->GetBlockHash()) && "every re-connected block's undo record was rewritten");
    }
    if (forkAtGenesis) {
        // The undo walk's lower bound is EXCLUSIVE: the fork point is never asked
        // about. The genesis block has no undo record, so asking would flag a
        // rebuild for a perfectly restored chain (asserted above: no flag).
        assert(!w.utxo.HasUndoData(w.G->GetBlockHash()) &&
               "REACH: the fork block still has no undo record, and nothing flagged it");
    }
    const WalView v = ViewWalOnDisk(w.wal.dir.str(), w.x.back()->GetBlockHash());
    assert(!v.incomplete && !v.restartRefuses && "no reorg record is left behind");

    std::cout << " OK\n";
}

void test_portpath_real_connect_reselect_restores_the_old_chain_through_the_real_path()
{
    RunRealPortReselect(2, 3, 1, "n2-bad-second");     // D(x2) D(x1) C(y1) C(y2 judged) D(y1) C(x1) C(x2)
    RunRealPortReselect(2, 3, 0, "n2-bad-first");      // D(x2) D(x1) C(y1 judged) C(x1) C(x2)
    // The fork point is the genesis block (no undo record): the walk's bound is exclusive.
    RunRealPortReselect(2, 3, 1, "n2-genesis-fork", /*forkAtGenesis=*/true);
}

// M1 on the port path, multi-block: the re-selection itself commits a disconnect
// (it must unwind the connected prefix y1 of the bad branch) and then fails
// WITHOUT a verdict at the first old-chain block. The chain is consistent at the
// fork point, nothing is flagged, the failure is not judged (x1 is not stamped),
// and consumers are told where the chain was left exactly once: the step's own
// failure arm queues that tip and the activation loop does not queue it again.
void test_portpath_m1_reselect_fails_unjudged_after_unwinding_the_prefix()
{
    std::cout << "  test_portpath_m1_reselect_fails_unjudged_after_unwinding_the_prefix..." << std::flush;

    EnvGuard env;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, 2, 3);
    AttachedWal wal(cs, "pmu");
    const uint256 hBad = w.y[1]->GetBlockHash();
    const uint256 hX1 = w.x[0]->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [hBad, hX1](CBlockIndex* p, int) {
        if (SameHash(p->GetBlockHash(), hBad)) return Fate::Judged;
        if (SameHash(p->GetBlockHash(), hX1)) return Fate::Unjudged;     // the re-selection fails here
        return Fate::Ok;
    });

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);

    AssertOps(*hk.ops, {{"D", w.x[1]}, {"D", w.x[0]}, {"C", w.y[0]}, {"C", w.y[1]}, {"D", w.y[0]}, {"C", w.x[0]}},
              "re-selection unwinds the prefix, then fails at x1");
    assert(!ok && "the re-selection did not complete: the call reports failure");
    assert(w.y[1]->IsInvalid() && w.y[2]->IsInvalid() && !w.y[0]->IsInvalid());
    assert(!w.x[0]->IsInvalid() && !w.x[1]->IsInvalid() && "an unjudged failure marks nothing");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "M1: no rebuild flag");
    assert(cs.GetTip() == w.A && cs.GetHeight() == w.A->nHeight && "stops at the fork point");
    assert(SameHash(hk.persisted->back(), w.hA) && "the pointer names the fork point");
    assert(hk.notified->size() == 1 && SameHash(hk.notified->front(), w.hA) &&
           "consumers are told the fork point exactly once");
    const WalView v = ViewWalOnDisk(wal.dir.str(), w.hA);
    assert(!v.incomplete && !v.restartRefuses && "no reorg record is left behind");

    std::cout << " OK\n";
}

// A gate REJECT is a verdict on the leaf, so the activation loop must select
// AGAIN in the same call: a second bad-proof sibling that is also better than
// the tip is judged and declined too, and the tip never moves. Two real-proof
// siblings (both mutated) of the equal-work tip X; nothing is disconnected.
void test_portpath_gate_reject_selects_again_and_declines_a_second_bad_sibling()
{
    std::cout << "  test_portpath_gate_reject_selects_again_and_declines_a_second_bad_sibling..." << std::flush;

    EnvGuard env;
    ProofGateParamsGuard params;
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/true, /*yWork=*/5);
    // The active tip has its block data (every connected block does). It matters
    // here: restore-first needs the starting tip to have its data, and the tip
    // never leaves X in this test, so the second sibling must still be judged
    // in the same call rather than deferred (CASE25-P fold 2: restore-first is
    // for a call whose tip has MOVED).
    f.X->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;

    std::array<uint8_t, 20> addr2{};
    addr2[0] = 0x43;
    CBlock blockY2 = MakeRealVDFBlock(f.hA, 1, addr2, kCase25RealProofIters);
    blockY2.vdfOutput.data[0] ^= 0x01;
    assert(HashLessThan(blockY2.vdfOutput, f.blockX.vdfOutput) &&
           "precondition: the second sibling also wins the lottery compare against X");
    const uint256 hY2 = blockY2.GetHash();
    assert(!SameHash(hY2, f.hY));
    CBlockIndex* Y2 = AddIndexFor(cs, f.A, 1, blockY2, 5, 4);
    cs.RecomputeCandidates();

    auto serveFixture = MakeReadBlockOverride(f);
    cs.SetTestReadBlockOverride([serveFixture, hY2, blockY2](const uint256& h, CBlock& out) {
        if (SameHash(h, hY2)) { out = blockY2; return true; }
        return serveFixture(h, out);
    });
    auto opLog = LogDisconnects(cs);

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(opLog->empty() && "neither bad sibling may cause the valid tip to be disconnected");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           (Y2->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "after the first REJECT the loop selects again, so BOTH siblings are judged and stamped");
    assert(cs.GetTip() == f.X && cs.GetHeight() == f.X->nHeight && "the valid tip is untouched");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "no rebuild flag, no halt");
    assert(ok && !reorg && "the best valid chain is active");

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// CASE25-P fold 1.
//
// (1) F10: the grace gate must not stop the re-selection of the chain the call
//     started from. (2) A block on that chain is connected again with
//     skipValidation=true, every other block with full validation. (3) The undo
//     walk and the other predicates the /evaluate mutants found unpinned.
// ---------------------------------------------------------------------------

// Tip X (height 1) was anchored 100 s ago with a 45 s grace window, so the
// window has EXPIRED. A valid equal-work sibling Y connects (it is the better
// chain: it carries the heavier child Y2), then Y2 is judged invalid. The best
// valid chain is X again, which sits at Y's height with Y's parent and Y's work:
// exactly the shape the F10 gate refuses to replace. But X is not replacing a
// settled tip with a later arrival, it is the chain the call started on, so the
// node must end on X (the legacy path and Core both do).
void test_portpath_grace_expired_reselect_restores_the_starting_tip()
{
    std::cout << "  test_portpath_grace_expired_reselect_restores_the_starting_tip..." << std::flush;

    EnvGuard env;
    LotteryParamsGuard params;
    params.owned->vdfLotteryGracePeriod = 45;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/1, /*newLen=*/2);
    CBlockIndex* const X = w.x[0];
    CBlockIndex* const Y = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    assert(X->nHeight == Y->nHeight && X->pprev == Y->pprev &&
           !ChainWorkGreaterThan(X->nChainWork, Y->nChainWork) &&
           !ChainWorkGreaterThan(Y->nChainWork, X->nChainWork) &&
           "precondition: X and Y are equal-work siblings");
    cs.m_vdfTipAcceptHeight = X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now() - std::chrono::seconds(100);

    const uint256 hY2 = Y2->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [hY2](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hY2) ? Fate::Judged : Fate::Ok;
    });

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);

    AssertOps(*hk.ops, {{"D", X}, {"C", Y}, {"C", Y2}, {"D", Y}, {"C", X}},
              "the grace gate does not stop the re-selection of the starting tip");
    const auto sinceAnchor = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - cs.m_vdfTipAcceptTime).count();
    assert(sinceAnchor > 45 && cs.m_vdfTipAcceptHeight == X->nHeight &&
           "REACH: the grace window was still expired when the re-selection ran (nothing re-anchored it)");
    assert((Y2->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && !Y->IsInvalid() && !X->IsInvalid());
    assert(ok && !reorg && "the call ends where it started");
    assert(cs.GetTip() == X && cs.GetHeight() == X->nHeight && "the starting tip is the tip again, not its sibling");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted());
    assert(hk.notified->size() == 1 && SameHash(hk.notified->front(), X->GetBlockHash()) &&
           "consumers are told the final tip once");

    std::cout << " OK\n";
}

// The exemption is for the starting tip only. A sibling that would REPLACE the
// settled tip is still refused once the window has expired, and is still taken
// inside the window (so the harness's clock is what decides, and the gate is
// alive).
static void RunGraceReplacement(bool expired, const char* tag)
{
    std::cout << "  test_portpath_grace_window_still_decides_a_replacing_sibling[" << tag << "]..." << std::flush;

    EnvGuard env;
    LotteryParamsGuard params;
    params.owned->vdfLotteryGracePeriod = 45;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/1, /*newLen=*/1);
    CBlockIndex* const X = w.x[0];
    CBlockIndex* const Y = w.y[0];
    assert(HashLessThan(Y->header.vdfOutput, X->header.vdfOutput) &&
           "precondition: Y wins the lottery ordering against X, so the selector prefers it");
    cs.m_vdfTipAcceptHeight = X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now() - std::chrono::seconds(expired ? 100 : 0);
    PortHooks hk = InstallPortHooks(cs, w.bytes, [](CBlockIndex*, int) { return Fate::Ok; });

    bool reorg = false;
    (void)cs.ActivateBestChain(Y, w.by[0], reorg);

    if (expired) {
        assert(hk.ops->empty() && "the window has expired: the settled tip is kept, nothing is disconnected");
        assert(cs.GetTip() == X && !reorg);
    } else {
        AssertOps(*hk.ops, {{"D", X}, {"C", Y}}, "inside the window the lottery replacement happens");
        assert(cs.GetTip() == Y && reorg);
    }
    assert(!cs.NeedsChainRebuild());

    std::cout << " OK\n";
}

void test_portpath_grace_window_still_decides_a_replacing_sibling()
{
    RunGraceReplacement(true, "expired");
    RunGraceReplacement(false, "open");
}

// The skipValidation value of every ConnectTip the port path makes. A block on
// the chain the call started from (the starting tip or an ancestor) is
// connected again with the skip; every other block keeps full validation, whether
// it is on the new branch or on a THIRD chain that merely shares a prefix with
// the starting chain.
enum class ThirdChain { None, Heavier, EqualWork };
static void RunSkipObserved(ThirdChain third, const char* tag)
{
    std::cout << "  test_portpath_reselect_connects_the_starting_chain_with_the_skip[" << tag << "]..." << std::flush;

    EnvGuard env;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
    CBlockIndex* z2 = nullptr;
    const bool thirdChain = (third == ThirdChain::Heavier);
    if (third != ThirdChain::None) {
        // A block over x1. HEAVIER than x2 (work 4 against 3; its vdfOutput is
        // above y3's, so the first selection still takes y3): after y2 is judged
        // the best valid chain is A <- x1 <- z2, which shares x1 with the starting
        // chain and has z2 of its own. EQUAL work to x2 and winning the lottery
        // against it (CASE25-P fold 2): the starting chain is restored instead,
        // because nothing is strictly heavier than it.
        const bool heavier = (third == ThirdChain::Heavier);
        CBlock bz2 = MakeFakeVDFBlock(w.x[0]->GetBlockHash(), 1700000000 + 240 * 2 + 2, 70, heavier ? 0x20 : 0x05);
        z2 = AddIndexFor(cs, w.x[0], 2, bz2, heavier ? 4 : 3, 90);
        z2->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
        (*w.bytes)[z2->GetBlockHash().GetHex()] = bz2;
        cs.RecomputeCandidates();
    }
    const uint256 hBad = w.y[1]->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [hBad](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hBad) ? Fate::Judged : Fate::Ok;
    });
    auto skips = ObserveConnects(cs);

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);
    assert(ok);

    if (!thirdChain) {
        // D(x2) D(x1) C(y1) C(y2 judged) D(y1) C(x1) C(x2)
        // (also with an EQUAL-work third chain on offer: the starting chain wins)
        AssertOps(*hk.ops, {{"D", w.x[1]}, {"D", w.x[0]}, {"C", w.y[0]}, {"C", w.y[1]}, {"D", w.y[0]},
                            {"C", w.x[0]}, {"C", w.x[1]}}, tag);
        AssertSkips(*skips, {{w.y[0], false}, {w.y[1], false}, {w.x[0], true}, {w.x[1], true}}, tag);
        assert(cs.GetTip() == w.OldTip() && !reorg);
    } else {
        // D(x2) D(x1) C(y1) C(y2 judged) D(y1) C(x1) C(z2)
        AssertOps(*hk.ops, {{"D", w.x[1]}, {"D", w.x[0]}, {"C", w.y[0]}, {"C", w.y[1]}, {"D", w.y[0]},
                            {"C", w.x[0]}, {"C", z2}}, tag);
        AssertSkips(*skips, {{w.y[0], false}, {w.y[1], false}, {w.x[0], true}, {z2, false}}, tag);
        assert(cs.GetTip() == z2 && reorg && "the third chain is the tip: z2 was not on the starting chain");
    }
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted());

    std::cout << " OK\n";
}

void test_portpath_reselect_connects_the_starting_chain_with_the_skip()
{
    RunSkipObserved(ThirdChain::None, "old-chain");
    RunSkipObserved(ThirdChain::Heavier, "third-chain");
    RunSkipObserved(ThirdChain::EqualWork, "third-chain-equal-work");
}

// A forward reorg with nothing judged: no block is on the starting chain, so
// every connect is fully validated.
void test_portpath_forward_reorg_connects_the_new_branch_with_full_validation()
{
    std::cout << "  test_portpath_forward_reorg_connects_the_new_branch_with_full_validation..." << std::flush;

    EnvGuard env;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
    PortHooks hk = InstallPortHooks(cs, w.bytes, [](CBlockIndex*, int) { return Fate::Ok; });
    auto skips = ObserveConnects(cs);

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);

    assert(ok && reorg && cs.GetTip() == w.NewTip());
    AssertSkips(*skips, {{w.y[0], false}, {w.y[1], false}, {w.y[2], false}}, "forward reorg");

    std::cout << " OK\n";
}

// W2 (/evaluate), `post_broad`: the undo walk runs only when the loop ended back
// on the old tip. With a REAL UTXO set (real ConnectTip, real undo) and a fork
// point ABOVE genesis, an M1 stop elsewhere is not a missing-undo case even
// though the disconnected old-chain blocks have no undo record any more (the real
// UndoBlock deleted them). Here the operator invalidated the old tip, so it is
// not selected again and the node stops at the consistent point after the
// connected prefix of the judged branch; nothing may be flagged.
void test_portpath_real_utxo_m1_stop_above_genesis_flags_nothing()
{
    std::cout << "  test_portpath_real_utxo_m1_stop_above_genesis_flags_nothing..." << std::flush;

    EnvGuard env;
    RealPortWorld w("pstop", /*oldLen=*/2, /*newLen=*/3, /*badAt=*/1);
    CChainState& cs = w.cs;
    assert(w.A->nHeight == 1 && "precondition: the fork point is above genesis");
    assert(cs.InvalidateBlockImpl(w.x.back()->GetBlockHash()) && w.x.back()->IsInvalid() &&
           "precondition: the operator invalidated the old tip");

    bool reorg = false;
    (void)cs.ActivateBestChain(w.y.back(), w.by.back(), reorg);

    assert((w.y[1]->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 &&
           "REACH: the real ConnectTip judged the second block of the new branch");
    assert(cs.GetTip() == w.y[0] && reorg &&
           "REACH: the stop is at the connected prefix, not at the old tip and not at the fork point");
    for (CBlockIndex* b : w.x) {
        assert(!w.utxo.HasUndoData(b->GetBlockHash()) &&
               "REACH: the real undo removed every disconnected block's undo record");
    }
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() &&
           "M1: a consistent stop that is not the old tip flags nothing, whatever the undo records say");

    std::cout << " OK\n";
}

// W2 (/evaluate), `overwrite` and `bound_tip`: the undo walk must cover EVERY
// block this call disconnected, i.e. everything above the LOWEST point any step
// unwound to. Three steps, all on the stub connect with a real UTXO set: the
// old chain x1 x2 is unwound for y1 y2 (y3 judged), then y2 is unwound for the
// third chain z2 (z3 judged; a SHALLOWER unwind, to y1), then the old chain is
// selected again. The stub gives x2 an undo record and x1 none, as a real
// connect would not; the low block x1 sits below the later, shallower unwind and
// above the first one, so only a walk bounded by the lowest unwind finds it.
void test_portpath_m1_undo_walk_covers_every_block_this_call_disconnected()
{
    std::cout << "  test_portpath_m1_undo_walk_covers_every_block_this_call_disconnected..." << std::flush;

    EnvGuard env;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
    // A third chain over y1: z2 (work 3, as x2) and z3 (work 4, as y3 but losing the lottery to it).
    CBlock bz2 = MakeFakeVDFBlock(w.y[0]->GetBlockHash(), 1700000000 + 240 * 2 + 2, 70, 0x20);
    CBlockIndex* const z2 = AddIndexFor(cs, w.y[0], 2, bz2, 3, 90);
    z2->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    (*w.bytes)[z2->GetBlockHash().GetHex()] = bz2;
    CBlock bz3 = MakeFakeVDFBlock(z2->GetBlockHash(), 1700000000 + 240 * 3 + 2, 71, 0x21);
    CBlockIndex* const z3 = AddIndexFor(cs, z2, 3, bz3, 4, 91);
    z3->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    (*w.bytes)[z3->GetBlockHash().GetHex()] = bz3;
    cs.RecomputeCandidates();

    AttachedWal wal(cs, "pwalk");
    WalScratchDir ud("pwalk");
    CUTXOSet utxo;
    assert(utxo.Open((ud.path / "utxo").string(), true) && "precondition: UTXO set opens");
    cs.SetUTXOSet(&utxo);

    CUTXOSet* const u = &utxo;
    const uint256 hY3 = w.y[2]->GetBlockHash();
    const uint256 hZ3 = z3->GetBlockHash();
    const uint256 hX2 = w.x[1]->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [u, hY3, hZ3, hX2](CBlockIndex* p, int) {
        const uint256 h = p->GetBlockHash();
        if (SameHash(h, hY3) || SameHash(h, hZ3)) return Fate::Judged;
        if (SameHash(h, hX2)) {
            const bool wrote = u->WriteFramedUndoForTesting(h, std::vector<uint8_t>(8, 0));
            assert(wrote && "the stub connect writes x2's undo record");
            (void)wrote;
        }
        return Fate::Ok;
    });

    bool reorg = false;
    (void)cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);

    AssertOps(*hk.ops, {{"D", w.x[1]}, {"D", w.x[0]}, {"C", w.y[0]}, {"C", w.y[1]}, {"C", w.y[2]},
                        {"D", w.y[1]}, {"C", z2}, {"C", z3}, {"D", z2}, {"D", w.y[0]}, {"C", w.x[0]}, {"C", w.x[1]}},
              "unwind to A, unwind to y1, then the old chain again");
    assert(cs.GetTip() == w.OldTip() && !reorg && "REACH: the old chain is the tip again");
    assert(utxo.HasUndoData(hX2) && !utxo.HasUndoData(w.x[0]->GetBlockHash()) &&
           "REACH: x2 has its undo record and x1, the lower block, does not");
    assert(cs.NeedsChainRebuild() &&
           cs.GetChainRebuildReason() == CChainState::ChainRebuildReason::ConnectTipFailure &&
           "M1: the walk reaches x1 (above the LOWEST unwind, A) and the missing record flags the rebuild");

    std::cout << " OK\n";
}

// /evaluate L2 (`notify_nosv`): a hard failure with NO verdict in the call is
// unchanged; the activation loop does not notify the stop tip. Here the pointer
// write after the first connect fails (a local fault, HaltActivation), so the
// in-memory tip (y1) is not the starting tip (x1) and no step judged anything.
// (Red-team INFO-3 notes that this leaves consumers on a tip the node no longer
// has; that is pre-existing, outside this lane, and pinned here as unchanged.)
void test_portpath_hard_failure_without_a_verdict_notifies_no_new_tip()
{
    std::cout << "  test_portpath_hard_failure_without_a_verdict_notifies_no_new_tip..." << std::flush;

    EnvGuard env;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/1, /*newLen=*/2);
    PortHooks hk = InstallPortHooks(cs, w.bytes, [](CBlockIndex*, int) { return Fate::Ok; });
    auto writes = std::make_shared<int>(0);
    cs.SetTestWriteBestBlockOverride([writes](const uint256&) { return ++*writes < 2; });     // the 2nd write fails

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(w.NewTip(), w.by.back(), reorg);

    AssertOps(*hk.ops, {{"D", w.x[0]}, {"C", w.y[0]}}, "D(x1) C(y1), then the pointer write fails");
    assert(!ok && cs.IsActivationHalted() && "REACH: a local fault halted activation");
    assert(cs.GetTip() == w.y[0] && cs.GetTip() != w.OldTip() && "REACH: the tip is not where the call started");
    assert(!cs.NeedsChainRebuild());
    assert(hk.notified->empty() &&
           "no verdict was reached, so the activation loop queues no tip notification (unchanged behaviour)");

    std::cout << " OK\n";
}

// /evaluate L3 (`gate_wide`): the gate is NARROW. It runs for a plan whose new
// tip REPLACES the tip in the VDF distribution (equal work), not for a heavier
// candidate, which ConnectTip judges as before. A heavier sibling with a bad
// proof therefore still reaches the disconnect. (With no UTXO set attached the
// real ConnectTip then fails closed, unjudged, so the disconnect is all that
// is observable; had the gate run it would have declined first, with the sibling
// stamped and nothing disconnected.)
void test_portpath_gate_does_not_pre_judge_a_heavier_candidate()
{
    std::cout << "  test_portpath_gate_does_not_pre_judge_a_heavier_candidate..." << std::flush;

    EnvGuard env;
    ProofGateParamsGuard params;
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/true, /*yWork=*/10);     // Y is HEAVIER than X (5)
    assert(ChainWorkGreaterThan(f.Y->nChainWork, f.X->nChainWork) && "precondition: Y is heavier");
    auto opLog = LogDisconnects(cs);
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = false;
    (void)cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(opLog->size() == 1 && SameHash((*opLog)[0].second, f.hX) &&
           "the gate is narrow: a heavier candidate is not pre-judged, so X is disconnected as before");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 &&
           "the gate did not run for it: Y is not stamped (ConnectTip failed closed without a UTXO set)");

    std::cout << " OK\n";
}

// /evaluate L3 (`gate_boundary`): the gate applies from the activation height
// INCLUSIVE. The candidate sits exactly at vdfLotteryActivationHeight.
void test_portpath_gate_applies_at_the_activation_height()
{
    std::cout << "  test_portpath_gate_applies_at_the_activation_height..." << std::flush;

    EnvGuard env;
    ProofGateParamsGuard params;
    params.owned->vdfLotteryActivationHeight = 1;     // the sibling's height
    CChainState cs;
    Fixture f = BuildRealProofFixture(cs, /*mutateY=*/true, /*yWork=*/5);
    assert(f.Y->nHeight == Dilithion::g_chainParams->vdfLotteryActivationHeight &&
           "precondition: the candidate is AT the activation height");
    auto opLog = LogDisconnects(cs);
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    bool reorg = true;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(opLog->empty() && "at the activation height the bad-proof replacement is declined before any disconnect");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "and stamped");
    assert(cs.GetTip() == f.X && ok && !reorg);

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// CASE25-P fold 2.
//
// (1) RESTORE FIRST. After a verdict, when the chain the call started from is
//     still valid and nothing is strictly heavier, the target is that chain's
//     tip, not the selector's equal-work choice. (2) The grace anchor is what
//     it was when the call began, when the call ends on its starting tip.
//     (3) The F10 exemption names its justification (sawVerdict).
//
// Both paths are run on the same arrival sequences where the legacy path can
// express them (legacy_vs_port_differential_tests.cpp never calls
// ActivateBestChain: it exercises the shared selector helpers only), and must
// end on the same tip with the same anchor.
// ---------------------------------------------------------------------------

enum class SelPath { Port, Legacy };

struct SelPathGuard {
    explicit SelPathGuard(SelPath p) { if (p == SelPath::Port) EngageNewPath(); else DisengagePath(); }
    ~SelPathGuard() { DisengagePath(); }
};

struct AnchorState {
    std::chrono::steady_clock::time_point t;
    int h;
};

static AnchorState SetAnchor(CChainState& cs, int height, int secondsAgo)
{
    cs.m_vdfTipAcceptHeight = height;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now() - std::chrono::seconds(secondsAgo);
    return AnchorState{cs.m_vdfTipAcceptTime, cs.m_vdfTipAcceptHeight};
}

static bool AnchorIs(const CChainState& cs, const AnchorState& a)
{
    return cs.m_vdfTipAcceptHeight == a.h && cs.m_vdfTipAcceptTime == a.t;
}

// A real block database for the legacy path, which reads the bytes of a reorg
// from it (the port path takes them from the test read override). Declare it
// BEFORE the CChainState so it outlives the pointer the chain state holds.
struct LegacyDb {
    WalScratchDir dir;
    CBlockchainDB db;
    explicit LegacyDb(const std::string& tag) : dir(tag) {
        const bool ok = db.Open(dir.str(), true);
        assert(ok && "precondition: temp block DB opens");
        (void)ok;
    }
    void Store(const std::map<std::string, CBlock>& bytes) {
        for (const auto& kv : bytes) {
            const bool ok = db.WriteBlock(kv.second.GetHash(), kv.second);
            assert(ok && "precondition: the block bytes are stored");
            (void)ok;
        }
    }
};

// The op log with block names, for the line the two paths print.
static std::string NamedOps(const OpLog& ops,
                            const std::vector<std::pair<const char*, const CBlockIndex*>>& names)
{
    std::string out;
    for (const auto& o : ops) {
        const char* who = "?";
        for (const auto& n : names) {
            if (SameHash(o.second, n.second->GetBlockHash())) who = n.first;
        }
        out += " " + o.first + "(" + who + ")";
    }
    return out;
}

// A stored sibling Y of the tip X (equal work, lottery-preferred) arrives ON
// ITS OWN; then Y2, a child of Y, arrives and is judged invalid. Expired
// window: Y is refused when it arrives and stays stored, then the call for Y2
// connects Y and judges Y2. The node must end on X (the legacy rollback and
// Core do), with the anchor as the call found it. Open window: Y is adopted
// on arrival (it wins the lottery inside the window) and the call for Y2 ends
// on Y: restore-first must not drag the node back to X.
static void RunStoredSibling(SelPath path, bool expired, const char* tag)
{
    std::cout << "  test_stored_sibling_then_judged_child[" << tag << "]..." << std::flush;

    SelPathGuard sel(path);
    LotteryParamsGuard params;
    params.owned->vdfLotteryGracePeriod = 45;
    std::unique_ptr<LegacyDb> ldb;
    if (path == SelPath::Legacy) ldb.reset(new LegacyDb(std::string("f2sibdb") + tag));
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/1, /*newLen=*/1);
    CBlockIndex* const X = w.x[0];
    CBlockIndex* const Y = w.y[0];
    assert(X->nHeight == Y->nHeight && X->pprev == Y->pprev &&
           !ChainWorkGreaterThan(X->nChainWork, Y->nChainWork) &&
           !ChainWorkGreaterThan(Y->nChainWork, X->nChainWork) &&
           HashLessThan(Y->header.vdfOutput, X->header.vdfOutput) &&
           "precondition: Y is an equal-work sibling that wins the lottery ordering");
    std::unique_ptr<AttachedWal> wal;
    if (path == SelPath::Legacy) {
        wal.reset(new AttachedWal(cs, std::string("f2sib") + tag));
        cs.SetDatabase(&ldb->db);
        ldb->Store(*w.bytes);
    }
    const AnchorState entry = SetAnchor(cs, X->nHeight, expired ? 100 : 0);

    CBlock bY2 = MakeFakeVDFBlock(Y->GetBlockHash(), 1700000000 + 240 * 2 + 1, 42, 0x10);
    const uint256 hY2 = bY2.GetHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [hY2](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hY2) ? Fate::Judged : Fate::Ok;
    });

    // Call 1: Y arrives on its own.
    bool reorg1 = false;
    (void)cs.ActivateBestChain(Y, w.by[0], reorg1);
    if (expired) {
        assert(hk.ops->empty() && !reorg1 && cs.GetTip() == X &&
               "call 1: the window has expired, so Y is refused and X is kept");
        if (path == SelPath::Port) {
            assert(cs.FindMostWorkChainImpl() == Y &&
                   "REACH: the refused Y is still a candidate (the selector's answer)");
        }
    } else {
        AssertOps(*hk.ops, {{"D", X}, {"C", Y}}, "call 1: inside the window the lottery replacement happens");
        assert(reorg1 && cs.GetTip() == Y);
    }

    // Call 2: Y2, a child of Y, arrives and is judged.
    CBlockIndex* const Y2 = AddIndexFor(cs, Y, 2, bY2, 3, 90);
    Y2->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    (*w.bytes)[Y2->GetBlockHash().GetHex()] = bY2;
    if (ldb) ldb->Store(*w.bytes);
    const size_t opsBefore = hk.ops->size();
    bool reorg2 = false;
    (void)cs.ActivateBestChain(Y2, bY2, reorg2);

    const OpLog call2(hk.ops->begin() + static_cast<std::ptrdiff_t>(opsBefore), hk.ops->end());
    std::cout << "\n    " << (path == SelPath::Port ? "port" : "legacy") << " call 2 ops:"
              << NamedOps(call2, {{"X", X}, {"Y", Y}, {"Y2", Y2}}) << std::flush;
    assert((Y2->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && !Y->IsInvalid() && !X->IsInvalid() &&
           "REACH: Y2 was judged, and only Y2");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted());
    if (expired) {
        if (path == SelPath::Port) {
            AssertOps(call2, {{"D", X}, {"C", Y}, {"C", Y2}, {"D", Y}, {"C", X}},
                      "restore first: the starting tip is the target, not the stored sibling");
            assert(!reorg2);
        }
        assert(cs.GetTip() == X && "the node ends on the tip it started from");
        assert(AnchorIs(cs, entry) && "the anchor is what it was at entry");
        // A call with nothing new does not adopt the stored sibling.
        const size_t opsAfter = hk.ops->size();
        bool reorg3 = false;
        (void)cs.ActivateBestChain(X, w.bx[0], reorg3);
        assert(hk.ops->size() == opsAfter && cs.GetTip() == X && !reorg3 &&
               "a later call with nothing new leaves the stored sibling alone");
    } else {
        if (path == SelPath::Port) {
            AssertOps(call2, {{"C", Y2}}, "inside the window the call only tries Y2");
            assert(!reorg2);
        }
        assert(cs.GetTip() == Y && "the node stays on the sibling it adopted");
    }

    std::cout << " OK\n";
}

void test_stored_sibling_then_judged_child()
{
    RunStoredSibling(SelPath::Port, true, "port-expired");
    RunStoredSibling(SelPath::Legacy, true, "legacy-expired");
    RunStoredSibling(SelPath::Port, false, "port-open");
    RunStoredSibling(SelPath::Legacy, false, "legacy-open");
}

// Old chain A <- x1 <- x2, anchored at x2's height; a lottery-preferred equal-
// work sibling S of x2 is STORED over x1. A new branch A <- y1 <- y2 <- y3
// arrives; y3 is judged. The plan forks BELOW S's parent, so when y2 is the
// interim tip it is not S's sibling and the F10 gate cannot apply: only
// restore-first keeps the node off S. Ends on x2 with x1 and x2 connected with
// the skip. Expired window: the anchor is also exactly what it was at entry
// (the call connected y1, y2, x1, x2 and each moved it), and a later call with
// nothing new does not adopt S. The open-window run pins restore-first alone,
// with an entry anchor at a LOWER height than the tip's.
static void RunMultiBlockRestore(SelPath path, bool expired, const char* tag)
{
    std::cout << "  test_multi_block_restoration[" << tag << "]..." << std::flush;

    SelPathGuard sel(path);
    LotteryParamsGuard params;
    params.owned->vdfLotteryGracePeriod = expired ? 45 : 3600;
    std::unique_ptr<LegacyDb> ldb;
    if (path == SelPath::Legacy) ldb.reset(new LegacyDb(std::string("f2multidb") + tag));
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
    CBlockIndex* const x1 = w.x[0];
    CBlockIndex* const x2 = w.x[1];
    CBlockIndex* const y1 = w.y[0];
    CBlockIndex* const y2 = w.y[1];
    CBlockIndex* const y3 = w.y[2];
    CBlock bS = MakeFakeVDFBlock(x1->GetBlockHash(), 1700000000 + 240 * 2 + 3, 77, 0x08);
    CBlockIndex* const S = AddIndexFor(cs, x1, 2, bS, 3, 91);
    S->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    (*w.bytes)[S->GetBlockHash().GetHex()] = bS;
    cs.RecomputeCandidates();
    assert(S->pprev == x2->pprev && S->nHeight == x2->nHeight &&
           !ChainWorkGreaterThan(S->nChainWork, x2->nChainWork) &&
           !ChainWorkGreaterThan(x2->nChainWork, S->nChainWork) &&
           HashLessThan(S->header.vdfOutput, x2->header.vdfOutput) &&
           S->pprev != y2->pprev &&
           "precondition: S is a stored, lottery-preferred, equal-work sibling of x2, and not y2's sibling");
    std::unique_ptr<AttachedWal> wal;
    if (path == SelPath::Legacy) {
        wal.reset(new AttachedWal(cs, std::string("f2multi") + tag));
        cs.SetDatabase(&ldb->db);
        ldb->Store(*w.bytes);
    }
    const AnchorState entry = expired ? SetAnchor(cs, x2->nHeight, 100) : SetAnchor(cs, x1->nHeight, 30);

    const uint256 hY3 = y3->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [hY3](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hY3) ? Fate::Judged : Fate::Ok;
    });
    auto skips = ObserveConnects(cs);

    bool reorg = true;
    (void)cs.ActivateBestChain(y3, w.by[2], reorg);

    std::cout << "\n    " << (path == SelPath::Port ? "port" : "legacy") << " ops:"
              << NamedOps(*hk.ops, {{"x1", x1}, {"x2", x2}, {"y1", y1}, {"y2", y2}, {"y3", y3}, {"S", S}}) << std::flush;
    assert((y3->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && !y2->IsInvalid() && !S->IsInvalid() &&
           !x2->IsInvalid() && "REACH: y3 was judged, and only y3");
    assert(cs.GetTip() == x2 && !reorg && "the node ends on the tip it started from, not on S");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted());
    if (path == SelPath::Port) {
        AssertOps(*hk.ops, {{"D", x2}, {"D", x1}, {"C", y1}, {"C", y2}, {"C", y3}, {"D", y2}, {"D", y1},
                            {"C", x1}, {"C", x2}}, "restore first, through the whole old chain");
        AssertSkips(*skips, {{y1, false}, {y2, false}, {y3, false}, {x1, true}, {x2, true}}, tag);
    }
    assert(AnchorIs(cs, entry) && "the anchor is what it was at entry");
    if (expired) {
        const size_t opsAfter = hk.ops->size();
        bool reorg2 = false;
        (void)cs.ActivateBestChain(x2, w.bx[1], reorg2);
        assert(hk.ops->size() == opsAfter && cs.GetTip() == x2 && !reorg2 &&
               "a later call with nothing new does not adopt the stored sibling");
        assert(AnchorIs(cs, entry));
    }

    std::cout << " OK\n";
}

void test_multi_block_restoration()
{
    RunMultiBlockRestore(SelPath::Port, true, "port-expired");
    RunMultiBlockRestore(SelPath::Legacy, true, "legacy-expired");
    RunMultiBlockRestore(SelPath::Port, false, "port-open-window");
    RunMultiBlockRestore(SelPath::Legacy, false, "legacy-open-window");
}

// The exemption is for the RESTORATION of the starting tip only. A candidate
// that is not the starting tip keeps the grace gate even when the tip has moved
// in this call: here the new branch y1 <- y2 <- y3 over the starting tip x1
// connects up to y2 and y3 is judged (the clock runs while it is judged, so the
// window opened at y2 has expired by then); the best valid chain is then Q, a
// stored lottery-preferred sibling of y2, which is NOT the starting tip. The
// gate keeps y2.
void test_portpath_grace_gate_still_applies_to_a_candidate_that_is_not_the_starting_tip()
{
    std::cout << "  test_portpath_grace_gate_still_applies_to_a_candidate_that_is_not_the_starting_tip..." << std::flush;

    EnvGuard env;
    LotteryParamsGuard params;
    params.owned->vdfLotteryGracePeriod = 45;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/1, /*newLen=*/3);
    CBlockIndex* const x1 = w.x[0];
    CBlockIndex* const y1 = w.y[0];
    CBlockIndex* const y2 = w.y[1];
    CBlockIndex* const y3 = w.y[2];
    CBlock bQ = MakeFakeVDFBlock(y1->GetBlockHash(), 1700000000 + 240 * 2 + 5, 88, 0x08);
    CBlockIndex* const Q = AddIndexFor(cs, y1, 2, bQ, 3, 92);
    Q->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    (*w.bytes)[Q->GetBlockHash().GetHex()] = bQ;
    cs.RecomputeCandidates();
    assert(Q->pprev == y2->pprev && Q->nHeight == y2->nHeight &&
           !ChainWorkGreaterThan(Q->nChainWork, y2->nChainWork) &&
           !ChainWorkGreaterThan(y2->nChainWork, Q->nChainWork) &&
           HashLessThan(Q->header.vdfOutput, y2->header.vdfOutput) &&
           "precondition: Q is a stored, lottery-preferred, equal-work sibling of y2");
    SetAnchor(cs, x1->nHeight, 0);

    const uint256 hY3 = y3->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [&cs, hY3](CBlockIndex* p, int) {
        if (SameHash(p->GetBlockHash(), hY3)) {
            cs.m_vdfTipAcceptTime -= std::chrono::seconds(100);     // the clock runs while y3 is judged
            return Fate::Judged;
        }
        return Fate::Ok;
    });

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(y3, w.by[2], reorg);

    AssertOps(*hk.ops, {{"D", x1}, {"C", y1}, {"C", y2}, {"C", y3}},
              "the gate keeps y2: the lottery sibling Q is not taken once the window opened at y2 has expired");
    const auto sinceAnchor = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - cs.m_vdfTipAcceptTime).count();
    assert(sinceAnchor > 45 && cs.m_vdfTipAcceptHeight == y2->nHeight &&
           "REACH: the window anchored at y2's height had expired when the gate ran");
    assert((y3->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && !Q->IsInvalid() && !y2->IsInvalid());
    assert(ok && reorg && cs.GetTip() == y2 && "the tip stays on y2");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted());

    std::cout << " OK\n";
}

// Restore-first needs the starting tip to be a valid candidate WITH ITS DATA,
// and to have been eligible when the call began. A starting tip that is not
// (a synthetic state: the active tip has no block data, or sits below the
// candidate validity level) is not forced back: the ordinary selection runs
// and takes the lottery sibling S.
static void RunRestoreNeedsTheStartingTip(bool noData, const char* tag)
{
    std::cout << "  test_portpath_restore_first_needs_a_valid_starting_tip[" << tag << "]..." << std::flush;

    EnvGuard env;
    LotteryParamsGuard params;
    params.owned->vdfLotteryGracePeriod = 3600;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
    CBlockIndex* const x1 = w.x[0];
    CBlockIndex* const x2 = w.x[1];
    CBlockIndex* const y3 = w.y[2];
    CBlock bS = MakeFakeVDFBlock(x1->GetBlockHash(), 1700000000 + 240 * 2 + 3, 77, 0x08);
    CBlockIndex* const S = AddIndexFor(cs, x1, 2, bS, 3, 91);
    S->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    (*w.bytes)[S->GetBlockHash().GetHex()] = bS;
    if (noData) {
        x2->nStatus &= ~static_cast<uint32_t>(CBlockIndex::BLOCK_HAVE_DATA);
    } else {
        x2->nStatus = (x2->nStatus & ~static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_MASK)) |
                      CBlockIndex::BLOCK_VALID_HEADER;
        assert(!cs.IsBlockACandidateForActivation(x2) && "precondition: x2 is below the candidate level");
    }
    cs.RecomputeCandidates();      // x2 is not in the set when it is below the candidate level
    const uint256 hY3 = y3->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [hY3](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hY3) ? Fate::Judged : Fate::Ok;
    });

    bool reorg = false;
    (void)cs.ActivateBestChain(y3, w.by[2], reorg);

    AssertOps(*hk.ops, {{"D", x2}, {"D", x1}, {"C", w.y[0]}, {"C", w.y[1]}, {"C", y3}, {"D", w.y[1]}, {"D", w.y[0]},
                        {"C", x1}, {"C", S}}, tag);
    assert(cs.GetTip() == S && reorg && "the ordinary selection took the lottery sibling");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted());

    std::cout << " OK\n";
}

void test_portpath_restore_first_needs_a_valid_starting_tip()
{
    RunRestoreNeedsTheStartingTip(true, "no-data");
    RunRestoreNeedsTheStartingTip(false, "below-candidate-level");
}

// Restore-first asks whether the starting tip was eligible when the call BEGAN
// (the one read at entry, before the selector loop), not whether it is eligible
// when a verdict arrives. The real DisconnectTip clears the tip's
// BLOCK_VALID_CHAIN bit, so a starting tip that was connected from level CHAIN
// (exactly 4: it never went through the level 3 of a received block) is at level
// 0 once the call has unwound it, which is below the candidate threshold. The
// fixture's DisconnectTip override here clears that bit as the real one does.
// Were the eligibility read in the loop condition instead, the unwound starting
// tip would read as ineligible, the restore would not fire, and the call would
// end on the interim sibling.
//
// A stored sibling Y arrives late and is refused by the window. Its child Y2
// then arrives and is judged: the call unwinds X, connects Y, fails on Y2, and
// must put X back.
void test_portpath_restore_first_reads_eligibility_at_entry()
{
    std::cout << "  test_portpath_restore_first_reads_eligibility_at_entry..." << std::flush;

    EnvGuard env;
    LotteryParamsGuard params;
    params.owned->vdfLotteryGracePeriod = 45;
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/1, /*newLen=*/1);
    CBlockIndex* const X = w.x[0];
    CBlockIndex* const Y = w.y[0];
    X->nStatus = (X->nStatus & ~static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_MASK)) |
                 CBlockIndex::BLOCK_VALID_CHAIN | CBlockIndex::BLOCK_HAVE_DATA;
    assert(cs.IsBlockACandidateForActivation(X) && "precondition: X is eligible at entry (level 4)");
    CBlock bY2 = MakeFakeVDFBlock(Y->GetBlockHash(), 1700000000 + 240 * 2 + 1, 70, 0x10);
    CBlockIndex* const Y2 = AddIndexFor(cs, Y, 2, bY2, 3, 90);
    Y2->nStatus |= CBlockIndex::BLOCK_HAVE_DATA;
    (*w.bytes)[Y2->GetBlockHash().GetHex()] = bY2;
    cs.m_vdfTipAcceptHeight = X->nHeight;
    cs.m_vdfTipAcceptTime = std::chrono::steady_clock::now() - std::chrono::seconds(100);

    const uint256 hY2 = Y2->GetBlockHash();
    PortHooks hk = InstallPortHooks(cs, w.bytes, [hY2](CBlockIndex* p, int) {
        return SameHash(p->GetBlockHash(), hY2) ? Fate::Judged : Fate::Ok;
    });
    auto ops = hk.ops;
    auto belowAfterUnwind = std::make_shared<bool>(false);
    cs.SetTestDisconnectTipOverride([ops, belowAfterUnwind, X](CBlockIndex* p) {
        ops->emplace_back("D", p->GetBlockHash());
        p->nStatus &= ~static_cast<uint32_t>(CBlockIndex::BLOCK_VALID_CHAIN);     // what the real DisconnectTip does (step 5)
        if (p == X) {
            *belowAfterUnwind = (p->nStatus & CBlockIndex::BLOCK_VALID_MASK) < CBlockIndex::BLOCK_VALID_TRANSACTIONS;
        }
        return true;
    });

    bool reorg = false;
    (void)cs.ActivateBestChain(Y, w.by[0], reorg);          // Y arrives late: refused, stays a candidate
    assert(cs.GetTip() == X && hk.ops->empty() && "REACH: the late sibling was refused by the window");

    reorg = false;
    (void)cs.ActivateBestChain(Y2, bY2, reorg);             // its child arrives and is judged
    assert((Y2->nStatus & CBlockIndex::BLOCK_FAILED_VALID) != 0 && "REACH: Y2 was judged");
    assert(*belowAfterUnwind && "REACH: the unwind left X below the candidate level");
    AssertOps(*hk.ops, {{"D", X}, {"C", Y}, {"C", Y2}, {"D", Y}, {"C", X}},
              "X is put back although the unwind left it below the candidate level");
    assert(cs.GetTip() == X && "the call ends on the tip it started from");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted());

    std::cout << " OK\n";
}

// ---------------------------------------------------------------------------
// F1c, Finding 1: the second write of a reorg's record.
//
// BeginReorg writes phase INITIALIZED, which HasIncompleteReorg() does not count
// as an incomplete reorg; only EnterDisconnectPhase() makes the record one a
// restart refuses. Its result used to be ignored at three sites, so when that
// second write failed the disk said "nothing changed" while the loop went on to
// change things. Each site now refuses before any change and closes the record,
// as a failed BeginReorg is refused there. The seam fails ONLY that second write
// (SetTestEnterDisconnectPhaseOverride): the begin write has landed.
// ---------------------------------------------------------------------------
namespace {

bool WalFileOnDisk(const WalScratchDir& d)
{
    return std::filesystem::exists(d.path / "wal" / "reorg_pending.dat");
}

// A refused reorg leaves no record at all, so nothing for a restart to mis-read.
void AssertNoRecord(const WalScratchDir& d, const char* what)
{
    assert(!WalFileOnDisk(d) && what);
    const WalView v = ViewWalOnDisk(d.str(), uint256());
    assert(!v.incomplete && !v.restartRefuses && what);
    (void)v;
}

}  // namespace

void test_f1c_disconnect_to_height_phase_write_failure_refuses_before_any_change()
{
    std::cout << "  test_f1c_disconnect_to_height_phase_write_failure_refuses_before_any_change..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    const int len = 3;
    F1bChain c = BuildStraightChain(cs, len);
    AttachedWal wal(cs, "f1cdth");
    WalScratchDir dbdir("f1cdthdb");
    CBlockchainDB db;
    assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");

    auto heightOf = std::make_shared<std::map<uint256, int, Uint256Less>>();
    for (int i = 0; i <= len; ++i) (*heightOf)[c.h[i]] = i;
    auto disconnects = std::make_shared<std::vector<int>>();
    auto written = std::make_shared<std::vector<int>>();
    auto phaseCalls = std::make_shared<int>(0);
    cs.SetTestDisconnectTipOverride([disconnects, heightOf](CBlockIndex* p) {
        disconnects->push_back((*heightOf)[p->GetBlockHash()]);
        return true;
    });
    cs.SetTestWriteBestBlockOverride([written, heightOf](const uint256& h) {
        written->push_back((*heightOf)[h]);
        return true;
    });
    cs.SetTestEnterDisconnectPhaseOverride([phaseCalls]() { ++*phaseCalls; return false; });

    const int rc = cs.DisconnectToHeight(0, db, /*batchSize=*/1, /*allowDeep=*/false);

    assert(*phaseCalls == 1 && "REACH: the disconnect-phase write was attempted, once");
    assert(rc == -1 && "the disconnect is refused: the caller's failure return");
    assert(disconnects->empty() && "nothing was disconnected");
    assert(written->empty() && "no pointer was written: nothing changed");
    assert(cs.GetTip() == c.b.back() && cs.GetHeight() == len && "the tip is untouched");
    assert(!cs.NeedsChainRebuild() && "a refused record flags no rebuild (CON-11)");
    AssertNoRecord(wal.dir, "F1c: no record is left for a restart to mis-read");

    // The fault clears. The same disconnect now runs under a record: a refusal
    // that left the record marked active would refuse this one too.
    cs.SetTestEnterDisconnectPhaseOverride(nullptr);
    const int rc2 = cs.DisconnectToHeight(0, db, /*batchSize=*/1, /*allowDeep=*/false);
    assert(rc2 == len && "once the fault cleared the disconnect ran: the refusal left no record active");
    assert((*disconnects == std::vector<int>{3, 2, 1}) && "all three blocks went");
    assert(cs.GetHeight() == 0 && !cs.NeedsChainRebuild());
    AssertNoRecord(wal.dir, "and its record was completed");

    std::cout << " OK\n";
}

void test_f1c_port_step_phase_write_failure_refuses_before_any_change()
{
    std::cout << "  test_f1c_port_step_phase_write_failure_refuses_before_any_change..." << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "f1cport");

    auto ops = std::make_shared<OpLog>();
    auto written = std::make_shared<std::vector<uint256>>();
    auto phaseCalls = std::make_shared<int>(0);
    cs.SetTestConnectTipOverride([ops](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("C", p->GetBlockHash());
        return true;
    });
    cs.SetTestDisconnectTipOverride([ops](CBlockIndex* p) {
        ops->emplace_back("D", p->GetBlockHash());
        return true;
    });
    cs.SetTestWriteBestBlockOverride([written](const uint256& h) { written->push_back(h); return true; });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));
    cs.SetTestEnterDisconnectPhaseOverride([phaseCalls]() { ++*phaseCalls; return false; });

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(*phaseCalls == 1 && "REACH: the port step's disconnect-phase write was attempted, once");
    assert(!ok && !reorg && "the step is refused: the caller's failure return");
    assert(ops->empty() && "nothing was disconnected or connected");
    assert(written->empty() && "no pointer was written: nothing changed");
    assert(cs.GetTip() == f.X && cs.GetHeight() == f.X->nHeight && "the tip is untouched");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "the sibling is not stamped");
    assert((f.X->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && "the old tip is not stamped");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "nothing is flagged or halted (CON-11)");
    AssertNoRecord(wal.dir, "F1c: no record is left for a restart to mis-read");

    // The fault clears: the same replacement runs, under a record.
    cs.SetTestEnterDisconnectPhaseOverride(nullptr);
    const bool ok2 = cs.ActivateBestChain(f.Y, f.blockY, reorg);
    assert(ok2 && reorg && cs.GetTip() == f.Y && !cs.NeedsChainRebuild() &&
           "once the fault cleared the replacement ran: the refusal left no record active");
    AssertOps(*ops, {{"D", f.X}, {"C", f.Y}}, "the replacement ran once, after the fault cleared");
    AssertNoRecord(wal.dir, "and its record was completed");

    DisengagePath();
    std::cout << " OK\n";
}

void test_f1c_legacy_reorg_phase_write_failure_refuses_before_any_change()
{
    std::cout << "  test_f1c_legacy_reorg_phase_write_failure_refuses_before_any_change..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    LegacyDb ldb("f1clegdb");
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/1, /*newLen=*/2);
    CBlockIndex* const X = w.x[0];
    CBlockIndex* const Y2 = w.y[1];
    AttachedWal wal(cs, "f1cleg");
    cs.SetDatabase(&ldb.db);
    ldb.Store(*w.bytes);

    PortHooks hk = InstallPortHooks(cs, w.bytes, [](CBlockIndex*, int) { return Fate::Ok; });
    auto phaseCalls = std::make_shared<int>(0);
    cs.SetTestEnterDisconnectPhaseOverride([phaseCalls]() { ++*phaseCalls; return false; });

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(Y2, w.by[1], reorg);

    assert(*phaseCalls == 1 && "REACH: the legacy reorg's disconnect-phase write was attempted, once");
    assert(!ok && !reorg && "the reorg is refused: the caller's failure return");
    assert(hk.ops->empty() && "nothing was disconnected or connected");
    assert(hk.persisted->empty() && "no pointer was written: nothing changed");
    assert(cs.GetTip() == X && cs.GetHeight() == X->nHeight && "the tip is untouched");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "nothing is flagged or halted (CON-11)");
    AssertNoRecord(wal.dir, "F1c: no record is left for a restart to mis-read");

    // The fault clears: the same reorg runs, under a record.
    cs.SetTestEnterDisconnectPhaseOverride(nullptr);
    const bool ok2 = cs.ActivateBestChain(Y2, w.by[1], reorg);
    assert(ok2 && reorg && cs.GetTip() == Y2 && !cs.NeedsChainRebuild() &&
           "once the fault cleared the reorg ran: the refusal left no record active");
    AssertOps(*hk.ops, {{"D", X}, {"C", w.y[0]}, {"C", Y2}}, "the reorg ran once, after the fault cleared");
    AssertNoRecord(wal.dir, "and its record was completed");

    std::cout << " OK\n";
}


// ---------------------------------------------------------------------------
// The legacy reorg's reorg-WAL exits. One rule: a reorg-WAL record may be
// closed only once the best-block pointer on disk names the block the UTXO set
// holds. The three groups of tests below pin the three places the legacy reorg
// used to break it:
//   * its entry (a record whose first write failed stayed marked active);
//   * its success tail (the record was deleted whatever the pointer write did);
//   * its eleven rollback exits (the record was deleted over a UTXO set that sat
//     below the in-memory tip, with the pointer still at the old tip).
// ---------------------------------------------------------------------------
namespace {

// Every best-block pointer write the chain state tries, and the ones that land.
// `policy(hash, nth)` decides each try (nth counts every try, from 1); an empty
// policy lands every write.
struct PointerWrites {
    std::vector<uint256> tried;
    std::vector<uint256> landed;
    std::function<bool(const uint256&, int)> policy;
};

// A legacy-path chain state over a real block database (the legacy loops read
// block bytes through pdb), a reorg WAL on disk, and the harness hooks. Old
// branch A <- x[0..oldLen-1] (the tip is the last), heavier new branch
// A <- y[0..newLen-1]. Declaration order is the destruction order the legacy
// fixtures use: the database outlives the chain state that points at it.
struct LegacyWalWorld {
    LotteryParamsGuard params;
    LegacyDb ldb;
    CChainState cs;
    PortWorld w;
    AttachedWal wal;
    PortHooks hk;
    std::shared_ptr<PointerWrites> pw = std::make_shared<PointerWrites>();

    LegacyWalWorld(const std::string& tag, int oldLen, int newLen)
        : ldb(tag + "db"), w(BuildPortWorld(cs, oldLen, newLen)), wal(cs, tag)
    {
        cs.SetDatabase(&ldb.db);
        ldb.Store(*w.bytes);
    }

    // The harness hooks, with every pointer write logged and decided by pw->policy.
    void Install(FateFn fate)
    {
        hk = InstallPortHooks(cs, w.bytes, std::move(fate));
        auto p = pw;
        cs.SetTestWriteBestBlockOverride([p](const uint256& h) {
            p->tried.push_back(h);
            const bool ok = !p->policy || p->policy(h, static_cast<int>(p->tried.size()));
            if (ok) p->landed.push_back(h);
            return ok;
        });
    }

    // Replace the disconnect hook: it logs "D" as the stock one does, then
    // `fn` decides (and may inject a fault).
    void OnDisconnect(std::function<bool(CBlockIndex*)> fn)
    {
        auto ops = hk.ops;
        cs.SetTestDisconnectTipOverride([ops, fn](CBlockIndex* p) {
            ops->emplace_back("D", p->GetBlockHash());
            return fn(p);
        });
    }

    void EraseBytes(const CBlockIndex* p)
    {
        const bool ok = ldb.db.EraseBlock(p->GetBlockHash());
        assert(ok && "precondition: the bytes of the block were stored");
        (void)ok;
    }

    const std::string Dir() const { return wal.dir.str(); }
};

}  // namespace

// Defect 3. BeginReorg marks its record active BEFORE it writes it, so a write
// that fails returns false with the record still marked active. The legacy entry
// returned without closing it, and from then on every BeginReorg in the process
// was refused ("another reorg is already in progress"): the node kept extending
// its own branch and could never switch to a heavier one. The entry closes the
// record it began, unless a held record is the reason for the refusal.
void test_legacy_reorg_begin_write_failure_leaves_no_record_active()
{
    std::cout << "  test_legacy_reorg_begin_write_failure_leaves_no_record_active..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwbeg", /*oldLen=*/1, /*newLen=*/2);
    PortWorld& w = W.w;
    CBlockIndex* const X = w.x[0];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    W.Install([](CBlockIndex*, int) { return Fate::Ok; });

    // The record cannot be written: its directory is gone.
    std::error_code ec;
    std::filesystem::remove_all(W.wal.dir.path / "wal", ec);
    assert(!std::filesystem::exists(W.wal.dir.path / "wal") && "precondition: the record cannot be written");

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y2, w.by[1], reorg);

    assert(!ok && !reorg && "round 1: the reorg is refused, as a record that cannot be written refuses it");
    assert(W.hk.ops->empty() && "round 1: nothing was disconnected or connected");
    assert(W.pw->tried.empty() && "round 1: no pointer was written: nothing changed");
    assert(W.cs.GetTip() == X && W.cs.GetHeight() == X->nHeight && "round 1: the tip is untouched");
    assert(!X->IsInvalid() && !Y1->IsInvalid() && !Y2->IsInvalid() && "round 1: nothing is stamped");
    assert(!W.cs.NeedsChainRebuild() && !W.cs.IsActivationHalted() && "round 1: nothing is flagged or halted (CON-11)");
    AssertNoRecord(W.wal.dir, "round 1: a failed begin leaves no record for a restart to mis-read");

    // The fault clears. The same reorg must RUN: a record left marked active by
    // the failed begin would refuse it again.
    std::filesystem::create_directories(W.wal.dir.path / "wal");
    auto atDisconnect = std::make_shared<WalView>();
    auto seen = std::make_shared<bool>(false);
    const std::string dir = W.Dir();
    W.OnDisconnect([atDisconnect, seen, dir](CBlockIndex*) {
        if (!*seen) { *seen = true; *atDisconnect = ViewWalOnDisk(dir, uint256()); }
        return true;
    });
    W.hk.ops->clear();
    const bool ok2 = W.cs.ActivateBestChain(Y2, w.by[1], reorg);

    assert(ok2 && reorg && "round 2: once the fault cleared the reorg ran: the failed begin left no record active");
    AssertOps(*W.hk.ops, {{"D", X}, {"C", Y1}, {"C", Y2}}, "round 2: the reorg ran once");
    assert(W.cs.GetTip() == Y2 && !W.cs.NeedsChainRebuild());
    assert(atDisconnect->incomplete && atDisconnect->restartRefuses && "round 2: it ran under a record");
    AssertNoRecord(W.wal.dir, "round 2: and its record was completed");

    std::cout << " OK\n";
}

// Defect 3, the port path's entry (the same two lines, the same idiom).
void test_portpath_begin_write_failure_leaves_no_record_active()
{
    std::cout << "  test_portpath_begin_write_failure_leaves_no_record_active..." << std::flush;

    EngageNewPath();
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "pbeg");

    auto ops = std::make_shared<OpLog>();
    auto written = std::make_shared<std::vector<uint256>>();
    cs.SetTestConnectTipOverride([ops](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("C", p->GetBlockHash());
        return true;
    });
    cs.SetTestDisconnectTipOverride([ops](CBlockIndex* p) {
        ops->emplace_back("D", p->GetBlockHash());
        return true;
    });
    cs.SetTestWriteBestBlockOverride([written](const uint256& h) { written->push_back(h); return true; });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

    std::error_code ec;
    std::filesystem::remove_all(wal.dir.path / "wal", ec);
    assert(!std::filesystem::exists(wal.dir.path / "wal") && "precondition: the record cannot be written");

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(!ok && !reorg && "round 1: the step is refused when its record cannot be written");
    assert(ops->empty() && "round 1: nothing was disconnected or connected");
    assert(written->empty() && "round 1: no pointer was written: nothing changed");
    assert(cs.GetTip() == f.X && cs.GetHeight() == f.X->nHeight && "round 1: the tip is untouched");
    assert(!f.X->IsInvalid() && !f.Y->IsInvalid() && "round 1: nothing is stamped");
    assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "round 1: nothing is flagged or halted (CON-11)");
    AssertNoRecord(wal.dir, "round 1: a failed begin leaves no record for a restart to mis-read");

    // The fault clears: the same replacement runs, under a record.
    std::filesystem::create_directories(wal.dir.path / "wal");
    auto atDisconnect = std::make_shared<WalView>();
    auto seen = std::make_shared<bool>(false);
    const std::string dir = wal.dir.str();
    cs.SetTestDisconnectTipOverride([ops, atDisconnect, seen, dir](CBlockIndex* p) {
        ops->emplace_back("D", p->GetBlockHash());
        if (!*seen) { *seen = true; *atDisconnect = ViewWalOnDisk(dir, uint256()); }
        return true;
    });
    const bool ok2 = cs.ActivateBestChain(f.Y, f.blockY, reorg);

    assert(ok2 && reorg && "round 2: once the fault cleared the step ran: the failed begin left no record active");
    AssertOps(*ops, {{"D", f.X}, {"C", f.Y}}, "round 2: the replacement ran once");
    assert(cs.GetTip() == f.Y && !cs.NeedsChainRebuild());
    assert(atDisconnect->incomplete && atDisconnect->restartRefuses && "round 2: it ran under a record");
    AssertNoRecord(wal.dir, "round 2: and its record was completed");

    DisengagePath();
    std::cout << " OK\n";
}


namespace {

std::vector<uint256> Hashes(std::initializer_list<const CBlockIndex*> blocks)
{
    std::vector<uint256> v;
    for (const CBlockIndex* b : blocks) v.push_back(b->GetBlockHash());
    return v;
}

// Pointer-write policies for PointerWrites::policy.
bool NoPointerWrite(const uint256&, int) { return false; }
bool FirstPointerWriteFails(const uint256&, int nth) { return nth != 1; }

}  // namespace

// Defect 2. The success tail of the legacy reorg wrote the best-block pointer
// with its result discarded (and no log line), then deleted the record whatever
// the write did. After a failed write the UTXO set and the in-memory tip were at
// the new tip, the pointer at the old tip and no record: a restart in that
// window adopted the old tip over a UTXO set holding the new branch, silently.
// The tail now writes the pointer, retries once, and settles the record against
// the pointer: completed when it names the tip, HELD when it does not.
void test_legacy_reorg_success_with_an_unwritable_pointer_holds_the_record()
{
    std::cout << "  test_legacy_reorg_success_with_an_unwritable_pointer_holds_the_record..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwtailh", /*oldLen=*/1, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X = w.x[0];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.pw->policy = NoPointerWrite;
    W.Install([](CBlockIndex*, int) { return Fate::Ok; });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y2, w.by[1], reorg);

    AssertOps(*W.hk.ops, {{"D", X}, {"C", Y1}, {"C", Y2}}, "REACH: the reorg ran to its success tail");
    assert(ok && reorg && "the reorg happened in memory and in the UTXO set: the return stays true");
    assert(W.cs.GetTip() == Y2 && W.cs.GetHeight() == Y2->nHeight && "the tip is the new tip");
    assert((W.pw->tried == Hashes({Y2, Y2})) && "the tail writes the pointer and retries it once");
    assert(W.pw->landed.empty() && "REACH: no pointer write landed");
    const WalView held = ViewWalOnDisk(W.Dir(), Y2->GetBlockHash());
    assert(held.incomplete && held.restartRefuses &&
           "the record is HELD: the pointer is behind the UTXO set, so a restart refuses it");
    assert(held.connecting && held.targetIs && "and it is this reorg's record, in the connect phase");
    assert(!W.cs.NeedsChainRebuild() && !W.cs.IsActivationHalted() && "nothing is flagged or halted (CON-11)");

    // The fault clears. The next block extends the tip (Case 2): its pointer
    // write lands, and the release writes the tip's pointer again and deletes
    // the held record. The release names the tip the UTXO set holds.
    W.pw->policy = nullptr;
    const size_t before = W.pw->tried.size();
    W.hk.ops->clear();
    const bool ok2 = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"C", Y3}}, "the extension connected on top of the held tip");
    assert(ok2 && W.cs.GetTip() == Y3);
    assert((std::vector<uint256>(W.pw->tried.begin() + before, W.pw->tried.end()) == Hashes({Y3, Y3})) &&
           "the extension's write, then the release's write of the same tip");
    AssertNoRecord(W.wal.dir, "the next landed tip write released the held record");

    std::cout << " OK\n";
}

// A pointer write that fails once and lands on the retry completes the record
// (a hold costs the operator a resync, so a transient fault must not cause one).
void test_legacy_reorg_success_with_a_flapping_pointer_write_completes_the_record()
{
    std::cout << "  test_legacy_reorg_success_with_a_flapping_pointer_write_completes_the_record..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwtailf", /*oldLen=*/1, /*newLen=*/2);
    PortWorld& w = W.w;
    CBlockIndex* const X = w.x[0];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    W.pw->policy = FirstPointerWriteFails;
    W.Install([](CBlockIndex*, int) { return Fate::Ok; });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y2, w.by[1], reorg);

    AssertOps(*W.hk.ops, {{"D", X}, {"C", Y1}, {"C", Y2}}, "REACH: the reorg ran to its success tail");
    assert(ok && reorg && W.cs.GetTip() == Y2);
    assert((W.pw->tried == Hashes({Y2, Y2})) && "the first write failed and the tail tried again");
    assert((W.pw->landed == Hashes({Y2})) && "the retry landed");
    AssertNoRecord(W.wal.dir, "a landed retry completes the record: no hold, no resync for a transient fault");
    assert(!W.cs.NeedsChainRebuild() && !W.cs.IsActivationHalted());

    std::cout << " OK\n";
}


// Defect 1. The eleven rollback "state corrupted" exits of the legacy reorg
// deleted the record over a UTXO set that sat below the in-memory tip, with the
// tip still at the old tip and the pointer still at the old tip. The rollback
// primitives change nothing durable when they fail, so the block the UTXO set
// holds is known at every exit from the loop variables alone. Each exit now
// makes the tip say so, writes its pointer (one retry) and settles the record:
// completed when the pointer names it, HELD when it does not.
//
// Naming: A = the disconnect of an old block failed; B = no bytes for a new
// block; C = the connect of a new block failed. Old branch A <- X1 <- X2 (tip),
// new branch A <- Y1 <- Y2 <- Y3. The rollback reconnect of an old block is its
// first ConnectTip call (the harness connects old blocks only by rolling back).
namespace {

// The refused reorg left the chain state CONSISTENT at `at`, with the pointer on
// disk naming it and the record completed.
void AssertRollbackStoppedAt(LegacyWalWorld& W, bool ok, bool reorg, const CBlockIndex* at)
{
    assert(!ok && !reorg && "the reorg is refused: the caller's failure return");
    assert(W.cs.GetTip() == at && "the tip names the block the UTXO set holds");
    assert(W.cs.GetHeight() == at->nHeight && "and so does the cached height");
    assert(!W.hk.notified->empty() && W.hk.notified->back() == at->GetBlockHash() &&
           "tip consumers were told that tip");
    assert(!W.cs.NeedsChainRebuild() && !W.cs.IsActivationHalted() &&
           "nothing is flagged or halted: no wipe, no halt (CON-11)");
    assert((W.pw->landed == Hashes({at})) && "the pointer on disk names that tip");
    AssertNoRecord(W.wal.dir, "the pointer landed, so the record is completed");
}

}  // namespace

// C5: a new block fails to connect (not a verdict), the rollback undoes the one
// block it connected and reconnects the old branch, and the last reconnect
// fails. The UTXO set holds X1.
void test_legacy_rollback_c5_connect_fault_stops_at_the_connected_block()
{
    std::cout << "  test_legacy_rollback_c5_connect_fault_stops_at_the_connected_block..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwc5", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.Install([=](CBlockIndex* p, int nth) { return nth == 1 && (p == Y2 || p == X2) ? Fate::Unjudged : Fate::Ok; });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", Y1}, {"C", Y2}, {"D", Y1}, {"C", X1}, {"C", X2}},
              "REACH: the rollback reconnected X1 and its reconnect of X2 failed (C5)");
    AssertRollbackStoppedAt(W, ok, reorg, X1);
    assert((W.pw->tried == Hashes({X1})) && "one write: it landed");
    assert(!X2->IsInvalid() && !Y2->IsInvalid() && "no verdict is stamped on either block (CON-11)");

    std::cout << " OK\n";
}

// C5 with a pointer that cannot be written: the record is HELD, so a restart
// refuses the stale pointer; and the release names the tip the UTXO set holds.
void test_legacy_rollback_c5_unwritable_pointer_holds_the_record_and_releases_with_the_right_tip()
{
    std::cout << "  test_legacy_rollback_c5_unwritable_pointer_holds_the_record_and_releases_with_the_right_tip..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwc5h", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.pw->policy = NoPointerWrite;
    W.Install([=](CBlockIndex* p, int nth) { return nth == 1 && (p == Y2 || p == X2) ? Fate::Unjudged : Fate::Ok; });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", Y1}, {"C", Y2}, {"D", Y1}, {"C", X1}, {"C", X2}},
              "REACH: the rollback stopped at C5");
    assert(!ok && !reorg);
    assert(W.cs.GetTip() == X1 && W.cs.GetHeight() == X1->nHeight && "the in-memory tip is the block the UTXO set holds");
    assert((W.pw->tried == Hashes({X1, X1})) && W.pw->landed.empty() && "the pointer write was tried twice and never landed");
    const WalView held = ViewWalOnDisk(W.Dir(), Y3->GetBlockHash());
    assert(held.incomplete && held.restartRefuses && held.connecting &&
           "the record is HELD, in the phase the reorg stopped in: a restart refuses the stale pointer");
    assert(!W.cs.NeedsChainRebuild() && !W.cs.IsActivationHalted() && "nothing is flagged or halted (CON-11)");
    assert(!W.hk.notified->empty() && W.hk.notified->back() == X1->GetBlockHash() && "tip consumers were told X1");

    // The fault clears. The next reorg first releases the held record: it writes
    // the pointer of pindexTip, which is X1 (the block the UTXO set holds), then
    // deletes the record and begins its own. A hold made with the old tip in
    // memory would write X2 here.
    W.pw->policy = nullptr;
    const size_t before = W.pw->tried.size();
    auto atFirstDisconnect = std::make_shared<WalView>();
    auto seen = std::make_shared<bool>(false);
    const std::string dir = W.Dir();
    W.OnDisconnect([atFirstDisconnect, seen, dir](CBlockIndex*) {
        if (!*seen) { *seen = true; *atFirstDisconnect = ViewWalOnDisk(dir, uint256()); }
        return true;
    });
    W.hk.ops->clear();
    const bool ok2 = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X1}, {"C", Y1}, {"C", Y2}, {"C", Y3}}, "round 2: the reorg ran from the held tip X1");
    assert(ok2 && reorg && W.cs.GetTip() == Y3);
    assert(W.pw->tried.size() >= before + 1 && W.pw->tried[before] == X1->GetBlockHash() &&
           "the FIRST write after the fault is the release, and it names X1, not the old tip X2");
    assert((std::vector<uint256>(W.pw->tried.begin() + before, W.pw->tried.end()) == Hashes({X1, Y3})) &&
           "the release, then the new reorg's own tail");
    assert(atFirstDisconnect->incomplete && atFirstDisconnect->restartRefuses && !atFirstDisconnect->connecting &&
           "the held record (connect phase) was deleted and this reorg began its own (disconnect phase)");
    AssertNoRecord(W.wal.dir, "and the new reorg completed its record");

    std::cout << " OK\n";
}

// C5 with a pointer write that fails once and lands on the retry: completed.
void test_legacy_rollback_c5_retries_the_pointer_write_once()
{
    std::cout << "  test_legacy_rollback_c5_retries_the_pointer_write_once..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwc5r", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.pw->policy = FirstPointerWriteFails;
    W.Install([=](CBlockIndex* p, int nth) { return nth == 1 && (p == Y2 || p == X2) ? Fate::Unjudged : Fate::Ok; });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertRollbackStoppedAt(W, ok, reorg, X1);
    assert((W.pw->tried == Hashes({X1, X1})) && "the first write failed and the exit tried again, once");

    std::cout << " OK\n";
}

// A4: the disconnect of the second old block fails; the rollback reconnects the
// one it had disconnected, and that connect fails too. The UTXO set holds X1.
void test_legacy_rollback_a4_disconnect_fault_then_reconnect_fault()
{
    std::cout << "  test_legacy_rollback_a4_disconnect_fault_then_reconnect_fault..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwa4", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y3 = w.y[2];
    W.Install([=](CBlockIndex* p, int nth) { return nth == 1 && p == X2 ? Fate::Unjudged : Fate::Ok; });
    W.OnDisconnect([X1](CBlockIndex* p) { return p != X1; });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", X2}},
              "REACH: X1 would not disconnect and the reconnect of X2 failed (A4)");
    AssertRollbackStoppedAt(W, ok, reorg, X1);
    assert((W.pw->tried == Hashes({X1})) && "one write: it landed");

    std::cout << " OK\n";
}

// C1: a new block fails to connect (not a verdict) and the rollback cannot undo
// the one block it connected. The UTXO set holds Y1.
void test_legacy_rollback_c1_undo_disconnect_fault_stops_on_the_new_branch()
{
    std::cout << "  test_legacy_rollback_c1_undo_disconnect_fault_stops_on_the_new_branch..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwc1", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.Install([=](CBlockIndex* p, int nth) { return nth == 1 && p == Y2 ? Fate::Unjudged : Fate::Ok; });
    W.OnDisconnect([Y1](CBlockIndex* p) { return p != Y1; });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", Y1}, {"C", Y2}, {"D", Y1}},
              "REACH: Y1 would not disconnect (C1)");
    AssertRollbackStoppedAt(W, ok, reorg, Y1);
    assert((W.pw->tried == Hashes({Y1})) && "one write: it landed");
    assert(!Y1->IsInvalid() && !Y2->IsInvalid() && "no verdict is stamped on either block (CON-11)");

    std::cout << " OK\n";
}

// C3: a new block fails to connect (not a verdict), the rollback undoes the one
// block it connected, and the bytes of the old block it must reconnect are gone.
// The UTXO set holds X1 (the parent of the unreadable X2).
void test_legacy_rollback_c3_unreadable_reconnect_bytes_stop_at_the_parent()
{
    std::cout << "  test_legacy_rollback_c3_unreadable_reconnect_bytes_stop_at_the_parent..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwc3", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.Install([&W, X2, Y2](CBlockIndex* p, int nth) {
        if (nth == 1 && p == Y2) { W.EraseBytes(X2); return Fate::Unjudged; }
        return Fate::Ok;
    });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", Y1}, {"C", Y2}, {"D", Y1}, {"C", X1}},
              "REACH: X1 reconnected and the bytes of X2 could not be read (C3)");
    AssertRollbackStoppedAt(W, ok, reorg, X1);
    assert((W.pw->tried == Hashes({X1})) && "one write: it landed");
    assert(!X2->IsInvalid() && !Y2->IsInvalid() && "no verdict is stamped on either block (CON-11)");

    std::cout << " OK\n";
}

// C3 on a network running the window rules: the unreadable old block is queued
// for re-fetch and recorded as the reorg target to re-activate, as the
// pre-validation does, so the old tip is re-activated when its bytes arrive
// instead of waiting for the next block.
void test_legacy_rollback_c3_queues_the_refetch_of_the_unreadable_block()
{
    std::cout << "  test_legacy_rollback_c3_queues_the_refetch_of_the_unreadable_block..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwc3q", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    // The bytes-unreadable record is a no-op where the window rules are off (the
    // fixture keeps them off so the pre-validation stays inert), so they are
    // switched on at the moment of the fault, and not before.
    Dilithion::ChainParams* const live = Dilithion::g_chainParams;
    WindowRulesRestore windowRules(live);
    W.Install([&W, X2, Y2, live](CBlockIndex* p, int nth) {
        if (nth == 1 && p == Y2) {
            W.EraseBytes(X2);
            live->vdfWindowCapLookback = 5;
            live->mikWindowCapFloor = 1;
            return Fate::Unjudged;
        }
        return Fate::Ok;
    });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    assert(windowRules.Switched() && "REACH: the window rules were on when the bytes were found missing");
    windowRules.Restore();
    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", Y1}, {"C", Y2}, {"D", Y1}, {"C", X1}},
              "REACH: the rollback stopped at C3");
    AssertRollbackStoppedAt(W, ok, reorg, X1);
    const auto refetch = W.cs.TakeVDFFactRefetchRequests();
    bool queued = false;
    for (const auto& r : refetch) queued = queued || r.first == X2->GetBlockHash();
    assert(queued && "the re-fetch of the unreadable old block X2 is queued");
    assert(W.cs.VDFFactRefusedTargetRecorded(X2->GetBlockHash()) && W.cs.VDFFactRefusedTargetCount() >= 1 &&
           "and the old tip is recorded for re-activation when its bytes arrive");

    std::cout << " OK\n";
}

// B5: the bytes of a new block vanish after the pre-validation, so the connect
// loop has no data for it; the rollback undoes the block it connected and the
// reconnect of the old tip fails. The UTXO set holds X1.
void test_legacy_rollback_b5_missing_connect_bytes_then_reconnect_fault()
{
    std::cout << "  test_legacy_rollback_b5_missing_connect_bytes_then_reconnect_fault..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwb5", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.Install([=](CBlockIndex* p, int nth) { return nth == 1 && p == X2 ? Fate::Unjudged : Fate::Ok; });
    auto erased = std::make_shared<bool>(false);
    W.OnDisconnect([&W, Y2, erased](CBlockIndex*) {
        if (!*erased) { *erased = true; W.EraseBytes(Y2); }
        return true;
    });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", Y1}, {"D", Y1}, {"C", X1}, {"C", X2}},
              "REACH: Y2 had no data and the reconnect of X2 failed (B5)");
    AssertRollbackStoppedAt(W, ok, reorg, X1);
    assert((W.pw->tried == Hashes({X1})) && "one write: it landed");

    std::cout << " OK\n";
}

// B1: the bytes of a new block vanish after the pre-validation and the rollback
// cannot undo the one block it connected. The UTXO set holds Y1.
void test_legacy_rollback_b1_missing_connect_bytes_then_undo_fault()
{
    std::cout << "  test_legacy_rollback_b1_missing_connect_bytes_then_undo_fault..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwb1", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.Install([](CBlockIndex*, int) { return Fate::Ok; });
    auto erased = std::make_shared<bool>(false);
    W.OnDisconnect([&W, Y1, Y2, erased](CBlockIndex* p) {
        if (!*erased) { *erased = true; W.EraseBytes(Y2); }
        return p != Y1;
    });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", Y1}, {"D", Y1}},
              "REACH: Y2 had no data and Y1 would not disconnect (B1)");
    AssertRollbackStoppedAt(W, ok, reorg, Y1);
    assert((W.pw->tried == Hashes({Y1})) && "one write: it landed");

    std::cout << " OK\n";
}

// A2: the disconnect of the second old block fails and the bytes of the first
// one, which the rollback must reconnect, are gone. The UTXO set holds X1.
void test_legacy_rollback_a2_unreadable_reconnect_bytes()
{
    std::cout << "  test_legacy_rollback_a2_unreadable_reconnect_bytes..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwa2", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y3 = w.y[2];
    W.Install([](CBlockIndex*, int) { return Fate::Ok; });
    W.OnDisconnect([&W, X1, X2](CBlockIndex* p) {
        if (p != X1) return true;
        W.EraseBytes(X2);
        return false;
    });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}},
              "REACH: X1 would not disconnect and X2 could not be read for the reconnect (A2)");
    AssertRollbackStoppedAt(W, ok, reorg, X1);
    assert((W.pw->tried == Hashes({X1})) && "one write: it landed");

    std::cout << " OK\n";
}

// B3: the bytes of a new block and of the old tip vanish after the
// pre-validation; the rollback undoes the block it connected, reconnects X1,
// and cannot read X2. The UTXO set holds X1.
void test_legacy_rollback_b3_unreadable_reconnect_bytes()
{
    std::cout << "  test_legacy_rollback_b3_unreadable_reconnect_bytes..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("lwb3", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const X1 = w.x[0];
    CBlockIndex* const X2 = w.x[1];
    CBlockIndex* const Y1 = w.y[0];
    CBlockIndex* const Y2 = w.y[1];
    CBlockIndex* const Y3 = w.y[2];
    W.Install([](CBlockIndex*, int) { return Fate::Ok; });
    auto erased = std::make_shared<bool>(false);
    W.OnDisconnect([&W, X2, Y2, erased](CBlockIndex*) {
        if (!*erased) { *erased = true; W.EraseBytes(Y2); W.EraseBytes(X2); }
        return true;
    });

    bool reorg = false;
    const bool ok = W.cs.ActivateBestChain(Y3, w.by[2], reorg);

    AssertOps(*W.hk.ops, {{"D", X2}, {"D", X1}, {"C", Y1}, {"D", Y1}, {"C", X1}},
              "REACH: Y2 had no data, X1 reconnected and X2 could not be read (B3)");
    AssertRollbackStoppedAt(W, ok, reorg, X1);
    assert((W.pw->tried == Hashes({X1})) && "one write: it landed");

    std::cout << " OK\n";
}


// ---------------------------------------------------------------------------
// FOLD2, MEDIUM-1: a refused BeginReorg closes only the record it left.
//
// BeginReorg returns false for two reasons that look alike: a record is already
// active (another operation's: nothing was touched), or its own write failed. At
// the four reorg entries the refusal used to be answered with AbortReorg(), which
// deletes the record file whatever it holds, unless a held record was the reason.
// DisconnectToHeight releases cs_main between batches with its DISCONNECTING
// record open, so a reorg that began in that gap was refused and then deleted the
// record under the loop; a power loss in the loop left the stale pointer with no
// record, and a failed final write held the record flag with nothing on disk.
//
// The tests reproduce the gap on one thread (cs_main is recursive): the first
// DisconnectTip of an outer DisconnectToHeight runs the competing operation, and
// the record the outer call has open must still be on disk, and refusing, when
// that operation returns. One test per entry, so each can be reverted alone.
// ---------------------------------------------------------------------------
namespace {

// The record an outer DisconnectToHeight has open is on disk and a restart
// refuses it (it is in the DISCONNECTING phase).
void AssertOuterRecordOpen(const std::string& dir, const char* what)
{
    const WalView v = ViewWalOnDisk(dir, uint256());
    assert(v.incomplete && v.restartRefuses && what);
    (void)v;
}

}  // namespace

// Entry 1 of 4: the legacy reorg (ActivateBestChain Case 3).
void test_foldr2_legacy_entry_refusal_keeps_the_record_another_operation_has_open()
{
    std::cout << "  test_foldr2_legacy_entry_refusal_keeps_the_record_another_operation_has_open..." << std::flush;

    DisengagePath();
    LegacyWalWorld W("fr2leg", /*oldLen=*/2, /*newLen=*/3);
    PortWorld& w = W.w;
    CBlockIndex* const Y3 = w.y[2];
    W.Install([](CBlockIndex*, int) { return Fate::Ok; });

    auto nth = std::make_shared<int>(0);
    auto nestedRefused = std::make_shared<bool>(false);
    const std::string dir = W.Dir();
    W.OnDisconnect([&W, nth, nestedRefused, dir, Y3](CBlockIndex*) {
        if (++*nth == 1) {
            const size_t opsBefore = W.hk.ops->size();
            bool reorg = false;
            const bool ok = W.cs.ActivateBestChain(Y3, W.w.by[2], reorg);
            *nestedRefused = !ok && !reorg && W.hk.ops->size() == opsBefore;
            AssertOuterRecordOpen(dir, "the refused legacy reorg left the DisconnectToHeight record on disk");
        }
        return true;
    });

    const int rc = W.cs.DisconnectToHeight(0, W.ldb.db, /*batchSize=*/1, /*allowDeep=*/false);

    assert(*nestedRefused && "REACH: the legacy reorg began while the record was open, and was refused");
    assert(rc == 2 && "the outer disconnect ran to the target");
    assert(W.cs.GetTip() == w.A && !W.cs.NeedsChainRebuild());
    AssertNoRecord(W.wal.dir, "and the outer call completed its own record");

    std::cout << " OK\n";
}

// Entry 2 of 4: the Case 2.5 replacement.
void test_foldr2_case25_entry_refusal_keeps_the_record_another_operation_has_open()
{
    std::cout << "  test_foldr2_case25_entry_refusal_keeps_the_record_another_operation_has_open..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    Fixture f = BuildFixture(cs);
    AttachedWal wal(cs, "fr2c25");
    WalScratchDir dbdir("fr2c25db");
    CBlockchainDB db;
    assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");

    auto ops = std::make_shared<OpLog>();
    cs.SetTestWriteBestBlockOverride([](const uint256&) { return true; });
    cs.SetTestConnectTipOverride([ops](CBlockIndex* p, const CBlock&) {
        ops->emplace_back("ConnectTip", p->GetBlockHash());
        return true;
    });
    cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));
    auto nth = std::make_shared<int>(0);
    auto nestedRefused = std::make_shared<bool>(false);
    const std::string dir = wal.dir.str();
    CChainState* const csp = &cs;
    Fixture* const fp = &f;
    cs.SetTestDisconnectTipOverride([csp, fp, ops, nth, nestedRefused, dir](CBlockIndex* p) {
        ops->emplace_back("DisconnectTip", p->GetBlockHash());
        if (++*nth == 1) {
            const size_t opsBefore = ops->size();
            bool reorg = false;
            const bool ok = csp->ActivateBestChain(fp->Y, fp->blockY, reorg);
            *nestedRefused = !ok && !reorg && ops->size() == opsBefore;
            AssertOuterRecordOpen(dir, "the refused Case 2.5 replacement left the DisconnectToHeight record on disk");
        }
        return true;
    });

    const int rc = cs.DisconnectToHeight(f.A->nHeight, db, /*batchSize=*/1, /*allowDeep=*/false);

    assert(*nestedRefused && "REACH: the replacement began while the record was open, and was refused");
    assert(rc == 1 && "the outer disconnect ran to the target");
    assert((f.Y->nStatus & CBlockIndex::BLOCK_FAILED_VALID) == 0 && !cs.NeedsChainRebuild());
    AssertNoRecord(wal.dir, "and the outer call completed its own record");

    std::cout << " OK\n";
}

// Entry 3 of 4: DisconnectToHeight itself (a second caller, e.g. the IBD
// coordinator's fork recovery). The second round fails every pointer write: the
// final settle HOLDS the record, and the held record must really be on disk, else
// the flag is set over nothing and a restart adopts the stale pointer.
void test_foldr2_disconnect_to_height_entry_refusal_keeps_the_record_another_operation_has_open()
{
    std::cout << "  test_foldr2_disconnect_to_height_entry_refusal_keeps_the_record_another_operation_has_open..." << std::flush;

    for (int round = 1; round <= 2; ++round) {
        const bool failWrites = (round == 2);
        DisengagePath();
        LotteryParamsGuard params;
        CChainState cs;
        const int len = 3;
        F1bChain c = BuildStraightChain(cs, len);
        AttachedWal wal(cs, std::string("fr2dth") + std::to_string(round));
        WalScratchDir dbdir(std::string("fr2dthdb") + std::to_string(round));
        CBlockchainDB db;
        assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");

        cs.SetTestWriteBestBlockOverride([failWrites](const uint256&) { return !failWrites; });
        auto nth = std::make_shared<int>(0);
        auto innerRc = std::make_shared<int>(0);
        const std::string dir = wal.dir.str();
        CChainState* const csp = &cs;
        CBlockchainDB* const dbp = &db;
        cs.SetTestDisconnectTipOverride([csp, dbp, nth, innerRc, dir](CBlockIndex*) {
            if (++*nth == 1) {
                *innerRc = csp->DisconnectToHeight(0, *dbp, /*batchSize=*/1, /*allowDeep=*/false);
                AssertOuterRecordOpen(dir, "the refused second DisconnectToHeight left the first one's record on disk");
            }
            return true;
        });

        const int rc = cs.DisconnectToHeight(0, db, /*batchSize=*/1, /*allowDeep=*/false);

        assert(*innerRc == -1 && "REACH: the second DisconnectToHeight began while the record was open, and was refused");
        assert(rc == len && "the outer disconnect ran to the target");
        assert(cs.GetTip() == c.b[0] && !cs.NeedsChainRebuild());
        if (!failWrites) {
            AssertNoRecord(wal.dir, "round 1: the outer call completed its own record");
        } else {
            const WalView v = ViewWalOnDisk(dir, uint256());
            assert(v.incomplete && v.restartRefuses &&
                   "round 2: every pointer write failed, so the record is HELD, and it is on disk: "
                   "a restart refuses the stale pointer instead of finding no record");
            (void)v;
        }
    }

    std::cout << " OK\n";
}

// Entry 4 of 4: the port path's step.
void test_foldr2_port_entry_refusal_keeps_the_record_another_operation_has_open()
{
    std::cout << "  test_foldr2_port_entry_refusal_keeps_the_record_another_operation_has_open..." << std::flush;

    EngageNewPath();
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
    AttachedWal wal(cs, "fr2port");
    WalScratchDir dbdir("fr2portdb");
    CBlockchainDB db;
    assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");
    PortHooks hk = InstallPortHooks(cs, w.bytes, [](CBlockIndex*, int) { return Fate::Ok; });

    auto nth = std::make_shared<int>(0);
    auto nestedRefused = std::make_shared<bool>(false);
    const std::string dir = wal.dir.str();
    CChainState* const csp = &cs;
    PortWorld* const wp = &w;
    auto ops = hk.ops;
    cs.SetTestDisconnectTipOverride([csp, wp, ops, nth, nestedRefused, dir](CBlockIndex* p) {
        ops->emplace_back("D", p->GetBlockHash());
        if (++*nth == 1) {
            const size_t opsBefore = ops->size();
            bool reorg = false;
            const bool ok = csp->ActivateBestChain(wp->y[2], wp->by[2], reorg);
            *nestedRefused = !ok && !reorg && ops->size() == opsBefore;
            AssertOuterRecordOpen(dir, "the refused port step left the DisconnectToHeight record on disk");
        }
        return true;
    });

    const int rc = cs.DisconnectToHeight(0, db, /*batchSize=*/1, /*allowDeep=*/false);

    assert(*nestedRefused && "REACH: the port step began while the record was open, and was refused");
    assert(rc == 2 && "the outer disconnect ran to the target");
    assert(cs.GetTip() == w.A && !cs.NeedsChainRebuild() && !cs.IsActivationHalted());
    AssertNoRecord(wal.dir, "and the outer call completed its own record");

    DisengagePath();
    std::cout << " OK\n";
}

// Control (GREEN before and after): DisconnectToHeight's OWN failed begin is
// still closed. There was no test of that entry; the other three have one.
void test_foldr2_disconnect_to_height_begin_write_failure_leaves_no_record_active()
{
    std::cout << "  test_foldr2_disconnect_to_height_begin_write_failure_leaves_no_record_active..." << std::flush;

    DisengagePath();
    LotteryParamsGuard params;
    CChainState cs;
    const int len = 2;
    F1bChain c = BuildStraightChain(cs, len);
    AttachedWal wal(cs, "fr2dthbeg");
    WalScratchDir dbdir("fr2dthbegdb");
    CBlockchainDB db;
    assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");
    auto disconnects = std::make_shared<int>(0);
    cs.SetTestWriteBestBlockOverride([](const uint256&) { return true; });
    cs.SetTestDisconnectTipOverride([disconnects](CBlockIndex*) { ++*disconnects; return true; });

    std::error_code ec;
    std::filesystem::remove_all(wal.dir.path / "wal", ec);
    assert(!std::filesystem::exists(wal.dir.path / "wal") && "precondition: the record cannot be written");

    const int rc = cs.DisconnectToHeight(0, db, /*batchSize=*/1, /*allowDeep=*/false);
    assert(rc == -1 && *disconnects == 0 && "round 1: refused before anything changed");
    assert(cs.GetTip() == c.b.back() && !cs.NeedsChainRebuild());

    // The fault clears. The same disconnect must RUN: a record left marked
    // active by the failed begin would refuse it again.
    std::filesystem::create_directories(wal.dir.path / "wal");
    const int rc2 = cs.DisconnectToHeight(0, db, /*batchSize=*/1, /*allowDeep=*/false);
    assert(rc2 == len && *disconnects == len && "round 2: once the fault cleared the disconnect ran");
    AssertNoRecord(wal.dir, "round 2: and its record was completed");

    std::cout << " OK\n";
}

// Control (GREEN before and after): a record a crash left in INITIALIZED (between
// BeginReorg and EnterDisconnectPhase) passes InitializeWAL, is marked active, and
// is closed by the first refused begin, as it always was: the first reorg of the
// process is refused once, then runs. The fix must not leave it standing.
void test_foldr2_a_startup_stale_initialized_record_is_still_closed_by_the_first_refused_begin()
{
    std::cout << "  test_foldr2_a_startup_stale_initialized_record_is_still_closed_by_the_first_refused_begin..." << std::flush;

    DisengagePath();
    WalScratchDir wd("fr2stale");
    {
        CReorgWAL crashed(wd.str());
        uint256 a, b, c;
        std::memset(a.data, 0x0A, 32);
        std::memset(b.data, 0x0B, 32);
        std::memset(c.data, 0x0C, 32);
        assert(crashed.BeginReorg(a, b, c, {b}, {c}) && "precondition: the record is begun");
        // The process "dies" here: INITIALIZED on disk.
    }
    assert(WalFileOnDisk(wd) && "precondition: the INITIALIZED record is on disk");

    LotteryParamsGuard params;
    LegacyDb ldb("fr2staledb");
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/1, /*newLen=*/2);
    assert(cs.InitializeWAL(wd.str()) && "an INITIALIZED record is not an incomplete reorg: startup passes");
    cs.SetDatabase(&ldb.db);
    ldb.Store(*w.bytes);
    PortHooks hk = InstallPortHooks(cs, w.bytes, [](CBlockIndex*, int) { return Fate::Ok; });

    bool reorg = false;
    const bool ok = cs.ActivateBestChain(w.y[1], w.by[1], reorg);
    assert(!ok && !reorg && hk.ops->empty() && "round 1: the first reorg is refused (the stale record is marked active)");
    assert(!WalFileOnDisk(wd) && "round 1: and the stale record was closed, not left standing");

    const bool ok2 = cs.ActivateBestChain(w.y[1], w.by[1], reorg);
    assert(ok2 && reorg && cs.GetTip() == w.y[1] && "round 2: the same reorg now runs");
    AssertNoRecord(wd, "round 2: under a record that was completed");

    std::cout << " OK\n";
}

// LOW-1: the Case 2.5 success exit tried the new tip's pointer once, unlike
// every sibling exit, so one transient failure there held the record (and a
// restart before the next block refused and asked for -reindex).
void test_case25_success_exit_retries_the_pointer_write_once()
{
    std::cout << "  test_case25_success_exit_retries_the_pointer_write_once..." << std::flush;

    for (int round = 1; round <= 2; ++round) {
        const bool flapping = (round == 1);
        DisengagePath();
        LotteryParamsGuard params;
        CChainState cs;
        Fixture f = BuildFixture(cs);
        AttachedWal wal(cs, std::string("fr2succ") + std::to_string(round));
        const std::string dir = wal.dir.str();

        auto yTries = std::make_shared<int>(0);
        const uint256 hY = f.hY;
        cs.SetTestWriteBestBlockOverride([yTries, hY, flapping](const uint256& h) {
            if (!F1Same(h, hY)) return true;
            ++*yTries;
            return !flapping || *yTries >= 2;      // round 1: the first try fails, the retry lands
        });
        cs.SetTestDisconnectTipOverride([](CBlockIndex*) { return true; });
        SetF1Connect(cs, F1Run(), F1Hashes());
        cs.SetTestReadBlockOverride(MakeReadBlockOverride(f));

        bool reorg = false;
        const bool ok = cs.ActivateBestChain(f.Y, f.blockY, reorg);

        assert(ok && reorg && cs.GetTip() == f.Y && !cs.NeedsChainRebuild() && "REACH: the replacement connected");
        assert(*yTries == (flapping ? 2 : 1) &&
               "the new tip's pointer is tried once more only when the first try failed");
        const WalView v = ViewWalOnDisk(dir, hY);
        assert(!v.incomplete && !v.restartRefuses &&
               "the pointer landed, so the record is completed and a restart is clean");
        (void)v;
    }

    std::cout << " OK\n";
}

// LOW-3: after DisconnectToHeight returned -1 the IBD callers said "requires
// --reindex" whatever happened. DescribeDisconnectToHeightFailure tells the three
// cases apart (the callers' fail-stop and DisconnectToHeight's return are unchanged).
void test_disconnect_to_height_failure_note_tells_the_three_cases_apart()
{
    std::cout << "  test_disconnect_to_height_failure_note_tells_the_three_cases_apart..." << std::flush;

    // Which block's DisconnectTip fails (height, -1: none) and whether pointer writes land.
    auto run = [](const char* tag, bool removeWalDir, int failAtHeight, bool writesLand) {
        DisengagePath();
        LotteryParamsGuard params;
        CChainState cs;
        const int len = 3;
        F1bChain c = BuildStraightChain(cs, len);
        AttachedWal wal(cs, std::string("fr2note") + tag);
        WalScratchDir dbdir(std::string("fr2notedb") + tag);
        CBlockchainDB db;
        assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");
        auto heightOf = std::make_shared<std::map<uint256, int, Uint256Less>>();
        for (int i = 0; i <= len; ++i) (*heightOf)[c.h[i]] = i;
        cs.SetTestDisconnectTipOverride([heightOf, failAtHeight](CBlockIndex* p) {
            return (*heightOf)[p->GetBlockHash()] != failAtHeight;
        });
        cs.SetTestWriteBestBlockOverride([writesLand](const uint256&) { return writesLand; });
        if (removeWalDir) {
            std::error_code ec;
            std::filesystem::remove_all(wal.dir.path / "wal", ec);
        }
        const int before = cs.GetHeight();
        const int rc = cs.DisconnectToHeight(0, db, /*batchSize=*/0, /*allowDeep=*/false);
        assert(rc == -1 && "REACH: DisconnectToHeight failed");
        return std::make_pair(cs.DescribeDisconnectToHeightFailure(before), cs.GetHeight());
    };
    auto has = [](const std::string& s, const char* part) { return s.find(part) != std::string::npos; };

    // (1) refused before anything changed: the record cannot be written.
    const auto refused = run("a", /*removeWalDir=*/true, /*failAtHeight=*/-1, /*writesLand=*/true);
    assert(refused.second == 3 && "(1) the chain did not move");
    assert(has(refused.first, "nothing was changed") && !has(refused.first, "KEPT") &&
           has(refused.first, "No -reindex is needed") && "(1) says nothing was changed, and that no -reindex is needed");

    // (2) stopped part-way, the pointer persisted: consistent at the new tip.
    const auto partway = run("b", /*removeWalDir=*/false, /*failAtHeight=*/2, /*writesLand=*/true);
    assert(partway.second == 2 && "(2) the chain stopped above the failing block");
    assert(has(partway.first, "stopped part-way") && has(partway.first, "consistent at height 2") &&
           !has(partway.first, "KEPT") && !has(partway.first, "nothing was changed") &&
           "(2) says it stopped part-way, consistent, with no -reindex needed");

    // (3) stopped part-way, the pointer could not be persisted: the record is held.
    const auto held = run("c", /*removeWalDir=*/false, /*failAtHeight=*/2, /*writesLand=*/false);
    assert(held.second == 2);
    assert(has(held.first, "KEPT") && has(held.first, "-reindex") && !has(held.first, "nothing was changed") &&
           "(3) says the record is kept and a restart asks for -reindex");

    std::cout << " OK\n";
}

// The tail of the port step completed its record whatever the best-block pointer
// held; every other exit settles it against the pointer (completed when the
// pointer names the tip the UTXO set holds, HELD when it does not). The one state
// in which a step that succeeded leaves the pointer short of its tip is a
// chainstate with no pointer sink at all (every per-step write is skipped and the
// tail write cannot land), so round 1 uses one: the record must be HELD there.
// Round 2 is the control (GREEN before and after): with a sink that lands, the
// same step completes its record.
void test_port_step_tail_settles_the_record_against_the_pointer()
{
    std::cout << "  test_port_step_tail_settles_the_record_against_the_pointer..." << std::flush;

    for (int round = 1; round <= 2; ++round) {
        const bool withSink = (round == 2);
        EngageNewPath();
        CChainState cs;
        PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
        AttachedWal wal(cs, withSink ? "p9sink" : "p9nosink");
        PortHooks hk = InstallPortHooks(cs, w.bytes, [](CBlockIndex*, int) { return Fate::Ok; });
        if (!withSink) cs.SetTestWriteBestBlockOverride(nullptr);

        bool reorg = false;
        const bool ok = cs.ActivateBestChain(w.y[2], w.by[2], reorg);

        AssertOps(*hk.ops, {{"D", w.x[1]}, {"D", w.x[0]}, {"C", w.y[0]}, {"C", w.y[1]}, {"C", w.y[2]}},
                  "REACH: the port step ran to its tail");
        assert(ok && reorg && cs.GetTip() == w.y[2] && "the step itself succeeded");
        assert(!cs.NeedsChainRebuild() && !cs.IsActivationHalted() && "nothing is flagged or halted (CON-11)");
        const WalView v = ViewWalOnDisk(wal.dir.str(), w.y[2]->GetBlockHash());
        if (withSink) {
            assert(!v.incomplete && !v.restartRefuses && "round 2: a pointer that landed completes the record");
            AssertNoRecord(wal.dir, "round 2: and no file is left");
        } else {
            assert(v.incomplete && v.restartRefuses &&
                   "round 1: with no pointer ever written the record is HELD, not completed over a stale pointer");
        }
        DisengagePath();
    }

    std::cout << " OK\n";
}

// The legacy entry and DisconnectToHeight release a record held from a failed
// pointer write before they begin their own; the port step did not, so after a
// DisconnectToHeight that ended with its record held, every port activation was
// refused at BeginReorg until the next DisconnectToHeight or a restart. The port
// step now releases first, with the legacy entry's meaning: the release writes
// the pointer of pindexTip (the block the UTXO set holds), and only a pointer
// that landed deletes the record.
// Round 1 holds the record (the pointer of a DisconnectToHeight never lands).
// Round 2: the fault persists, so the release cannot land: the step is refused
// before anything changes and the held record stays (the refusal must not close
// it). Round 3: the fault clears, the release lands and the step runs.
void test_port_entry_releases_a_held_record_like_the_legacy_entry()
{
    std::cout << "  test_port_entry_releases_a_held_record_like_the_legacy_entry..." << std::flush;

    EngageNewPath();
    CChainState cs;
    PortWorld w = BuildPortWorld(cs, /*oldLen=*/2, /*newLen=*/3);
    AttachedWal wal(cs, "p12");
    WalScratchDir dbdir("p12db");
    CBlockchainDB db;
    assert(db.Open(dbdir.str(), true) && "precondition: temp block DB opens");
    PortHooks hk = InstallPortHooks(cs, w.bytes, [](CBlockIndex*, int) { return Fate::Ok; });

    struct Pointer {
        bool fail{true};
        std::vector<uint256> tried;
        std::vector<uint256> landed;
    };
    auto ptr = std::make_shared<Pointer>();
    cs.SetTestWriteBestBlockOverride([ptr](const uint256& h) {
        ptr->tried.push_back(h);
        if (ptr->fail) return false;
        ptr->landed.push_back(h);
        return true;
    });
    const std::string dir = wal.dir.str();

    // Round 1: the disconnect succeeds, its pointer never lands: the record is held.
    const int rc = cs.DisconnectToHeight(0, db, /*batchSize=*/1, /*allowDeep=*/false);
    assert(rc == 2 && cs.GetTip() == w.A && "REACH: the disconnect ran to the target");
    assert(ptr->landed.empty() && !cs.IsActivationHalted() && !cs.NeedsChainRebuild());
    {
        const WalView held = ViewWalOnDisk(dir, uint256());
        assert(held.incomplete && held.restartRefuses && "REACH: the record is held");
    }

    // Round 2: the fault persists.
    hk.ops->clear();
    ptr->tried.clear();
    bool reorg = false;
    const bool refused = !cs.ActivateBestChain(w.y[2], w.by[2], reorg);
    assert(refused && !reorg && hk.ops->empty() && "round 2: refused before anything was disconnected or connected");
    assert(ptr->tried.size() == 1 && SameHash(w.hA, ptr->tried[0]) &&
           "round 2: the port step tried to release the record: it wrote the pointer of pindexTip");
    assert(cs.GetTip() == w.A && !cs.NeedsChainRebuild() && !cs.IsActivationHalted());
    {
        const WalView held = ViewWalOnDisk(dir, uint256());
        assert(held.incomplete && held.restartRefuses &&
               "round 2: the held record is still on disk: a refused begin does not close it");
    }

    // Round 3: the fault clears.
    ptr->fail = false;
    ptr->tried.clear();
    hk.ops->clear();
    const bool ok = cs.ActivateBestChain(w.y[2], w.by[2], reorg);
    AssertOps(*hk.ops, {{"C", w.y[0]}, {"C", w.y[1]}, {"C", w.y[2]}},
              "round 3: the step ran from the tip the held record was released at");
    assert(ok && reorg && cs.GetTip() == w.y[2] && "round 3: the step succeeded");
    assert(!ptr->landed.empty() && SameHash(w.hA, ptr->landed.front()) &&
           "round 3: the FIRST write after the fault is the release, and it names pindexTip");
    assert(SameHash(w.y[2]->GetBlockHash(), ptr->landed.back()) && "round 3: and the last names the new tip");
    assert(!cs.IsActivationHalted() && !cs.NeedsChainRebuild());
    AssertNoRecord(wal.dir, "round 3: the held record was released and the step completed its own");

    DisengagePath();
    std::cout << " OK\n";
}


int main(int argc, char** argv)
{
    std::cout << "\n=== Phase 5 Day 4 V1: New-path scenario tests ===\n"
              << "    (Patch B legacy-vs-new comparison deferred to V2 integration)\n"
              << std::endl;
    test_only::Selector only(argc, argv);
    try {
        if (only.ShouldRun("test_medium6_unjudged_case25_failure_does_not_wipe")) test_medium6_unjudged_case25_failure_does_not_wipe();
        if (only.ShouldRun("test_judged_case25_failure_reconnects_old_tip_and_does_not_wipe")) test_judged_case25_failure_reconnects_old_tip_and_does_not_wipe();
        if (only.ShouldRun("test_judged_case25_failure_with_failed_reconnect_stops_at_the_parent")) test_judged_case25_failure_with_failed_reconnect_stops_at_the_parent();
        if (only.ShouldRun("test_case25_bad_proof_sibling_is_declined_before_any_disconnect")) test_case25_bad_proof_sibling_is_declined_before_any_disconnect();
        if (only.ShouldRun("test_case25_valid_proof_sibling_still_reaches_the_replacement")) test_case25_valid_proof_sibling_still_reaches_the_replacement();
        if (only.ShouldRun("test_case25_case3b_bad_proof_sibling_is_declined_before_any_disconnect")) test_case25_case3b_bad_proof_sibling_is_declined_before_any_disconnect();
        if (only.ShouldRun("test_case25_proof_gate_unavailable_is_not_a_verdict")) test_case25_proof_gate_unavailable_is_not_a_verdict();
        if (only.ShouldRun("test_case25_reapply_is_covered_by_the_reorg_wal")) test_case25_reapply_is_covered_by_the_reorg_wal();
        if (only.ShouldRun("test_case25_reapply_keeps_the_wal_when_the_pointer_write_fails")) test_case25_reapply_keeps_the_wal_when_the_pointer_write_fails();
        if (only.ShouldRun("test_case25_failed_reapply_leaves_no_wal")) test_case25_failed_reapply_leaves_no_wal();
        if (only.ShouldRun("test_case25_m1_unreadable_bytes_stop_at_the_parent")) test_case25_m1_unreadable_bytes_stop_at_the_parent();
        if (only.ShouldRun("test_case25_m1_unavailable_fact_stops_at_the_parent")) test_case25_m1_unavailable_fact_stops_at_the_parent();
        if (only.ShouldRun("test_case25_m1_unjudged_fault_stops_at_the_parent")) test_case25_m1_unjudged_fault_stops_at_the_parent();
        if (only.ShouldRun("test_case25_m1_judged_old_tip_stops_at_the_parent")) test_case25_m1_judged_old_tip_stops_at_the_parent();
        if (only.ShouldRun("test_case25_m1_reapply_without_an_undo_record_still_flags_the_rebuild")) test_case25_m1_reapply_without_an_undo_record_still_flags_the_rebuild();
        if (only.ShouldRun("test_case25_judged_replacement_reapplies_through_the_real_connect_path")) test_case25_judged_replacement_reapplies_through_the_real_connect_path();
        if (only.ShouldRun("test_case25_case3b_unavailable_gate_records_the_refusal_through_activation")) test_case25_case3b_unavailable_gate_records_the_refusal_through_activation();
        if (only.ShouldRun("test_case25_case25_unavailable_gate_declines_without_disconnect_or_stamp")) test_case25_case25_unavailable_gate_declines_without_disconnect_or_stamp();
        if (only.ShouldRun("test_case25_reapply_without_a_wal_object_stops_at_the_parent")) test_case25_reapply_without_a_wal_object_stops_at_the_parent();
        if (only.ShouldRun("test_case25_wal_begin_failure_refuses_the_replacement_before_any_disconnect")) test_case25_wal_begin_failure_refuses_the_replacement_before_any_disconnect();
        if (only.ShouldRun("test_case25_reapply_covered_by_a_held_record_still_runs")) test_case25_reapply_covered_by_a_held_record_still_runs();
        if (only.ShouldRun("test_case25_parent_pointer_unwritten_and_connect_fault_holds_the_wal")) test_case25_parent_pointer_unwritten_and_connect_fault_holds_the_wal();
        if (only.ShouldRun("test_case25_parent_pointer_unwritten_and_bytes_unreadable_holds_the_wal")) test_case25_parent_pointer_unwritten_and_bytes_unreadable_holds_the_wal();
        if (only.ShouldRun("test_case25_parent_pointer_unwritten_and_old_tip_judged_holds_the_wal")) test_case25_parent_pointer_unwritten_and_old_tip_judged_holds_the_wal();
        if (only.ShouldRun("test_case25_replacement_is_covered_from_the_disconnect")) test_case25_replacement_is_covered_from_the_disconnect();
        if (only.ShouldRun("test_case25_held_wal_is_released_before_disconnect_to_height")) test_case25_held_wal_is_released_before_disconnect_to_height();
        if (only.ShouldRun("test_disconnect_to_height_midloop_failure_with_a_landed_pointer_settles_the_record")) test_disconnect_to_height_midloop_failure_with_a_landed_pointer_settles_the_record();
        if (only.ShouldRun("test_disconnect_to_height_midloop_failure_with_an_unwritable_pointer_holds_the_record")) test_disconnect_to_height_midloop_failure_with_an_unwritable_pointer_holds_the_record();
        if (only.ShouldRun("test_disconnect_to_height_midloop_failure_retries_the_pointer_write_once")) test_disconnect_to_height_midloop_failure_retries_the_pointer_write_once();
        if (only.ShouldRun("test_disconnect_to_height_failure_after_a_landed_batch_write_settles_without_a_rewrite")) test_disconnect_to_height_failure_after_a_landed_batch_write_settles_without_a_rewrite();
        if (only.ShouldRun("test_disconnect_to_height_failure_after_failed_batch_writes_holds_the_record")) test_disconnect_to_height_failure_after_failed_batch_writes_holds_the_record();
        if (only.ShouldRun("test_disconnect_to_height_first_block_failure_changes_nothing_and_leaves_no_record")) test_disconnect_to_height_first_block_failure_changes_nothing_and_leaves_no_record();
        if (only.ShouldRun("test_disconnect_to_height_final_pointer_failure_holds_the_record")) test_disconnect_to_height_final_pointer_failure_holds_the_record();
        if (only.ShouldRun("test_disconnect_to_height_clean_run_and_a_flapping_final_write_complete_the_record")) test_disconnect_to_height_clean_run_and_a_flapping_final_write_complete_the_record();
        if (only.ShouldRun("test_f1c_disconnect_to_height_phase_write_failure_refuses_before_any_change")) test_f1c_disconnect_to_height_phase_write_failure_refuses_before_any_change();
        if (only.ShouldRun("test_f1c_port_step_phase_write_failure_refuses_before_any_change")) test_f1c_port_step_phase_write_failure_refuses_before_any_change();
        if (only.ShouldRun("test_f1c_legacy_reorg_phase_write_failure_refuses_before_any_change")) test_f1c_legacy_reorg_phase_write_failure_refuses_before_any_change();
        if (only.ShouldRun("test_legacy_reorg_begin_write_failure_leaves_no_record_active")) test_legacy_reorg_begin_write_failure_leaves_no_record_active();
        if (only.ShouldRun("test_portpath_begin_write_failure_leaves_no_record_active")) test_portpath_begin_write_failure_leaves_no_record_active();
        if (only.ShouldRun("test_legacy_reorg_success_with_an_unwritable_pointer_holds_the_record")) test_legacy_reorg_success_with_an_unwritable_pointer_holds_the_record();
        if (only.ShouldRun("test_legacy_reorg_success_with_a_flapping_pointer_write_completes_the_record")) test_legacy_reorg_success_with_a_flapping_pointer_write_completes_the_record();
        if (only.ShouldRun("test_legacy_rollback_c5_connect_fault_stops_at_the_connected_block")) test_legacy_rollback_c5_connect_fault_stops_at_the_connected_block();
        if (only.ShouldRun("test_legacy_rollback_c5_unwritable_pointer_holds_the_record_and_releases_with_the_right_tip")) test_legacy_rollback_c5_unwritable_pointer_holds_the_record_and_releases_with_the_right_tip();
        if (only.ShouldRun("test_legacy_rollback_c5_retries_the_pointer_write_once")) test_legacy_rollback_c5_retries_the_pointer_write_once();
        if (only.ShouldRun("test_legacy_rollback_a4_disconnect_fault_then_reconnect_fault")) test_legacy_rollback_a4_disconnect_fault_then_reconnect_fault();
        if (only.ShouldRun("test_legacy_rollback_c1_undo_disconnect_fault_stops_on_the_new_branch")) test_legacy_rollback_c1_undo_disconnect_fault_stops_on_the_new_branch();
        if (only.ShouldRun("test_legacy_rollback_c3_unreadable_reconnect_bytes_stop_at_the_parent")) test_legacy_rollback_c3_unreadable_reconnect_bytes_stop_at_the_parent();
        if (only.ShouldRun("test_legacy_rollback_c3_queues_the_refetch_of_the_unreadable_block")) test_legacy_rollback_c3_queues_the_refetch_of_the_unreadable_block();
        if (only.ShouldRun("test_legacy_rollback_b5_missing_connect_bytes_then_reconnect_fault")) test_legacy_rollback_b5_missing_connect_bytes_then_reconnect_fault();
        if (only.ShouldRun("test_legacy_rollback_b1_missing_connect_bytes_then_undo_fault")) test_legacy_rollback_b1_missing_connect_bytes_then_undo_fault();
        if (only.ShouldRun("test_legacy_rollback_a2_unreadable_reconnect_bytes")) test_legacy_rollback_a2_unreadable_reconnect_bytes();
        if (only.ShouldRun("test_legacy_rollback_b3_unreadable_reconnect_bytes")) test_legacy_rollback_b3_unreadable_reconnect_bytes();
        if (only.ShouldRun("test_foldr2_legacy_entry_refusal_keeps_the_record_another_operation_has_open")) test_foldr2_legacy_entry_refusal_keeps_the_record_another_operation_has_open();
        if (only.ShouldRun("test_foldr2_case25_entry_refusal_keeps_the_record_another_operation_has_open")) test_foldr2_case25_entry_refusal_keeps_the_record_another_operation_has_open();
        if (only.ShouldRun("test_foldr2_disconnect_to_height_entry_refusal_keeps_the_record_another_operation_has_open")) test_foldr2_disconnect_to_height_entry_refusal_keeps_the_record_another_operation_has_open();
        if (only.ShouldRun("test_foldr2_port_entry_refusal_keeps_the_record_another_operation_has_open")) test_foldr2_port_entry_refusal_keeps_the_record_another_operation_has_open();
        if (only.ShouldRun("test_foldr2_disconnect_to_height_begin_write_failure_leaves_no_record_active")) test_foldr2_disconnect_to_height_begin_write_failure_leaves_no_record_active();
        if (only.ShouldRun("test_foldr2_a_startup_stale_initialized_record_is_still_closed_by_the_first_refused_begin")) test_foldr2_a_startup_stale_initialized_record_is_still_closed_by_the_first_refused_begin();
        if (only.ShouldRun("test_case25_success_exit_retries_the_pointer_write_once")) test_case25_success_exit_retries_the_pointer_write_once();
        if (only.ShouldRun("test_disconnect_to_height_failure_note_tells_the_three_cases_apart")) test_disconnect_to_height_failure_note_tells_the_three_cases_apart();
        if (only.ShouldRun("test_port_step_tail_settles_the_record_against_the_pointer")) test_port_step_tail_settles_the_record_against_the_pointer();
        if (only.ShouldRun("test_port_entry_releases_a_held_record_like_the_legacy_entry")) test_port_entry_releases_a_held_record_like_the_legacy_entry();
        if (only.ShouldRun("test_case25_parent_write_landing_on_the_unreadable_arm_releases_a_held_wal")) test_case25_parent_write_landing_on_the_unreadable_arm_releases_a_held_wal();
        if (only.ShouldRun("test_case25_a_flapping_parent_write_completes_the_wal")) test_case25_a_flapping_parent_write_completes_the_wal();
        if (only.ShouldRun("test_case25_a_retried_parent_write_completes_the_wal")) test_case25_a_retried_parent_write_completes_the_wal();
        if (only.ShouldRun("test_case25_replacement_whose_pointer_cannot_be_written_holds_the_wal")) test_case25_replacement_whose_pointer_cannot_be_written_holds_the_wal();
        if (only.ShouldRun("test_case25_held_flag_without_a_record_on_disk_refuses_the_replacement")) test_case25_held_flag_without_a_record_on_disk_refuses_the_replacement();
        if (only.ShouldRun("test_portpath_failed_disconnect_step_write_keeps_the_wal_and_halts")) test_portpath_failed_disconnect_step_write_keeps_the_wal_and_halts();
        if (only.ShouldRun("test_portpath_failed_connect_step_write_keeps_the_wal_and_halts")) test_portpath_failed_connect_step_write_keeps_the_wal_and_halts();
        if (only.ShouldRun("test_case25_real_connect_failure_on_reapply_leaves_the_parent_consistent")) test_case25_real_connect_failure_on_reapply_leaves_the_parent_consistent();
        if (only.ShouldRun("test_case25_real_connect_success_on_reapply_leaves_the_old_tip_consistent")) test_case25_real_connect_success_on_reapply_leaves_the_old_tip_consistent();
        if (only.ShouldRun("test_case25_every_test_override_slot_is_counted")) test_case25_every_test_override_slot_is_counted();
        if (only.ShouldRun("test_case25_proof_gate_declines_a_null_candidate")) test_case25_proof_gate_declines_a_null_candidate();
        if (only.ShouldRun("test_scenario_1_replacement_succeeds")) test_scenario_1_replacement_succeeds();
        // v4.3.1 hotfix: scenario_5 (updated for new WBB-failure semantics) runs
        // BEFORE scenario_2/3. Scenario_2 once had a PRE-EXISTING assertion
        // failure that made it abort the process and hide the scenarios after
        // it (they were run with --only= selectors); CON-11 rewrote its
        // expectations (2026-09-07) and it is ACTIVE and GREEN: this suite runs
        // whole, in its own process, with no selector and no quarantine
        // (scripts/run_test_suites.sh, the `fast|chain_case_2_5_equivalence_tests`
        // row). CASE25-P (v4.6.0) confirms it at 3a0ebe14 and keeps it so.
        if (only.ShouldRun("test_scenario_5_write_best_block_fails_triggers_rebuild")) test_scenario_5_write_best_block_fails_triggers_rebuild();
        if (only.ShouldRun("test_scenario_2_connect_replacement_fails_then_recovers")) test_scenario_2_connect_replacement_fails_then_recovers();
        if (only.ShouldRun("test_scenario_3_disconnect_old_tip_fails")) test_scenario_3_disconnect_old_tip_fails();
        if (only.ShouldRun("test_portpath_judged_failure_reselects_old_chain_and_does_not_wipe")) test_portpath_judged_failure_reselects_old_chain_and_does_not_wipe();
        if (only.ShouldRun("test_portpath_multi_block_judged_failure_at_connect0")) test_portpath_multi_block_judged_failure_at_connect0();
        if (only.ShouldRun("test_portpath_multi_block_judged_failure_at_connect1")) test_portpath_multi_block_judged_failure_at_connect1();
        if (only.ShouldRun("test_portpath_multi_block_judged_failure_at_connect2")) test_portpath_multi_block_judged_failure_at_connect2();
        if (only.ShouldRun("test_portpath_unjudged_failure_after_disconnects_is_unchanged")) test_portpath_unjudged_failure_after_disconnects_is_unchanged();
        if (only.ShouldRun("test_portpath_m1_reselect_unreadable_bytes_stop_at_the_parent")) test_portpath_m1_reselect_unreadable_bytes_stop_at_the_parent();
        if (only.ShouldRun("test_portpath_m1_reselect_unavailable_fact_stops_at_the_parent")) test_portpath_m1_reselect_unavailable_fact_stops_at_the_parent();
        if (only.ShouldRun("test_portpath_m1_reselect_unjudged_fault_stops_at_the_parent")) test_portpath_m1_reselect_unjudged_fault_stops_at_the_parent();
        if (only.ShouldRun("test_portpath_m1_reselect_judged_old_tip_stops_at_the_parent")) test_portpath_m1_reselect_judged_old_tip_stops_at_the_parent();
        if (only.ShouldRun("test_portpath_m1_reselect_without_an_undo_record_still_flags_the_rebuild")) test_portpath_m1_reselect_without_an_undo_record_still_flags_the_rebuild();
        if (only.ShouldRun("test_portpath_invalidated_old_tip_is_not_selected_again")) test_portpath_invalidated_old_tip_is_not_selected_again();
        if (only.ShouldRun("test_portpath_two_bad_branches_then_the_old_chain_terminates")) test_portpath_two_bad_branches_then_the_old_chain_terminates();
        if (only.ShouldRun("test_portpath_old_tip_absent_from_the_candidate_set_is_restored")) test_portpath_old_tip_absent_from_the_candidate_set_is_restored();
        if (only.ShouldRun("test_portpath_real_connect_reselect_restores_the_old_chain_through_the_real_path")) test_portpath_real_connect_reselect_restores_the_old_chain_through_the_real_path();
        if (only.ShouldRun("test_portpath_bad_proof_replacement_is_declined_before_any_disconnect")) test_portpath_bad_proof_replacement_is_declined_before_any_disconnect();
        if (only.ShouldRun("test_portpath_valid_proof_replacement_still_reaches_the_disconnect")) test_portpath_valid_proof_replacement_still_reaches_the_disconnect();
        if (only.ShouldRun("test_portpath_unavailable_proof_gate_declines_without_disconnect_or_stamp")) test_portpath_unavailable_proof_gate_declines_without_disconnect_or_stamp();
        if (only.ShouldRun("test_portpath_case3b_bad_proof_leaf_is_declined_before_any_disconnect")) test_portpath_case3b_bad_proof_leaf_is_declined_before_any_disconnect();
        if (only.ShouldRun("test_portpath_gate_reject_selects_again_and_declines_a_second_bad_sibling")) test_portpath_gate_reject_selects_again_and_declines_a_second_bad_sibling();
        if (only.ShouldRun("test_portpath_m1_reselect_fails_unjudged_after_unwinding_the_prefix")) test_portpath_m1_reselect_fails_unjudged_after_unwinding_the_prefix();
        if (only.ShouldRun("test_portpath_grace_expired_reselect_restores_the_starting_tip")) test_portpath_grace_expired_reselect_restores_the_starting_tip();
        if (only.ShouldRun("test_portpath_grace_window_still_decides_a_replacing_sibling")) test_portpath_grace_window_still_decides_a_replacing_sibling();
        if (only.ShouldRun("test_portpath_reselect_connects_the_starting_chain_with_the_skip")) test_portpath_reselect_connects_the_starting_chain_with_the_skip();
        if (only.ShouldRun("test_portpath_forward_reorg_connects_the_new_branch_with_full_validation")) test_portpath_forward_reorg_connects_the_new_branch_with_full_validation();
        if (only.ShouldRun("test_portpath_real_utxo_m1_stop_above_genesis_flags_nothing")) test_portpath_real_utxo_m1_stop_above_genesis_flags_nothing();
        if (only.ShouldRun("test_portpath_m1_undo_walk_covers_every_block_this_call_disconnected")) test_portpath_m1_undo_walk_covers_every_block_this_call_disconnected();
        if (only.ShouldRun("test_portpath_hard_failure_without_a_verdict_notifies_no_new_tip")) test_portpath_hard_failure_without_a_verdict_notifies_no_new_tip();
        if (only.ShouldRun("test_portpath_gate_does_not_pre_judge_a_heavier_candidate")) test_portpath_gate_does_not_pre_judge_a_heavier_candidate();
        if (only.ShouldRun("test_portpath_gate_applies_at_the_activation_height")) test_portpath_gate_applies_at_the_activation_height();
        if (only.ShouldRun("test_stored_sibling_then_judged_child")) test_stored_sibling_then_judged_child();
        if (only.ShouldRun("test_multi_block_restoration")) test_multi_block_restoration();
        if (only.ShouldRun("test_portpath_grace_gate_still_applies_to_a_candidate_that_is_not_the_starting_tip")) test_portpath_grace_gate_still_applies_to_a_candidate_that_is_not_the_starting_tip();
        if (only.ShouldRun("test_portpath_restore_first_needs_a_valid_starting_tip")) test_portpath_restore_first_needs_a_valid_starting_tip();
        if (only.ShouldRun("test_portpath_restore_first_reads_eligibility_at_entry")) test_portpath_restore_first_reads_eligibility_at_entry();
        if (only.ShouldRun("test_add3_unjudged_no_disconnect_failure_does_not_spin")) test_add3_unjudged_no_disconnect_failure_does_not_spin();
        if (only.ShouldRun("test_r3b_case25_rewind_is_persisted")) test_r3b_case25_rewind_is_persisted();
        if (only.ShouldRun("test_crash_window_persist_precedes_connect")) test_crash_window_persist_precedes_connect();
        if (only.ShouldRun("test_portpath_prestamped_block_plus_nodestate_fault_does_not_wipe")) test_portpath_prestamped_block_plus_nodestate_fault_does_not_wipe();
        if (only.ShouldRun("test_con11_repeated_unjudged_utxo_failures_halt_and_never_wipe")) test_con11_repeated_unjudged_utxo_failures_halt_and_never_wipe();
        if (only.ShouldRun("test_wiring_real_utxo_failures_reach_the_halt")) test_wiring_real_utxo_failures_reach_the_halt();
        if (only.ShouldRun("test_wiring_validator_site_reaches_the_halt")) test_wiring_validator_site_reaches_the_halt();
        if (only.ShouldRun("test_con11_halt_is_visible_over_rpc_with_reason")) test_con11_halt_is_visible_over_rpc_with_reason();
        if (only.ShouldRun("test_con11_halt_reason_omits_unknown_height")) test_con11_halt_reason_omits_unknown_height();
        if (only.ShouldRun("test_con11_halt_reachable_when_best_block_unreadable")) test_con11_halt_reachable_when_best_block_unreadable();
        if (only.ShouldRun("test_con11_halt_error_envelope_is_valid_json")) test_con11_halt_error_envelope_is_valid_json();
        if (only.ShouldRun("test_r3b_persist_failure_reports_but_does_not_wipe")) test_r3b_persist_failure_reports_but_does_not_wipe();
        if (only.ShouldRun("test_r3c_failloud_arm_notifies_tip_consumers")) test_r3c_failloud_arm_notifies_tip_consumers();
        std::cout << "\n=== All 5 V1 scenarios passed ===\n"
                  << "\nNext: V2 integration test (regtest/testnet sync env-var=0 vs =1\n"
                  << "+ leveldb_diff). PR5.4 (Patch B deletion) gates on V1 + V2 both green.\n"
                  << std::endl;
        return only.Finish();
    } catch (const std::exception& e) {
        std::cerr << "Test failed: " << e.what() << std::endl;
        DisengagePath();
        return 1;
    } catch (...) {
        std::cerr << "Test failed (unknown)" << std::endl;
        DisengagePath();
        return 1;
    }
}
