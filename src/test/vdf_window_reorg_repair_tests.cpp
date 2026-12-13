// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * DilV window rules on the paths the first review round found untested
 * (lane W fold of the four MEDIUMs on 961c8306; D-DIL-2026-09-24-4).
 *
 *   MEDIUM 1  A missing-fact repair for an ACTIVE-CHAIN ancestor never
 *             completed in production: the re-fetched bytes reached
 *             ProcessNewBlock, which returned ALREADY_HAVE for a connected
 *             block still flagged BLOCK_HAVE_DATA and stored nothing; and even
 *             when bytes were stored, nothing re-activated the block the hole
 *             had stalled. The chain is built through the REAL ProcessNewBlock
 *             into g_chainstate with the REAL ConnectTip (no override), so the
 *             hole's refusal and re-fetch request come from production code;
 *             the re-fetched bytes go through DeliverVDFFactRepairBlock, the
 *             step the node's block handler runs before ProcessNewBlock.
 *             Round 2: the repair never clears
 *             BLOCK_HAVE_DATA, because ProcessNewBlock's arrival VDF preflight
 *             (run only for a hash whose index claims no data) stamps the
 *             EXISTING index on a REJECT before any body-commitment check.
 *   MEDIUM 2  STATE_UNAVAILABLE on a legacy Case 3 rollback reconnect reached
 *             "Chain state corrupted!" and left pindexTip naming a block the
 *             UTXO set had rolled back.
 *   MEDIUM 3  The replay tool's --expect-38 checked heights only.
 *   MEDIUM 4  No arm drove the window rule through ActivateBestChain's reorg
 *             (ConnectTip skipValidation=true) or its rollback reconnect.
 *
 * Every chain-level arm checks CONSISTENCY, not just a return value: the tip
 * is connected, every ancestor is connected and linked, and the on-disk
 * best-block pointer names the tip (what a restart would load).
 *
 * W_FOLD_BASE_PROBE is never defined in the tree. Defining it compiles only
 * the arms that use no API the fold added, so they can be built against the
 * pre-fold base (961c8306) to show they fail there.
 */

#include <boost/test/unit_test.hpp>
#include <test/slot_clock_violation_fixture.h>

#include <consensus/chain.h>
#include <consensus/connect_checks.h>
#include <consensus/params.h>
#include <consensus/pow.h>
#include <consensus/validation.h>
#include <consensus/vdf_validation.h>
#include <consensus/vdf_window_rules.h>
#include <core/chainparams.h>
#include <core/node_context.h>
#include <dfmp/mik.h>
#include <net/port/sync_coordinator.h>
#include <node/block_index.h>
#include <node/block_processing.h>
#include <node/blockchain_storage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <test/scoped_chain_params.h>
#ifndef W_FOLD_BASE_PROBE
#include <tools/dilv_windowcap_expect.h>
#endif
#include <vdf/cooldown_tracker.h>

// NodeContext's unique_ptr members need complete types where a NodeContext is
// constructed (same include set as process_new_block_fixture_tests.cpp).
#include <net/block_fetcher.h>
#include <net/block_tracker.h>
#include <net/blockencodings.h>
#include <net/connman.h>
#include <net/headers_manager.h>
#include <net/net.h>
#include <net/orphan_manager.h>
#include <net/peers.h>
#include <net/socket.h>
#include <node/block_validation_queue.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

extern CChainState g_chainstate;

namespace {

using Mik = std::array<uint8_t, 20>;

Mik MikN(int n) {
    Mik m{};
    m[0] = 0xA7;
    m[1] = static_cast<uint8_t>(n & 0xff);
    m[2] = static_cast<uint8_t>((n >> 8) & 0xff);
    m[3] = static_cast<uint8_t>((n >> 16) & 0xff);
    m[19] = 0x5A;
    return m;
}
const Mik kM = MikN(7);
Mik Filler6(int h) { return MikN(100 + (h % 6)); }
constexpr uint32_t kT0 = 1790000000u;

void WriteCompactSize(std::vector<uint8_t>& d, uint64_t s) {
    if (s < 253) { d.push_back(static_cast<uint8_t>(s)); }
    else { d.push_back(253); d.push_back(s & 0xFF); d.push_back((s >> 8) & 0xFF); }
}

// A VDF-version block at `height` on `prev` whose coinbase carries `mik` as a
// REFERENCE MIK (the parse path real DilV blocks take). Real header hash, real
// merkle root: fact derivation runs exactly as in production.
CBlock MakeBlock(const uint256& prev, int height, const Mik& mik, uint32_t nTime, uint8_t salt = 0) {
    CTransaction cb;
    cb.nVersion = 1;
    cb.nLockTime = 0;
    std::vector<uint8_t> ss;
    ss.push_back(0x03);
    ss.push_back(static_cast<uint8_t>(height & 0xff));
    ss.push_back(static_cast<uint8_t>((height >> 8) & 0xff));
    ss.push_back(static_cast<uint8_t>((height >> 16) & 0xff));
    ss.push_back(DFMP::MIK_MARKER);
    ss.push_back(DFMP::MIK_TYPE_REFERENCE);
    ss.insert(ss.end(), mik.begin(), mik.end());
    ss.insert(ss.end(), DFMP::MIK_SIGNATURE_SIZE, salt);
    cb.vin.push_back(CTxIn(COutPoint(), ss));
    cb.vout.push_back(CTxOut(100ULL * 100000000ULL, std::vector<uint8_t>{0x6a}));
    CTransactionRef cbRef = MakeTransactionRef(cb);

    CBlock b;
    b.nVersion = CBlockHeader::VDF_VERSION;
    b.hashPrevBlock = prev;
    b.nTime = nTime;
    b.nBits = 0x1d00ffff;
    b.nNonce = 0;
    b.vdfOutput.data[0] = 0x11;
    b.vdfOutput.data[1] = salt;
    b.vdfOutput.data[2] = static_cast<uint8_t>(height & 0xff);
    b.vdfProofHash.data[0] = 0x22;
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, 1);
    std::vector<uint8_t> td = cbRef->Serialize();
    vtx.insert(vtx.end(), td.begin(), td.end());
    b.vtx = vtx;
    CBlockValidator v;
    b.hashMerkleRoot = v.BuildMerkleRoot(std::vector<CTransactionRef>{cbRef});
    return b;
}

class FixedIBD : public dilithion::net::port::ISyncCoordinator {
public:
    explicit FixedIBD(bool ibd) : m_ibd(ibd) {}
    bool IsInitialBlockDownload() const override { return m_ibd; }
    bool IsSynced() const override { return !m_ibd; }
    int GetHeadersSyncPeer() const override { return -1; }
    void OnOrphanBlockReceived() override {}
    void OnBlockConnected() override {}
    void Tick() override {}
private:
    bool m_ibd;
};

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& tag) {
        std::random_device rd;
        std::ostringstream oss;
        oss << "dilithion-vdfwr-fold-" << tag << "-" << rd();
        path = std::filesystem::temp_directory_path() / oss.str();
        std::error_code ec;
        std::filesystem::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::string str() const { return path.string(); }
};

// DilV params, judged like the enforced range from height 1: no DFMP
// assume-valid band, no checkpoints (the PNB harness adds one far above, which
// only puts ProcessNewBlock in its below-checkpoint IBD shape), the VDF-proof
// gate skipped for these proof-less fixtures (IBD + a high VDF assume-valid
// height), the arrival timestamp gate off (not under test). Node context
// neutralised and restored.
struct DilVScope {
    Dilithion::ChainParams params;
    dilithion_test::ChainParamsRestorer restore;
    CCooldownTracker* savedTracker{nullptr};
    std::unique_ptr<dilithion::net::port::ISyncCoordinator> savedSync;
    std::unique_ptr<digital_dna::DNARegistryDB> savedDna;
    explicit DilVScope(bool farCheckpoint = false) : params(Dilithion::ChainParams::DilV()) {
        params.dfmpAssumeValidHeight = 0;
        params.checkpoints.clear();
        if (farCheckpoint) {
            uint256 sentinel;
            std::memset(sentinel.data, 0xEE, 32);
            params.checkpoints.emplace_back(9000000, sentinel);
        }
        params.vdfAssumeValidHeight = 1000000;
        params.timestampValidationHeight = 999999999;
        Dilithion::g_chainParams = &params;
        savedTracker = g_node_context.cooldown_tracker;
        g_node_context.cooldown_tracker = nullptr;
        savedSync = std::move(g_node_context.sync_coordinator);
        g_node_context.sync_coordinator = std::make_unique<FixedIBD>(true);
        savedDna = std::move(g_node_context.dna_registry);
    }
    ~DilVScope() {
        g_node_context.dna_registry = std::move(savedDna);
        g_node_context.sync_coordinator = std::move(savedSync);
        g_node_context.cooldown_tracker = savedTracker;
    }
};

// The chainstate is consistent: its tip is connected, every ancestor down to
// genesis is connected and linked by pnext, and the on-disk best-block pointer
// names the tip.
bool Consistent(CChainState& cs, CBlockchainDB& db, std::string& why) {
    CBlockIndex* tip = cs.GetTip();
    if (tip == nullptr) { why = "no tip"; return false; }
    uint256 best;
    if (!db.ReadBestBlock(best)) { why = "no best-block pointer"; return false; }
    if (best != tip->GetBlockHash()) {
        why = "best-block pointer does not name the tip (height " + std::to_string(tip->nHeight) + ")";
        return false;
    }
    for (const CBlockIndex* p = tip; p != nullptr; p = p->pprev) {
        if (!(p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN)) {
            why = "block at height " + std::to_string(p->nHeight) + " on the tip's chain is not connected";
            return false;
        }
        if (p->pprev != nullptr && p->pprev->pnext != p) {
            why = "pnext link broken below height " + std::to_string(p->nHeight);
            return false;
        }
    }
    if (tip->pnext != nullptr) { why = "the tip has a connected successor"; return false; }
    return true;
}

bool Stamped(const CBlockIndex* p) { return p != nullptr && p->IsInvalid(); }

// ---------------------------------------------------------------------------
// A chainstate over a REAL block database, driven only through
// ActivateBestChain (what ProcessNewBlock calls). Blocks are stored and
// indexed the way ProcessNewBlock's Phase 4/5 leaves them.
// ---------------------------------------------------------------------------
struct DbChain {
    DilVScope scope;
    TempDir dir;
    CBlockchainDB db;
    CChainState cs;
    std::vector<CBlockIndex*> main;          // main[h] = active block at height h
    std::map<uint256, CBlock> bytes;
    int disconnects{0};
    std::function<void(int, const uint256&)> onConnect;

    explicit DbChain(const std::string& tag) : dir(tag) {
        BOOST_REQUIRE(db.Open(dir.str(), true));
        cs.SetDatabase(&db);
        cs.RegisterBlockDisconnectCallback([this](const CBlock&, int, const uint256&) { ++disconnects; });
        cs.RegisterBlockConnectCallback([this](const CBlock&, int h, const uint256& hash) {
            if (onConnect) onConnect(h, hash);
        });
    }
    ~DbChain() {
        cs.SetDatabase(nullptr);
        cs.Cleanup();
        db.Close();
    }
    CBlockIndex* Store(const CBlock& b, CBlockIndex* prev) {
        auto p = std::make_unique<CBlockIndex>(b);
        p->phashBlock = b.GetHash();
        p->pprev = prev;
        p->nHeight = prev ? prev->nHeight + 1 : 0;
        p->BuildChainWork();
        p->MarkBlockReceived();
        CBlockIndex* raw = p.get();
        BOOST_REQUIRE(db.WriteBlock(raw->GetBlockHash(), b));
        BOOST_REQUIRE(db.WriteBlockIndex(raw->GetBlockHash(), *raw));
        BOOST_REQUIRE(cs.AddBlockIndex(raw->GetBlockHash(), std::move(p)));
        bytes[raw->GetBlockHash()] = b;
        return raw;
    }
    bool Activate(CBlockIndex* p) {
        bool reorg = false;
        return cs.ActivateBestChain(p, bytes.at(p->GetBlockHash()), reorg);
    }
    // Main chain 0..n; who(h) mines height h at 45 s spacing, except the
    // heights in `escapeAt`, spaced 300 s.
    void Build(int n, const std::function<Mik(int)>& who) {
        CBlockIndex* g = Store(MakeBlock(uint256(), 0, MikN(99999), kT0, 0xEE), nullptr);
        BOOST_REQUIRE(Activate(g));
        main.push_back(g);
        uint32_t t = kT0;
        for (int h = 1; h <= n; ++h) {
            t += 45;
            CBlockIndex* prev = main.back();
            CBlockIndex* idx = Store(MakeBlock(prev->GetBlockHash(), h, who(h), t), prev);
            BOOST_REQUIRE_MESSAGE(Activate(idx), "main chain block " << h << " must connect");
            main.push_back(idx);
        }
        BOOST_REQUIRE(cs.GetTip() == main.back());
    }
    CBlockIndex* Child(CBlockIndex* parent, const Mik& m, uint32_t gap, uint8_t salt) {
        return Store(MakeBlock(parent->GetBlockHash(), parent->nHeight + 1, m,
                               parent->header.nTime + gap, salt), parent);
    }
    // Make `victim`'s bytes vanish from disk (an older binary's hole, a lost
    // write) with a cold facts cache (a restart). The index still claims data.
    CBlock Hole(CBlockIndex* victim) {
        CBlock keep = bytes.at(victim->GetBlockHash());
        BOOST_REQUIRE(db.EraseBlock(victim->GetBlockHash()));
        BOOST_REQUIRE(victim->HaveData());
        cs.VDFFactStoreForTest().Clear();
        return keep;
    }
    // The re-fetched bytes arrive at the node's block handler, whose first
    // step is DeliverVDFFactRepairBlock (the production function, not a model).
    // true = taken by the repair; `moved` = the active tip changed.
    bool RepairArrives(CBlockIndex* victim, const CBlock& honest, bool& moved) {
        BOOST_REQUIRE(honest.GetHash() == victim->GetBlockHash());
        return DeliverVDFFactRepairBlock(cs, honest, &moved);
    }
};

// The reorg layout shared by the MEDIUM 2 and MEDIUM 4 arms.
//
//   main chain 0..F; kM mines `kmCount` blocks every 5 heights ending at F-20
//   (fillers elsewhere, 45 s spacing);
//   old branch  O1 (F+1) kM, 300 s after F (escape)   O2 (F+2) filler   <- tip
//   new branch  N1 (F+1) filler                       N2 (F+2) kM, 60 s after N1
//               N3 (F+3) filler                                          <- more work
//
// With kmCount 23, N2 PASSES on its own ancestry (23 of kM in its 140) while
// on the OLD branch's ancestry the same block would be REJECTED (O1 is kM's
// 24th and its last win one block back): an honest block a reorg must connect
// only if it judges N2 on N2's own ancestry. With kmCount 24, N2 is a
// violator on its own ancestry (24 of 140, non-escape).
struct ReorgLayout {
    DbChain c;
    int F{0};
    CBlockIndex *O1{nullptr}, *O2{nullptr}, *N1{nullptr}, *N2{nullptr}, *N3{nullptr};
    ReorgLayout(const std::string& tag, int kmCount, int f = 300) : c(tag), F(f) {
        const int first = F - 20 - 5 * (kmCount - 1);
        c.Build(F, [first, this](int h) {
            if (h >= first && h <= F - 20 && (h - first) % 5 == 0) return kM;
            return Filler6(h);
        });
        CBlockIndex* fork = c.main[F];
        O1 = c.Child(fork, kM, 300, 0x01);
        BOOST_REQUIRE_MESSAGE(c.Activate(O1), "O1 (kM escape) must connect");
        O2 = c.Child(O1, Filler6(F + 2), 45, 0x02);
        BOOST_REQUIRE_MESSAGE(c.Activate(O2), "O2 must connect");
        N1 = c.Child(fork, Filler6(F + 1), 45, 0x81);
        N2 = c.Child(N1, kM, 60, 0x82);
        N3 = c.Child(N2, Filler6(F + 3), 45, 0x83);
        BOOST_REQUIRE(c.cs.GetTip() == O2);
        BOOST_REQUIRE(ChainWorkGreaterThan(N3->nChainWork, O2->nChainWork));
        // Preconditions the arms rely on, on the SAME function ConnectTip calls.
        std::string w;
        const VDFWindowVerdict own = c.cs.EvaluateVDFWindowRulesForBlock(N2, c.bytes.at(N2->GetBlockHash()),
                                                                         VDFWindowMode::CONSENSUS, w);
        if (kmCount <= 23) {
            BOOST_REQUIRE_MESSAGE(own == VDFWindowVerdict::PASS, "N2 must pass on its own ancestry: " << w);
            VDFBlockFact f{true, kM, static_cast<int64_t>(N2->header.nTime)};
            BOOST_REQUIRE_MESSAGE(IsVDFWindowReject(EvaluateVDFWindowRules(O2->pprev, f, *Dilithion::g_chainParams,
                                      VDFWindowMode::CONSENSUS, c.cs.VDFFactStoreForTest())),
                                  "N2 judged on the OLD branch's ancestry must be rejected (non-vacuity)");
        } else {
            BOOST_REQUIRE_MESSAGE(own == VDFWindowVerdict::REJECT_CAP, "N2 must violate the cap: " << w);
        }
    }
};

// ---------------------------------------------------------------------------
// ProcessNewBlock into g_chainstate over a real block database, REAL
// ConnectTip (no override), DilV window rules on. Block identity is the
// precomputed hash (the compact-block entry shape), equal to the block's own.
// ---------------------------------------------------------------------------
struct PnbWindow {
    DilVScope scope{/*farCheckpoint=*/true};
    TempDir dir;
    CBlockchainDB db;
    NodeContext ctx;
    std::vector<CBlockIndex*> main;
    std::map<uint256, CBlock> bytes;

    explicit PnbWindow(const std::string& tag) : dir(tag) {
        BOOST_REQUIRE(db.Open(dir.str(), true));
        g_chainstate.Cleanup();
        g_chainstate.SetDatabase(&db);
        g_chainstate.SetUTXOSet(nullptr);
        g_chainstate.VDFFactStoreForTest().Clear();
        (void)g_chainstate.TakeVDFFactRefetchRequests();
        BOOST_REQUIRE(!g_chainstate.HasTestOverrides());
        const CBlock genesis = MakeBlock(uint256(), 0, MikN(99999), kT0, 0xEE);
        const uint256 gh = genesis.GetHash();
        BOOST_REQUIRE(db.WriteBlock(gh, genesis));
        auto p = std::make_unique<CBlockIndex>(genesis);
        p->phashBlock = gh;
        p->nHeight = 0;
        p->BuildChainWork();
        p->MarkBlockReceived();
        BOOST_REQUIRE(db.WriteBlockIndex(gh, *p));
        BOOST_REQUIRE(g_chainstate.AddBlockIndex(gh, std::move(p)));
        CBlockIndex* g = g_chainstate.GetBlockIndex(gh);
        bool reorg = false;
        BOOST_REQUIRE(g_chainstate.ActivateBestChain(g, genesis, reorg));
        main.push_back(g);
        bytes[gh] = genesis;
        ctx.chainstate = &g_chainstate;
        ctx.blockchain_db = &db;
    }
    ~PnbWindow() {
        g_chainstate.SetDatabase(nullptr);
        g_chainstate.Cleanup();
        g_chainstate.VDFFactStoreForTest().Clear();
        (void)g_chainstate.TakeVDFFactRefetchRequests();
        db.Close();
    }
    BlockProcessResult Deliver(const CBlock& b) {
        const uint256 h = b.GetHash();
        bytes[h] = b;
        return ProcessNewBlock(ctx, db, /*peer_id=*/-1, b, &h);
    }
    // The node's block handler: the repair step first, then ProcessNewBlock.
    bool Handler(const CBlock& b, bool* tipMoved = nullptr) {
        if (DeliverVDFFactRepairBlock(g_chainstate, b, tipMoved)) return true;
        (void)Deliver(b);
        return false;
    }
    // A synced node: not in IBD and above every checkpoint, so ProcessNewBlock
    // runs its Phase 2 arrival gates (nBits, DFMP, the VDF preflight). Only
    // for deliveries that must NOT connect anything: with IBD off ConnectTip's
    // authoritative VDF-proof check runs, and these fixture blocks carry no
    // VDF proof, so any connect in this shape is (correctly) rejected.
    void SteadyState() {
        scope.params.checkpoints.clear();
        g_node_context.sync_coordinator = std::make_unique<FixedIBD>(false);
    }
    void IbdShape() {
        uint256 sentinel;
        std::memset(sentinel.data, 0xEE, 32);
        scope.params.checkpoints.clear();
        scope.params.checkpoints.emplace_back(9000000, sentinel);
        g_node_context.sync_coordinator = std::make_unique<FixedIBD>(true);
    }
    CBlock Next(const Mik& m, uint32_t gap, uint8_t salt = 0) {
        CBlockIndex* tip = g_chainstate.GetTip();
        return MakeBlock(tip->GetBlockHash(), tip->nHeight + 1, m, tip->header.nTime + gap, salt);
    }
    void Build(int n) {
        for (int h = 1; h <= n; ++h) {
            const CBlock b = Next(Filler6(h), 45);
            const BlockProcessResult r = Deliver(b);
            BOOST_REQUIRE_MESSAGE(r == BlockProcessResult::ACCEPTED,
                                  "block " << h << " must be ACCEPTED through ProcessNewBlock (got "
                                  << BlockProcessResultToString(r) << ")");
            BOOST_REQUIRE(g_chainstate.GetTip()->GetBlockHash() == b.GetHash());
            main.push_back(g_chainstate.GetTip());
        }
    }
};

bool Contains(const std::vector<std::pair<uint256, int>>& v, const uint256& h) {
    for (const auto& e : v) if (e.first == h) return true;
    return false;
}

}  // namespace

BOOST_FIXTURE_TEST_SUITE(vdf_window_reorg_repair_tests, SlotClockViolationFixture)

// ===========================================================================
// MEDIUM 1 — the repair of a missing ancestor COMPLETES through the real
// arrival path. Production creates every precondition: the chain is built by
// ProcessNewBlock, the hole is bytes gone from disk under a connected block,
// the refusal and the re-fetch request come from the real ConnectTip, and the
// re-fetched bytes are delivered to ProcessNewBlock exactly as a peer's answer
// to that getdata would be.
// Fails on 961c8306 at the first CHECK: ALREADY_HAVE, nothing stored.
// Kills: the MISSING arm of OnVDFFactFault not dropping BLOCK_HAVE_DATA; the
// arrival not re-activating the refused block; the refused block not recorded;
// the awaited repair not recorded.
// ===========================================================================
BOOST_AUTO_TEST_CASE(m1_missing_bytes_under_connected_ancestor_repair_completes_via_process_new_block) {
    PnbWindow h("m1-missing");
    h.Build(200);
    CBlockIndex* victim = h.main[150];
    const uint256 vh = victim->GetBlockHash();
    const CBlock honest = h.bytes.at(vh);
    BOOST_REQUIRE(h.db.EraseBlock(vh));
    BOOST_REQUIRE(victim->HaveData());                   // the index still claims the bytes
    g_chainstate.VDFFactStoreForTest().Clear();          // cold cache, as after a restart

    // (1) The next honest block arrives: refused WITHOUT a verdict.
    CBlockIndex* tipBefore = g_chainstate.GetTip();
    const CBlock c = h.Next(Filler6(201), 45);
    const BlockProcessResult rc = h.Deliver(c);
    BOOST_CHECK(rc != BlockProcessResult::ACCEPTED);
    BOOST_REQUIRE(g_chainstate.GetTip() == tipBefore);
    CBlockIndex* ci = g_chainstate.GetBlockIndex(c.GetHash());
    BOOST_REQUIRE(ci != nullptr);
    BOOST_CHECK(!Stamped(ci));
    BOOST_CHECK(!(ci->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    const auto refetch = g_chainstate.TakeVDFFactRefetchRequests();
    BOOST_REQUIRE_MESSAGE(Contains(refetch, vh), "the hole must be queued for re-fetch");
    // The index still claims data, so ProcessNewBlock's arrival VDF preflight
    // (whose REJECT stamps the existing index) stays off for this hash.
    BOOST_CHECK_MESSAGE(victim->HaveData(), "BLOCK_HAVE_DATA must stay set");
    BOOST_CHECK(!ShouldRunVDFArrivalPreflight(true, /*parentOnActiveChain=*/true,
                                              h.db.BlockExists(vh) || victim->HaveData(),
                                              /*fInitialBlockDownload=*/false));

    // (2) A peer answers the getdata. The arrival goes through the block
    // handler (repair step, then ProcessNewBlock). The synced-node shape of
    // this delivery, with a forged body first, is the m1_forged_body arm.
    bool moved = false;
    BOOST_CHECK_MESSAGE(h.Handler(honest, &moved), "the honest bytes must be taken by the repair step");
    BOOST_CHECK(moved);
    CBlock stored;
    BOOST_CHECK_MESSAGE(h.db.ReadBlock(vh, stored) && stored.vtx == honest.vtx,
                        "the re-fetched bytes must be STORED (base: ALREADY_HAVE, nothing written)");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == ci, "the block the hole stalled must now be the tip");
    BOOST_CHECK(ci->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK(!Stamped(ci));
    BOOST_CHECK(!Stamped(victim));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);

    // (3) The chain carries on normally.
    const CBlock d = h.Next(Filler6(202), 45);
    BOOST_CHECK(h.Deliver(d) == BlockProcessResult::ACCEPTED);
    BOOST_CHECK(g_chainstate.GetTip()->GetBlockHash() == d.GetHash());
}

// The same through a MISMATCH: a sibling body stored under a connected
// block's key (the CON-10 residual). The existing repair erased the bytes; the
// arrival path then stored the honest ones but nothing re-activated the
// stalled block. Fails on 961c8306 at the tip CHECK.
BOOST_AUTO_TEST_CASE(m1_sibling_body_under_connected_ancestor_repair_completes_via_process_new_block) {
    PnbWindow h("m1-mismatch");
    h.Build(200);
    CBlockIndex* victim = h.main[170];
    const uint256 vh = victim->GetBlockHash();
    const CBlock honest = h.bytes.at(vh);
    const CBlock sibling = MakeBlock(victim->header.hashPrevBlock, victim->nHeight, kM,
                                     victim->header.nTime + 2, 0x51);
    BOOST_REQUIRE(sibling.GetHash() != vh);
    BOOST_REQUIRE(h.db.WriteBlock(vh, sibling));          // the poisoned store
    g_chainstate.VDFFactStoreForTest().Clear();

    const CBlock c = h.Next(Filler6(201), 45);
    BOOST_CHECK(h.Deliver(c) != BlockProcessResult::ACCEPTED);
    CBlockIndex* ci = g_chainstate.GetBlockIndex(c.GetHash());
    BOOST_REQUIRE(ci != nullptr);
    BOOST_CHECK(!Stamped(ci));
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(vh), "the sibling bytes must be erased");
    BOOST_CHECK_MESSAGE(victim->HaveData(), "BLOCK_HAVE_DATA must stay set");
    BOOST_REQUIRE(Contains(g_chainstate.TakeVDFFactRefetchRequests(), vh));

    BOOST_CHECK(h.Handler(honest));
    CBlock stored;
    BOOST_CHECK(h.db.ReadBlock(vh, stored) && stored.GetHash() == vh && stored.vtx == honest.vtx);
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == ci, "the block the poisoned store stalled must now be the tip");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
}

// Red-team HIGH-1 / MEDIUM-1: on a SYNCED node (no IBD, no checkpoint above),
// a peer answers the re-fetch with the honest header over a forged body before
// any honest peer does. The forged body is not taken by the repair step; it
// then goes through ProcessNewBlock exactly as any arrival does, and nothing
// is judged on the honest block: no stamp, still connected, bytes still
// absent, repair still pending. The honest body then completes the repair.
// Kills: the repair clearing BLOCK_HAVE_DATA again (the preflight check), the
// repair step storing a body that does not commit to the header.
BOOST_AUTO_TEST_CASE(m1_forged_body_answering_the_refetch_is_never_judged_on_the_block) {
    PnbWindow h("m1-forged");
    h.Build(200);
    CBlockIndex* victim = h.main[140];   // a hash no other arm faults (g_chainstate is shared)
    const uint256 vh = victim->GetBlockHash();
    const CBlock honest = h.bytes.at(vh);
    BOOST_REQUIRE(h.db.EraseBlock(vh));
    g_chainstate.VDFFactStoreForTest().Clear();
    const CBlock c = h.Next(Filler6(201), 45);
    BOOST_CHECK(h.Deliver(c) != BlockProcessResult::ACCEPTED);
    CBlockIndex* ci = g_chainstate.GetBlockIndex(c.GetHash());
    BOOST_REQUIRE(ci != nullptr);
    BOOST_REQUIRE(Contains(g_chainstate.TakeVDFFactRefetchRequests(), vh));
    const size_t pending = g_chainstate.VDFFactRepairPendingCount();
    BOOST_REQUIRE_GE(pending, 1u);

    // Same header (so the same hash), a different coinbase: the body does not
    // commit to the header's merkle root.
    CBlock forged = honest;
    forged.vtx = MakeBlock(honest.hashPrevBlock, victim->nHeight, kM, honest.nTime, 0x77).vtx;
    BOOST_REQUIRE(forged.ComputeHash() == vh);
    BOOST_REQUIRE(forged.vtx != honest.vtx);

    h.SteadyState();
    BOOST_CHECK(!ShouldRunVDFArrivalPreflight(true, true, h.db.BlockExists(vh) || victim->HaveData(), false));
    BOOST_CHECK_MESSAGE(!h.Handler(forged), "a forged body must not be taken by the repair step");
    BOOST_CHECK_MESSAGE(!Stamped(victim), "nothing may be judged on the honest block");
    BOOST_CHECK(victim->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK(victim->HaveData());
    BOOST_CHECK_MESSAGE(!h.db.BlockExists(vh), "the forged body must not be stored");
    BOOST_CHECK(!Stamped(ci));
    BOOST_CHECK_EQUAL(g_chainstate.VDFFactRepairPendingCount(), pending);   // still awaited

    // The honest body. (Back to the IBD shape only so that ConnectTip's
    // VDF-proof check lets these proof-less fixture blocks connect; the repair
    // step itself reads neither IBD nor checkpoints.)
    h.IbdShape();
    bool moved = false;
    BOOST_CHECK(h.Handler(honest, &moved));
    BOOST_CHECK(moved);
    BOOST_CHECK(g_chainstate.GetTip() == ci);
    BOOST_CHECK(!Stamped(victim));
    BOOST_CHECK_EQUAL(g_chainstate.VDFFactRepairPendingCount(), pending - 1);
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
}

// ===========================================================================
// MEDIUM 2 — a fact missing when a Case 3 reorg starts. The reorg is refused
// BEFORE anything is disconnected: the old tip stays connected and consistent,
// nothing on either branch is stamped. When the repair arrives the reorg is
// retried and completes.
// Fails on 961c8306: the reorg starts, the new branch is refused, the rollback
// reconnect is refused and lands in "Chain state corrupted!" with pindexTip
// naming a disconnected block (Consistent() false).
// Kills: the reorg's fact pre-check removed (disconnects > 0).
// ===========================================================================
BOOST_AUTO_TEST_CASE(m2_fact_missing_before_reorg_refuses_cleanly_then_repair_completes_it) {
    ReorgLayout L("m2-pre", 23);
    CBlockIndex* victim = L.c.main[L.F - 60];
    const CBlock honest = L.c.Hole(victim);
    const int disconnectsBefore = L.c.disconnects;

    BOOST_CHECK(!L.c.Activate(L.N3));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the refused reorg: " << why);
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    BOOST_CHECK_EQUAL(L.c.disconnects, disconnectsBefore);   // nothing was disconnected
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));

    // The repair arrives; the refused reorg completes onto the heavier branch.
    bool activated = false;
    BOOST_REQUIRE_MESSAGE(L.c.RepairArrives(victim, honest, activated),
                          "the re-fetched bytes must be taken by the repair step");
    BOOST_CHECK(activated);
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.N3, "the reorg must complete once the fact is repaired");
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the repair: " << why);
    for (CBlockIndex* p : {L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
}

// A fact that disappears DURING the reorg (after the pre-check passed), so the
// rollback reconnect itself meets STATE_UNAVAILABLE. The rollback stops at the
// block actually connected: pindexTip and the best-block pointer say so, the
// chainstate is consistent one branch lower, nothing is stamped, and the
// repair re-activates the heavier branch.
// Fails on 961c8306: "Chain state corrupted!" with pindexTip = the old tip.
// Kills: StopRollbackAtConsistentTip removed from the rollback arm.
BOOST_AUTO_TEST_CASE(m2_fact_lost_mid_reorg_rollback_stops_consistent_then_repair_completes) {
    ReorgLayout L("m2-mid", 23);
    CBlockIndex* victim = L.c.main[L.F - 60];
    const CBlock honest = L.c.bytes.at(victim->GetBlockHash());
    bool injected = false;
    L.c.onConnect = [&](int, const uint256& hash) {
        if (injected || hash != L.N1->GetBlockHash()) return;
        injected = true;                                  // once: the first connect of N1
        BOOST_REQUIRE(L.c.db.EraseBlock(victim->GetBlockHash()));
        L.c.cs.VDFFactStoreForTest().Clear();
    };

    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_REQUIRE_MESSAGE(injected, "the fault must have been injected after N1 connected");
    L.c.onConnect = nullptr;
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the rollback: " << why);
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.c.main[L.F],
                        "the rollback stops at the block actually connected (the fork point)");
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));

    bool activated = false;
    BOOST_REQUIRE(L.c.RepairArrives(victim, honest, activated));
    BOOST_CHECK(activated);
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.N3, "the heavier branch is activated once the fact is repaired");
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the repair: " << why);
}

// The poisoned old-branch shape with a violator on the new branch: O1 carries
// a sibling body under its key (the CON-10 residual on the tip region), and N2
// breaks the cap. Round 4 (B5): the reorg must DISCONNECT O1, and DisconnectTip
// consumes O1's body, so bytes that are not O1 refuse the reorg BEFORE any
// change (they are erased and re-fetched). Nothing is judged yet. When O1's
// honest bytes arrive the reorg runs: the violator is branded and the rollback
// restores the old branch.
// Fails on e4cc1b58: the reorg disconnected O1 with the sibling's body (the
// violator was judged at once, and the rollback stopped at the fork point).
// Kills: the disconnect-list bytes verification removed.
BOOST_AUTO_TEST_CASE(b5_poisoned_old_branch_bytes_with_a_violator_repair_then_rollback_restores) {
    ReorgLayout L("b5-poisoned-violator", 24);
    const uint256 o1 = L.O1->GetBlockHash();
    const CBlock honest = L.c.bytes.at(o1);
    const CBlock sibling = MakeBlock(L.c.main[L.F]->GetBlockHash(), L.F + 1, kM,
                                     L.O1->header.nTime + 2, 0x5b);
    BOOST_REQUIRE(sibling.GetHash() != o1);
    BOOST_REQUIRE(L.c.db.WriteBlock(o1, sibling));
    L.c.cs.VDFFactStoreForTest().Clear();
    const int before = L.c.disconnects;

    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_CHECK_EQUAL(L.c.disconnects, before);                        // refused before any change
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    BOOST_CHECK_MESSAGE(!L.c.db.BlockExists(o1), "the sibling bytes must be erased");
    BOOST_CHECK(Contains(L.c.cs.TakeVDFFactRefetchRequests(), o1));
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(L.O1, honest, moved));
    BOOST_CHECK(L.N2->nStatus & CBlockIndex::BLOCK_FAILED_VALID);   // the violator is judged now
    BOOST_CHECK(L.N3->nStatus & CBlockIndex::BLOCK_FAILED_CHILD);
    for (CBlockIndex* p : {L.O1, L.O2, L.N1}) BOOST_CHECK(!Stamped(p));
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.O2, "the rollback restores the old branch");
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the repair: " << why);
}

// MEDIUM-1 of the round-2 re-review (liveness): the one re-fetch round is LOST
// (no peer answered). Every later attempt to use the stalled branch must re-arm
// the repair, or the node sits below the tip until a restart. Here O1's bytes
// are gone (a hole on the old branch, cold cache, nothing awaited), so the
// reorg to the heavier honest branch fails at the disconnect pre-validation
// read. That read failure must record the repair and the target; the request
// is lost; the next attempt re-queues it; O1's honest bytes then complete the
// reorg.
// Fails on 87b9b98f: nothing queued O1 (the pre-validation read failure took no
// repair path). Kills: NoteVDFBytesUnreadableForReorg removed (no pending
// repair, so the arriving bytes are not taken; no target recorded).
BOOST_AUTO_TEST_CASE(m1_lost_refetch_is_rearmed_by_the_next_attempt) {
    ReorgLayout L("m1-rearm", 23);
    L.c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(0));
    const uint256 o1 = L.O1->GetBlockHash();
    const CBlock honest = L.c.Hole(L.O1);
    BOOST_REQUIRE_EQUAL(L.c.cs.VDFFactRepairPendingCount(), 0u);
    const int before = L.c.disconnects;
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_CHECK_EQUAL(L.c.disconnects, before);
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    BOOST_REQUIRE(Contains(L.c.cs.TakeVDFFactRefetchRequests(), o1));   // ... and that round is LOST

    // The next attempt (the heavier branch announced again).
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_CHECK_MESSAGE(Contains(L.c.cs.TakeVDFFactRefetchRequests(), o1),
                        "a later attempt must re-queue the lost re-fetch");
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));

    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(L.O1, honest, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.N3, "the reorg completes once O1's bytes arrive");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), why);
    L.c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(30));
}

// LOW of the round-2 re-review: a rollback stop whose best-block write FAILS
// keeps the reorg WAL (a restart must not adopt the stale pointer), and the
// next successful best-block write releases it, so later reorgs are not
// refused for the rest of the process.
// Kills: the WAL closed despite the failed write; the WAL never released.
BOOST_AUTO_TEST_CASE(m2_rollback_stop_with_failed_pointer_write_holds_then_releases_the_wal) {
    ReorgLayout L("m2-wal", 23);
    BOOST_REQUIRE(L.c.cs.InitializeWAL(L.c.dir.str()));
    const std::filesystem::path wal = L.c.dir.path / "wal" / "reorg_pending.dat";
    BOOST_REQUIRE(!std::filesystem::exists(wal));
    CBlockIndex* victim = L.c.main[L.F - 60];
    const CBlock honest = L.c.bytes.at(victim->GetBlockHash());
    bool injected = false;
    L.c.onConnect = [&](int, const uint256& hash) {
        if (injected || hash != L.N1->GetBlockHash()) return;
        injected = true;
        BOOST_REQUIRE(L.c.db.EraseBlock(victim->GetBlockHash()));
        L.c.cs.VDFFactStoreForTest().Clear();
    };
    L.c.cs.SetTestWriteBestBlockOverride([](const uint256&) { return false; });
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_REQUIRE(injected);
    L.c.onConnect = nullptr;
    BOOST_CHECK(L.c.cs.GetTip() == L.c.main[L.F]);                 // in memory: the true tip
    BOOST_CHECK_MESSAGE(std::filesystem::exists(wal), "the WAL must be kept when the pointer write failed");

    // The disk recovers; the repair arrives and the heavier branch is taken.
    // Its reorg first releases the held WAL, then runs its own.
    L.c.cs.SetTestWriteBestBlockOverride(nullptr);
    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(victim, honest, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK(L.c.cs.GetTip() == L.N3);
    BOOST_CHECK_MESSAGE(!std::filesystem::exists(wal), "the held WAL must be released and the reorg completed");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), why);
}

// The legacy reorg's rollback meets bytes it cannot read. N2 is refused (a
// window-rule fact is lost mid-reorg, as in the m2 test above), so the rollback
// disconnects N1 and must reconnect O1, whose bytes are gone from disk too. The
// reconnect cannot read O1 (the real block database, the real DisconnectTip), so
// it stops with the chainstate at the block the UTXO set holds: the fork point.
// It used to delete the reorg WAL and return with the in-memory tip still at the
// old tip O2 (the best-block pointer at O2 as well) over a chainstate that sat at
// the fork point: pindexTip is not assigned by DisconnectTip / ConnectTip, and
// the exit assigned nothing.
// Fails on d46cbb72: the tip is O2 and the chainstate is not consistent ("block
// at height F+2 on the tip's chain is not connected").
// Kills: the tip not assigned at the exit; the pointer not written at the exit;
// the exit left on the plain WAL abort.
BOOST_AUTO_TEST_CASE(c3_rollback_reconnect_read_failure_stops_consistent_at_the_fork) {
    ReorgLayout L("c3-rb", 23);
    BOOST_REQUIRE(L.c.cs.InitializeWAL(L.c.dir.str()));
    const std::filesystem::path wal = L.c.dir.path / "wal" / "reorg_pending.dat";
    BOOST_REQUIRE(!std::filesystem::exists(wal));
    CBlockIndex* victim = L.c.main[L.F - 60];
    const uint256 o1 = L.O1->GetBlockHash();
    bool injected = false;
    L.c.onConnect = [&](int, const uint256& hash) {
        if (injected || hash != L.N1->GetBlockHash()) return;
        injected = true;                                  // once: the first connect of N1
        BOOST_REQUIRE(L.c.db.EraseBlock(victim->GetBlockHash()));   // N2 is refused for a lost fact ...
        BOOST_REQUIRE(L.c.db.EraseBlock(o1));                       // ... and the rollback cannot read O1
        L.c.cs.VDFFactStoreForTest().Clear();
    };

    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_REQUIRE_MESSAGE(injected, "the fault must have been injected after N1 connected");
    L.c.onConnect = nullptr;
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.c.main[L.F],
                        "the exit leaves the tip at the block the UTXO set holds (the fork point)");
    BOOST_CHECK_EQUAL(L.c.cs.GetHeight(), L.F);
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the rollback: " << why);
    BOOST_CHECK_MESSAGE(!std::filesystem::exists(wal),
                        "the pointer names the tip, so the record is completed");
    BOOST_CHECK(!L.c.cs.NeedsChainRebuild());
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    BOOST_CHECK_MESSAGE(Contains(L.c.cs.TakeVDFFactRefetchRequests(), o1),
                        "the re-fetch of the unreadable old block is queued");
}

// The repair step never feeds a JUDGED block back into activation: a pending
// repair whose index carries BLOCK_FAILED_VALID is refused by the step (as
// ProcessNewBlock's Phase 3 refuses it) and left to ProcessNewBlock.
// Kills: the IsInvalid() refusal removed from AcceptVDFFactRepairBlock.
BOOST_AUTO_TEST_CASE(m1_repair_step_refuses_a_judged_block) {
    ReorgLayout L("m1-judged", 24);
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_REQUIRE(L.N2->nStatus & CBlockIndex::BLOCK_FAILED_VALID);
    const uint256 n2 = L.N2->GetBlockHash();
    const CBlock honest = L.c.bytes.at(n2);
    BOOST_REQUIRE(L.c.db.EraseBlock(n2));
    L.c.cs.VDFFactStoreForTest().Clear();
    std::string w;
    BOOST_REQUIRE(L.c.cs.EvaluateVDFWindowRulesForBlock(L.N3, L.c.bytes.at(L.N3->GetBlockHash()),
                                                        VDFWindowMode::CONSENSUS, w)
                  == VDFWindowVerdict::STATE_UNAVAILABLE);   // N2's fact faulted: repair pending
    BOOST_REQUIRE_GE(L.c.cs.VDFFactRepairPendingCount(), 1u);
    uint256 took;
    BOOST_CHECK(!L.c.cs.AcceptVDFFactRepairBlock(honest, took));
    BOOST_CHECK(!L.c.db.BlockExists(n2));
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
}

// B5 (pack B, round 4): the reorg DISCONNECTS O1, and DisconnectTip consumes
// the stored body (UndoBlock removes the outputs the body's transactions
// created; the identity undo, mempool and wallet callbacks read it too). A
// sibling body under O1's key would undo the wrong block. So bytes that are
// not the block refuse the reorg BEFORE any change: nothing disconnected,
// nothing stamped, the tip and pointer consistent, the bytes erased and
// re-fetched, the heavier branch recorded. Liveness is kept by the repair: O1's
// honest bytes complete the reorg.
// (Replaces round 1's m2_old_branch_fact_problem_does_not_block_a_valid_reorg,
// which asserted the reorg went ahead over the wrong body. Its mutant M2E, the
// fact pre-check widened to the old branch, is now equivalent: the only old-
// branch blocks such a check adds are the disconnect blocks, whose bytes this
// verification already refuses.)
// Fails on e4cc1b58: the reorg disconnected O1 using the sibling's body.
// Kills: the disconnect-list bytes verification removed.
BOOST_AUTO_TEST_CASE(b5_poisoned_disconnect_bytes_refuse_the_reorg_before_any_change_then_repair_completes) {
    ReorgLayout L("b5-reorg", 23);
    const uint256 o1 = L.O1->GetBlockHash();
    const CBlock honest = L.c.bytes.at(o1);
    const CBlock sibling = MakeBlock(L.c.main[L.F]->GetBlockHash(), L.F + 1, kM,
                                     L.O1->header.nTime + 2, 0x5b);
    BOOST_REQUIRE(L.c.db.WriteBlock(o1, sibling));
    L.c.cs.VDFFactStoreForTest().Clear();
    const int before = L.c.disconnects;

    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_CHECK_EQUAL(L.c.disconnects, before);
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    BOOST_CHECK_MESSAGE(!L.c.db.BlockExists(o1), "the sibling bytes must be erased");
    BOOST_CHECK(Contains(L.c.cs.TakeVDFFactRefetchRequests(), o1));
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(L.O1, honest, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK(L.c.cs.GetTip() == L.N3);
    for (CBlockIndex* p : {L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the repair: " << why);
}

// ===========================================================================
// MEDIUM 4 — the window rule on the reorg path (ConnectTip skipValidation=true)
// and on the rollback reconnect, in both directions (BUG #279/280/281 shape).
// ===========================================================================

// Honest control: N2 passes on its OWN ancestry and would be rejected on the
// old branch's (cap and cooldown). The reorg must connect it.
// Kills: the reorg connect judged on the tip's chain instead of the block's
// own ancestry.
BOOST_AUTO_TEST_CASE(m4_reorg_connects_block_valid_on_its_own_ancestry_not_the_old_tips) {
    ReorgLayout L("m4-honest", 23);
    BOOST_CHECK(L.c.Activate(L.N3));
    BOOST_CHECK(L.c.cs.GetTip() == L.N3);
    for (CBlockIndex* p : {L.N1, L.N2, L.N3}) {
        BOOST_CHECK(p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
        BOOST_CHECK(!Stamped(p));
    }
    BOOST_CHECK(!(L.O1->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), why);
}

// Violator: N2 breaks the cap on its own ancestry. The reorg path rejects and
// brands it, marks N3 FAILED_CHILD, and the rollback reconnect (which runs the
// rule on O1 and O2 again) restores the old tip.
// Kills: the window arm skipped when skipValidation is true; the verdict not
// branded on the reorg path; the rollback reconnect judging O1 on anything but
// its own ancestry.
BOOST_AUTO_TEST_CASE(m4_reorg_rejects_window_violator_and_rollback_restores_old_tip) {
    ReorgLayout L("m4-violator", 24);
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    BOOST_CHECK(L.N2->nStatus & CBlockIndex::BLOCK_FAILED_VALID);
    BOOST_CHECK(L.N3->nStatus & CBlockIndex::BLOCK_FAILED_CHILD);
    BOOST_CHECK(!Stamped(L.N1));
    for (CBlockIndex* p : {L.O1, L.O2}) {
        BOOST_CHECK(p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
        BOOST_CHECK(!Stamped(p));
    }
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), why);
    // A later attempt skips the known-invalid branch without disconnecting.
    const int before = L.c.disconnects;
    BOOST_CHECK(L.c.Activate(L.N3));
    BOOST_CHECK_EQUAL(L.c.disconnects, before);
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
}

#ifndef W_FOLD_BASE_PROBE
// ===========================================================================
// Round 4 — the external review's pack B (chain integration), on e4cc1b58.
// ===========================================================================
namespace {

std::string ReadFileBytes(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return std::string();
    std::ostringstream oss;
    oss << f.rdbuf();
    return oss.str();
}

void WriteFileBytes(const std::filesystem::path& p, const std::string& s) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << s;
}

}  // namespace

// B1 (HIGH): the ancestor's repair lands, but the refused TARGET's own
// bytes cannot be read. The obligation must survive: the target is queued for
// re-fetch and its arrival completes the reorg.
// Fails on e4cc1b58: the pending record was consumed, the read failure only
// logged, and N3's arriving bytes were not taken by the repair step (nothing
// awaited them). Kills: the read-failure repair route removed.
BOOST_AUTO_TEST_CASE(b1_unreadable_refused_target_is_rearmed_when_the_ancestor_repair_lands) {
    ReorgLayout L("b1-unreadable", 23);
    L.c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(0));
    CBlockIndex* victim = L.c.main[L.F - 60];
    const CBlock honestVictim = L.c.Hole(victim);
    BOOST_CHECK(!L.c.Activate(L.N3));                        // the hole refuses the reorg
    BOOST_REQUIRE(L.c.cs.GetTip() == L.O2);
    (void)L.c.cs.TakeVDFFactRefetchRequests();
    // The target's own bytes are lost before the ancestor's repair lands.
    const uint256 n3 = L.N3->GetBlockHash();
    const CBlock honestN3 = L.c.bytes.at(n3);
    BOOST_REQUIRE(L.c.db.EraseBlock(n3));

    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(victim, honestVictim, moved));
    BOOST_CHECK(!moved);
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    BOOST_CHECK_MESSAGE(Contains(L.c.cs.TakeVDFFactRefetchRequests(), n3),
                        "the unreadable target must itself be queued for re-fetch");
    BOOST_CHECK_GE(L.c.cs.VDFFactRepairPendingCount(), 1u);

    BOOST_REQUIRE_MESSAGE(L.c.RepairArrives(L.N3, honestN3, moved),
                          "the target's bytes must be taken by the repair step");
    BOOST_CHECK(moved);
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.N3, "the target is activated when its bytes arrive");
    for (CBlockIndex* p : {L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), why);
    L.c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(30));
}

// B2 (HIGH): a drained request that is lost (failed send, peer gone, no reply)
// is re-queued by the drain itself once the interval has passed, with no new
// fault and no new activation attempt, until the verified bytes arrive; then it
// stops.
// Fails on e4cc1b58: nothing re-queued an awaited repair after its one drain.
// Kills: the timeout scan removed from TakeVDFFactRefetchRequests.
BOOST_AUTO_TEST_CASE(b2_lost_refetch_is_retried_after_the_interval_until_the_repair_lands) {
    ReorgLayout L("b2-retry", 23);
    CBlockIndex* victim = L.c.main[L.F - 60];
    const uint256 vh = victim->GetBlockHash();
    const CBlock honest = L.c.Hole(victim);
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_REQUIRE(Contains(L.c.cs.TakeVDFFactRefetchRequests(), vh));   // sent, and LOST
    // Inside the interval: not re-sent (rate limit).
    BOOST_CHECK(!Contains(L.c.cs.TakeVDFFactRefetchRequests(), vh));
    // Once the interval has passed: re-sent by the drain alone, every interval.
    L.c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(0));
    BOOST_CHECK_MESSAGE(Contains(L.c.cs.TakeVDFFactRefetchRequests(), vh),
                        "an awaited repair must be retried by the drain after the interval");
    BOOST_CHECK(Contains(L.c.cs.TakeVDFFactRefetchRequests(), vh));
    // The repair lands: nothing awaited, nothing re-sent.
    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(victim, honest, moved));
    BOOST_CHECK(L.c.cs.GetTip() == L.N3);
    BOOST_CHECK_EQUAL(L.c.cs.VDFFactRepairPendingCount(), 0u);
    BOOST_CHECK(!Contains(L.c.cs.TakeVDFFactRefetchRequests(), vh));
    L.c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(30));
}

// B2: the peers asked rotate round by round, so three withholding peers at the
// head of a stable list cannot starve a repair.
// Kills: the rotation removed (every round asks the first three).
BOOST_AUTO_TEST_CASE(b2_refetch_peers_rotate_through_every_peer) {
    const std::vector<int> peers{11, 12, 13, 14, 15, 16, 17};
    std::set<int> asked;
    for (uint64_t r = 0; r < 3; ++r) {
        const std::vector<int> pick = CChainState::PickVDFRefetchPeers(peers, 3, r);
        BOOST_CHECK_EQUAL(pick.size(), 3u);
        asked.insert(pick.begin(), pick.end());
    }
    BOOST_CHECK_EQUAL(asked.size(), peers.size());   // ceil(7 / 3) rounds reach all 7
    const std::vector<int> r0 = CChainState::PickVDFRefetchPeers(peers, 3, 0);
    const std::vector<int> r1 = CChainState::PickVDFRefetchPeers(peers, 3, 1);
    for (int p : r1) BOOST_CHECK(std::find(r0.begin(), r0.end(), p) == r0.end());
    BOOST_CHECK_EQUAL(CChainState::PickVDFRefetchPeers({5, 6}, 3, 9).size(), 2u);
    BOOST_CHECK(CChainState::PickVDFRefetchPeers({}, 3, 0).empty());
}

// B3: a rollback stop could not persist its pointer, so the WAL is
// held. The repair then re-aims at the heavier branch while the pointer write
// STILL fails. No reorg may begin over the held WAL: CReorgWAL::BeginReorg
// refuses while a record is active (reorg_wal.cpp, the m_active guard), so
// nothing is disconnected or stamped, the held record is byte-for-byte intact,
// and the target stays recorded (B1's obligation, kept on this failure too).
// Once the disk recovers, the next attempt releases the WAL and completes.
// Passes on e4cc1b58 for the WAL half (the guard is not new): this arm pins it.
// Kills: BeginReorg's m_active guard removed (the reorg runs and overwrites the
// record); ActivateBestChain's VDFRedirectObligation removed (the target is
// consumed by the failed re-activation and not recorded again).
BOOST_AUTO_TEST_CASE(b3_reorg_is_refused_while_a_held_wal_cannot_be_released) {
    ReorgLayout L("b3-held", 23);
    BOOST_REQUIRE(L.c.cs.InitializeWAL(L.c.dir.str()));
    const std::filesystem::path wal = L.c.dir.path / "wal" / "reorg_pending.dat";
    CBlockIndex* victim = L.c.main[L.F - 60];
    const CBlock honest = L.c.bytes.at(victim->GetBlockHash());
    bool injected = false;
    L.c.onConnect = [&](int, const uint256& hash) {
        if (injected || hash != L.N1->GetBlockHash()) return;
        injected = true;
        BOOST_REQUIRE(L.c.db.EraseBlock(victim->GetBlockHash()));
        L.c.cs.VDFFactStoreForTest().Clear();
    };
    L.c.cs.SetTestWriteBestBlockOverride([](const uint256&) { return false; });
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_REQUIRE(injected);
    L.c.onConnect = nullptr;
    BOOST_REQUIRE(L.c.cs.GetTip() == L.c.main[L.F]);
    BOOST_REQUIRE(std::filesystem::exists(wal));
    const std::string heldRecord = ReadFileBytes(wal);
    BOOST_REQUIRE(!heldRecord.empty());
    const size_t targetsBefore = L.c.cs.VDFFactRefusedTargetCount();
    BOOST_REQUIRE_GE(targetsBefore, 1u);

    // The repair lands; the pointer write still fails.
    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(victim, honest, moved));
    BOOST_CHECK(!moved);
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.c.main[L.F], "no reorg may begin over the held WAL");
    BOOST_CHECK_MESSAGE(ReadFileBytes(wal) == heldRecord, "the held WAL record must not be overwritten");
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    BOOST_CHECK_MESSAGE(L.c.cs.VDFFactRefusedTargetCount() == targetsBefore,
                        "a re-activation that did not happen must leave its target recorded");

    // The disk recovers; the next attempt releases the WAL and completes.
    L.c.cs.SetTestWriteBestBlockOverride(nullptr);
    BOOST_CHECK(L.c.Activate(L.N3));
    BOOST_CHECK(L.c.cs.GetTip() == L.N3);
    BOOST_CHECK(!std::filesystem::exists(wal));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), why);
}

// B3: crash ordering at a rollback stop. The pointer is written first and the
// WAL aborted only after that write succeeded. Capture the disk at the instant
// between the two (what a crash there leaves) and restart on it: the pointer
// names the consistent tip, the WAL is present, and startup refuses to adopt
// anything (InitializeWAL -> RequiresReindex). Nothing silently diverges.
// Kills (mutant): the WAL aborted before the pointer write (no record at the
// crash instant).
BOOST_AUTO_TEST_CASE(b3_crash_between_rollback_stop_pointer_and_wal_abort_is_fail_safe) {
    ReorgLayout L("b3-gap", 23);
    BOOST_REQUIRE(L.c.cs.InitializeWAL(L.c.dir.str()));
    const std::filesystem::path wal = L.c.dir.path / "wal" / "reorg_pending.dat";
    CBlockIndex* victim = L.c.main[L.F - 60];
    bool injected = false;
    L.c.onConnect = [&](int, const uint256& hash) {
        if (injected || hash != L.N1->GetBlockHash()) return;
        injected = true;
        BOOST_REQUIRE(L.c.db.EraseBlock(victim->GetBlockHash()));
        L.c.cs.VDFFactStoreForTest().Clear();
    };
    std::string walAtCrash;
    uint256 pointerAtCrash;
    bool captured = false;
    L.c.cs.SetTestWriteBestBlockOverride([&](const uint256& h) {
        const bool ok = L.c.db.WriteBestBlock(h);
        if (!captured) {
            captured = true;
            walAtCrash = ReadFileBytes(wal);
            (void)L.c.db.ReadBestBlock(pointerAtCrash);
        }
        return ok;
    });
    BOOST_CHECK(!L.c.Activate(L.N3));
    L.c.onConnect = nullptr;
    L.c.cs.SetTestWriteBestBlockOverride(nullptr);
    BOOST_REQUIRE(injected);
    BOOST_REQUIRE_MESSAGE(captured, "the rollback stop must have written the pointer");
    BOOST_CHECK(L.c.cs.GetTip() == L.c.main[L.F]);
    BOOST_CHECK_MESSAGE(pointerAtCrash == L.c.main[L.F]->GetBlockHash(),
                        "at the crash instant the pointer names the consistent tip");
    BOOST_REQUIRE_MESSAGE(!walAtCrash.empty(), "at the crash instant the WAL record must still exist");
    BOOST_CHECK(!std::filesystem::exists(wal));   // no crash: the stop then closed it

    // Restart on the disk as the crash left it.
    TempDir restart("b3-gap-restart");
    std::filesystem::create_directories(restart.path / "wal");
    WriteFileBytes(restart.path / "wal" / "reorg_pending.dat", walAtCrash);
    CChainState fresh;
    BOOST_CHECK_MESSAGE(!fresh.InitializeWAL(restart.str()),
                        "startup must not adopt anything over an incomplete reorg record");
    BOOST_CHECK(fresh.RequiresReindex());
}

// B4 (pack B): a Case 2.5 replacement declined because its preflight could not
// read a fact (STATE_UNAVAILABLE, not a verdict) is recorded, so the fact's
// repair re-runs the decision. Here the repair lands inside the grace window
// and the lower-output sibling replaces the tip.
// Fails on e4cc1b58: the declined candidate was never recorded; the repair
// re-activated nothing and the tip stayed. Kills: the Case 3b record removed
// (a Case 2.5 decline always reaches it); the equal-work redirect rule
// reverted to "strictly more work than the tip".
BOOST_AUTO_TEST_CASE(b4_replacement_declined_for_an_unavailable_fact_is_retried_when_the_repair_lands) {
    DbChain c("b4-case25");
    c.Build(299, Filler6);
    CBlockIndex* parent = c.main[299];
    CBlockIndex* T = c.Child(parent, Filler6(300), 45, 0x90);
    BOOST_REQUIRE(c.Activate(T));                               // Case 2: opens the grace window
    BOOST_REQUIRE(c.cs.GetTip() == T);
    CBlockIndex* S = c.Child(parent, MikN(777), 45, 0x10);      // same parent, LOWER output
    BOOST_REQUIRE(HashLessThan(S->header.vdfOutput, T->header.vdfOutput));
    CBlockIndex* victim = c.main[250];                          // inside S's lookback
    const CBlock honest = c.Hole(victim);

    BOOST_CHECK(c.Activate(S));                                 // declined: "valid but not best"
    BOOST_CHECK(c.cs.GetTip() == T);
    BOOST_CHECK(!Stamped(S));
    BOOST_REQUIRE(Contains(c.cs.TakeVDFFactRefetchRequests(), victim->GetBlockHash()));
    BOOST_CHECK_GE(c.cs.VDFFactRefusedTargetCount(), 1u);

    bool moved = false;
    BOOST_REQUIRE(c.RepairArrives(victim, honest, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK_MESSAGE(c.cs.GetTip() == S, "the declined replacement is re-run once its fact is repaired");
    BOOST_CHECK(!Stamped(S));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), why);
}

// B5 at Case 2.5: DisconnectTip itself refuses stored bytes that are not the
// tip, before changing anything (bytes erased and re-fetched, the replacement
// recorded); the tip's honest bytes then let the replacement run.
// Fails on e4cc1b58: T was disconnected with the sibling's body and S took
// the tip at once. Kills: the verification in DisconnectTip removed.
BOOST_AUTO_TEST_CASE(b5_case25_disconnect_refuses_stored_bytes_that_are_not_the_tip) {
    DbChain c("b5-case25");
    c.Build(299, Filler6);
    CBlockIndex* parent = c.main[299];
    CBlockIndex* T = c.Child(parent, Filler6(300), 45, 0x90);
    BOOST_REQUIRE(c.Activate(T));
    CBlockIndex* S = c.Child(parent, MikN(777), 45, 0x10);
    const uint256 th = T->GetBlockHash();
    const CBlock honestT = c.bytes.at(th);
    const CBlock sibling = MakeBlock(parent->GetBlockHash(), 300, kM, T->header.nTime + 2, 0x5c);
    BOOST_REQUIRE(sibling.GetHash() != th);
    BOOST_REQUIRE(c.db.WriteBlock(th, sibling));
    c.cs.VDFFactStoreForTest().Clear();
    const int before = c.disconnects;

    BOOST_CHECK(!c.Activate(S));
    BOOST_CHECK_EQUAL(c.disconnects, before);
    BOOST_CHECK(c.cs.GetTip() == T);
    BOOST_CHECK_MESSAGE(!c.db.BlockExists(th), "the wrong bytes must be erased");
    BOOST_REQUIRE(Contains(c.cs.TakeVDFFactRefetchRequests(), th));
    BOOST_CHECK(!Stamped(S));
    BOOST_CHECK(!Stamped(T));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE(c.RepairArrives(T, honestT, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK_MESSAGE(c.cs.GetTip() == S, "the replacement runs once the tip's honest bytes are back");
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the repair: " << why);
}

// ===========================================================================
// Round 5 — the external review's round-2 node pack (fold of ca8e89ee).
// Every arm here uses only APIs that already existed, except where noted;
// its failing side is shown by the named mutant, which restores ca8e89ee's
// code at that site.
// ===========================================================================
namespace {

// A body with a LEGACY header (nVersion below VDF_VERSION) carrying a real
// coinbase and merkle root: the cheapest wrong body to fabricate (no VDF
// proof). Its own hash is never computed (that would be RandomX).
CBlock LegacyBody(const uint256& prev, int height, uint32_t nTime) {
    CBlock b = MakeBlock(prev, height, kM, nTime, 0x6d);
    b.nVersion = 1;
    BOOST_REQUIRE(!b.IsVDFBlock());
    return b;
}

bool StoredIs(CBlockchainDB& db, const uint256& key, const CBlock& want) {
    CBlock got;
    return db.ReadBlock(key, got) && got.vtx == want.vtx && got.hashMerkleRoot == want.hashMerkleRoot &&
           got.nVersion == want.nVersion;
}

}  // namespace

// N1 (COORD confirmed at source): VDFStoredBytesAreTheBlock let the
// UNVERIFIED stored bytes decide whether they are verified
// (`!bytes.IsVDFBlock()` returned true). A legacy-header body under O1's VDF
// key must refuse the reorg BEFORE any change: no disconnect (so no UndoBlock,
// no identity undo, no callbacks), nothing stamped, O1 still connected; the
// body is erased as verifiably not the block and re-fetched; O1's honest
// bytes then complete the reorg.
// Kills N1a (ca8e89ee's `|| !bytes.IsVDFBlock()` early accept restored): the
// reorg disconnects O1 over the legacy body. N1b (the fault's erase re-check
// back to DeriveVDFBlockFact): the legacy body is not erased.
BOOST_AUTO_TEST_CASE(n1_legacy_body_under_a_vdf_key_refuses_the_reorg_before_any_change) {
    ReorgLayout L("n1-reorg", 23);
    const uint256 o1 = L.O1->GetBlockHash();
    const CBlock honest = L.c.bytes.at(o1);
    BOOST_REQUIRE(L.O1->nVersion >= CBlockHeader::VDF_VERSION);
    BOOST_REQUIRE(L.c.db.WriteBlock(o1, LegacyBody(L.c.main[L.F]->GetBlockHash(), L.F + 1, L.O1->header.nTime)));
    L.c.cs.VDFFactStoreForTest().Clear();
    const int before = L.c.disconnects;

    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_CHECK_EQUAL(L.c.disconnects, before);                         // no disconnect at all
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    BOOST_CHECK(L.O1->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK(L.O2->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK_MESSAGE(!L.c.db.BlockExists(o1), "the legacy body must be erased as not the block");
    BOOST_CHECK(Contains(L.c.cs.TakeVDFFactRefetchRequests(), o1));
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(L.O1, honest, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK(L.c.cs.GetTip() == L.N3);
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the repair: " << why);
}

// N1 at DisconnectTip itself (Case 2.5): a legacy body under the tip's key is
// never undone as the tip.
// Kills N1a, N1b (as above).
BOOST_AUTO_TEST_CASE(n1_legacy_body_under_the_tip_key_refuses_the_case25_disconnect) {
    DbChain c("n1-case25");
    c.Build(299, Filler6);
    CBlockIndex* parent = c.main[299];
    CBlockIndex* T = c.Child(parent, Filler6(300), 45, 0x90);
    BOOST_REQUIRE(c.Activate(T));
    CBlockIndex* S = c.Child(parent, MikN(777), 45, 0x10);
    BOOST_REQUIRE(HashLessThan(S->header.vdfOutput, T->header.vdfOutput));
    const uint256 th = T->GetBlockHash();
    const CBlock honestT = c.bytes.at(th);
    BOOST_REQUIRE(c.db.WriteBlock(th, LegacyBody(parent->GetBlockHash(), 300, T->header.nTime)));
    c.cs.VDFFactStoreForTest().Clear();
    const int before = c.disconnects;

    BOOST_CHECK(!c.Activate(S));
    BOOST_CHECK_EQUAL(c.disconnects, before);
    BOOST_CHECK(c.cs.GetTip() == T);
    BOOST_CHECK(T->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK_MESSAGE(!c.db.BlockExists(th), "the legacy body must be erased as not the block");
    BOOST_REQUIRE(Contains(c.cs.TakeVDFFactRefetchRequests(), th));
    BOOST_CHECK(!Stamped(S));
    BOOST_CHECK(!Stamped(T));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE(c.RepairArrives(T, honestT, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK_MESSAGE(c.cs.GetTip() == S, "the replacement runs once the tip's honest bytes are back");
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the repair: " << why);
}

// N2: DisconnectTip could not READ the tip's bytes and returned without
// queuing anything. Nothing else looks T up here: S's preflight reads S's own
// ancestry (the parent and below), never T, and the cache holds nothing for T,
// so the only route to T's re-fetch is the read failure itself. The
// replacement is kept as the activation target; T's honest bytes re-run it.
// Fails on ca8e89ee: no repair was queued (T not re-fetched, and its arriving
// bytes were not taken by the repair step). Kills N2a (the read-failure route
// in DisconnectTip removed).
BOOST_AUTO_TEST_CASE(n2_unreadable_tip_bytes_at_a_case25_disconnect_queue_their_repair) {
    DbChain c("n2-case25");
    c.Build(299, Filler6);
    CBlockIndex* parent = c.main[299];
    CBlockIndex* T = c.Child(parent, Filler6(300), 45, 0x90);
    BOOST_REQUIRE(c.Activate(T));
    CBlockIndex* S = c.Child(parent, MikN(777), 45, 0x10);
    BOOST_REQUIRE(HashLessThan(S->header.vdfOutput, T->header.vdfOutput));
    const uint256 th = T->GetBlockHash();
    const CBlock honestT = c.Hole(T);
    (void)c.cs.TakeVDFFactRefetchRequests();
    BOOST_REQUIRE_EQUAL(c.cs.VDFFactRepairPendingCount(), 0u);
    const int before = c.disconnects;

    BOOST_CHECK(!c.Activate(S));
    BOOST_CHECK(c.cs.LastDisconnectQueuedVDFRepair());
    BOOST_CHECK_EQUAL(c.disconnects, before);
    BOOST_CHECK(c.cs.GetTip() == T);
    BOOST_CHECK_MESSAGE(Contains(c.cs.TakeVDFFactRefetchRequests(), th),
                        "the unreadable tip must be queued for re-fetch by the disconnect itself");
    BOOST_CHECK_GE(c.cs.VDFFactRefusedTargetCount(), 1u);
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE_MESSAGE(c.RepairArrives(T, honestT, moved), "T's bytes must be taken by the repair step");
    BOOST_CHECK(moved);
    BOOST_CHECK_MESSAGE(c.cs.GetTip() == S, "the replacement is re-run once the tip's bytes are back");
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the repair: " << why);
}

// N2 in the reorg's disconnect LOOP: O1's bytes vanish after the pre-validation
// read them (here: while O2 is being disconnected). DisconnectTip(O1) queues
// O1's repair and the loop keeps N3 as the target, so O1's arrival completes
// the reorg instead of only restoring the old tip.
// Kills N2b (the loop's target record removed): the repair re-activates only
// the rollback stop's old tip and the heavier branch is never retried.
BOOST_AUTO_TEST_CASE(n2_bytes_lost_inside_the_reorg_disconnect_loop_keep_the_target) {
    ReorgLayout L("n2-loop", 23);
    const uint256 o1 = L.O1->GetBlockHash();
    const uint256 o2 = L.O2->GetBlockHash();
    const CBlock honest = L.c.bytes.at(o1);
    auto injected = std::make_shared<bool>(false);
    CBlockchainDB* db = &L.c.db;
    CVDFFactStore* store = &L.c.cs.VDFFactStoreForTest();
    L.c.cs.RegisterBlockDisconnectCallback([injected, o1, o2, db, store](const CBlock&, int, const uint256& hash) {
        if (*injected || hash != o2) return;
        *injected = true;
        (void)db->EraseBlock(o1);
        store->Clear();
    });
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_REQUIRE(*injected);
    BOOST_CHECK(Contains(L.c.cs.TakeVDFFactRefetchRequests(), o1));
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(L.O1, honest, moved));
    BOOST_CHECK_MESSAGE(L.c.cs.GetTip() == L.N3, "O1's arrival must complete the reorg to the heavier branch");
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the repair: " << why);
}

// N3: force_skip_utxo must never turn a failed VERIFICATION into a disconnect
// without undo. Bytes that are not the block (a sibling VDF body, and a legacy
// body) are refused with the flag set: no callback, T still connected and
// linked, the bytes erased (verifiably wrong, re-checked under cs_main) and
// re-fetched. (No production caller passes true today; this pins the flag.)
// Fails on ca8e89ee: the force path continued and disconnected T with no undo.
// Kills N3a (the verification refusal made conditional on !force_skip_utxo).
BOOST_AUTO_TEST_CASE(n3_force_skip_utxo_never_disconnects_over_bytes_that_are_not_the_block) {
    DbChain c("n3-force");
    c.Build(12, Filler6);
    c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(0));   // two faults on one hash below
    CBlockIndex* T = c.main[12];
    const uint256 th = T->GetBlockHash();
    const CBlock sibling = MakeBlock(c.main[11]->GetBlockHash(), 12, kM, T->header.nTime + 2, 0x5e);
    BOOST_REQUIRE(sibling.GetHash() != th);
    for (const CBlock& wrong : {sibling, LegacyBody(c.main[11]->GetBlockHash(), 12, T->header.nTime)}) {
        BOOST_REQUIRE(c.db.WriteBlock(th, wrong));
        c.cs.VDFFactStoreForTest().Clear();
        const int before = c.disconnects;
        BOOST_CHECK(!c.cs.DisconnectTip(T, /*force_skip_utxo=*/true));
        BOOST_CHECK(c.cs.LastDisconnectQueuedVDFRepair());
        BOOST_CHECK_EQUAL(c.disconnects, before);
        BOOST_CHECK(T->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
        BOOST_CHECK(c.main[11]->pnext == T);
        BOOST_CHECK_MESSAGE(!c.db.BlockExists(th), "bytes that are not the block are erased");
        BOOST_CHECK(Contains(c.cs.TakeVDFFactRefetchRequests(), th));
        std::string why;
        BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), why);
    }
    // The honest bytes land through the repair step and stay.
    uint256 took;
    BOOST_REQUIRE(c.cs.AcceptVDFFactRepairBlock(c.bytes.at(th), took));
    BOOST_CHECK(StoredIs(c.db, th, c.bytes.at(th)));
    c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(30));
}

// N4: a repair landing BETWEEN a bad read and the fault handling must never be
// erased. The store reads O's stale (sibling) bytes; while that read is in
// flight another thread stores the honest bytes through
// AcceptVDFFactRepairBlock (cs_main); the stale read then reports MISMATCH and
// the fault runs. Its erase re-reads and re-verifies the CURRENT bytes under
// cs_main, finds the block, and erases nothing.
// Kills N4a (the erase without its re-verification: the stale verdict erases
// the repair).
BOOST_AUTO_TEST_CASE(n4_a_repair_landing_between_the_bad_read_and_the_fault_is_never_erased) {
    DbChain c("n4-race");
    c.Build(300, Filler6);
    CBlockIndex* victim = c.main[250];
    const uint256 vh = victim->GetBlockHash();
    const CBlock honest = c.Hole(victim);
    VDFBlockFact f;
    BOOST_REQUIRE(c.cs.VDFFactStoreForTest().GetFact(victim, f) == VDFFactStatus::MISSING);
    BOOST_REQUIRE_GE(c.cs.VDFFactRepairPendingCount(), 1u);            // the repair is awaited
    const CBlock sibling = MakeBlock(c.main[249]->GetBlockHash(), 250, kM, victim->header.nTime + 2, 0x5f);
    BOOST_REQUIRE(c.db.WriteBlock(vh, sibling));                        // the stale copy

    bool landed = false, repaired = false;
    c.cs.SetTestReadBlockOverride([&](const uint256& h, CBlock& out) {
        const bool ok = c.db.ReadBlock(h, out);                          // the (bad) read
        if (h == vh && !landed) {
            landed = true;
            std::thread other([&] {
                uint256 took;
                repaired = c.cs.AcceptVDFFactRepairBlock(honest, took);  // takes cs_main
            });
            other.join();
        }
        return ok;
    });
    const VDFFactStatus st = c.cs.VDFFactStoreForTest().GetFact(victim, f);   // no cs_main held here
    c.cs.SetTestReadBlockOverride(nullptr);
    BOOST_REQUIRE(landed);
    BOOST_REQUIRE_MESSAGE(repaired, "the repair must have landed between the read and the fault");
    BOOST_CHECK(st == VDFFactStatus::MISMATCH);                           // judged on the stale read
    BOOST_CHECK_MESSAGE(StoredIs(c.db, vh, honest), "the repaired bytes must survive the stale fault");
}

// N5: hard caps, enforced in code, on the two repair records. Awaited repairs:
// 1,100 distinct missing facts through the production fault hook.
// Kills N5a (the awaited-repair cap removed).
BOOST_AUTO_TEST_CASE(n5_awaited_repairs_are_hard_capped) {
    DbChain c("n5-pending");
    c.Build(3, Filler6);
    std::vector<std::unique_ptr<CBlockIndex>> phantoms;
    for (int i = 0; i < 1100; ++i) {
        CBlockHeader hdr;
        hdr.nVersion = CBlockHeader::VDF_VERSION;
        auto p = std::make_unique<CBlockIndex>(hdr);
        uint256 h;
        h.data[0] = 0xC5;
        h.data[1] = static_cast<uint8_t>(i & 0xff);
        h.data[2] = static_cast<uint8_t>((i >> 8) & 0xff);
        p->phashBlock = h;
        p->nHeight = 1000 + i;
        VDFBlockFact f;
        BOOST_REQUIRE(c.cs.VDFFactStoreForTest().GetFact(p.get(), f) == VDFFactStatus::MISSING);
        phantoms.push_back(std::move(p));
    }
    BOOST_CHECK_EQUAL(c.cs.VDFFactRepairPendingCount(), CChainState::kVDFFactRepairPendingMax);
}

// N5: refused activation targets, through the production Case 2 refusal: 300
// distinct blocks extending the tip, each refused for the same missing fact.
// Kills N5b (the refused-target cap removed).
BOOST_AUTO_TEST_CASE(n5_refused_targets_are_hard_capped) {
    DbChain c("n5-targets");
    c.Build(299, Filler6);
    CBlockIndex* tip = c.main[299];
    (void)c.Hole(c.main[250]);
    for (int i = 0; i < 300; ++i) {
        CBlockIndex* child = c.Store(MakeBlock(tip->GetBlockHash(), 300, MikN(2000 + i),
                                               tip->header.nTime + 45 + static_cast<uint32_t>(i),
                                               static_cast<uint8_t>(i & 0xff)), tip);
        BOOST_CHECK(!c.Activate(child));
    }
    BOOST_CHECK(c.cs.GetTip() == tip);
    BOOST_CHECK_EQUAL(c.cs.VDFFactRefusedTargetCount(), CChainState::kVDFFactRefusedTargetsMax);
}

// N6: the peers asked rotate PER REPAIR. Six peers, three per request; repair
// A is in flight only in every other batch, B in every batch. With the batch
// counter of ca8e89ee, A's two requests (batches 0 and 2) both started at
// offset 0 and never reached peers 4..6. Per-repair attempt counts reach all
// six for each hash within two of its own requests.
// Kills N6a (the assignment keyed on the batch index, not the request's own
// attempt), N6b (attempts not advanced per hash).
BOOST_AUTO_TEST_CASE(n6_refetch_rotation_is_per_repair_and_reaches_every_peer) {
    const std::vector<int> peers{1, 2, 3, 4, 5, 6};
    uint256 A, B;
    A.data[0] = 0xAA;
    B.data[0] = 0xBB;
    std::set<int> askedA, askedB;
    uint64_t attemptA = 0, attemptB = 0;
    for (int batch = 0; batch < 4; ++batch) {
        std::vector<CChainState::VDFRefetchRequest> reqs;
        if (batch % 2 == 0) reqs.push_back({A, 10, attemptA++});
        reqs.push_back({B, 20, attemptB++});
        for (const auto& [peer, hashes] : CChainState::AssignVDFRefetchPeers(reqs, peers, 3)) {
            for (const uint256& h : hashes) (h == A ? askedA : askedB).insert(peer);
        }
    }
    BOOST_CHECK_EQUAL(askedA.size(), peers.size());   // 2 requests of A reached all 6
    BOOST_CHECK_EQUAL(askedB.size(), peers.size());

    // The chainstate hands each hash its OWN attempt count, independent of what
    // else is in flight.
    DbChain c("n6-attempts");
    c.Build(260, Filler6);
    c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(0));
    CBlockIndex* va = c.main[250];
    CBlockIndex* vb = c.main[240];
    (void)c.Hole(va);
    VDFBlockFact f;
    BOOST_REQUIRE(c.cs.VDFFactStoreForTest().GetFact(va, f) == VDFFactStatus::MISSING);
    auto attemptOf = [](const std::vector<CChainState::VDFRefetchRequest>& b, const uint256& h) -> int64_t {
        for (const auto& r : b) if (r.hash == h) return static_cast<int64_t>(r.attempt);
        return -1;
    };
    for (int64_t k = 0; k < 3; ++k) {
        BOOST_CHECK_EQUAL(attemptOf(c.cs.TakeVDFFactRefetchBatch(), va->GetBlockHash()), k);
    }
    (void)c.Hole(vb);
    BOOST_REQUIRE(c.cs.VDFFactStoreForTest().GetFact(vb, f) == VDFFactStatus::MISSING);
    const auto mixed = c.cs.TakeVDFFactRefetchBatch();
    BOOST_CHECK_EQUAL(attemptOf(mixed, va->GetBlockHash()), 3);
    BOOST_CHECK_EQUAL(attemptOf(mixed, vb->GetBlockHash()), 0);
    c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(30));
}

// N7: a redirect target declined ON ITS MERITS (here: its preflight is a
// REJECT once the fact is back; the replacement preflight never stamps) is a
// decided outcome. It is not recorded again, so later repairs do not re-run a
// full activation for it every time.
// Fails on ca8e89ee: VDFRedirectObligation re-recorded it (count 1). Kills N7a
// (the obligation ignores the decided outcome).
BOOST_AUTO_TEST_CASE(n7_a_redirect_target_declined_on_its_merits_is_not_recorded_again) {
    DbChain c("n7-latch");
    const int F = 300, first = F - 20 - 5 * 23;
    c.Build(F, [first, F](int h) {
        if (h >= first && h <= F - 20 && (h - first) % 5 == 0) return kM;
        return Filler6(h);
    });
    CBlockIndex* parent = c.main[F];
    CBlockIndex* T = c.Child(parent, Filler6(F + 1), 45, 0x90);
    BOOST_REQUIRE(c.Activate(T));
    CBlockIndex* S = c.Child(parent, kM, 60, 0x10);                     // kM's 25th: a violator
    BOOST_REQUIRE(HashLessThan(S->header.vdfOutput, T->header.vdfOutput));
    std::string w;
    BOOST_REQUIRE(IsVDFWindowReject(c.cs.EvaluateVDFWindowRulesForBlock(S, c.bytes.at(S->GetBlockHash()),
                                                                        VDFWindowMode::CONSENSUS, w)));
    CBlockIndex* victim = c.main[F - 50];                               // inside S's lookback
    const CBlock honest = c.Hole(victim);

    BOOST_CHECK(c.Activate(S));                                         // declined for the fact: recorded
    BOOST_REQUIRE(c.cs.GetTip() == T);
    BOOST_REQUIRE_GE(c.cs.VDFFactRefusedTargetCount(), 1u);

    bool moved = false;
    BOOST_REQUIRE(c.RepairArrives(victim, honest, moved));             // re-activates S: REJECT now
    BOOST_CHECK(!moved);
    BOOST_CHECK(c.cs.GetTip() == T);
    BOOST_CHECK(!Stamped(S));                                           // a declined replacement is not judged
    BOOST_CHECK_MESSAGE(c.cs.VDFFactRefusedTargetCount() == 0u,
                        "a target declined on its merits must not be recorded again");
}

// HIGH-1 of the round-5 internal review (the N1 class on the CONNECT side):
// the redirect handed the refused target's stored bytes to ActivateBestChain
// unverified. A legacy-header body under N3's key reached ConnectTip, whose
// version rule branded the HONEST N3. Now the redirect verifies the bytes
// against the index first: N3 is never judged on them, they are erased and
// re-fetched, and N3's honest bytes complete the reorg.
// Kills H1a (the redirect's verification removed).
BOOST_AUTO_TEST_CASE(h1_redirect_target_with_a_legacy_body_is_never_judged_on_it) {
    ReorgLayout L("h1-redirect", 23);
    L.c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(0));
    CBlockIndex* victim = L.c.main[L.F - 60];
    const CBlock honestVictim = L.c.Hole(victim);
    BOOST_CHECK(!L.c.Activate(L.N3));                                // the hole refuses; N3 recorded
    BOOST_REQUIRE(L.c.cs.GetTip() == L.O2);
    (void)L.c.cs.TakeVDFFactRefetchRequests();
    const uint256 n3 = L.N3->GetBlockHash();
    const CBlock honestN3 = L.c.bytes.at(n3);
    BOOST_REQUIRE(L.c.db.WriteBlock(n3, LegacyBody(L.N2->GetBlockHash(), L.F + 3, L.N3->header.nTime)));

    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(victim, honestVictim, moved));
    BOOST_CHECK(!moved);
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    BOOST_CHECK_MESSAGE(!L.c.db.BlockExists(n3), "the legacy body under N3's key must be erased");
    BOOST_CHECK(Contains(L.c.cs.TakeVDFFactRefetchRequests(), n3));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the refusal: " << why);

    BOOST_REQUIRE(L.c.RepairArrives(L.N3, honestN3, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK(L.c.cs.GetTip() == L.N3);
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the repair: " << why);
    L.c.cs.SetTestVDFRefetchInterval(std::chrono::seconds(30));
}

// HIGH-1, the reorg's CONNECT list: a legacy-header body under N2's key passed
// the pre-validation (read only). Above the DFMP assume-valid band N3's own
// window-fact pre-check reads N2's fact and refuses too; INSIDE the band (IBD,
// as here) no window check runs, and ConnectTip's version rule branded the
// honest N2 (N3 FAILED_CHILD). Now the connect list is verified like the
// disconnect list: refused before any change.
// Kills H1b (the connect-list verification removed).
BOOST_AUTO_TEST_CASE(h1_reorg_connect_block_with_a_legacy_body_refuses_before_any_change) {
    ReorgLayout L("h1-connect", 23);
    L.c.scope.params.dfmpAssumeValidHeight = L.F + 10;   // the reorg runs inside the band (IBD is on)
    const uint256 n2 = L.N2->GetBlockHash();
    const CBlock honest = L.c.bytes.at(n2);
    BOOST_REQUIRE(L.c.db.WriteBlock(n2, LegacyBody(L.N1->GetBlockHash(), L.F + 2, L.N2->header.nTime)));
    L.c.cs.VDFFactStoreForTest().Clear();
    const int before = L.c.disconnects;

    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_CHECK_EQUAL(L.c.disconnects, before);
    BOOST_CHECK(L.c.cs.GetTip() == L.O2);
    for (CBlockIndex* p : {L.O1, L.O2, L.N1, L.N2, L.N3}) BOOST_CHECK(!Stamped(p));
    BOOST_CHECK_MESSAGE(!L.c.db.BlockExists(n2), "the legacy body under N2's key must be erased");
    BOOST_CHECK(Contains(L.c.cs.TakeVDFFactRefetchRequests(), n2));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE(L.c.RepairArrives(L.N2, honest, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK(L.c.cs.GetTip() == L.N3);
    BOOST_CHECK_MESSAGE(Consistent(L.c.cs, L.c.db, why), "after the repair: " << why);
}

// N8: the facts store invokes its fault hook with its own mutex RELEASED (the
// hook is the chainstate's repair, which calls Forget on the same store). A
// second thread takes the store's mutex from inside the hook; it must get it at
// once. Both fault arms of GetFact (no bytes; bytes that are not the block).
// Kills N8a (the hook called inside the store's lock).
BOOST_AUTO_TEST_CASE(fact_store_fault_hook_runs_without_the_store_mutex) {
    CVDFFactStore store;
    const CBlock good = MakeBlock(uint256(), 5, kM, kT0, 0x01);
    const CBlock other = MakeBlock(uint256(), 5, kM, kT0 + 9, 0x02);
    CBlockIndex idx(good);
    idx.phashBlock = good.GetHash();
    idx.nHeight = 5;
    bool serveOther = false;
    store.SetReader([&](const uint256&, CBlock& out) {
        if (!serveOther) return false;
        out = other;
        return true;
    });
    int hookCalls = 0;
    bool mutexFree = true;
    std::vector<std::future<size_t>> probes;   // joined after GetFact returns, never inside the hook
    store.SetFaultHook([&](const CBlockIndex*, VDFFactStatus, const std::string&) {
        ++hookCalls;
        probes.push_back(std::async(std::launch::async, [&store] { return store.Size(); }));
        if (probes.back().wait_for(std::chrono::seconds(3)) != std::future_status::ready) mutexFree = false;
        // The chainstate hook's own call (skipped when the probe already shows
        // the mutex held: it would self-deadlock instead of failing the arm).
        if (mutexFree) store.Forget(idx.GetBlockHash());
    });
    VDFBlockFact f;
    BOOST_CHECK(store.GetFact(&idx, f) == VDFFactStatus::MISSING);
    serveOther = true;
    BOOST_CHECK(store.GetFact(&idx, f) == VDFFactStatus::MISMATCH);
    for (auto& p : probes) p.wait();
    BOOST_CHECK_EQUAL(hookCalls, 2);
    BOOST_CHECK_MESSAGE(mutexFree, "the fault hook ran while the store's mutex was held");
}

// ===========================================================================
// Round 6: the external round-3 node pack, under COORD's ruling (convergence
// rule 4: SIMPLIFY). N10 is reverted (the first-arrival grace waiver, the
// lowest-output redirect order and their arms); the five scoped items are
// armed here. Each arm names the mutant that shows its failing side.
// ===========================================================================
namespace {

// A VDF block whose body is the coinbase plus two spends. `twinVtx` receives
// its duplicate-subtree twin: [cb, a, b, b] reproduces [cb, a, b]'s merkle root
// (last-node duplication), so the same header commits to both bodies.
CBlock MakeBlock3(const uint256& prev, int height, const Mik& mik, uint32_t nTime, uint8_t salt,
                  std::vector<uint8_t>& twinVtx) {
    CBlock b = MakeBlock(prev, height, mik, nTime, salt);
    CBlockValidator v;
    std::vector<CTransactionRef> txs;
    std::string err;
    BOOST_REQUIRE(v.DeserializeBlockTransactions(b, txs, err));
    for (int i = 0; i < 2; ++i) {
        CTransaction tx;
        tx.nVersion = 1;
        tx.nLockTime = 0;
        uint256 prevTx;
        prevTx.data[0] = 0x7e;
        prevTx.data[1] = salt;
        prevTx.data[2] = static_cast<uint8_t>(i);
        prevTx.data[3] = static_cast<uint8_t>(height & 0xff);
        tx.vin.push_back(CTxIn(COutPoint(prevTx, 0)));
        tx.vout.push_back(CTxOut(1000, std::vector<uint8_t>{0x6a}));
        txs.push_back(MakeTransactionRef(tx));
    }
    auto serialize = [](const std::vector<CTransactionRef>& list) {
        std::vector<uint8_t> out;
        WriteCompactSize(out, list.size());
        for (const auto& t : list) {
            const std::vector<uint8_t> d = t->Serialize();
            out.insert(out.end(), d.begin(), d.end());
        }
        return out;
    };
    b.vtx = serialize(txs);
    b.hashMerkleRoot = v.BuildMerkleRoot(txs);
    b.InvalidateCache();
    std::vector<CTransactionRef> twin = txs;
    twin.push_back(txs.back());
    BOOST_REQUIRE_MESSAGE(v.BuildMerkleRoot(twin) == b.hashMerkleRoot, "the twin must keep the merkle root");
    twinVtx = serialize(twin);
    return b;
}

}  // namespace

// Item 2 (external round 3, HIGH): force_skip_utxo with UNREADABLE bytes fails closed on a
// window-rule network, as bytes that are read but are not the block already
// do (N3): no disconnect, T still connected and linked, the repair queued, and
// the honest bytes land through the repair step.
// Kills W6_2a (the round-5 condition `!force_skip_utxo` restored: the forced
// disconnect runs with no bytes and no undo).
BOOST_AUTO_TEST_CASE(w6_force_skip_utxo_never_disconnects_over_unreadable_bytes) {
    DbChain c("w6-force-unreadable");
    c.Build(12, Filler6);
    CBlockIndex* T = c.main[12];
    const uint256 th = T->GetBlockHash();
    const CBlock honest = c.Hole(T);
    (void)c.cs.TakeVDFFactRefetchRequests();
    const int before = c.disconnects;

    BOOST_CHECK(!c.cs.DisconnectTip(T, /*force_skip_utxo=*/true));
    BOOST_CHECK(c.cs.LastDisconnectQueuedVDFRepair());
    BOOST_CHECK_EQUAL(c.disconnects, before);
    BOOST_CHECK(T->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK(c.main[11]->pnext == T);
    BOOST_CHECK(c.cs.GetTip() == T);
    BOOST_CHECK_MESSAGE(Contains(c.cs.TakeVDFFactRefetchRequests(), th),
                        "the unreadable bytes must be queued for re-fetch by the disconnect itself");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), why);

    uint256 took;
    BOOST_REQUIRE(c.cs.AcceptVDFFactRepairBlock(honest, took));
    BOOST_CHECK(took == th);
    BOOST_CHECK(StoredIs(c.db, th, honest));
}

// Item 3 (external round 3, HIGH / MEDIUM / LOW): the trusted type test is the ONE
// canonical predicate, CBlockHeader::IsVDFBlock(), the version rule's, applied
// to the index's own header. Every pair of versions at the boundary values:
// a body of the other type is MISMATCH; legacy under legacy is left to the
// version rule (OK, not judged); VDF under VDF is the block only when it
// re-hashes to the key. The trusted classification equals the version rule's
// on DilV for every value. Last: the header decides, never the nVersion
// mirror (production fills both from one header; out of step only here).
// Kills W6_3a (round 5's `pindex->nVersion >= VDF_VERSION`, the mirror),
// W6_3b (`>` at the boundary), W6_3c (`== VDF_VERSION`), W6_3d (unsigned
// compare: negative versions would read as VDF).
BOOST_AUTO_TEST_CASE(w6_trusted_type_test_is_the_version_rule_predicate_on_the_index_header) {
    DilVScope scope;
    BOOST_REQUIRE(scope.params.vdfActivationHeight == 0 && scope.params.vdfExclusiveHeight == 0);
    const int32_t kVersions[] = {INT32_MIN, -1, 0, 1, 3, 4, 5, 0x20000000, INT32_MAX};
    const CBlock body = MakeBlock(uint256(), 7, kM, kT0, 0x31);
    int legacyKey = 0;
    for (int32_t iv : kVersions) {
        CBlockHeader h = body;
        h.nVersion = iv;
        h.InvalidateCache();
        CBlockIndex idx(h);
        uint256 key;
        key.data[0] = 0x4b;
        key.data[1] = static_cast<uint8_t>(++legacyKey);
        if (h.IsVDFBlock()) key = h.ComputeHash();   // a legacy header is never hashed (RandomX)
        idx.phashBlock = key;
        idx.nHeight = 7;
        BOOST_CHECK_MESSAGE(IsBlockVersionValidAtHeight(idx.header, 7) == (iv >= CBlockHeader::VDF_VERSION),
                            "the version rule's classification at v" << iv);
        for (int32_t bv : kVersions) {
            CBlock bytes = body;
            bytes.nVersion = bv;
            bytes.InvalidateCache();
            const bool iVDF = iv >= CBlockHeader::VDF_VERSION, bVDF = bv >= CBlockHeader::VDF_VERSION;
            VDFFactStatus want = VDFFactStatus::OK;
            if (iVDF != bVDF) want = VDFFactStatus::MISMATCH;
            else if (iVDF && iv != bv) want = VDFFactStatus::MISMATCH;   // re-hash != key
            const VDFFactStatus got = CChainState::VerifyStoredBytesAgainstIndex(&idx, bytes, nullptr);
            BOOST_CHECK_MESSAGE(got == want, "index v" << iv << ", bytes v" << bv << ": got "
                                << VDFFactStatusName(got) << ", want " << VDFFactStatusName(want));
        }
    }
    // The header the key commits to decides, not the mirror.
    CBlockIndex idx(body);
    idx.phashBlock = body.ComputeHash();
    idx.nHeight = 7;
    idx.nVersion = 3;
    BOOST_REQUIRE(idx.header.IsVDFBlock());
    BOOST_CHECK(CChainState::VerifyStoredBytesAgainstIndex(&idx, body, nullptr) == VDFFactStatus::OK);
    CBlock legacy = body;
    legacy.nVersion = 3;
    legacy.InvalidateCache();
    BOOST_CHECK(CChainState::VerifyStoredBytesAgainstIndex(&idx, legacy, nullptr) == VDFFactStatus::MISMATCH);
}

// Item 4 (external round 3, MEDIUM): the refused-target cap evicts BEFORE inserting. The
// book is filled with 256 Case-2 refusals at height 300; then an equal-work
// sibling of the tip at height 299 (BELOW every recorded target) is refused
// for the same missing fact in Case 3b. It must be recorded (a higher target
// makes room). Inserting first and then dropping the lowest dropped it at once.
// Kills W6_4a (round 5's insert-then-evict restored).
BOOST_AUTO_TEST_CASE(w6_refused_target_cap_keeps_a_new_lowest_target) {
    DbChain c("w6-cap-order");
    c.scope.params.vdfLotteryGracePeriod = 3600;   // S below is judged inside the window however slow the run
    c.Build(298, Filler6);
    CBlockIndex* parent = c.main[298];
    CBlockIndex* T = c.Child(parent, Filler6(299), 45, 0x90);
    BOOST_REQUIRE(c.Activate(T));
    (void)c.Hole(c.main[250]);
    for (size_t i = 0; i < CChainState::kVDFFactRefusedTargetsMax; ++i) {
        CBlockIndex* child = c.Store(MakeBlock(T->GetBlockHash(), 300, MikN(2000 + static_cast<int>(i)),
                                               T->header.nTime + 45 + static_cast<uint32_t>(i),
                                               static_cast<uint8_t>(i & 0xff)), T);
        BOOST_CHECK(!c.Activate(child));
    }
    BOOST_REQUIRE(c.cs.GetTip() == T);
    BOOST_REQUIRE_EQUAL(c.cs.VDFFactRefusedTargetCount(), CChainState::kVDFFactRefusedTargetsMax);

    CBlockIndex* S = c.Child(parent, MikN(777), 45, 0x10);
    BOOST_REQUIRE(S->nHeight == 299);
    BOOST_REQUIRE(HashLessThan(S->header.vdfOutput, T->header.vdfOutput));
    BOOST_CHECK(c.Activate(S));                                         // Case 3b: refused for the fact
    BOOST_CHECK(c.cs.GetTip() == T);
    BOOST_CHECK_EQUAL(c.cs.VDFFactRefusedTargetCount(), CChainState::kVDFFactRefusedTargetsMax);
    BOOST_CHECK_MESSAGE(c.cs.VDFFactRefusedTargetRecorded(S->GetBlockHash()),
                        "a new lowest-height target must be kept when the book is full");
}

// Item 5 (external round 3, MEDIUM; N7) and the N10 revert. S, a lower-output sibling of
// the tip, is refused for a missing fact INSIDE the window and recorded. Its
// repair lands AFTER the window: the redirect re-triggers S under the NORMAL
// rules, Case 2.5 and Case 3b decline it for the expired grace, and Case 3b's
// grace-expired decline falls through to `if (!vdfTiebreak)`, which marks the
// outcome DECIDED: S is not recorded again. The tip stays T (the one-block
// residual of the revert); the next block on S's branch resolves it.
// Kills W6_5a (the decided flag removed at the `!vdfTiebreak` site, the one the
// grace-expired decline reaches: the obligation re-records S). A restored N10
// waiver would fail the tip check (S taken after the window).
BOOST_AUTO_TEST_CASE(w6_a_target_declined_for_expired_grace_is_decided_and_not_recorded_again) {
    DbChain c("w6-grace");
    c.scope.params.vdfLotteryGracePeriod = 5;   // seconds: slack for a loaded or sanitized run
    c.Build(299, Filler6);
    CBlockIndex* parent = c.main[299];
    CBlockIndex* T = c.Child(parent, Filler6(300), 45, 0x90);
    CBlockIndex* S = c.Child(parent, MikN(777), 45, 0x10);
    BOOST_REQUIRE(HashLessThan(S->header.vdfOutput, T->header.vdfOutput));
    BOOST_REQUIRE(c.Activate(T));                                       // Case 2: the window opens now
    CBlockIndex* victim = c.main[250];                                  // inside S's lookback
    const CBlock honest = c.Hole(victim);
    BOOST_CHECK(c.Activate(S));                                         // inside it; refused for the fact
    BOOST_REQUIRE(c.cs.GetTip() == T);
    BOOST_REQUIRE(c.cs.VDFFactRefusedTargetRecorded(S->GetBlockHash()));

    std::this_thread::sleep_for(std::chrono::milliseconds(7000));      // the window (5 s) has closed
    bool moved = false;
    BOOST_REQUIRE(c.RepairArrives(victim, honest, moved));
    BOOST_CHECK(!moved);
    BOOST_CHECK_MESSAGE(c.cs.GetTip() == T, "after the window the re-triggered sibling is declined (normal rules)");
    BOOST_CHECK(!Stamped(S));
    BOOST_CHECK_MESSAGE(!c.cs.VDFFactRefusedTargetRecorded(S->GetBlockHash()) &&
                            c.cs.VDFFactRefusedTargetCount() == 0u,
                        "a target declined for an expired grace is decided and must not be recorded again");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), why);

    // The residual is one block: the next block on S's branch has more work.
    CBlockIndex* S2 = c.Child(S, Filler6(301), 45, 0x11);
    BOOST_CHECK(c.Activate(S2));
    BOOST_CHECK(c.cs.GetTip() == S2);
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the next block: " << why);
}

// Item 6 (the lane's own open item, review LOW-5): a duplicate-subtree twin of
// the tip (its transactions with the last repeated, the SAME merkle root,
// the same header and key) is not the block. The round-5 checks (header
// re-hash, merkle) accept it; the duplicate-transaction check refuses it.
// Through production: the Case 2.5 disconnect refuses the twin before any
// change, erases it and re-fetches; the honest bytes complete the replacement.
// Kills W6_6a (the duplicate-transaction check removed: the twin is undone as
// the tip and S replaces it).
BOOST_AUTO_TEST_CASE(w6_cve_2012_2459_twin_under_the_tip_key_is_not_the_block) {
    DbChain c("w6-twin");
    c.Build(299, Filler6);
    CBlockIndex* parent = c.main[299];
    std::vector<uint8_t> twinVtx;
    const CBlock honestT = MakeBlock3(parent->GetBlockHash(), 300, Filler6(300), parent->header.nTime + 45, 0x90,
                                      twinVtx);
    CBlockIndex* T = c.Store(honestT, parent);
    BOOST_REQUIRE_MESSAGE(c.Activate(T), "the honest three-transaction block must connect");
    CBlockIndex* S = c.Child(parent, MikN(777), 45, 0x10);
    BOOST_REQUIRE(HashLessThan(S->header.vdfOutput, T->header.vdfOutput));
    const uint256 th = T->GetBlockHash();
    CBlock twin = honestT;
    twin.vtx = twinVtx;
    twin.InvalidateCache();
    BOOST_REQUIRE(twin.ComputeHash() == th);
    VDFBlockFact f;
    BOOST_REQUIRE_MESSAGE(DeriveVDFBlockFact(twin, th, f) == VDFFactStatus::OK,
                          "non-vacuity: re-hash and merkle alone accept the twin");
    BOOST_CHECK(CChainState::VerifyStoredBytesAgainstIndex(T, honestT, nullptr) == VDFFactStatus::OK);
    BOOST_CHECK(CChainState::VerifyStoredBytesAgainstIndex(T, twin, nullptr) == VDFFactStatus::MISMATCH);

    BOOST_REQUIRE(c.db.WriteBlock(th, twin));
    c.cs.VDFFactStoreForTest().Clear();
    const int before = c.disconnects;
    BOOST_CHECK(!c.Activate(S));
    BOOST_CHECK_EQUAL(c.disconnects, before);
    BOOST_CHECK(c.cs.GetTip() == T);
    BOOST_CHECK(T->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_CHECK(!Stamped(T));
    BOOST_CHECK(!Stamped(S));
    BOOST_CHECK_MESSAGE(!c.db.BlockExists(th), "the twin must be erased as not the block");
    BOOST_REQUIRE(Contains(c.cs.TakeVDFFactRefetchRequests(), th));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the refusal: " << why);

    bool moved = false;
    BOOST_REQUIRE(c.RepairArrives(T, honestT, moved));
    BOOST_CHECK(moved);
    BOOST_CHECK_MESSAGE(c.cs.GetTip() == S, "the replacement runs once the tip's honest bytes are back");
    BOOST_CHECK_MESSAGE(Consistent(c.cs, c.db, why), "after the repair: " << why);
}
#endif  // W_FOLD_BASE_PROBE

#ifndef W_FOLD_BASE_PROBE
// ===========================================================================
// MEDIUM 3 — --expect-38 checks HEIGHT, HASH and RULE shape.
// Fails on 961c8306's tool (height-only) for the wrong-hash, wrong-rule and
// non-X-above arms; the tool-level comparison is in the lane evidence.
// ===========================================================================
namespace {

// A synthetic chain of indices with facts served from memory (no bytes: the
// check reads facts only). heights [base, base+n).
struct FactChain : IVDFFactSource {
    std::vector<std::unique_ptr<CBlockIndex>> idx;
    std::map<uint256, VDFBlockFact> facts;
    VDFFactStatus GetFact(const CBlockIndex* p, VDFBlockFact& out) override {
        auto it = p ? facts.find(p->GetBlockHash()) : facts.end();
        if (it == facts.end()) return VDFFactStatus::MISSING;
        out = it->second;
        return VDFFactStatus::OK;
    }
    // Rows [base, top]; who(h) mines h; 300 s spacing (every row an escape
    // block); the row at `top` gets `topGap` instead.
    CBlockIndex* Build(int base, int top, const std::function<Mik(int)>& who, uint32_t topGap,
                       uint8_t tag) {
        CBlockIndex* prev = nullptr;
        int64_t t = kT0;
        for (int h = base; h <= top; ++h) {
            CBlockHeader hdr;
            hdr.nVersion = CBlockHeader::VDF_VERSION;
            t += (h == top) ? topGap : 300;
            hdr.nTime = static_cast<uint32_t>(t);
            auto p = std::make_unique<CBlockIndex>(hdr);
            uint256 hash;
            hash.data[0] = tag;
            hash.data[1] = static_cast<uint8_t>(h & 0xff);
            hash.data[2] = static_cast<uint8_t>((h >> 8) & 0xff);
            hash.data[3] = static_cast<uint8_t>((h >> 16) & 0xff);
            p->phashBlock = hash;
            p->pprev = prev;
            p->nHeight = h;
            facts[hash] = VDFBlockFact{true, who(h), t};
            prev = p.get();
            idx.push_back(std::move(p));
        }
        return prev;
    }
    dilv_windowcap::ProductionReject Reject(CBlockIndex* p) {
        dilv_windowcap::ProductionReject r;
        r.pindex = p;
        r.fact = facts.at(p->GetBlockHash());
        return r;
    }
};

Mik Filler7(int h) { return MikN(300 + (h % 7)); }

// X shape at `top`: kM at top-200 and at 23 heights in [top-199, top-1]
// (every 7, the last at top-7); the candidate 60 s after its parent.
std::function<Mik(int)> XShape(int top) {
    return [top](int h) {
        if (h == top) return kM;
        if (h == top - 200) return kM;
        if (h >= top - 7 * 23 && h <= top - 7 && (top - h) % 7 == 0) return kM;
        return Filler7(h);
    };
}
// Not X-shaped: 24 of kM inside [top-199, top-1] (the replacement view also
// rejects it), none at top-200.
std::function<Mik(int)> HardShape(int top) {
    return [top](int h) {
        if (h == top) return kM;
        if (h >= top - 7 * 24 && h <= top - 7 && (top - h) % 7 == 0) return kM;
        return Filler7(h);
    };
}

struct Views {
    VDFWindowRuleParams prod = VDFWindowRuleParams::From(Dilithion::ChainParams::DilV(), VDFWindowMode::PRODUCTION);
    VDFWindowRuleParams cons = VDFWindowRuleParams::From(Dilithion::ChainParams::DilV(), VDFWindowMode::CONSENSUS);
};

}  // namespace

// Positive control, and the shapes the arms below perturb are real: the X
// block is a production REJECT_CAP the rule accepts; the hard block is a
// production REJECT_CAP the replacement view also rejects.
BOOST_AUTO_TEST_CASE(m3_expect38_x_shaped_reject_at_pinned_height_and_hash_passes) {
    Views v;
    FactChain fc;
    const int top = 100000;
    CBlockIndex* x = fc.Build(top - 260, top, XShape(top), 60, 0x01);
    VDFWindowTrace tr;
    BOOST_REQUIRE(EvaluateVDFWindowRules(x->pprev, fc.facts.at(x->GetBlockHash()), v.prod, fc, &tr)
                  == VDFWindowVerdict::REJECT_CAP);
    BOOST_REQUIRE_EQUAL(tr.capCount, 24);
    BOOST_REQUIRE(EvaluateVDFWindowRules(x->pprev, fc.facts.at(x->GetBlockHash()), v.cons, fc)
                  == VDFWindowVerdict::PASS);
    const auto res = dilv_windowcap::CheckExpect38({{top, x->GetBlockHash().GetHex()}}, top - 10, top, top - 10, top,
                                                   {fc.Reject(x)}, 0, 0, v.prod, v.cons, fc);
    for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
    BOOST_CHECK(res.ok);
}

// HASH: the reject is at the pinned height but is another block.
// Kills: the pinned-hash comparison removed.
BOOST_AUTO_TEST_CASE(m3_expect38_wrong_block_at_pinned_height_fails) {
    Views v;
    FactChain fc;
    const int top = 100000;
    CBlockIndex* x = fc.Build(top - 260, top, XShape(top), 60, 0x01);
    uint256 other = x->GetBlockHash();
    other.data[31] ^= 0x5a;
    const auto res = dilv_windowcap::CheckExpect38({{top, other.GetHex()}}, top - 10, top, top - 10, top,
                                                   {fc.Reject(x)}, 0, 0, v.prod, v.cons, fc);
    for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
    BOOST_CHECK(!res.ok);
}

// RULE, inside the covered range: a production reject at the pinned height
// and hash that is not a cap reject (cooldown: kM's last win one block back).
// Kills: the shape check skipped inside the covered range.
BOOST_AUTO_TEST_CASE(m3_expect38_cooldown_reject_at_pinned_height_and_hash_fails) {
    Views v;
    FactChain fc;
    const int top = 100000;
    CBlockIndex* x = fc.Build(top - 260, top,
        [top](int h) { return (h == top || h == top - 1) ? kM : Filler7(h); }, 60, 0x02);
    BOOST_REQUIRE(EvaluateVDFWindowRules(x->pprev, fc.facts.at(x->GetBlockHash()), v.prod, fc)
                  == VDFWindowVerdict::REJECT_COOLDOWN);
    const auto res = dilv_windowcap::CheckExpect38({{top, x->GetBlockHash().GetHex()}}, top - 10, top, top - 10, top,
                                                   {fc.Reject(x)}, 0, 0, v.prod, v.cons, fc);
    for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
    BOOST_CHECK(!res.ok);
}

// RULE, above the covered range: a production cap reject that is NOT X-shaped
// (24 of kM inside 199, so every old replacement view rejects it too).
// Kills: rejects above the covered range printed but not checked (961c8306).
BOOST_AUTO_TEST_CASE(m3_expect38_non_x_reject_above_covered_range_fails_and_x_above_passes) {
    Views v;
    FactChain fc;
    const int inTop = 100000, aboveTop = 120000;
    CBlockIndex* pinned = fc.Build(inTop - 260, inTop, XShape(inTop), 60, 0x01);
    CBlockIndex* hard = fc.Build(aboveTop - 260, aboveTop, HardShape(aboveTop), 60, 0x03);
    CBlockIndex* laterX = fc.Build(aboveTop + 1000 - 260, aboveTop + 1000, XShape(aboveTop + 1000), 60, 0x04);
    VDFWindowTrace tr;
    BOOST_REQUIRE(EvaluateVDFWindowRules(hard->pprev, fc.facts.at(hard->GetBlockHash()), v.prod, fc, &tr)
                  == VDFWindowVerdict::REJECT_CAP);
    BOOST_REQUIRE(EvaluateVDFWindowRules(hard->pprev, fc.facts.at(hard->GetBlockHash()),
                                         dilv_windowcap::ReplacementView(v.prod), fc) == VDFWindowVerdict::REJECT_CAP);
    const std::vector<std::pair<int, std::string>> known = {{inTop, pinned->GetBlockHash().GetHex()}};
    // Control: a later X-shaped reject above the covered range passes.
    {
        const auto res = dilv_windowcap::CheckExpect38(known, inTop - 10, inTop, inTop - 10, aboveTop + 1000,
                                                       {fc.Reject(pinned), fc.Reject(laterX)}, 0, 0, v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(res.ok);
    }
    // The hard reject above the covered range fails the control.
    {
        const auto res = dilv_windowcap::CheckExpect38(known, inTop - 10, inTop, inTop - 10, aboveTop + 1000,
                                                       {fc.Reject(pinned), fc.Reject(hard), fc.Reject(laterX)},
                                                       0, 0, v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(!res.ok);
    }
}

// HEIGHT, and the other two conditions the old control already had: a pinned
// block missing from the rejects, a reject at an unpinned height inside the
// range, a consensus reject, and a range holding none of the pinned heights
// (UNMEASURED, never a pass).
BOOST_AUTO_TEST_CASE(m3_expect38_height_set_consensus_and_unmeasured_fail) {
    Views v;
    FactChain fc;
    const int top = 100000;
    CBlockIndex* x = fc.Build(top - 260, top, XShape(top), 60, 0x01);
    const std::string xh = x->GetBlockHash().GetHex();
    BOOST_CHECK(!dilv_windowcap::CheckExpect38({{top, xh}}, top - 10, top, top - 10, top, {}, 0, 0, v.prod, v.cons, fc).ok);
    BOOST_CHECK(!dilv_windowcap::CheckExpect38({{top - 1, xh}}, top - 10, top, top - 10, top, {fc.Reject(x)}, 0, 0,
                                               v.prod, v.cons, fc).ok);
    BOOST_CHECK(!dilv_windowcap::CheckExpect38({{top, xh}}, top - 10, top, top - 10, top, {fc.Reject(x)}, 1, 0,
                                               v.prod, v.cons, fc).ok);
    BOOST_CHECK(!dilv_windowcap::CheckExpect38({{top, xh}}, top - 10, top, top + 1, top + 5, {}, 0, 0,
                                               v.prod, v.cons, fc).ok);
    // The pinned table itself: 38 distinct heights, all inside the covered
    // range, each a 64-hex hash.
    std::set<int> heights;
    for (const auto& k : dilv_windowcap::kKnownX38) {
        heights.insert(k.height);
        BOOST_CHECK(k.height <= dilv_windowcap::kKnownXLastHeightCovered);
        BOOST_CHECK_EQUAL(std::string(k.hash).size(), 64u);
    }
    BOOST_CHECK_EQUAL(heights.size(), 38u);
}

// ===========================================================================
// Bookkeeping bounds for the fold's two records (refused targets, awaited
// repairs): they drain when the repair lands.
// ===========================================================================
BOOST_AUTO_TEST_CASE(m1_repair_records_drain_when_the_repair_lands) {
    ReorgLayout L("m1-records", 23);
    CBlockIndex* victim = L.c.main[L.F - 60];
    const CBlock honest = L.c.Hole(victim);
    BOOST_CHECK(!L.c.Activate(L.N3));
    BOOST_CHECK_GE(L.c.cs.VDFFactRefusedTargetCount(), 1u);
    BOOST_CHECK_GE(L.c.cs.VDFFactRepairPendingCount(), 1u);
    bool activated = false;
    BOOST_REQUIRE(L.c.RepairArrives(victim, honest, activated));
    BOOST_CHECK(activated);
    BOOST_CHECK_EQUAL(L.c.cs.VDFFactRepairPendingCount(), 0u);
    BOOST_CHECK_EQUAL(L.c.cs.VDFFactRefusedTargetCount(), 0u);
}
#endif  // W_FOLD_BASE_PROBE

// ===========================================================================
// W fold round 4, pack C: the --expect-38 control certifies only what the run
// MEASURED (src/tools/dilv_windowcap_expect.h). Paste this block just before
// BOOST_AUTO_TEST_SUITE_END() in src/test/vdf_window_reorg_repair_tests.cpp.
//
// PREREQUISITE: the round-4 header changes CheckExpect38's signature (adds
// firstCovered after `known` and unverifiedFacts after consensusRejects), so
// the nine existing m3_expect38_* calls must be migrated first; run
// packC_migrate_m3_calls.py (same directory), which does the exact rewrites
// with asserted counts.
//
// FAILING SIDE. The c1, c3, c5 and c6-expect38 arms use the round-4 API
// (firstCovered, unverifiedFacts, Expect38Result::outcome / pinsInRange,
// CheckChainAnchor), so they do not compile against e4cc1b58's header; their
// failing side is shown by the named mutants. packc_c6_x_shape_offsets_
// follow_the_production_params calls only IsXShapedProductionReject, whose
// signature is unchanged: it compiles against e4cc1b58 and FAILS there as
// written (e4cc1b58 hard-codes the 199/199 replacement view and the H-200
// witness).
// ===========================================================================
#ifndef W_FOLD_BASE_PROBE
namespace {

// X shape at `top` for a production cap lookback L: kM at top-L and at 23
// heights in [top-161, top-7] (every 7); the candidate 60 s after its parent.
// XShapeAt(top, 200) is XShape(top).
std::function<Mik(int)> XShapeAt(int top, int L) {
    return [top, L](int h) {
        if (h == top) return kM;
        if (h == top - L) return kM;
        if (h >= top - 7 * 23 && h <= top - 7 && (top - h) % 7 == 0) return kM;
        return Filler7(h);
    };
}

bool LastLineStartsWith(const dilv_windowcap::Expect38Result& r, const std::string& prefix) {
    return !r.lines.empty() && r.lines.back().rfind(prefix, 0) == 0;
}

}  // namespace

// C1: PASS needs the replayed range to cover the whole measured range
// [firstCovered, lastCovered], so every pin is in it. Two pinned X blocks,
// measured range [top1-50, top2+100]. In every partial case below, every pin
// inside the replayed range is rejected with its pinned hash, which e4cc1b58's
// control passed (it filtered the pins to [from, to] and required one).
// Kills: C1a the `to < lastCovered` gate removed (case "short of last");
//        C1b the `from > firstCovered` gate removed (case "late from");
//        C1c the `expected.size() != known.size()` clause removed (case
//            "pin outside the range").
BOOST_AUTO_TEST_CASE(packc_c1_expect38_partial_range_is_unmeasured_not_pass) {
    using dilv_windowcap::CheckExpect38;
    using dilv_windowcap::Expect38Outcome;
    Views v;
    FactChain fc;
    const int top1 = 100000, top2 = 101000;
    const int first = top1 - 50, last = top2 + 100;
    CBlockIndex* x1 = fc.Build(top1 - 260, top1, XShape(top1), 60, 0x01);
    CBlockIndex* x2 = fc.Build(top2 - 260, top2, XShape(top2), 60, 0x05);
    const std::vector<std::pair<int, std::string>> known = {{top1, x1->GetBlockHash().GetHex()},
                                                            {top2, x2->GetBlockHash().GetHex()}};
    // Control: full coverage passes, and the PASS line says how many pins
    // were in range.
    {
        const auto res = CheckExpect38(known, first, last, first, last, {fc.Reject(x1), fc.Reject(x2)}, 0, 0,
                                       v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(res.ok);
        BOOST_CHECK(res.outcome == Expect38Outcome::PASS);
        BOOST_CHECK_EQUAL(res.pinsInRange, 2u);
        BOOST_CHECK(LastLineStartsWith(res, "EXPECT-38 PASS (2 of 2 pinned X blocks in range"));
    }
    // Short of last: both pins in range and matched, but (top2+50, last] was
    // never replayed.
    {
        const auto res = CheckExpect38(known, first, last, first, top2 + 50, {fc.Reject(x1), fc.Reject(x2)}, 0, 0,
                                       v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(!res.ok);
        BOOST_CHECK(res.outcome == Expect38Outcome::UNMEASURED);
        BOOST_CHECK(LastLineStartsWith(res, "EXPECT-38 UNMEASURED"));
    }
    // A truncated copy / --to typo: only x1 is in range, and it matches.
    {
        const auto res = CheckExpect38(known, first, last, first, top2 - 500, {fc.Reject(x1)}, 0, 0,
                                       v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(!res.ok);
        BOOST_CHECK(res.outcome == Expect38Outcome::UNMEASURED);
        BOOST_CHECK_EQUAL(res.pinsInRange, 1u);
    }
    // Late from: both pins in range and matched, but [first, top1-10) was
    // never replayed.
    {
        const auto res = CheckExpect38(known, first, last, top1 - 10, last, {fc.Reject(x1), fc.Reject(x2)}, 0, 0,
                                       v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(!res.ok);
        BOOST_CHECK(res.outcome == Expect38Outcome::UNMEASURED);
    }
    // A pin outside the replayed range is never dropped silently, even when
    // [from, to] spans the stated measured range (a table/range mismatch).
    {
        std::vector<std::pair<int, std::string>> known3 = known;
        known3.emplace_back(top2 + 5000, std::string(64, 'a'));
        const auto res = CheckExpect38(known3, first, last, first, last, {fc.Reject(x1), fc.Reject(x2)}, 0, 0,
                                       v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(!res.ok);
        BOOST_CHECK(res.outcome == Expect38Outcome::UNMEASURED);
    }
    // No pins at all is never a (vacuous) pass.
    BOOST_CHECK(CheckExpect38({}, first, last, first, last, {}, 0, 0, v.prod, v.cons, fc).outcome ==
                Expect38Outcome::UNMEASURED);
    // The pinned table sits inside the measured range the tool passes.
    for (const auto& k : dilv_windowcap::kKnownX38) {
        BOOST_CHECK(k.height >= dilv_windowcap::kKnownXFirstHeightCovered);
        BOOST_CHECK(k.height <= dilv_windowcap::kKnownXLastHeightCovered);
    }
}

// C3: a run with facts it could not verify is UNMEASURED even when everything
// it did measure matches. e4cc1b58's control never saw the count: the tool
// printed "EXPECT-38 PASS" beside exit 5. A problem found under unverified
// facts may be an artifact of them, so it stays UNMEASURED, not FAIL.
// Kills: C3 the `unverifiedFacts > 0` gate removed;
//        C3p the outcome order swapped so FAIL outranks unmeasured inputs.
BOOST_AUTO_TEST_CASE(packc_c3_expect38_unverified_facts_are_unmeasured_not_pass) {
    using dilv_windowcap::CheckExpect38;
    using dilv_windowcap::Expect38Outcome;
    Views v;
    FactChain fc;
    const int top = 100000;
    CBlockIndex* x = fc.Build(top - 260, top, XShape(top), 60, 0x01);
    const std::vector<std::pair<int, std::string>> known = {{top, x->GetBlockHash().GetHex()}};
    // Control: the same run with every fact verified passes.
    {
        const auto res = CheckExpect38(known, top - 10, top, top - 10, top, {fc.Reject(x)}, 0, 0, v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(res.ok);
    }
    {
        const auto res = CheckExpect38(known, top - 10, top, top - 10, top, {fc.Reject(x)}, 0, 1, v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(!res.ok);
        BOOST_CHECK(res.outcome == Expect38Outcome::UNMEASURED);
        BOOST_CHECK(LastLineStartsWith(res, "EXPECT-38 UNMEASURED"));
    }
    // With an unverified fact, a missing reject is UNMEASURED (the fact may be
    // why it is missing), never FAIL and never PASS.
    {
        const auto res = CheckExpect38(known, top - 10, top, top - 10, top, {}, 0, 3, v.prod, v.cons, fc);
        for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
        BOOST_CHECK(res.outcome == Expect38Outcome::UNMEASURED);
    }
}

// C6 (shape): the X-shape offsets come from the production params evaluated
// (witness at H-L, replacement view with the cap over L-1), not from the
// literals 200/199; and a view whose replacement would also shorten the active
// count is refused. Compiles against e4cc1b58 and FAILS there on all three
// perturbed views (its ReplacementView is 199/199 and its witness H-200 for
// every production view).
// Kills: C6d ReplacementView / the H-L witness reverted to literals 199 / 200;
//        C6a the `production.activeLookback > L - 1` refusal removed.
BOOST_AUTO_TEST_CASE(packc_c6_x_shape_offsets_follow_the_production_params) {
    Views v;
    FactChain fc;
    const int top = 100000, top199 = 121000;
    CBlockIndex* x200 = fc.Build(top - 260, top, XShape(top), 60, 0x01);
    CBlockIndex* x199 = fc.Build(top199 - 260, top199, XShapeAt(top199, 199), 60, 0x06);
    const VDFBlockFact& f200 = fc.facts.at(x200->GetBlockHash());
    const VDFBlockFact& f199 = fc.facts.at(x199->GetBlockHash());
    std::string why;
    // Control: the measured 200/199 view, kM at H-200.
    BOOST_REQUIRE_EQUAL(v.prod.capLookback, 200);
    BOOST_REQUIRE_EQUAL(v.prod.activeLookback, 199);
    BOOST_CHECK_MESSAGE(dilv_windowcap::IsXShapedProductionReject(fc.Reject(x200), v.prod, v.cons, fc, why), why);
    // 201/199 on the same block: still a production REJECT_CAP, but its
    // replacement view (200/199) rejects it too: not X-shaped for this view.
    VDFWindowRuleParams p201 = v.prod;
    p201.capLookback = 201;
    BOOST_REQUIRE(EvaluateVDFWindowRules(x200->pprev, f200, p201, fc) == VDFWindowVerdict::REJECT_CAP);
    BOOST_CHECK_MESSAGE(!dilv_windowcap::IsXShapedProductionReject(fc.Reject(x200), p201, v.cons, fc, why), why);
    // 199/198 with kM at H-199: X-shaped for THAT view (replacement 198/198
    // passes; the one ancestor the two differ on, H-199, is kM's).
    VDFWindowRuleParams p199 = v.prod;
    p199.capLookback = 199;
    p199.activeLookback = 198;
    BOOST_REQUIRE(EvaluateVDFWindowRules(x199->pprev, f199, p199, fc) == VDFWindowVerdict::REJECT_CAP);
    BOOST_CHECK_MESSAGE(dilv_windowcap::IsXShapedProductionReject(fc.Reject(x199), p199, v.cons, fc, why), why);
    // 200/200: its replacement view would shorten the active count as well,
    // so "differs in one ancestor" does not hold: refused.
    VDFWindowRuleParams p200a = v.prod;
    p200a.activeLookback = 200;
    BOOST_CHECK_MESSAGE(!dilv_windowcap::IsXShapedProductionReject(fc.Reject(x200), p200a, v.cons, fc, why), why);
}

// C6 (certification): the 38 were measured under the 200/199 view, so the
// control refuses to certify under any other production view, even when the
// reject is X-shaped for the view evaluated.
// Kills: C6v the production-view gate in CheckExpect38 removed.
BOOST_AUTO_TEST_CASE(packc_c6_expect38_refuses_a_production_view_other_than_200_199) {
    using dilv_windowcap::CheckExpect38;
    using dilv_windowcap::Expect38Outcome;
    Views v;
    FactChain fc;
    const int top = 121000;
    CBlockIndex* x = fc.Build(top - 260, top, XShapeAt(top, 199), 60, 0x06);
    VDFWindowRuleParams p199 = v.prod;
    p199.capLookback = 199;
    p199.activeLookback = 198;
    std::string why;
    BOOST_REQUIRE_MESSAGE(dilv_windowcap::IsXShapedProductionReject(fc.Reject(x), p199, v.cons, fc, why), why);
    const auto res = CheckExpect38({{top, x->GetBlockHash().GetHex()}}, top - 10, top, top - 10, top,
                                   {fc.Reject(x)}, 0, 0, p199, v.cons, fc);
    for (const auto& l : res.lines) BOOST_TEST_MESSAGE(l);
    BOOST_CHECK(!res.ok);
    BOOST_CHECK(res.outcome == Expect38Outcome::UNMEASURED);
    // Control: the measured view on the L = 200 X block passes.
    CBlockIndex* x200 = fc.Build(100000 - 260, 100000, XShape(100000), 60, 0x01);
    const auto ctl = CheckExpect38({{100000, x200->GetBlockHash().GetHex()}}, 99990, 100000, 99990, 100000,
                                   {fc.Reject(x200)}, 0, 0, v.prod, v.cons, fc);
    for (const auto& l : ctl.lines) BOOST_TEST_MESSAGE(l);
    BOOST_CHECK(ctl.ok);
}

// C5 (predicate): the datadir loader's anchor. The root must be the genesis
// hash and every stored index height its offset from the root; nothing else
// loads. The tool's wiring (main() passes the DilV pinned genesis and refuses
// with exit 3) is shown end to end in the lane evidence.
// Kills: C5r the root comparison removed; C5h the height loop removed.
BOOST_AUTO_TEST_CASE(packc_c5_chain_anchor_requires_genesis_root_and_offset_heights) {
    using dilv_windowcap::CheckChainAnchor;
    uint256 g, a, b;
    g.data[0] = 0x11;
    a.data[0] = 0x22;
    b.data[0] = 0x33;
    std::string why;
    BOOST_CHECK_MESSAGE(CheckChainAnchor({g, a, b}, {0, 1, 2}, g, why), why);
    // A truncated or re-rooted index: its first remaining block is not genesis.
    BOOST_CHECK(!CheckChainAnchor({a, b}, {0, 1}, g, why));
    BOOST_CHECK(!CheckChainAnchor({a, b}, {1, 2}, g, why));
    // Rooted at genesis, but a stored height is not its offset.
    BOOST_CHECK(!CheckChainAnchor({g, a, b}, {0, 1, 3}, g, why));
    BOOST_CHECK(!CheckChainAnchor({g, a, b}, {1, 2, 3}, g, why));
    // No genesis to anchor to; nothing loaded; one height per block.
    BOOST_CHECK(!CheckChainAnchor({g, a}, {0, 1}, uint256(), why));
    BOOST_CHECK(!CheckChainAnchor({}, {}, g, why));
    BOOST_CHECK(!CheckChainAnchor({g, a}, {0}, g, why));
    // The tool anchors to DilV's pinned genesis: it is set.
    BOOST_CHECK(!uint256S(Dilithion::ChainParams::DilV().genesisHash).IsNull());
}

// ===========================================================================
// W fold round 5: the replay tool's AC-11 / AC-10a models (external round-2
// tool pack, COORD's fold list), now RunAC11 / RunAC10a in
// src/tools/dilv_windowcap_expect.h. FAILING SIDE: the round-4 models moved
// behind the same API unchanged (the lane evidence's "step 1" build, its
// outputs byte-identical to the round-4 tool's on every E2E input) fail every
// arm below except packc_f5_ac11_unavailable_question_is_not_a_dead_height,
// which re-arms round-4 C4 on the moved code.
// ===========================================================================
namespace {

const Mik kSolo = MikN(9);
const Mik kA = MikN(11);
const Mik kB = MikN(12);

// One contiguous chain [base, top] (300 s apart) served to the model by
// height with a load status (IModelChain) and to the rule by index
// (IVDFFactSource), from the same facts. `status[h]` forces a load status at
// h in both views (as the tool's HeightFacts does); `ruleOnlyMissing` fails
// only the RULE's read at h: a read the model's own input check does not see.
struct ModelFixture : dilv_windowcap::IModelChain, IVDFFactSource {
    FactChain fc;
    std::vector<const CBlockIndex*> byH;
    int base;
    std::map<int, VDFFactStatus> status;
    std::set<int> ruleOnlyMissing;
    ModelFixture(int b, int top, const std::function<Mik(int)>& who, uint8_t tag) : base(b) {
        fc.Build(b, top, who, 300, tag);
        for (const auto& p : fc.idx) byH.push_back(p.get());
    }
    int Base() const override { return base; }
    int Tip() const override { return base + static_cast<int>(byH.size()) - 1; }
    const CBlockIndex* IndexAt(int h) const override {
        const int i = h - base;
        return (i < 0 || i >= static_cast<int>(byH.size())) ? nullptr : byH[i];
    }
    VDFFactStatus FactAt(int h, VDFBlockFact& out) const override {
        const CBlockIndex* p = IndexAt(h);
        if (p == nullptr) return VDFFactStatus::MISSING;
        const auto it = fc.facts.find(p->GetBlockHash());
        if (it == fc.facts.end()) return VDFFactStatus::MISSING;
        out = it->second;
        const auto s = status.find(h);
        return s == status.end() ? VDFFactStatus::OK : s->second;
    }
    VDFFactStatus GetFact(const CBlockIndex* p, VDFBlockFact& out) override {
        if (p == nullptr || IndexAt(p->nHeight) != p) return VDFFactStatus::MISSING;
        if (ruleOnlyMissing.count(p->nHeight)) return VDFFactStatus::MISSING;
        return FactAt(p->nHeight, out);
    }
    void NoMik(int h) { fc.facts[byH[h - base]->GetBlockHash()].hasMik = false; }
};

// Every block mined by one MIK: at any height no producer passes at +300 s
// (the consecutive rule bars the only one), a real AC-11 finding when
// measured; the +45 s control fires too.
std::function<Mik(int)> Solo() {
    return [](int) { return kSolo; };
}

// Both AC-10a controls fire at hs and no counterexample exists:
//   kA: 24 in [hs-140, hs-1], one AT hs-140 (the rest every 5 from hs-2):
//       the rule (140) rejects it by cap at a non-escape time, the old d = 61
//       view (139) accepts it;
//   kB: 24 in [hs-199, hs-1], one AT hs-199 (the rest every 3 in
//       [hs-180, hs-114], so 9 inside 140): lookback 199 rejects it, the old
//       depth-2 view (198) accepts it, the rule accepts it.
// Filler7 elsewhere (fewer than 24 each in any window).
std::function<Mik(int)> TwoControls(int hs) {
    return [hs](int h) {
        if (h == hs - 140) return kA;
        if (h <= hs - 2 && h >= hs - 112 && (hs - 2 - h) % 5 == 0) return kA;
        if (h == hs - 199) return kB;
        if (h <= hs - 114 && h >= hs - 180 && (hs - 114 - h) % 3 == 0) return kB;
        return Filler7(h);
    };
}

bool HasLine(const std::vector<std::string>& lines, const std::string& s) {
    return std::find(lines.begin(), lines.end(), s) != lines.end();
}

void Dump(const std::vector<std::string>& lines) {
    for (const auto& l : lines) BOOST_TEST_MESSAGE(l);
}

constexpr int kT = 100000;

}  // namespace

// Item 1: a model run on input that is not hash-verified is never a pass. The
// tool passes "jsonl input is hash-linked, not hash-verified" in jsonl mode
// (end to end: lane evidence J_ac11 / J_ac10a, exit 0 on round 4, 5 now); a
// real finding still stands beside it (the tool latches 7 / 6 over the 5;
// end to end: E5, exit 7).
// Kills: F1h (the unverified-input gate dropped from RunAC11 / RunAC10a).
BOOST_AUTO_TEST_CASE(packc_f5_models_on_unverified_input_are_never_a_pass) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    const std::string why = "jsonl input is hash-linked, not hash-verified";
    {
        ModelFixture mf(kT - 260, kT, Filler7, 0x41);
        const auto ok = dilv_windowcap::RunAC11(mf, mf, cp, kT - 2, kT, "");
        Dump(ok.lines);
        BOOST_REQUIRE_EQUAL(ok.heights, 3);
        BOOST_CHECK_GT(ok.deadControlProd, 0);
        BOOST_CHECK(!ok.finding);
        BOOST_CHECK(!ok.unmeasured);
        const auto un = dilv_windowcap::RunAC11(mf, mf, cp, kT - 2, kT, why);
        Dump(un.lines);
        BOOST_CHECK(un.unmeasured);
        BOOST_CHECK(!un.finding);
        BOOST_CHECK(HasLine(un.lines, "AC11 UNMEASURED: " + why));
    }
    {
        ModelFixture mf(kT - 260, kT + 80, TwoControls(kT), 0x42);
        const auto ok = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(ok.lines);
        BOOST_REQUIRE_EQUAL(ok.heights, 1);
        BOOST_CHECK_GT(ok.ctl61, 0);
        BOOST_CHECK_EQUAL(ok.forkPointsF1d2, 1);
        BOOST_CHECK_EQUAL(ok.counterexamples, 0);
        BOOST_CHECK(!ok.finding);
        BOOST_CHECK(!ok.unmeasured);
        const auto un = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, why);
        Dump(un.lines);
        BOOST_CHECK(un.unmeasured);
        BOOST_CHECK(!un.finding);
        BOOST_CHECK(HasLine(un.lines, "AC10A UNMEASURED: " + why));
    }
    {
        ModelFixture mf(kT - 260, kT, Solo(), 0x43);
        const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT, kT, why);
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.deadEscapeCons, 1);
        BOOST_CHECK(r.finding);
        BOOST_CHECK(r.unmeasured);
    }
}

// Item 2: a verified non-genesis fact with no MIK inside a model's span makes
// the height UNMEASURED (the rule refuses such an ancestor since round-4 A1;
// the models' producer sets used to skip it).
// Fails on round 4: with the no-MIK block at T-150, inside the producers'
// window but outside the consensus view (140), AC-11 still claims T as a dead
// height (a finding, exit 7, over a producer set it could not complete), and
// AC-10a judges hs and counts its d = 61 control.
// Kills: F2 (the MIK clause dropped from ModelInputsVerified).
BOOST_AUTO_TEST_CASE(packc_f5_no_mik_fact_in_a_model_span_is_an_unmeasured_height) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    {
        ModelFixture mf(kT - 260, kT, Solo(), 0x44);
        const auto dead = dilv_windowcap::RunAC11(mf, mf, cp, kT, kT, "");
        Dump(dead.lines);
        BOOST_REQUIRE(dead.finding);       // control: measured, a real dead height
        BOOST_REQUIRE(!dead.unmeasured);
        mf.NoMik(kT - 150);
        const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.unmeasuredHeights, 1);
        BOOST_CHECK_EQUAL(r.heights, 0);
        BOOST_CHECK(!r.finding);
        BOOST_CHECK(r.unmeasured);
    }
    {
        ModelFixture mf(kT - 260, kT + 80, TwoControls(kT), 0x45);
        mf.NoMik(kT - 150);
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.unmeasuredHeights, 1);
        BOOST_CHECK_EQUAL(r.heights, 0);
        BOOST_CHECK_EQUAL(r.ctl61, 0);
        BOOST_CHECK(r.unmeasured);
    }
    {
        // The predicate itself: genesis (height 0) may carry no MIK.
        ModelFixture mf(0, 10, Filler7, 0x46);
        mf.NoMik(0);
        BOOST_CHECK(dilv_windowcap::ModelInputsVerified(mf, 0, 10));
        mf.NoMik(5);
        BOOST_CHECK(!dilv_windowcap::ModelInputsVerified(mf, 0, 10));
        BOOST_CHECK(dilv_windowcap::ModelInputsVerified(mf, 6, 10));
    }
}

// Item 3: AC-10a's depth-d comparison and its two controls rely on the honest
// continuation [h, h+d-1] (control 1: [h, h+60]; control 2: [h, h+1]), which
// may lie above --to. Present but unverified: the combination is UNMEASURED.
// Absent (above the loaded tip): fold 5 kept the break; since fold 6 the view
// is UNJUDGED and counted (absent, not unverified), so the run is UNMEASURED.
// Fails on round 4: a no-MIK block at hs+30 leaves the run a PASS with its
// d = 61 control counted (end to end: E6, a no-MIK row above --to, exit 0).
// Kills: F3 (the continuation check dropped), F3a (absent data counted as
// unverified).
BOOST_AUTO_TEST_CASE(packc_f5_ac10a_continuation_above_the_range_must_be_verified) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    {
        ModelFixture mf(kT - 260, kT + 80, TwoControls(kT), 0x47);
        const auto ok = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(ok.lines);
        BOOST_REQUIRE_GT(ok.ctl61, 0);
        BOOST_REQUIRE(!ok.unmeasured);
        BOOST_CHECK_EQUAL(ok.unverifiedContinuationCombos, 0);
        mf.NoMik(kT + 30);
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(r.lines);
        // Fold 6: every view is judged, so every combination's depth-31..60
        // views rest on [hs, hs+30]: none counts, control 2 included (fold 5,
        // with the short-circuit, still counted the fork point).
        BOOST_CHECK_GT(r.combos, 0);
        BOOST_CHECK_EQUAL(r.unverifiedContinuationCombos, r.combos);
        BOOST_CHECK_EQUAL(r.ctl61, 0);
        BOOST_CHECK_EQUAL(r.forkPointsF1d2, 0);
        BOOST_CHECK(r.unmeasured);
    }
    {
        ModelFixture mf(kT - 260, kT + 80, TwoControls(kT), 0x48);
        mf.status[kT + 1] = VDFFactStatus::MISMATCH;
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(r.lines);
        BOOST_CHECK_GT(r.combos, 0);
        BOOST_CHECK_EQUAL(r.unverifiedContinuationCombos, r.combos);
        BOOST_CHECK_EQUAL(r.forkPointsF1d2, 0);
        BOOST_CHECK(r.unmeasured);
    }
    {
        // Absent above hs+1: control 1 is not admitted, nothing is
        // unverified; since fold 6 the depth-3..60 views above the tip are
        // UNJUDGED, so no combination counts and the run is UNMEASURED.
        ModelFixture mf(kT - 260, kT + 1, TwoControls(kT), 0x49);
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(r.lines);
        BOOST_CHECK_GT(r.combos, 0);
        BOOST_CHECK_EQUAL(r.unverifiedContinuationCombos, 0);
        BOOST_CHECK_EQUAL(r.unmeasuredCombos, r.combos);
        BOOST_CHECK_GT(r.absentContinuationViews, 0);
        BOOST_CHECK_EQUAL(r.ctl61, 0);
        BOOST_CHECK_EQUAL(r.forkPointsF1d2, 0);
        BOOST_CHECK(r.unmeasured);
    }
}

// Item 4: the models' own input check spans what their evaluations read. The
// production / old direct view counts the cap over 200 ancestors, so the
// span is 200 on DilV (derived from the params evaluated): an unverified fact
// at h-200 makes h UNMEASURED; one at h-201 is read by nothing.
// Fails on round 4: the check covered [h-199, h-1] (AC-10a: max(199, 100)),
// so h was judged with the fact at h-200 unverified.
// Kills: F4 (the span reverted to 199).
BOOST_AUTO_TEST_CASE(packc_f5_model_input_check_spans_h_minus_200) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    {
        ModelFixture mf(kT - 260, kT, Filler7, 0x4a);
        mf.status[kT - 201] = VDFFactStatus::MISSING;
        const auto ok = dilv_windowcap::RunAC11(mf, mf, cp, kT, kT, "");
        Dump(ok.lines);
        BOOST_CHECK_EQUAL(ok.heights, 1);
        BOOST_CHECK(!ok.unmeasured);
        mf.status[kT - 200] = VDFFactStatus::MISSING;
        const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.unmeasuredHeights, 1);
        BOOST_CHECK_EQUAL(r.heights, 0);
        BOOST_CHECK(r.unmeasured);
    }
    {
        ModelFixture mf(kT - 260, kT + 80, TwoControls(kT), 0x4b);
        mf.status[kT - 201] = VDFFactStatus::MISSING;
        const auto ok = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(ok.lines);
        BOOST_CHECK_EQUAL(ok.heights, 1);
        BOOST_CHECK(!ok.unmeasured);
        mf.status[kT - 200] = VDFFactStatus::MISSING;
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.unmeasuredHeights, 1);
        BOOST_CHECK_EQUAL(r.heights, 0);
        BOOST_CHECK_EQUAL(r.ctl61, 0);
        BOOST_CHECK(r.unmeasured);
    }
}

// Item 5: AC-11 asks at parent + livenessTimeoutSec and parent +
// minBlockTimestampGap from the chain params (300 / 45 on DilV) and prints
// them. With livenessTimeoutSec 600, +300 s is a non-escape time.
// Fails on round 4: literals 300 / 45: production's cap refuses every
// producer at +300 s, three false dead heights (a finding, exit 7).
// Kills: F5e (escape offset literal 300), F5c (control offset literal 45).
BOOST_AUTO_TEST_CASE(packc_f5_ac11_offsets_come_from_the_chain_params) {
    Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    BOOST_REQUIRE_EQUAL(cp.livenessTimeoutSec, 300);
    BOOST_REQUIRE_EQUAL(cp.minBlockTimestampGap, 45);
    ModelFixture mf(kT - 260, kT, Filler7, 0x4c);
    {
        const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT - 2, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.escapeDt, 300);
        BOOST_CHECK_EQUAL(r.controlDt, 45);
        BOOST_CHECK(!r.finding);
        BOOST_REQUIRE(!r.lines.empty());
        BOOST_CHECK(r.lines[0].find(" no_eligible_at_300s ") != std::string::npos);
        BOOST_CHECK(r.lines[0].find(" control no_eligible_at_45s ") != std::string::npos);
    }
    cp.livenessTimeoutSec = 600;
    cp.minBlockTimestampGap = 90;
    const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT - 2, kT, "");
    Dump(r.lines);
    BOOST_CHECK_EQUAL(r.escapeDt, 600);
    BOOST_CHECK_EQUAL(r.controlDt, 90);
    BOOST_CHECK_EQUAL(r.deadEscapeProd, 0);
    BOOST_CHECK(!r.finding);
    BOOST_REQUIRE(!r.lines.empty());
    BOOST_CHECK(r.lines[0].find(" no_eligible_at_600s ") != std::string::npos);
    BOOST_CHECK(r.lines[0].find(" control no_eligible_at_90s ") != std::string::npos);
}

// Item 6: an AC-10a combination with any unavailable verdict is UNMEASURED
// and never also a counterexample or a control hit: every verdict is
// collected first. Only the old direct view (200) reads hs-200, and the
// rule's read of it fails (ruleOnlyMissing); the controls' views (139, 198,
// 199) never read it.
// Fails on round 4: both controls counted from combinations it also counted
// unmeasured.
// Kills: F6 (counting before the unavailable check).
BOOST_AUTO_TEST_CASE(packc_f5_ac10a_unavailable_combination_is_never_counted) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    ModelFixture mf(kT - 260, kT + 80, TwoControls(kT), 0x4d);
    const auto ok = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
    Dump(ok.lines);
    BOOST_REQUIRE_GT(ok.ctl61, 0);
    BOOST_REQUIRE_EQUAL(ok.forkPointsF1d2, 1);
    BOOST_REQUIRE_EQUAL(ok.unmeasuredCombos, 0);
    mf.ruleOnlyMissing.insert(kT - 200);
    const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
    Dump(r.lines);
    BOOST_CHECK_EQUAL(r.heights, 1);
    BOOST_CHECK_GT(r.combos, 0);
    BOOST_CHECK_EQUAL(r.unmeasuredCombos, r.combos);
    BOOST_CHECK_EQUAL(r.unverifiedContinuationCombos, 0);
    BOOST_CHECK_EQUAL(r.ctl61, 0);
    BOOST_CHECK_EQUAL(r.forkPointsF1d2, 0);
    BOOST_CHECK_EQUAL(r.counterexamples, 0);
    BOOST_CHECK(r.unmeasured);
}

// Round-4 C4 (AC-11 side) on the moved model: a question every producer's
// verdict leaves unavailable is UNMEASURED, never a dead height. Production
// (200) reads T-150; the rule's read of it fails; consensus (140) never reads
// it. Passes on the round-4 logic too (a regression arm, not a fold).
// Kills: C4t11 (none = !pass).
BOOST_AUTO_TEST_CASE(packc_f5_ac11_unavailable_question_is_not_a_dead_height) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    ModelFixture mf(kT - 260, kT, Filler7, 0x4e);
    mf.ruleOnlyMissing.insert(kT - 150);
    const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT, kT, "");
    Dump(r.lines);
    BOOST_CHECK_EQUAL(r.heights, 1);
    BOOST_CHECK_EQUAL(r.unmeasuredQuestions, 2);
    BOOST_CHECK_EQUAL(r.deadEscapeProd, 0);
    BOOST_CHECK_EQUAL(r.deadEscapeCons, 0);
    BOOST_CHECK(!r.finding);
    BOOST_CHECK(r.unmeasured);
}

// ===========================================================================
// W fold round 6: ONE DENOMINATOR for the --ac11 / --ac10a models. A model
// certifies only if it JUDGED, on verified inputs, every requested height in
// [from, to] and every (height x combination x view) it defines; it counts
// expected and judged, and any shortfall is UNMEASURED. FAILING SIDE: the
// 35c9b578 models behind the fold-6 result fields (the lane evidence's "step
// 1" build: the new fields declared, the old logic unchanged) fail every arm
// below. Each of the first five fails on what fold 6 changed (a run the old
// models certified is UNMEASURED, or arm 5's sampled times); the positive
// control fails there only on the first judgeable height (the old models
// skipped it) and on the fields they did not have.
// ===========================================================================
namespace {

const Mik kZ = MikN(13);

// Five MIKs in turn: 28 of every 140 each, so the cap binds at a non-escape
// time over a 140 lookback (fold 6 arm 4).
Mik Filler5(int h) { return MikN(500 + (h % 5)); }
// Ten MIKs in turn: under 24 of every 200 each, so the old direct view accepts
// them (fold 6 arm 2).
Mik Filler10(int h) { return MikN(600 + (h % 10)); }

// TwoControls(hs) over another filler.
std::function<Mik(int)> TwoControlsOver(int hs, Mik (*filler)(int)) {
    const auto two = TwoControls(hs);
    return [hs, two, filler](int h) {
        const Mik m = two(h);
        return (m == kA || m == kB) ? m : filler(h);
    };
}

bool LineHas(const std::vector<std::string>& lines, const std::string& s) {
    for (const auto& l : lines) if (l.find(s) != std::string::npos) return true;
    return false;
}

}  // namespace

// Arm 1: no silent truncation, and the first judgeable height is Base() +
// span (its whole span [Base(), h-1] is loaded; 35c9b578 started one higher,
// at Base() + span + 1, and silently dropped every requested height below
// that). Extending a passing range backwards below the first judgeable height
// is UNMEASURED; the first judgeable height itself is judged.
// Fails on 35c9b578: [kT-3, kT] certifies (it judges kT-1 and kT only), and
// [kT-2, kT] judges 2 heights, not 3.
// Kills: F6f (the silent truncation restored).
BOOST_AUTO_TEST_CASE(packc_f6_range_extended_backwards_is_unmeasured) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    {
        ModelFixture mf(kT - 202, kT, Filler7, 0x61);   // first judgeable: kT-202+200 = kT-2
        const auto ok = dilv_windowcap::RunAC11(mf, mf, cp, kT - 2, kT, "");
        Dump(ok.lines);
        BOOST_CHECK_EQUAL(ok.span, 200);
        BOOST_CHECK_EQUAL(ok.firstJudgeable, kT - 2);
        BOOST_CHECK_EQUAL(ok.expectedHeights, 3);
        BOOST_CHECK_EQUAL(ok.heights, 3);                 // kT-2 itself is judged
        BOOST_CHECK_EQUAL(ok.judgedQuestions, 12);
        BOOST_CHECK(!ok.finding);
        BOOST_CHECK(!ok.unmeasured);
        const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT - 3, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.expectedHeights, 4);
        BOOST_CHECK_EQUAL(r.belowFirstJudgeable, 1);
        BOOST_CHECK_EQUAL(r.unmeasuredHeights, 1);
        BOOST_CHECK(!r.finding);
        BOOST_CHECK(r.unmeasured);
        BOOST_CHECK(LineHas(r.lines, "AC11 UNMEASURED: judged 3 of 4 height(s)"));
        // Above the tip: counted too.
        const auto up = dilv_windowcap::RunAC11(mf, mf, cp, kT - 2, kT + 2, "");
        Dump(up.lines);
        BOOST_CHECK_EQUAL(up.aboveTip, 2);
        BOOST_CHECK_EQUAL(up.heights, 3);
        BOOST_CHECK(up.unmeasured);
        // Below the loaded base entirely.
        const auto low = dilv_windowcap::RunAC11(mf, mf, cp, kT - 210, kT, "");
        BOOST_CHECK_EQUAL(low.belowFirstJudgeable, 208);
        BOOST_CHECK(low.unmeasured);
    }
    {
        ModelFixture mf(kT - 202, kT + 80, TwoControls(kT), 0x62);
        const auto ok = dilv_windowcap::RunAC10a(mf, mf, cp, kT - 2, kT, "");
        Dump(ok.lines);
        BOOST_CHECK_EQUAL(ok.span, 200);
        BOOST_CHECK_EQUAL(ok.firstJudgeable, kT - 2);
        BOOST_CHECK_EQUAL(ok.expectedHeights, 3);
        BOOST_CHECK_EQUAL(ok.heights, 3);
        BOOST_CHECK_GT(ok.ctl61, 0);
        BOOST_CHECK_GT(ok.forkPointsF1d2, 0);
        BOOST_CHECK(!ok.unmeasured);
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT - 3, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.expectedHeights, 4);
        BOOST_CHECK_EQUAL(r.belowFirstJudgeable, 1);
        BOOST_CHECK_GT(r.ctl61, 0);                       // the measured suffix still fires both controls
        BOOST_CHECK_GT(r.forkPointsF1d2, 0);
        BOOST_CHECK(!r.finding);
        BOOST_CHECK(r.unmeasured);
        BOOST_CHECK(LineHas(r.lines, "AC10A UNMEASURED: judged 3 of 4 height(s)"));
    }
}

// Arm 2: AC-10a judges EVERY view of every combination (the anyOldOk
// short-circuit removed). Cooldown off (a synthetic config: nothing is
// rule-rejected above hs, so control 1 never looks at the continuation
// there); Filler10, so the old direct view accepts every filler combination.
// The fact at hs+61 is loaded but not verified: at hs+2 the depth-60 view
// rests on [hs+2, hs+61].
// Fails on 35c9b578: every hs+2 combination is accepted by the direct view
// first, the depth loop never runs, and [hs, hs+2] certifies.
// (A depth view that is STATE_UNAVAILABLE while the direct view PASSES cannot
// be built from a deterministic fact source: the direct view reads
// [h-200, h-1], a superset of every depth view's [h-200+d, h-1].)
// Kills: F6b (the short-circuit restored).
BOOST_AUTO_TEST_CASE(packc_f6_ac10a_every_view_is_judged_no_short_circuit) {
    Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    cp.dfmpCooldownConsensusHeight = 999999999;
    {
        ModelFixture mf(kT - 260, kT + 80, TwoControlsOver(kT, Filler10), 0x63);
        const auto ok = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT + 2, "");
        Dump(ok.lines);
        BOOST_REQUIRE_GT(ok.ctl61, 0);                    // the shape: both controls fire at hs
        BOOST_REQUIRE_GT(ok.forkPointsF1d2, 0);
        BOOST_CHECK_EQUAL(ok.judgedViews, ok.expectedViews);
        BOOST_CHECK_EQUAL(ok.expectedViews, ok.combos * dilv_windowcap::kAC10aViews);
        BOOST_CHECK_EQUAL(ok.counterexamples, 0);
        BOOST_CHECK(!ok.unmeasured);
        mf.status[kT + 61] = VDFFactStatus::MISMATCH;
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT + 2, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.heights, 3);
        BOOST_CHECK_GT(r.ctl61, 0);                       // hs and hs+1 are untouched
        BOOST_CHECK_GT(r.unverifiedContinuationViews, 0);
        BOOST_CHECK_LT(r.judgedViews, r.expectedViews);
        BOOST_CHECK_GT(r.unverifiedContinuationCombos, 0);
        BOOST_CHECK(r.unmeasured);
    }
    {
        // hs+1 alone: its deepest view rests on [hs+1, hs+60], all verified.
        ModelFixture mf(kT - 260, kT + 80, TwoControlsOver(kT, Filler10), 0x64);
        mf.status[kT + 61] = VDFFactStatus::MISMATCH;
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT + 1, kT + 1, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.judgedViews, r.expectedViews);
        BOOST_CHECK_EQUAL(r.unverifiedContinuationViews, 0);
    }
}

// Arm 3: AC-10a needs the loaded tip at or above to + 60, and a view whose
// continuation runs past the tip is UNJUDGED (counted), never a silent break.
// Fails on 35c9b578: with tip = kT+60 both ranges certify (the depth loop
// breaks at the tip, control 1 is skipped above kT).
// Kills: F6c1 (the tip requirement removed; the to = kT+1 case, where every
// view is in the data), F6c2 (an absent continuation a silent break again).
BOOST_AUTO_TEST_CASE(packc_f6_ac10a_tip_below_to_plus_60_is_unmeasured) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    {
        ModelFixture mf(kT - 260, kT + 60, TwoControls(kT), 0x65);
        const auto a = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT + 1, "");
        Dump(a.lines);
        BOOST_REQUIRE_GT(a.ctl61, 0);
        BOOST_REQUIRE_GT(a.forkPointsF1d2, 0);
        BOOST_CHECK_EQUAL(a.judgedViews, a.expectedViews);   // tip = to + 59: every view in the data
        BOOST_CHECK(a.tipShortfall);
        BOOST_CHECK(a.unmeasured);
        BOOST_CHECK(LineHas(a.lines, "AC10A UNMEASURED: the loaded tip " + std::to_string(kT + 60) +
                                         " is below to + 60 = " + std::to_string(kT + 61)));
        const auto b = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT + 10, "");
        Dump(b.lines);
        BOOST_CHECK_EQUAL(b.heights, 11);
        BOOST_CHECK_GT(b.absentContinuationViews, 0);
        BOOST_CHECK_EQUAL(b.judgedViews + b.absentContinuationViews, b.expectedViews);
        BOOST_CHECK_LT(b.judgedCombos, b.combos);
        BOOST_CHECK_EQUAL(b.unverifiedContinuationCombos, 0);   // absent is not unverified
        BOOST_CHECK(b.tipShortfall);
        BOOST_CHECK(b.unmeasured);
    }
    {
        // The same range with the tip at to + 60: certified.
        ModelFixture mf(kT - 260, kT + 70, TwoControls(kT), 0x66);
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT + 10, "");
        Dump(r.lines);
        BOOST_CHECK(!r.tipShortfall);
        BOOST_CHECK_EQUAL(r.judgedViews, r.expectedViews);
        BOOST_CHECK_EQUAL(r.judgedCombos, r.combos);
        BOOST_CHECK(!r.unmeasured);
    }
}

// Arm 4: producers are VERIFIED facts only, inside a verified span of at least
// 199. With production lookbacks of 140 (a synthetic config), the evaluations
// read 140 ancestors, but the producer window is [h-199, h-1]: the span is
// max(ModelSpan, 199). The fact at P = kT-200 is loaded but UNVERIFIABLE and
// carries kZ, which nobody else mines.
// Fails on 35c9b578: span 140, so [kT-59, kT-1] are judged with kZ (read from
// the unverified fact) as a producer; kZ passes everywhere, Filler5 fires the
// +45 s control at kT, and the run certifies.
// Kills: F6d1 (span >= 199 not enforced), F6d2 (producers read without the
// status check: the ModelProducers case), F6d3 (both).
BOOST_AUTO_TEST_CASE(packc_f6_unverified_producer_is_never_used) {
    Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    cp.vdfProductionCapLookback = 140;
    cp.vdfProductionActiveLookback = 140;
    const int P = kT - 200;
    auto who = [P](int h) { return h == P ? kZ : Filler5(h); };
    ModelFixture mf(P - 100, kT, who, 0x67);
    mf.status[P] = VDFFactStatus::UNVERIFIABLE;
    {
        const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT - 59, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.span, 199);
        BOOST_CHECK_EQUAL(r.expectedHeights, 60);
        BOOST_CHECK_EQUAL(r.unverifiedHeights, 59);
        BOOST_CHECK_EQUAL(r.heights, 1);
        BOOST_CHECK_GT(r.deadControlProd, 0);
        BOOST_CHECK(!r.finding);
        BOOST_CHECK(r.unmeasured);
        // The same height range, starting where P has left every window: certified.
        const auto ok = dilv_windowcap::RunAC11(mf, mf, cp, kT, kT, "");
        Dump(ok.lines);
        BOOST_CHECK_EQUAL(ok.heights, 1);
        BOOST_CHECK(!ok.unmeasured);
    }
    {
        // The producer read itself: an unverified fact is never a producer.
        const auto ps = dilv_windowcap::ModelProducers(mf, kT - 1);
        BOOST_CHECK_EQUAL(ps.count(kZ), 0u);
        BOOST_CHECK_EQUAL(ps.size(), 5u);
        mf.status.erase(P);
        BOOST_CHECK_EQUAL(dilv_windowcap::ModelProducers(mf, kT - 1).count(kZ), 1u);   // control
        mf.status[P] = VDFFactStatus::UNVERIFIABLE;
    }
    {
        // AC-10a's own views read 200 ancestors: its span stays 200.
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT - 1, kT - 1, "");
        BOOST_CHECK_EQUAL(r.span, 200);
        BOOST_CHECK_EQUAL(r.heights, 0);
        BOOST_CHECK(r.unmeasured);
    }
}

// Arm 5: AC-10a's non-escape window is [parent + minBlockTimestampGap,
// parent + livenessTimeoutSec - 1] (45 / 299 on DilV), from the params.
// Filler7, 300 s spacing: every producer's last win is a multiple of 300 s
// before the parent, so the decay boundaries are the multiples of 60 s inside
// the window: (45, 299] holds 4 (6 times with both ends); with liveness 600
// and gap 100, (100, 599] holds 8 (10 times).
// Fails on 35c9b578: the literals +45 / +299 sample 6 times per producer
// whatever the params (42 combinations, not 70).
// Kills: F6e (the literals restored).
BOOST_AUTO_TEST_CASE(packc_f6_ac10a_window_comes_from_the_chain_params) {
    Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    ModelFixture mf(kT - 260, kT + 80, Filler7, 0x68);
    {
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.windowLoDt, 45);
        BOOST_CHECK_EQUAL(r.windowHiDt, 299);
        BOOST_CHECK_EQUAL(r.combos, 7 * 6);
        BOOST_CHECK(LineHas(r.lines, " window=+45..+299"));
    }
    cp.livenessTimeoutSec = 600;
    cp.minBlockTimestampGap = 100;
    const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT, kT, "");
    Dump(r.lines);
    BOOST_CHECK_EQUAL(r.windowLoDt, 100);
    BOOST_CHECK_EQUAL(r.windowHiDt, 599);
    BOOST_CHECK_EQUAL(r.combos, 7 * 10);
    BOOST_CHECK_EQUAL(r.expectedViews, 7 * 10 * dilv_windowcap::kAC10aViews);
    BOOST_CHECK(LineHas(r.lines, " window=+100..+599"));
}

// Positive control: a fully verified, fully covered range certifies (exit-0
// path: every requested height and every view judged, both controls fired),
// so the denominator is not a fail-always gate. The range starts AT the first
// judgeable height and AC-10a's tip is exactly to + 60.
// On 35c9b578 it fails only on the first judgeable height (60 judged, not 61)
// and on the fold-6 fields.
// Kills: a mutant that makes the gate fail healthy data (F6b0, the plain
// short-circuit: every skipped view unjudged), and F6f0 (the first judgeable
// height one too high).
BOOST_AUTO_TEST_CASE(packc_f6_denominator_positive_control) {
    const Dilithion::ChainParams cp = Dilithion::ChainParams::DilV();
    {
        ModelFixture mf(kT - 260, kT, Filler7, 0x69);
        const auto r = dilv_windowcap::RunAC11(mf, mf, cp, kT - 60, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.firstJudgeable, kT - 60);
        BOOST_CHECK_EQUAL(r.expectedHeights, 61);
        BOOST_CHECK_EQUAL(r.heights, 61);
        BOOST_CHECK_EQUAL(r.expectedQuestions, 4 * 61);
        BOOST_CHECK_EQUAL(r.judgedQuestions, 4 * 61);
        BOOST_CHECK_EQUAL(r.unmeasuredHeights, 0);
        BOOST_CHECK_GT(r.deadControlProd, 0);
        BOOST_CHECK(!r.finding);
        BOOST_CHECK(!r.unmeasured);
        BOOST_CHECK(LineHas(r.lines, " expected_heights=61 judged_heights=61 expected_questions=244 "
                                     "judged_questions=244 span=200 first_judgeable=" + std::to_string(kT - 60)));
    }
    {
        ModelFixture mf(kT - 260, kT + 60, TwoControls(kT), 0x6a);
        const auto r = dilv_windowcap::RunAC10a(mf, mf, cp, kT - 60, kT, "");
        Dump(r.lines);
        BOOST_CHECK_EQUAL(r.firstJudgeable, kT - 60);
        BOOST_CHECK_EQUAL(r.expectedHeights, 61);
        BOOST_CHECK_EQUAL(r.heights, 61);
        BOOST_CHECK_GT(r.combos, 0);
        BOOST_CHECK_EQUAL(r.expectedViews, r.combos * dilv_windowcap::kAC10aViews);
        BOOST_CHECK_EQUAL(r.judgedViews, r.expectedViews);
        BOOST_CHECK_EQUAL(r.judgedCombos, r.combos);
        BOOST_CHECK(!r.tipShortfall);
        BOOST_CHECK_GT(r.ctl61, 0);
        BOOST_CHECK_GT(r.forkPointsF1d2, 0);
        BOOST_CHECK_EQUAL(r.counterexamples, 0);
        BOOST_CHECK(!r.finding);
        BOOST_CHECK(!r.unmeasured);
    }
}
#endif  // W_FOLD_BASE_PROBE


// ===========================================================================
// Lane WA (v4.6.0, register row NO-ARM-L1-REPAIR-WITH-W-RULES-ON).
//
// L1's stored-bytes protocol (block_processing.cpp, "THE STORED-BYTES
// PROTOCOL"): REPAIR-replace, EVICT-erase, stored-twin replacement, and the
// owed stamp clear. Its arms in process_new_block_fixture_tests.cpp run on a
// TEST CONNECTTIP OVERRIDE with the DilV window rules OFF. These cells run the
// same protocol through ProcessNewBlock into g_chainstate with the REAL
// ConnectTip and the DilV window rules ON (the PnbWindow shape), so what the
// protocol leaves behind is judged by the window rules reading it.
//
// Every cell states its kill condition: the production behaviour whose removal
// turns it RED (mutants are recorded in the lane WA implementation record).
// ===========================================================================
namespace {

constexpr int kWaChain = 200;

// A VDF block like MakeBlock, with `extra` additional non-coinbase txs after
// the coinbase. `dupLast` appends the last tx a second time: the duplicate-subtree
// twin (identical merkle root, hence identical header and block hash).
CBlock MakeBlockTxs(const uint256& prev, int height, const Mik& mik, uint32_t nTime, uint8_t salt,
                    int extra, bool dupLast) {
    const CBlock base = MakeBlock(prev, height, mik, nTime, salt);
    CBlock b = base;
    CBlockValidator v;
    // Rebuild the vtx from the base block's coinbase (deserialised from its own
    // bytes would pull in the parser; the coinbase is rebuilt identically).
    CTransaction cb;
    cb.nVersion = 1;
    cb.nLockTime = 0;
    std::vector<uint8_t> ss;
    ss.push_back(0x03);
    ss.push_back(static_cast<uint8_t>(height & 0xff));
    ss.push_back(static_cast<uint8_t>((height >> 8) & 0xff));
    ss.push_back(static_cast<uint8_t>((height >> 16) & 0xff));
    ss.push_back(DFMP::MIK_MARKER);
    ss.push_back(DFMP::MIK_TYPE_REFERENCE);
    ss.insert(ss.end(), mik.begin(), mik.end());
    ss.insert(ss.end(), DFMP::MIK_SIGNATURE_SIZE, salt);
    cb.vin.push_back(CTxIn(COutPoint(), ss));
    cb.vout.push_back(CTxOut(100ULL * 100000000ULL, std::vector<uint8_t>{0x6a}));
    std::vector<CTransactionRef> txs{MakeTransactionRef(cb)};
    for (int i = 0; i < extra; ++i) {
        CTransaction t;
        t.nVersion = 1;
        t.nLockTime = 0;
        t.vout.push_back(CTxOut(10ULL * 100000000ULL, std::vector<uint8_t>(20, static_cast<uint8_t>(0x30 + i))));
        txs.push_back(MakeTransactionRef(std::move(t)));
    }
    const uint256 honestRoot = v.BuildMerkleRoot(txs);
    if (dupLast) txs.push_back(txs.back());
    b.hashMerkleRoot = honestRoot;       // header always commits to the HONEST list
    std::vector<uint8_t> vtx;
    WriteCompactSize(vtx, txs.size());
    for (const auto& t : txs) {
        const std::vector<uint8_t> d = t->Serialize();
        vtx.insert(vtx.end(), d.begin(), d.end());
    }
    b.vtx = vtx;
    return b;
}

// Index + bytes the way an OLDER binary left them: `bytes` stored under H, an
// index for H on the tip with HAVE_DATA (and optionally a failure stamp), not
// connected.
CBlockIndex* PoisonUnder(PnbWindow& h, const CBlock& header, const CBlock& bytes, bool stamp) {
    const uint256 H = header.GetHash();
    BOOST_REQUIRE(h.db.WriteBlock(H, bytes));
    auto p = std::make_unique<CBlockIndex>(header);
    p->phashBlock = H;
    p->pprev = g_chainstate.GetTip();
    p->nHeight = p->pprev->nHeight + 1;
    p->BuildChainWork();
    p->MarkBlockReceived();
    if (stamp) p->nStatus |= CBlockIndex::BLOCK_FAILED_VALID;
    BOOST_REQUIRE(h.db.WriteBlockIndex(H, *p));
    BOOST_REQUIRE(g_chainstate.AddBlockIndex(H, std::move(p)));
    CBlockIndex* q = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(q != nullptr);
    BOOST_REQUIRE(q->HaveData());
    BOOST_REQUIRE_EQUAL(q->IsInvalid(), stamp);
    BOOST_REQUIRE(!(q->nStatus & CBlockIndex::BLOCK_VALID_CHAIN));
    return q;
}

bool StoredIs(PnbWindow& h, const uint256& H, const CBlock& want) {
    CBlock got;
    return h.db.ReadBlock(H, got) && got.GetHash() == want.GetHash() && got.vtx == want.vtx;
}

uint32_t PersistedStatus(PnbWindow& h, const uint256& H) {
    CBlockIndex idx;
    return h.db.ReadBlockIndex(H, idx) ? idx.nStatus : 0xFFFFFFFFu;
}

// kM mined `kmCount` of the 140-block window before the candidate (every 5
// heights, ending 20 below F); the next kM block is the (kmCount+1)th and
// violates the cap at kmCount 23 (the ReorgLayout shape). Delivered through
// the real ProcessNewBlock.
void BuildKmSchedule(PnbWindow& h, int F, int kmCount) {
    const int first = F - 20 - 5 * (kmCount - 1);
    for (int hh = 1; hh <= F; ++hh) {
        const Mik m = (hh >= first && hh <= F - 20 && (hh - first) % 5 == 0) ? kM : Filler6(hh);
        const CBlock b = h.Next(m, 45);
        BOOST_REQUIRE_MESSAGE(h.Deliver(b) == BlockProcessResult::ACCEPTED, "schedule block " << hh);
        h.main.push_back(g_chainstate.GetTip());
    }
}

}  // namespace

// Cell WA-1 REPAIR-replace. A SIBLING body (another header) sits under H's key,
// H's index is stamped (the sibling earned it); the honest block arrives. The
// REPAIR replaces the bytes, clears the stamp, and the REAL ConnectTip
// evaluates the window rules on the honest bytes and connects H; the next
// block then connects too, which needs H's fact derived from the honest bytes.
// Kill: REPAIR not replacing the stored sibling (the fact store would read a
// body that is not the block: MISMATCH, no connect), or not clearing the stamp
// (H refused as known-invalid).
BOOST_AUTO_TEST_CASE(wa1_repair_replaces_sibling_bytes_and_the_window_rules_connect_the_block) {
    PnbWindow h("wa1-repair");
    TestOnlyResetOwedStampClears();
    h.Build(kWaChain);
    const CBlock honest = h.Next(Filler6(kWaChain + 1), 45);
    const uint256 H = honest.GetHash();
    CBlockIndex* tip = g_chainstate.GetTip();
    const CBlock sibling = MakeBlock(tip->GetBlockHash(), tip->nHeight + 1, kM, tip->header.nTime + 45, 0x61);
    BOOST_REQUIRE(sibling.GetHash() != H);
    CBlockIndex* p = PoisonUnder(h, honest, sibling, /*stamp=*/true);
    g_chainstate.VDFFactStoreForTest().Clear();

    const BlockProcessResult r = h.Deliver(honest);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED, "the honest block connects (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(StoredIs(h, H, honest), "REPAIR: the sibling bytes under H are replaced by the honest block");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == p && !Stamped(p), "H is the tip and its stamp is cleared in memory");
    BOOST_CHECK_MESSAGE((PersistedStatus(h, H) & CBlockIndex::BLOCK_FAILED_MASK) == 0, "the stamp is cleared on disk");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
    g_chainstate.VDFFactStoreForTest().Clear();           // cold: facts re-derive from stored bytes
    const CBlock next = h.Next(Filler6(kWaChain + 2), 45);
    BOOST_CHECK_MESSAGE(h.Deliver(next) == BlockProcessResult::ACCEPTED,
                        "the next block connects: H's fact came from the honest bytes");
    BOOST_CHECK(g_chainstate.GetTip()->GetBlockHash() == next.GetHash());
}

// Cell WA-2 stored-twin replacement. A duplicate-subtree twin ([cb,a,b,b], the
// honest header's own hash) sits under H's key. Its coinbase is the honest one,
// so the window-rule fact reads fine from it: only the REPAIR notices.
// Kill: the twin left under H (the window rules would then judge H and every
// descendant on bytes that are not the block).
BOOST_AUTO_TEST_CASE(wa2_repair_replaces_a_stored_twin_under_a_window_rules_chain) {
    PnbWindow h("wa2-twin");
    TestOnlyResetOwedStampClears();
    h.Build(kWaChain);
    CBlockIndex* tip = g_chainstate.GetTip();
    const CBlock honest = MakeBlockTxs(tip->GetBlockHash(), tip->nHeight + 1, Filler6(kWaChain + 1),
                                       tip->header.nTime + 45, 0, /*extra=*/2, /*dupLast=*/false);
    const CBlock twin = MakeBlockTxs(tip->GetBlockHash(), tip->nHeight + 1, Filler6(kWaChain + 1),
                                     tip->header.nTime + 45, 0, /*extra=*/2, /*dupLast=*/true);
    const uint256 H = honest.GetHash();
    BOOST_REQUIRE(twin.GetHash() == H);
    BOOST_REQUIRE(twin.vtx != honest.vtx);
    CBlockIndex* p = PoisonUnder(h, honest, twin, /*stamp=*/true);

    const BlockProcessResult r = h.Deliver(honest);
    BOOST_CHECK_MESSAGE(r == BlockProcessResult::ACCEPTED, "the honest block connects over the twin (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(StoredIs(h, H, honest), "the twin under H is replaced by the honest body");
    BOOST_CHECK(g_chainstate.GetTip() == p && !Stamped(p));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
}

// Cell WA-3 REPAIR does not launder a window violator. The stamp the sibling
// earned is cleared and the sibling bytes replaced, but the honest block is the
// 25th kM win in its 140 (24 precede it): the REAL ConnectTip's window rule rejects it, so it
// is not connected, it is stamped again by its OWN bytes, and those bytes stay
// stored (the stamp was earned by H, so it must not be cleared again).
// Kill: window rules not applied to the repaired block (it connects), or the
// repaired bytes erased after the reject.
BOOST_AUTO_TEST_CASE(wa3_repair_clears_the_old_stamp_but_the_window_rules_still_reject_the_honest_violator) {
    PnbWindow h("wa3-violator");
    TestOnlyResetOwedStampClears();
    BuildKmSchedule(h, 300, 24);
    const CBlock honest = h.Next(kM, 45);
    const uint256 H = honest.GetHash();
    CBlockIndex* tip = g_chainstate.GetTip();
    const CBlock sibling = MakeBlock(tip->GetBlockHash(), tip->nHeight + 1, Filler6(1), tip->header.nTime + 45, 0x62);
    CBlockIndex* p = PoisonUnder(h, honest, sibling, /*stamp=*/true);
    g_chainstate.VDFFactStoreForTest().Clear();
    {   // Precondition, on the function ConnectTip calls: the honest block IS a violator.
        std::string w;
        BOOST_REQUIRE_MESSAGE(g_chainstate.EvaluateVDFWindowRulesForBlock(p, honest, VDFWindowMode::CONSENSUS, w) ==
                                  VDFWindowVerdict::REJECT_CAP, "the honest block must violate the cap: " << w);
    }

    const BlockProcessResult r = h.Deliver(honest);
    BOOST_CHECK_MESSAGE(r != BlockProcessResult::ACCEPTED, "the violator is not accepted (got " << BlockProcessResultToString(r) << ")");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip() == tip, "the tip does not move");
    BOOST_CHECK_MESSAGE(!(p->nStatus & CBlockIndex::BLOCK_VALID_CHAIN), "H is not connected");
    BOOST_CHECK_MESSAGE(StoredIs(h, H, honest), "REPAIR replaced the sibling: the honest violator bytes are stored");
    BOOST_CHECK_MESSAGE(Stamped(p), "H is stamped after the window reject (the sibling's stamp was cleared by the REPAIR, or never cleared: this assertion cannot tell which; the clear is proven by wa1/wa6)");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
    // A second delivery stays refused.
    BOOST_CHECK(h.Deliver(honest) != BlockProcessResult::ACCEPTED);
    BOOST_CHECK(g_chainstate.GetTip() == tip);
}

// Cell WA-4 EVICT-erase. The twin is under H's key, H indexed with data and not
// connected; the twin itself is re-fed LOCALLY (peer -1) and fails the body
// gate. EVICT erases the identical stored bytes, drops HAVE_DATA, clears the
// stamp. The honest block then arrives from a peer, is stored afresh and the
// REAL ConnectTip connects it under the window rules.
// Kill: the erase not happening (the twin stays and the stamp stays), or the
// stamp surviving the erase (the honest arrival inherits it).
BOOST_AUTO_TEST_CASE(wa4_evict_erases_the_failing_local_refeed_and_the_honest_block_then_connects) {
    PnbWindow h("wa4-evict");
    TestOnlyResetOwedStampClears();
    h.Build(kWaChain);
    CBlockIndex* tip = g_chainstate.GetTip();
    const CBlock honest = MakeBlockTxs(tip->GetBlockHash(), tip->nHeight + 1, Filler6(kWaChain + 1),
                                       tip->header.nTime + 45, 0, 2, false);
    const CBlock twin = MakeBlockTxs(tip->GetBlockHash(), tip->nHeight + 1, Filler6(kWaChain + 1),
                                     tip->header.nTime + 45, 0, 2, true);
    const uint256 H = honest.GetHash();
    CBlockIndex* p = PoisonUnder(h, honest, twin, /*stamp=*/true);

    const BlockProcessResult r0 = h.Deliver(twin);              // peer_id = -1: a LOCAL re-feed
    BOOST_CHECK_MESSAGE(r0 == BlockProcessResult::VALIDATION_ERROR, "the twin fails the gate (got " << BlockProcessResultToString(r0) << ")");
    CBlock left;
    BOOST_CHECK_MESSAGE(!h.db.ReadBlock(H, left), "EVICT: the identical stored bytes are erased");
    BOOST_CHECK_MESSAGE(!p->HaveData(), "EVICT: BLOCK_HAVE_DATA is dropped");
    BOOST_CHECK_MESSAGE(!Stamped(p) && (PersistedStatus(h, H) & CBlockIndex::BLOCK_FAILED_MASK) == 0,
                        "EVICT: the stamp the erased bytes earned is cleared, in memory and on disk");
    BOOST_CHECK(g_chainstate.GetTip() == tip);

    const BlockProcessResult r1 = h.Deliver(honest);
    BOOST_CHECK_MESSAGE(r1 == BlockProcessResult::ACCEPTED, "the honest block connects after EVICT (got " << BlockProcessResultToString(r1) << ")");
    BOOST_CHECK(g_chainstate.GetTip() == p && StoredIs(h, H, honest));
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
}

// Cell WA-5 EVICT never touches a CONNECTED key. Twin bytes are written over a
// CONNECTED ancestor's key (the CON-10 residual) and the twin is re-fed
// locally: EVICT must refuse (connected-key exclusion), so the bytes stay. The
// proof the window rules still read them: with a cold facts cache the next
// block connects (its window needs the ancestor's fact from the stored bytes).
// Kill: the connected-key exclusion removed (the erase happens, the ancestor's
// fact is MISSING and the next block is refused without a verdict).
BOOST_AUTO_TEST_CASE(wa5_evict_leaves_a_connected_keys_bytes_and_the_window_rules_still_connect) {
    PnbWindow h("wa5-evict-connected");
    TestOnlyResetOwedStampClears();
    h.Build(kWaChain);
    // A twin of the connected tip's body: needs a multi-tx honest block. Build a
    // fresh two-block tail so the victim has [cb,a,b].
    CBlockIndex* tip = g_chainstate.GetTip();
    const CBlock vb = MakeBlockTxs(tip->GetBlockHash(), tip->nHeight + 1, Filler6(kWaChain + 1),
                                   tip->header.nTime + 45, 0, 2, false);
    const CBlock vt = MakeBlockTxs(tip->GetBlockHash(), tip->nHeight + 1, Filler6(kWaChain + 1),
                                   tip->header.nTime + 45, 0, 2, true);
    BOOST_REQUIRE(h.Deliver(vb) == BlockProcessResult::ACCEPTED);
    const uint256 H = vb.GetHash();
    CBlockIndex* hi = g_chainstate.GetBlockIndex(H);
    BOOST_REQUIRE(hi != nullptr && hi->nStatus & CBlockIndex::BLOCK_VALID_CHAIN);
    BOOST_REQUIRE(h.db.WriteBlock(H, vt));                       // the older binary's twin, over the connected key
    g_chainstate.VDFFactStoreForTest().Clear();

    const BlockProcessResult r0 = h.Deliver(vt);                 // local re-feed of the twin
    BOOST_CHECK_MESSAGE(r0 == BlockProcessResult::VALIDATION_ERROR, "the twin fails the gate (got " << BlockProcessResultToString(r0) << ")");
    BOOST_CHECK_MESSAGE(StoredIs(h, H, vt), "EVICT: a connected key's bytes are never erased");
    BOOST_CHECK_MESSAGE(hi->HaveData() && (hi->nStatus & CBlockIndex::BLOCK_VALID_CHAIN), "the connected index is unchanged");
    BOOST_CHECK(g_chainstate.GetTip() == hi);
    g_chainstate.VDFFactStoreForTest().Clear();
    const CBlock next = h.Next(Filler6(kWaChain + 2), 45);
    BOOST_CHECK_MESSAGE(h.Deliver(next) == BlockProcessResult::ACCEPTED,
                        "the window rules read the connected key's bytes: the next block connects");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
}

// Cell WA-6 the owed stamp clear. REPAIR replaces H's sibling bytes but the
// stamp's clear cannot be persisted (the chainstate's database is closed): the
// arrival is DB_ERROR, H keeps its stamp (fail-closed), and nothing connects.
// Once writes work, the next arrival of H settles the owed clear and the REAL
// ConnectTip connects H under the window rules.
// Kill: the clear not recorded as owed (H stays stamped forever and is refused
// as known-invalid), or the settle not clearing the stamp.
BOOST_AUTO_TEST_CASE(wa6_an_owed_stamp_clear_is_settled_by_the_next_arrival_and_the_window_rules_connect) {
    PnbWindow h("wa6-owed-same");
    TestOnlyResetOwedStampClears();
    h.Build(kWaChain);
    const CBlock honest = h.Next(Filler6(kWaChain + 1), 45);
    const uint256 H = honest.GetHash();
    CBlockIndex* tip = g_chainstate.GetTip();
    const CBlock sibling = MakeBlock(tip->GetBlockHash(), tip->nHeight + 1, kM, tip->header.nTime + 45, 0x63);
    CBlockIndex* p = PoisonUnder(h, honest, sibling, /*stamp=*/true);

    CBlockchainDB closedDb;
    BOOST_REQUIRE(!closedDb.IsOpen());
    std::ostringstream cap;
    std::streambuf* old = std::cerr.rdbuf(cap.rdbuf());
    g_chainstate.SetDatabase(&closedDb);
    const BlockProcessResult r0 = h.Deliver(honest);
    g_chainstate.SetDatabase(&h.db);
    std::cerr.rdbuf(old);
    BOOST_CHECK_MESSAGE(r0 == BlockProcessResult::DB_ERROR, "the failed clear is DB_ERROR (got " << BlockProcessResultToString(r0) << ")");
    BOOST_CHECK_MESSAGE(Stamped(p), "H keeps its stamp when the clear cannot be persisted (fail-closed)");
    BOOST_CHECK_MESSAGE(StoredIs(h, H, honest), "the bytes were replaced before the clear was attempted");
    BOOST_CHECK(g_chainstate.GetTip() == tip);

    const BlockProcessResult r1 = h.Deliver(honest);
    BOOST_CHECK_MESSAGE(r1 == BlockProcessResult::ACCEPTED, "the next arrival settles the owed clear and H connects (got " << BlockProcessResultToString(r1) << ")");
    BOOST_CHECK(g_chainstate.GetTip() == p && !Stamped(p));
    BOOST_CHECK_MESSAGE((PersistedStatus(h, H) & CBlockIndex::BLOCK_FAILED_MASK) == 0, "the settled clear is durable");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
}

// Cell WA-7 the owed clear settled by the TICK of an unrelated arrival. As
// WA-6, but H does not arrive again: the arrival of a different block clears
// H's owed stamp (memory and disk). A child of H then arrives and the
// heavier branch (the REAL ConnectTip, window rules on, reorg path) connects H.
// Kill: the tick not retrying owed clears (H stays stamped, the child cannot
// activate its parent), or retrying them without judging the stored bytes.
BOOST_AUTO_TEST_CASE(wa7_an_owed_stamp_clear_is_settled_by_an_unrelated_arrival_tick) {
    PnbWindow h("wa7-owed-tick");
    TestOnlyResetOwedStampClears();
    h.Build(kWaChain);
    const CBlock honest = h.Next(Filler6(kWaChain + 1), 45);
    const uint256 H = honest.GetHash();
    CBlockIndex* tip = g_chainstate.GetTip();
    const CBlock sibling = MakeBlock(tip->GetBlockHash(), tip->nHeight + 1, kM, tip->header.nTime + 45, 0x64);
    CBlockIndex* p = PoisonUnder(h, honest, sibling, /*stamp=*/true);

    CBlockchainDB closedDb;
    std::ostringstream cap;
    struct CerrGuard {   // restores stderr even if an assertion or Deliver throws
        std::streambuf* old;
        explicit CerrGuard(std::streambuf* b) : old(std::cerr.rdbuf(b)) {}
        ~CerrGuard() { std::cerr.rdbuf(old); }
    } cerrGuard(cap.rdbuf());
    g_chainstate.SetDatabase(&closedDb);
    const BlockProcessResult r0 = h.Deliver(honest);
    g_chainstate.SetDatabase(&h.db);
    BOOST_CHECK(r0 == BlockProcessResult::DB_ERROR);
    BOOST_REQUIRE(Stamped(p));
    // ANOTHER block (a sibling of H at the same height) arrives and connects.
    const CBlock other = MakeBlock(tip->GetBlockHash(), tip->nHeight + 1, Filler6(kWaChain + 1),
                                   tip->header.nTime + 46, 0x65);
    const BlockProcessResult rS = h.Deliver(other);
    BOOST_CHECK_MESSAGE(rS == BlockProcessResult::ACCEPTED, "the unrelated block connects (got " << BlockProcessResultToString(rS) << ")");
    BOOST_CHECK_MESSAGE(!Stamped(p) && (PersistedStatus(h, H) & CBlockIndex::BLOCK_FAILED_MASK) == 0 && StoredIs(h, H, honest),
                        "the tick settled the owed clear over H's honest bytes, in memory and on disk");
    // H's child makes H's branch heavier: the reorg connects H and the child.
    const CBlock child = MakeBlock(H, p->nHeight + 1, Filler6(kWaChain + 2), honest.nTime + 45, 0);
    const BlockProcessResult rc = h.Deliver(child);
    BOOST_CHECK_MESSAGE(rc == BlockProcessResult::ACCEPTED, "H's child connects (got " << BlockProcessResultToString(rc) << ")");
    BOOST_CHECK_MESSAGE(g_chainstate.GetTip()->GetBlockHash() == child.GetHash(), "the heavier branch through H is the tip");
    std::string why;
    BOOST_CHECK_MESSAGE(Consistent(g_chainstate, h.db, why), why);
}

BOOST_AUTO_TEST_SUITE_END()
